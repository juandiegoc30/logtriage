from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Iterable, Iterator
from contextlib import suppress
from dataclasses import asdict, replace
from pathlib import Path

from . import database, parsers
from .analyzer import detect_aggregates, detect_event
from .config import DB_PATH, ENGINE_VERSION
from .exporters import export_run_csv, export_run_json
from .models import DetectionDraft, NormalizedEvent, Rule
from .rules import DEFAULT_RULES
from .sanitizer import mask_sensitive


class AnalysisFailedError(RuntimeError):
    def __init__(self, run_id: int, message: str = "El análisis no pudo completarse.") -> None:
        super().__init__(message)
        self.run_id = run_id


class AnalysisService:
    """Orquesta un análisis con dependencias y transacciones explícitas."""

    def __init__(
        self,
        db_path: Path | str = DB_PATH,
        *,
        rules: Iterable[Rule] = DEFAULT_RULES,
    ) -> None:
        self.db_path = Path(db_path)
        self.rules = tuple(rules)
        self.ruleset_hash = _ruleset_hash(self.rules)
        self._initialized = False
        self._initialization_lock = threading.Lock()

    def initialize(self) -> None:
        if self._initialized:
            return
        with self._initialization_lock:
            if self._initialized:
                return
            database.init_db(self.db_path)
            database.upsert_rules(self.rules, self.db_path)
            self._initialized = True

    def analyze_file(
        self,
        path: Path | str,
        original_filename: str | None = None,
        *,
        file_hash: str | None = None,
    ) -> int:
        self.initialize()
        source_path = Path(path)
        detected_format = parsers.detect_format_from_lines(_sample_lines(source_path))
        content_hash = file_hash or _file_hash(source_path)
        run_id = database.create_run(
            original_filename or source_path.name,
            str(source_path),
            content_hash,
            detected_format,
            self.db_path,
            engine_version=ENGINE_VERSION,
            ruleset_hash=self.ruleset_hash,
        )

        total_lines = 0
        parsed_lines = 0
        detection_count = 0
        suspicious_event_ids: set[int] = set()
        correlation_candidates: list[tuple[int, NormalizedEvent]] = []
        parse_context = _new_parse_context()

        try:
            with database.connect(self.db_path) as conn:
                for line_number, (raw_line, raw_hash) in enumerate(_iter_line_records(source_path), start=1):
                    total_lines = line_number
                    event = _parse_line(
                        raw_line,
                        line_number,
                        detected_format,
                        parse_context,
                    )
                    # El parser público calcula el hash desde texto. En el pipeline
                    # de archivo se reemplaza por el hash de los bytes originales
                    # de la línea para conservar trazabilidad aun con UTF-8 inválido.
                    event = replace(event, raw_hash=raw_hash)
                    raw_line_id = database.insert_raw_line(
                        conn,
                        run_id,
                        line_number,
                        raw_line,
                        event.raw_hash,
                    )
                    event = replace(event, run_id=run_id, raw_line_id=raw_line_id)
                    event_id = database.insert_event(conn, event)
                    if _is_structurally_parsed(event):
                        parsed_lines += 1

                    event_detections = detect_event(event, self.rules)
                    if event_detections:
                        suspicious_event_ids.add(event_id)
                    for draft in event_detections:
                        _sanitize_detection(draft)
                        database.insert_detection(conn, run_id, event_id, draft)
                        detection_count += 1

                    if _is_correlation_candidate(event):
                        # Los agregadores no consumen la línea cruda ni la copia ya
                        # enmascarada. Descartarlas reduce sustancialmente el uso de RAM.
                        correlation_candidates.append((event_id, replace(event, raw_text="", sanitized=None)))

                for aggregate in detect_aggregates(correlation_candidates):
                    _sanitize_detection(aggregate)
                    related_ids = aggregate.related_event_ids
                    suspicious_event_ids.update(related_ids)
                    database.insert_detection(
                        conn,
                        run_id,
                        related_ids[0] if related_ids else None,
                        aggregate,
                    )
                    detection_count += 1

                database.complete_run(
                    conn,
                    run_id,
                    total_lines=total_lines,
                    parsed_lines=parsed_lines,
                    suspicious_lines=len(suspicious_event_ids),
                    detection_count=detection_count,
                )
        except Exception as exc:
            error_text = mask_sensitive(f"{type(exc).__name__}: {exc}") or type(exc).__name__
            # Un fallo de la propia base puede impedir registrar el estado; no
            # debe ocultar la causa original del análisis.
            with suppress(Exception):
                database.mark_run_failed(run_id, error_text, self.db_path)
            raise AnalysisFailedError(run_id) from exc

        return run_id

    def healthcheck(self) -> bool:
        return database.database_is_ready(self.db_path)


class RunExportService:
    """Exporta una ejecución concreta usando la misma base inyectada en la app."""

    def __init__(self, db_path: Path | str = DB_PATH) -> None:
        self.db_path = Path(db_path)

    def export_json(self, run_id: int) -> str:
        return export_run_json(run_id, self.db_path)

    def export_csv(self, run_id: int) -> str:
        return export_run_csv(run_id, self.db_path)


def _iter_line_records(path: Path) -> Iterator[tuple[str, str]]:
    with path.open("rb") as stream:
        for raw_line in stream:
            content = raw_line.removesuffix(b"\n").removesuffix(b"\r")
            yield content.decode("utf-8", errors="replace"), hashlib.sha256(content).hexdigest()


def _iter_lines(path: Path) -> Iterator[str]:
    for text, _ in _iter_line_records(path):
        yield text


def _sample_lines(path: Path, limit: int = 200) -> list[str]:
    sample: list[str] = []
    for line in _iter_lines(path):
        sample.append(line)
        if len(sample) >= limit:
            break
    return sample


def _file_hash(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def _ruleset_hash(rules: tuple[Rule, ...]) -> str:
    payload = json.dumps(
        [asdict(rule) for rule in rules],
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _new_parse_context() -> object | None:
    context_class = getattr(parsers, "ParseContext", None)
    return context_class() if context_class is not None else None


def _parse_line(
    raw_line: str,
    line_number: int,
    detected_format: str,
    context: object | None,
) -> NormalizedEvent:
    if context is None:
        return parsers.parse_line(raw_line, line_number, detected_format)
    return parsers.parse_line(
        raw_line,
        line_number,
        detected_format,
        context=context,
    )


def _is_structurally_parsed(event: NormalizedEvent) -> bool:
    return event.parsed


def _is_correlation_candidate(event: NormalizedEvent) -> bool:
    if event.status_code is not None and 500 <= event.status_code <= 599:
        return True
    if not event.ip:
        return False
    if event.status_code in (401, 403, 404):
        return True
    text = event.text_for_rules.lower()
    return any(
        term in text
        for term in (
            "failed password",
            "invalid user",
            "authentication failed",
            "login failed",
            "invalid credentials",
        )
    )


def _sanitize_detection(detection: DetectionDraft) -> None:
    detection.evidence = mask_sensitive(detection.evidence) or ""
    detection.interpretation = mask_sensitive(detection.interpretation) or ""
    detection.recommendation = mask_sensitive(detection.recommendation) or ""

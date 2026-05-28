from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

from .config import DB_PATH
from .models import DetectionDraft, NormalizedEvent, Rule


def get_connection(db_path: Path | str = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


@contextmanager
def connect(db_path: Path | str = DB_PATH) -> Iterator[sqlite3.Connection]:
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | str = DB_PATH) -> None:
    if str(db_path) != ":memory:":
        database_path = Path(db_path)
        database_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with suppress(OSError):
            database_path.parent.chmod(0o700)

    with connect(db_path) as conn:
        if str(db_path) != ":memory:":
            with suppress(OSError):
                Path(db_path).chmod(0o600)
        if str(db_path) != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS import_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                stored_path TEXT,
                file_hash TEXT NOT NULL,
                detected_format TEXT NOT NULL DEFAULT 'unknown',
                total_lines INTEGER NOT NULL DEFAULT 0,
                parsed_lines INTEGER NOT NULL DEFAULT 0,
                suspicious_lines INTEGER NOT NULL DEFAULT 0,
                detection_count INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'processing',
                error_message TEXT,
                engine_version TEXT,
                ruleset_hash TEXT,
                started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                finished_at TEXT
            );

            CREATE TABLE IF NOT EXISTS raw_lines (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                line_number INTEGER NOT NULL,
                raw_text TEXT NOT NULL,
                raw_hash TEXT NOT NULL,
                FOREIGN KEY (run_id) REFERENCES import_runs(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                raw_line_id INTEGER NOT NULL,
                line_number INTEGER NOT NULL,
                timestamp_original TEXT,
                timestamp_normalized TEXT,
                source TEXT,
                detected_format TEXT,
                ip TEXT,
                user TEXT,
                method TEXT,
                path TEXT,
                query_string TEXT,
                protocol TEXT,
                status_code INTEGER,
                bytes_sent INTEGER,
                user_agent TEXT,
                referer TEXT,
                level TEXT,
                message TEXT,
                raw_hash TEXT NOT NULL,
                sanitized TEXT,
                FOREIGN KEY (run_id) REFERENCES import_runs(id) ON DELETE CASCADE,
                FOREIGN KEY (raw_line_id) REFERENCES raw_lines(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS detections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                event_id INTEGER,
                related_event_ids TEXT,
                family TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence TEXT NOT NULL,
                score INTEGER NOT NULL,
                evidence TEXT NOT NULL,
                interpretation TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (run_id) REFERENCES import_runs(id) ON DELETE CASCADE,
                FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                family TEXT NOT NULL,
                target_fields TEXT NOT NULL,
                patterns TEXT NOT NULL,
                weight INTEGER NOT NULL,
                severity_base TEXT NOT NULL,
                confidence_base TEXT NOT NULL,
                description TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1
            );

            CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id);
            CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);
            CREATE INDEX IF NOT EXISTS idx_events_status ON events(status_code);
            CREATE INDEX IF NOT EXISTS idx_detections_run ON detections(run_id);
            CREATE INDEX IF NOT EXISTS idx_detections_family ON detections(family);
            CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity);
            """
        )

        # Migración aditiva para bases creadas por versiones anteriores. SQLite no
        # admite IF NOT EXISTS al agregar columnas, por lo que se inspecciona el
        # esquema antes de cada ALTER.
        status_added = _ensure_column(
            conn,
            "import_runs",
            "status",
            "status TEXT NOT NULL DEFAULT 'processing'",
        )
        detection_count_added = _ensure_column(
            conn,
            "import_runs",
            "detection_count",
            "detection_count INTEGER NOT NULL DEFAULT 0",
        )
        _ensure_column(conn, "import_runs", "error_message", "error_message TEXT")
        _ensure_column(conn, "import_runs", "engine_version", "engine_version TEXT")
        _ensure_column(conn, "import_runs", "ruleset_hash", "ruleset_hash TEXT")

        if status_added:
            conn.execute(
                """
                UPDATE import_runs
                SET status = CASE
                    WHEN finished_at IS NOT NULL THEN 'completed'
                    ELSE 'failed'
                END
                """
            )
        if detection_count_added:
            conn.execute(
                """
                UPDATE import_runs
                SET detection_count = (
                    SELECT COUNT(*) FROM detections d WHERE d.run_id = import_runs.id
                )
                """
            )

        conn.execute("CREATE INDEX IF NOT EXISTS idx_runs_status ON import_runs(status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_run_ip ON events(run_id, ip)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_run_status ON events(run_id, status_code)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_detections_run_family ON detections(run_id, family)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_detections_run_severity ON detections(run_id, severity)")
        current_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if current_version < 2:
            conn.execute("PRAGMA user_version = 2")


def _ensure_column(
    conn: sqlite3.Connection,
    table: str,
    column: str,
    definition: str,
) -> bool:
    columns = {str(row["name"]) for row in conn.execute(f"PRAGMA table_info({table})")}
    if column in columns:
        return False
    conn.execute(f"ALTER TABLE {table} ADD COLUMN {definition}")
    return True


def upsert_rules(rules: Iterable[Rule], db_path: Path | str = DB_PATH) -> None:
    with connect(db_path) as conn:
        for rule in rules:
            conn.execute(
                """
                INSERT INTO rules (id, name, family, target_fields, patterns, weight, severity_base,
                                   confidence_base, description, recommendation, enabled)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name=excluded.name,
                    family=excluded.family,
                    target_fields=excluded.target_fields,
                    patterns=excluded.patterns,
                    weight=excluded.weight,
                    severity_base=excluded.severity_base,
                    confidence_base=excluded.confidence_base,
                    description=excluded.description,
                    recommendation=excluded.recommendation,
                    enabled=excluded.enabled
                """,
                (
                    rule.rule_id,
                    rule.name,
                    rule.family,
                    json.dumps(rule.target_fields, ensure_ascii=False),
                    json.dumps(rule.patterns, ensure_ascii=False),
                    rule.weight,
                    rule.severity_base,
                    rule.confidence_base,
                    rule.description,
                    rule.recommendation,
                    1 if rule.enabled else 0,
                ),
            )


def create_run(
    filename: str,
    stored_path: str,
    file_hash: str,
    detected_format: str,
    db_path: Path | str = DB_PATH,
    *,
    engine_version: str | None = None,
    ruleset_hash: str | None = None,
) -> int:
    with connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO import_runs (
                filename, stored_path, file_hash, detected_format, status, error_message,
                engine_version, ruleset_hash
            ) VALUES (?, ?, ?, ?, 'processing', NULL, ?, ?)
            """,
            (filename, stored_path, file_hash, detected_format, engine_version, ruleset_hash),
        )
        return int(cur.lastrowid)


def insert_raw_line(conn: sqlite3.Connection, run_id: int, line_number: int, raw_text: str, raw_hash: str) -> int:
    cur = conn.execute(
        "INSERT INTO raw_lines (run_id, line_number, raw_text, raw_hash) VALUES (?, ?, ?, ?)",
        (run_id, line_number, raw_text, raw_hash),
    )
    return int(cur.lastrowid)


def insert_event(conn: sqlite3.Connection, event: NormalizedEvent) -> int:
    cur = conn.execute(
        """
        INSERT INTO events (
            run_id, raw_line_id, line_number, timestamp_original, timestamp_normalized, source,
            detected_format, ip, user, method, path, query_string, protocol, status_code,
            bytes_sent, user_agent, referer, level, message, raw_hash, sanitized
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event.run_id,
            event.raw_line_id,
            event.line_number,
            event.timestamp_original,
            event.timestamp_normalized,
            event.source,
            event.detected_format,
            event.ip,
            event.user,
            event.method,
            event.path,
            event.query_string,
            event.protocol,
            event.status_code,
            event.bytes_sent,
            event.user_agent,
            event.referer,
            event.level,
            event.message,
            event.raw_hash,
            event.sanitized,
        ),
    )
    return int(cur.lastrowid)


def insert_detection(conn: sqlite3.Connection, run_id: int, event_id: int | None, detection: DetectionDraft) -> int:
    cur = conn.execute(
        """
        INSERT INTO detections (
            run_id, event_id, related_event_ids, family, rule_id, rule_name, severity,
            confidence, score, evidence, interpretation, recommendation
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            event_id,
            json.dumps(detection.related_event_ids, ensure_ascii=False),
            detection.family,
            detection.rule_id,
            detection.rule_name,
            detection.severity,
            detection.confidence,
            detection.score,
            detection.evidence,
            detection.interpretation,
            detection.recommendation,
        ),
    )
    return int(cur.lastrowid)


def complete_run(
    conn: sqlite3.Connection,
    run_id: int,
    *,
    total_lines: int,
    parsed_lines: int,
    suspicious_lines: int,
    detection_count: int,
) -> None:
    cur = conn.execute(
        """
        UPDATE import_runs
        SET total_lines=?, parsed_lines=?, suspicious_lines=?, detection_count=?,
            status='completed', error_message=NULL, finished_at=CURRENT_TIMESTAMP
        WHERE id=?
        """,
        (total_lines, parsed_lines, suspicious_lines, detection_count, run_id),
    )
    if cur.rowcount != 1:
        raise LookupError(f"No existe la ejecución {run_id}")


def finish_run(
    run_id: int,
    total_lines: int,
    parsed_lines: int,
    suspicious_lines: int,
    db_path: Path | str = DB_PATH,
    *,
    detection_count: int | None = None,
) -> None:
    """Finaliza una ejecución conservando la firma usada por el analizador legado."""
    with connect(db_path) as conn:
        complete_run(
            conn,
            run_id,
            total_lines=total_lines,
            parsed_lines=parsed_lines,
            suspicious_lines=suspicious_lines,
            detection_count=suspicious_lines if detection_count is None else detection_count,
        )


def mark_run_failed(
    run_id: int,
    error_message: str,
    db_path: Path | str = DB_PATH,
) -> None:
    with connect(db_path) as conn:
        cur = conn.execute(
            """
            UPDATE import_runs
            SET status='failed', error_message=?, finished_at=CURRENT_TIMESTAMP
            WHERE id=?
            """,
            (error_message[:2000], run_id),
        )
        if cur.rowcount != 1:
            raise LookupError(f"No existe la ejecución {run_id}")


def database_is_ready(db_path: Path | str = DB_PATH) -> bool:
    try:
        with connect(db_path) as conn:
            conn.execute("SELECT 1").fetchone()
            conn.execute("SELECT 1 FROM import_runs LIMIT 1").fetchone()
        return True
    except (OSError, sqlite3.Error):
        return False


def fetch_runs(db_path: Path | str = DB_PATH, *, limit: int = 100) -> list[sqlite3.Row]:
    if limit <= 0:
        raise ValueError("limit debe ser mayor que cero")
    with connect(db_path) as conn:
        return list(
            conn.execute(
                """
                SELECT r.*,
                       COALESCE(d.total_detections, 0) AS total_detections,
                       COALESCE(d.critical_count, 0) AS critical_count,
                       COALESCE(d.high_count, 0) AS high_count
                FROM import_runs r
                LEFT JOIN (
                    SELECT run_id,
                           COUNT(*) AS total_detections,
                           SUM(CASE WHEN severity='Crítica' THEN 1 ELSE 0 END) AS critical_count,
                           SUM(CASE WHEN severity='Alta' THEN 1 ELSE 0 END) AS high_count
                    FROM detections GROUP BY run_id
                ) d ON d.run_id = r.id
                ORDER BY r.id DESC
                LIMIT ?
                """,
                (limit,),
            )
        )


def fetch_run(run_id: int, db_path: Path | str = DB_PATH) -> sqlite3.Row | None:
    with connect(db_path) as conn:
        return conn.execute("SELECT * FROM import_runs WHERE id=?", (run_id,)).fetchone()


def fetch_summary(run_id: int, db_path: Path | str = DB_PATH) -> dict[str, Any]:
    with connect(db_path) as conn:
        severity = list(
            conn.execute("SELECT severity, COUNT(*) total FROM detections WHERE run_id=? GROUP BY severity", (run_id,))
        )
        family = list(
            conn.execute(
                "SELECT family, COUNT(*) total FROM detections WHERE run_id=? GROUP BY family ORDER BY total DESC",
                (run_id,),
            )
        )
        ips = list(
            conn.execute(
                "SELECT e.ip, COUNT(*) total FROM detections d LEFT JOIN events e ON e.id=d.event_id WHERE d.run_id=? AND e.ip IS NOT NULL GROUP BY e.ip ORDER BY total DESC LIMIT 10",
                (run_id,),
            )
        )
        status = list(
            conn.execute(
                "SELECT status_code, COUNT(*) total FROM events WHERE run_id=? AND status_code IS NOT NULL GROUP BY status_code ORDER BY total DESC",
                (run_id,),
            )
        )
        return {"severity": severity, "family": family, "ips": ips, "status": status}


def fetch_detections(
    run_id: int,
    filters: dict[str, str | int | None],
    db_path: Path | str = DB_PATH,
    *,
    limit: int | None = None,
    offset: int = 0,
) -> list[sqlite3.Row]:
    if offset < 0:
        raise ValueError("offset no puede ser negativo")
    if limit is not None and limit <= 0:
        raise ValueError("limit debe ser mayor que cero")
    where, params = _detection_filters(run_id, filters)
    sql = f"""
        SELECT d.*, e.line_number, e.timestamp_normalized, e.ip, e.method, e.path,
               e.query_string, e.status_code, e.user_agent, e.message, e.sanitized, e.detected_format
        FROM detections d
        LEFT JOIN events e ON e.id = d.event_id
        WHERE {" AND ".join(where)}
        ORDER BY CASE d.severity WHEN 'Crítica' THEN 4 WHEN 'Alta' THEN 3 WHEN 'Media' THEN 2 ELSE 1 END DESC,
                 d.score DESC, d.id ASC
    """
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params.extend((limit, offset))
    with connect(db_path) as conn:
        return list(conn.execute(sql, params))


def count_detections(
    run_id: int,
    filters: dict[str, str | int | None],
    db_path: Path | str = DB_PATH,
) -> int:
    where, params = _detection_filters(run_id, filters)
    sql = f"""
        SELECT COUNT(*)
        FROM detections d
        LEFT JOIN events e ON e.id = d.event_id
        WHERE {" AND ".join(where)}
    """
    with connect(db_path) as conn:
        return int(conn.execute(sql, params).fetchone()[0])


def _detection_filters(
    run_id: int,
    filters: dict[str, str | int | None],
) -> tuple[list[str], list[Any]]:
    where = ["d.run_id=?"]
    params: list[Any] = [run_id]
    if filters.get("severity"):
        where.append("d.severity=?")
        params.append(filters["severity"])
    if filters.get("family"):
        where.append("d.family=?")
        params.append(filters["family"])
    if filters.get("confidence"):
        where.append("d.confidence=?")
        params.append(filters["confidence"])
    if filters.get("ip"):
        escaped = str(filters["ip"]).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append("e.ip LIKE ? ESCAPE '\\'")
        params.append(f"%{escaped}%")
    if filters.get("status_code"):
        where.append("e.status_code=?")
        params.append(int(filters["status_code"]))
    return where, params


def fetch_export_rows(run_id: int, db_path: Path | str = DB_PATH) -> list[sqlite3.Row]:
    with connect(db_path) as conn:
        return list(
            conn.execute(
                """
                SELECT d.id AS detection_id, d.family, d.severity, d.confidence, d.score,
                       d.rule_id, d.rule_name, d.related_event_ids, d.evidence,
                       d.interpretation, d.recommendation,
                       e.line_number, e.timestamp_normalized, e.ip, e.method, e.path,
                       e.query_string, e.status_code, e.user_agent, e.message, e.sanitized
                FROM detections d
                LEFT JOIN events e ON e.id = d.event_id
                WHERE d.run_id=?
                ORDER BY d.score DESC, d.id ASC
                """,
                (run_id,),
            )
        )

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(slots=True)
class NormalizedEvent:
    run_id: int | None
    raw_line_id: int | None
    line_number: int
    raw_text: str
    raw_hash: str
    timestamp_original: str | None = None
    timestamp_normalized: str | None = None
    source: str = "generic"
    detected_format: str = "generic"
    ip: str | None = None
    user: str | None = None
    method: str | None = None
    path: str | None = None
    query_string: str | None = None
    protocol: str | None = None
    status_code: int | None = None
    bytes_sent: int | None = None
    user_agent: str | None = None
    referer: str | None = None
    level: str | None = None
    message: str | None = None
    sanitized: str | None = None

    @property
    def text_for_rules(self) -> str:
        parts = [
            self.path,
            self.query_string,
            self.message,
            self.user_agent,
            self.referer,
            self.method,
            str(self.status_code) if self.status_code is not None else None,
        ]
        return " ".join(p for p in parts if p)

    @property
    def parsed(self) -> bool:
        """Indica si una línea fue reconocida por un parser estructurado.

        El parser genérico conserva la línea completa en ``message`` para que las
        reglas puedan inspeccionarla. Ese fallback no debe contarse como una línea
        interpretada: hacerlo convertiría cualquier texto no vacío en un falso éxito de
        normalización.
        """

        return bool(self.raw_text.strip()) and self.detected_format not in {"generic", "unknown"}


@dataclass(slots=True)
class Rule:
    rule_id: str
    name: str
    family: str
    target_fields: tuple[str, ...]
    patterns: tuple[str, ...]
    weight: int
    severity_base: str
    confidence_base: str
    description: str
    recommendation: str
    enabled: bool = True


@dataclass(slots=True)
class RuleMatch:
    rule: Rule
    field: str
    evidence: str


@dataclass(slots=True)
class DetectionDraft:
    family: str
    rule_id: str
    rule_name: str
    severity: str
    confidence: str
    score: int
    evidence: str
    interpretation: str
    recommendation: str
    event: NormalizedEvent | None = None
    related_event_ids: list[int] = field(default_factory=list)


@dataclass(slots=True)
class RunResult:
    run_id: int
    filename: str
    detected_format: str
    total_lines: int
    parsed_lines: int
    detections: int
    finished_at: datetime

from __future__ import annotations

import re
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path

from .config import (
    BRUTE_FORCE_THRESHOLD,
    BRUTE_FORCE_WINDOW_MINUTES,
    ERROR_BURST_THRESHOLD,
    ERROR_BURST_WINDOW_MINUTES,
    SCANNING_THRESHOLD,
    SCANNING_WINDOW_MINUTES,
)
from .models import DetectionDraft, NormalizedEvent, Rule, RuleMatch
from .rules import DEFAULT_RULES, SEVERITY_BASE_SCORE, max_confidence, score_to_severity
from .sanitizer import safe_excerpt


def analyze_file(path: Path, original_filename: str | None = None) -> int:
    """Fachada compatible que delega la orquestación al servicio transaccional."""

    # Importación diferida para evitar el ciclo: services usa el motor puro de
    # detección definido en este módulo.
    from .services import AnalysisService

    return AnalysisService().analyze_file(path, original_filename)


def detect_event(event: NormalizedEvent, rules: tuple[Rule, ...] = DEFAULT_RULES) -> list[DetectionDraft]:
    matches_by_family: dict[str, list[RuleMatch]] = defaultdict(list)
    for rule in rules:
        if not rule.enabled:
            continue
        rule_match: RuleMatch | None = None
        for field in rule.target_fields:
            value = _get_field_value(event, field)
            if value is None:
                continue
            for pattern in rule.patterns:
                found = _compiled_pattern(pattern).search(value)
                if found:
                    rule_match = RuleMatch(rule=rule, field=field, evidence=_evidence_excerpt(value, found))
                    break
            if rule_match is not None:
                break
        if rule_match is not None:
            # Una regla aporta peso una sola vez aunque el mismo contenido esté
            # duplicado entre query_string, path y message.
            matches_by_family[rule.family].append(rule_match)

    drafts: list[DetectionDraft] = []
    for family, matches in matches_by_family.items():
        score = _calculate_score(event, matches)
        severity = score_to_severity(score)
        confidence = _calculate_confidence(event, matches)
        primary = sorted(matches, key=lambda m: m.rule.weight, reverse=True)[0]
        evidence_parts = []
        for m in matches:
            evidence_parts.append(f"{m.rule.rule_id} en {m.field}: {safe_excerpt(m.evidence)}")
        evidence = " | ".join(dict.fromkeys(evidence_parts))
        interpretation = _build_interpretation(event, family, matches, severity, confidence)
        recommendation = _merge_recommendations(matches)
        drafts.append(
            DetectionDraft(
                family=family,
                rule_id=primary.rule.rule_id,
                rule_name=primary.rule.name,
                severity=severity,
                confidence=confidence,
                score=score,
                evidence=evidence,
                interpretation=interpretation,
                recommendation=recommendation,
                event=event,
            )
        )
    return drafts


def detect_aggregates(events: list[tuple[int, NormalizedEvent]]) -> list[DetectionDraft]:
    drafts: list[DetectionDraft] = []
    drafts.extend(_detect_brute_force(events))
    drafts.extend(_detect_scanning(events))
    drafts.extend(_detect_repeated_critical_errors(events))
    return drafts


def _detect_brute_force(events: list[tuple[int, NormalizedEvent]]) -> list[DetectionDraft]:
    candidates: list[tuple[int, NormalizedEvent, datetime]] = []
    for event_id, event in events:
        if not event.ip:
            continue
        text = event.text_for_rules.lower()
        auth_signal = (
            event.status_code in (401, 403)
            and any(term in (event.path or "").lower() for term in ("login", "auth", "signin", "session"))
        ) or any(
            term in text
            for term in (
                "failed password",
                "invalid user",
                "authentication failed",
                "login failed",
                "invalid credentials",
            )
        )
        if auth_signal:
            ts = _event_datetime(event)
            # Sin marca temporal no se puede afirmar que los intentos ocurrieron
            # dentro de la ventana configurada. El evento sigue disponible para
            # reglas puntuales, pero no participa en esta correlación.
            if ts is not None:
                candidates.append((event_id, event, ts))

    grouped: dict[str, list[tuple[int, NormalizedEvent, datetime]]] = defaultdict(list)
    for item in candidates:
        grouped[item[1].ip or "unknown"].append(item)

    drafts: list[DetectionDraft] = []
    for ip, group in grouped.items():
        group.sort(key=lambda item: item[2])
        if len(group) < BRUTE_FORCE_THRESHOLD:
            continue
        window_group = _largest_window(group, timedelta(minutes=BRUTE_FORCE_WINDOW_MINUTES))
        if len(window_group) >= BRUTE_FORCE_THRESHOLD:
            count = len(window_group)
            score = 62 + min(20, count * 3)
            if count >= BRUTE_FORCE_THRESHOLD:
                score += 8
            severity = score_to_severity(score)
            confidence = "Alta" if count >= BRUTE_FORCE_THRESHOLD else "Media"
            paths = sorted({safe_excerpt(item[1].path or "sin ruta", 80) for item in window_group})[:5]
            users = sorted({safe_excerpt(item[1].user, 48) for item in window_group if item[1].user})[:5]
            ids = [item[0] for item in window_group]
            evidence = f"{count} fallos o denegaciones de autenticación desde {ip}. Rutas: {', '.join(paths)}. Usuarios: {', '.join(users) if users else 'no identificado'}."
            drafts.append(
                DetectionDraft(
                    family="Fuerza bruta",
                    rule_id="AGG-BRUTE-001",
                    rule_name="Múltiples fallos de autenticación por IP",
                    severity=severity,
                    confidence=confidence,
                    score=score,
                    evidence=evidence,
                    interpretation=f"Se observó una secuencia compatible con fuerza bruta o enumeración de credenciales desde la IP {ip}. La evidencia corresponde a eventos repetidos dentro de una ventana temporal breve, no a una única solicitud.",
                    recommendation="Validar si corresponde a una prueba autorizada. Revisar la limitación de frecuencia, el bloqueo progresivo, la autenticación multifactor, las políticas de contraseña y las alertas sobre intentos fallidos.",
                    related_event_ids=ids,
                )
            )
    return drafts


def _detect_scanning(events: list[tuple[int, NormalizedEvent]]) -> list[DetectionDraft]:
    grouped: dict[str, list[tuple[int, NormalizedEvent, datetime]]] = defaultdict(list)
    for event_id, event in events:
        if not event.ip or event.status_code not in (403, 404):
            continue
        ts = _event_datetime(event)
        if ts is not None:
            grouped[event.ip].append((event_id, event, ts))

    drafts: list[DetectionDraft] = []
    for ip, group in grouped.items():
        if len(group) < SCANNING_THRESHOLD:
            continue
        group.sort(key=lambda item: item[2])
        window_group = _largest_window(group, timedelta(minutes=SCANNING_WINDOW_MINUTES))
        distinct_paths = {item[1].path or "sin ruta" for item in window_group}
        if len(window_group) >= SCANNING_THRESHOLD and len(distinct_paths) >= 5:
            score = 52 + min(20, len(window_group))
            severity = score_to_severity(score)
            ids = [item[0] for item in window_group]
            examples = ", ".join(safe_excerpt(path, 80) for path in sorted(distinct_paths)[:6])
            evidence = f"{len(window_group)} respuestas 403/404 desde {ip} sobre {len(distinct_paths)} rutas distintas. Ejemplos: {examples}."
            drafts.append(
                DetectionDraft(
                    family="Acceso sospechoso",
                    rule_id="AGG-SCAN-001",
                    rule_name="Ráfaga de rutas inexistentes o denegadas",
                    severity=severity,
                    confidence="Media",
                    score=score,
                    evidence=evidence,
                    interpretation="El patrón es compatible con reconocimiento o enumeración automatizada de rutas. También podría corresponder a pruebas internas o tráfico automatizado legítimo.",
                    recommendation="Correlacionar con User-Agent, revisar las rutas solicitadas, confirmar si hubo una prueba autorizada y ajustar las reglas del WAF o la limitación de frecuencia cuando corresponda.",
                    related_event_ids=ids,
                )
            )
    return drafts


def _detect_repeated_critical_errors(events: list[tuple[int, NormalizedEvent]]) -> list[DetectionDraft]:
    grouped: dict[tuple[str, str], list[tuple[int, NormalizedEvent, datetime]]] = defaultdict(list)
    for event_id, event in events:
        if event.status_code and 500 <= event.status_code <= 599:
            timestamp = _event_datetime(event)
            if timestamp is None:
                continue
            key = (event.path or "sin ruta", event.ip or "sin IP")
            grouped[key].append((event_id, event, timestamp))

    drafts: list[DetectionDraft] = []
    for (path, ip), group in grouped.items():
        group.sort(key=lambda item: item[2])
        window_group = _largest_window(group, timedelta(minutes=ERROR_BURST_WINDOW_MINUTES))
        if len(window_group) >= ERROR_BURST_THRESHOLD:
            ids = [item[0] for item in window_group]
            score = score_to_severity(65 + min(20, len(window_group) * 4))
            numeric_score = 65 + min(20, len(window_group) * 4)
            drafts.append(
                DetectionDraft(
                    family="Error HTTP crítico",
                    rule_id="AGG-HTTP-500-001",
                    rule_name="Repetición de errores 5xx por ruta",
                    severity=score,
                    confidence="Media",
                    score=numeric_score,
                    evidence=f"{len(window_group)} errores 5xx en la ruta {safe_excerpt(path, 100)} asociados a {ip}.",
                    interpretation="La repetición de errores de servidor puede indicar fallo operativo, explotación fallida o impacto provocado por entradas inesperadas.",
                    recommendation="Revisar la traza de pila, los logs de aplicación y las solicitudes anteriores al error. No exponer mensajes internos al cliente.",
                    related_event_ids=ids,
                )
            )
    return drafts


def _calculate_score(event: NormalizedEvent, matches: list[RuleMatch]) -> int:
    if not matches:
        return 0
    base = max(SEVERITY_BASE_SCORE.get(m.rule.severity_base, 20) for m in matches)
    weight = sum(m.rule.weight for m in matches)
    score = base + min(30, weight // 2)
    if len({m.rule.rule_id for m in matches}) >= 2:
        score += 6
    if event.status_code and 500 <= event.status_code <= 599:
        score += 10
    if event.status_code in (401, 403):
        score += 3
    return min(100, score)


def _calculate_confidence(event: NormalizedEvent, matches: list[RuleMatch]) -> str:
    values = [m.rule.confidence_base for m in matches]
    confidence = max_confidence(values)
    if event.detected_format == "generic" and confidence == "Alta":
        return "Media"
    if len({m.rule.rule_id for m in matches}) >= 2 and confidence == "Media":
        return "Alta"
    return confidence


def _build_interpretation(
    event: NormalizedEvent, family: str, matches: list[RuleMatch], severity: str, confidence: str
) -> str:
    ip = event.ip or "origen no identificado"
    location = safe_excerpt(event.path or event.message or "campo no estructurado", 180)
    matched_rules = ", ".join(sorted({m.rule.name for m in matches}))
    status = f" con respuesta HTTP {event.status_code}" if event.status_code else ""
    return (
        f"Se identificó un patrón compatible con {family} en {location}{status}. "
        f"Origen: {ip}. Reglas activadas: {matched_rules}. "
        f"La prioridad de revisión es {severity.lower()} y la confianza de la detección es {confidence.lower()}. "
        "El hallazgo no confirma explotación por sí mismo; requiere correlación con logs complementarios y revisión técnica."
    )


def _merge_recommendations(matches: list[RuleMatch]) -> str:
    recommendations: list[str] = []
    for match in sorted(matches, key=lambda m: m.rule.weight, reverse=True):
        if match.rule.recommendation not in recommendations:
            recommendations.append(match.rule.recommendation)
    return " ".join(recommendations[:3])


def _get_field_value(event: NormalizedEvent, field: str) -> str | None:
    value = getattr(event, field, None)
    if value is None:
        return None
    return str(value)


def _evidence_excerpt(value: str, match: re.Match[str], padding: int = 48) -> str:
    start = max(0, match.start() - padding)
    end = min(len(value), match.end() + padding)
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(value) else ""
    return prefix + value[start:end] + suffix


def _event_datetime(event: NormalizedEvent) -> datetime | None:
    if not event.timestamp_normalized:
        return None
    try:
        value = datetime.fromisoformat(event.timestamp_normalized.replace("Z", "+00:00"))
        if value.tzinfo is not None:
            return value.astimezone(UTC).replace(tzinfo=None)
        return value
    except ValueError:
        return None


@lru_cache(maxsize=256)
def _compiled_pattern(pattern: str) -> re.Pattern[str]:
    """Compila cada patrón una vez y hace visibles reglas inválidas al arrancar."""

    return re.compile(pattern)


def validate_rules(rules: tuple[Rule, ...] = DEFAULT_RULES) -> None:
    seen: set[str] = set()
    for rule in rules:
        if rule.rule_id in seen:
            raise ValueError(f"Identificador de regla duplicado: {rule.rule_id}")
        seen.add(rule.rule_id)
        for pattern in rule.patterns:
            _compiled_pattern(pattern)


validate_rules()


def _largest_window(
    group: list[tuple[int, NormalizedEvent, datetime]], window: timedelta
) -> list[tuple[int, NormalizedEvent, datetime]]:
    best: list[tuple[int, NormalizedEvent, datetime]] = []
    left = 0
    for right, item in enumerate(group):
        while item[2] - group[left][2] > window:
            left += 1
        current = group[left : right + 1]
        if len(current) > len(best):
            best = current
    return best

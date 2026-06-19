from __future__ import annotations

from dataclasses import replace

from app.analyzer import detect_aggregates, detect_event
from app.models import NormalizedEvent, Rule
from app.parsers import parse_line


def test_generic_fallback_is_not_reported_as_parsed() -> None:
    event = parse_line("una línea sin estructura conocida", 1)

    assert event.detected_format == "generic"
    assert event.message
    assert event.parsed is False


def test_rule_weight_is_independent_of_duplicate_representations() -> None:
    raw = (
        "198.51.100.20 - - [26/May/2026:14:14:31 +0000] "
        '"GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 921 "-" "Mozilla/5.0"'
    )
    encoded = (
        "198.51.100.20 - - [26/May/2026:14:14:31 +0000] "
        '"GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 921 "-" "Mozilla/5.0"'
    )

    raw_detection = next(item for item in detect_event(parse_line(raw, 1)) if item.family == "XSS")
    encoded_detection = next(item for item in detect_event(parse_line(encoded, 1)) if item.family == "XSS")

    assert raw_detection.score == encoded_detection.score
    assert raw_detection.score < 92


def test_interpretation_never_reintroduces_a_masked_secret() -> None:
    rule = Rule(
        rule_id="TEST-001",
        name="Marca de prueba",
        family="Prueba",
        target_fields=("message",),
        patterns=(r"marker",),
        weight=10,
        severity_base="Media",
        confidence_base="Alta",
        description="Regla de prueba.",
        recommendation="Revisar el evento.",
    )
    event = parse_line("marker password=supersecret", 1)

    detection = detect_event(event, (rule,))[0]

    assert "supersecret" not in detection.evidence
    assert "supersecret" not in detection.interpretation
    assert "[masked]" in detection.interpretation


def _auth_event(second: int, *, timestamp: str | None = None) -> NormalizedEvent:
    event = parse_line(
        f"May 26 14:17:{second:02d} app01 sshd[123]: Failed password for admin from 203.0.113.55 port 52231 ssh2",
        second,
        "auth",
    )
    return replace(event, timestamp_normalized=timestamp or event.timestamp_normalized)


def test_brute_force_uses_the_configured_threshold() -> None:
    four = [(index, _auth_event(index)) for index in range(1, 5)]
    five = [(index, _auth_event(index)) for index in range(1, 6)]

    assert not any(item.family == "Fuerza bruta" for item in detect_aggregates(four))
    assert any(item.family == "Fuerza bruta" for item in detect_aggregates(five))


def test_undated_event_does_not_disable_the_correlation_window() -> None:
    events = [
        (1, _auth_event(1, timestamp="2025-01-01T00:00:00Z")),
        (2, _auth_event(2, timestamp="2025-02-01T00:00:00Z")),
        (3, _auth_event(3, timestamp="2025-03-01T00:00:00Z")),
        (4, _auth_event(4, timestamp="2025-04-01T00:00:00Z")),
        (5, replace(_auth_event(5), timestamp_normalized=None)),
    ]

    assert not any(item.family == "Fuerza bruta" for item in detect_aggregates(events))


def test_timezone_offsets_are_normalized_before_correlation() -> None:
    events = [
        (1, _auth_event(1, timestamp="2026-05-26T10:00:00+02:00")),
        (2, _auth_event(2, timestamp="2026-05-26T08:00:30Z")),
        (3, _auth_event(3, timestamp="2026-05-26T03:01:00-05:00")),
        (4, _auth_event(4, timestamp="2026-05-26T08:01:30Z")),
        (5, _auth_event(5, timestamp="2026-05-26T08:02:00Z")),
    ]

    assert any(item.family == "Fuerza bruta" for item in detect_aggregates(events))

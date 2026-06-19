from app.analyzer import detect_aggregates, detect_event
from app.parsers import detect_format_from_lines, parse_line


def test_detect_web_access_format():
    line = '192.0.2.10 - - [26/May/2026:14:12:01 +0000] "GET /login?user=admin HTTP/1.1" 200 100 "-" "Mozilla"'
    assert detect_format_from_lines([line]) == "web_access"


def test_sql_injection_detection():
    line = '192.0.2.10 - - [26/May/2026:14:12:01 +0000] "GET /login?user=admin\' OR \'1\'=\'1 HTTP/1.1" 500 642 "-" "Mozilla/5.0"'
    event = parse_line(line, 1, "web_access")
    detections = detect_event(event)
    families = {d.family for d in detections}
    assert "SQL injection" in families
    sql_detection = next(d for d in detections if d.family == "SQL injection")
    assert sql_detection.severity in {"Alta", "Crítica"}


def test_xss_detection():
    line = '198.51.100.20 - - [26/May/2026:14:14:31 +0000] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 921 "-" "Mozilla/5.0"'
    event = parse_line(line, 1, "web_access")
    assert any(d.family == "XSS" for d in detect_event(event))


def test_path_traversal_detection():
    line = '203.0.113.30 - - [26/May/2026:14:15:10 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 312 "-" "curl/8.0"'
    event = parse_line(line, 1, "web_access")
    families = {d.family for d in detect_event(event)}
    assert "Path traversal" in families


def test_brute_force_aggregation():
    lines = [
        f"May 26 14:17:{30 + i:02d} app01 sshd[12{i}]: Failed password for invalid user admin from 203.0.113.55 port 5223{i} ssh2"
        for i in range(5)
    ]
    events = [(idx, parse_line(line, idx, "auth")) for idx, line in enumerate(lines, start=1)]
    detections = detect_aggregates(events)
    assert any(d.family == "Fuerza bruta" for d in detections)

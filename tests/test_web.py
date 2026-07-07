from __future__ import annotations

from collections import Counter
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app

FORMAT_FIXTURES = Path(__file__).parent / "fixtures" / "formats"

SUPPORTED_UPLOAD_FORMATS = (
    pytest.param("apache_access.log", "web_access", 1, id="apache"),
    pytest.param("nginx_access.log", "web_access", 1, id="nginx"),
    pytest.param("iis_w3c.log", "iis_w3c", 6, id="iis"),
    pytest.param("laravel.log", "laravel", 1, id="laravel"),
    pytest.param("auth.log", "auth", 2, id="authentication"),
    pytest.param("modsecurity.log", "waf", 1, id="modsecurity-waf"),
    pytest.param("aws_waf.ndjson", "aws_waf", 2, id="aws-waf"),
    pytest.param("cloudflare.ndjson", "cloudflare", 2, id="cloudflare"),
    pytest.param("docker_json.log", "docker_json", 2, id="docker"),
    pytest.param("kubernetes_audit.ndjson", "kubernetes_audit", 2, id="kubernetes-audit"),
    pytest.param("kubernetes_cri.log", "kubernetes_cri", 2, id="kubernetes-cri"),
    pytest.param("json.ndjson", "json", 1, id="json"),
    pytest.param("ecs.ndjson", "ecs_json", 1, id="ecs"),
    pytest.param("generic.log", "generic", 2, id="unstructured-text"),
)


class _AccessibilityAuditParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: list[str] = []
        self.labels: set[str] = set()
        self.references: list[str] = []
        self.controls: list[dict[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        element_id = attributes.get("id")
        if element_id:
            self.ids.append(element_id)
        if tag == "label" and attributes.get("for"):
            self.labels.add(attributes["for"] or "")
        for name in ("aria-labelledby", "aria-describedby"):
            if attributes.get(name):
                self.references.extend((attributes[name] or "").split())
        if tag in {"input", "select"} and attributes.get("type") != "hidden":
            self.controls.append(attributes)


def _assert_accessible_html(html: str) -> None:
    parser = _AccessibilityAuditParser()
    parser.feed(html)
    duplicate_ids = [element_id for element_id, count in Counter(parser.ids).items() if count > 1]
    assert duplicate_ids == []
    assert set(parser.references) <= set(parser.ids)
    for control in parser.controls:
        assert control.get("aria-label") or control.get("aria-labelledby") or control.get("id") in parser.labels


@pytest.fixture
def client(tmp_path):
    application = create_app(
        db_path=tmp_path / "web.db",
        upload_dir=tmp_path / "uploads",
        max_upload_mb=1,
    )
    with TestClient(application) as test_client:
        yield test_client


def test_dashboard_health_and_security_headers(client: TestClient) -> None:
    response = client.get("/", headers={"accept": "text/html"})

    assert response.status_code == 200
    assert '<meta name="theme-color" content="#edf0eb">' in response.text
    assert '<meta name="color-scheme" content="light">' in response.text
    assert "<title>Panel | LogTriage</title>" in response.text
    assert 'class="brand__mark"' in response.text
    assert 'class="brand__name">LogTriage' in response.text
    assert "© 2026 Juan Diego Castellanos Donado. Licencia MIT." in response.text
    assert client.app.title == "LogTriage"
    assert "Revisa tus logs y prioriza señales de seguridad" in response.text
    assert "Máximo 1 MB" in response.text
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert client.get("/health").json() == {"status": "ok", "database": "ok"}


def test_dashboard_copy_and_accessibility_landmarks_are_consistent(client: TestClient) -> None:
    response = client.get("/", headers={"accept": "text/html"})

    assert '<html lang="es">' in response.text
    assert 'class="skip-link" href="#main-content"' in response.text
    assert 'id="main-content"' in response.text
    assert '<label class="file-picker__label" for="file">' in response.text
    assert 'aria-describedby="file-hint file-selection"' in response.text
    assert ".ndjson" in response.text
    assert "application/x-ndjson" in response.text
    assert "Archivos LOG, TXT, JSON, JSONL o NDJSON" in response.text
    assert "Del log en bruto" not in response.text
    assert "Ingreso de evidencia" not in response.text
    assert "Registro de casos" not in response.text
    assert "Datos locales" not in response.text
    assert "Nuevo análisis" not in response.text
    assert "Historial" not in response.text
    assert "Servidores web:" not in response.text
    assert 'class="eyebrow"' not in response.text
    assert "system-status" not in response.text
    assert "console-bar" not in response.text
    assert ">Inicio</a>" not in response.text
    assert 'href="/health"' not in response.text
    assert "Estado del servicio" not in response.text
    assert '<a href="#runs">Análisis recientes</a>' in response.text
    assert "Selecciona el archivo" in response.text
    _assert_accessible_html(response.text)


def test_fixed_header_spacing_contract(client: TestClient) -> None:
    stylesheet = client.get("/static/style.css")

    assert stylesheet.status_code == 200
    assert "--header-height: 70px" in stylesheet.text
    assert ".app-header {\n    position: fixed" in stylesheet.text
    assert "inset: 0 0 auto" in stylesheet.text
    assert "padding-top: var(--header-offset)" in stylesheet.text
    assert "padding-block: 40px" in stylesheet.text
    assert "scrollbar-gutter: stable" in stylesheet.text
    assert "overscroll-behavior-y: none" in stylesheet.text
    assert "margin-top: 20px" in stylesheet.text


def test_sample_flow_filters_and_exports(client: TestClient) -> None:
    created = client.post("/analyze-sample", follow_redirects=False)
    assert created.status_code == 303
    detail_url = created.headers["location"]

    detail = client.get(detail_url, headers={"accept": "text/html"})
    assert detail.status_code == 200
    assert "Resumen del análisis" in detail.text
    assert "Análisis completado" in detail.text
    assert '<dl class="case-facts" tabindex="0" aria-label="Datos del análisis">' in detail.text

    stylesheet = client.get("/static/style.css")
    assert stylesheet.status_code == 200
    assert "grid-column: 1 / -1" in stylesheet.text
    assert "flex-wrap: nowrap" in stylesheet.text

    filtered = client.get(f"{detail_url}?severity=Crítica", headers={"accept": "text/html"})
    assert filtered.status_code == 200
    assert "1 filtro activo" in filtered.text

    two_filters = client.get(
        f"{detail_url}?severity=Crítica&confidence=Alta",
        headers={"accept": "text/html"},
    )
    assert two_filters.status_code == 200
    assert "2 filtros activos" in two_filters.text
    assert "Examinar evidencia y respuesta" not in detail.text
    assert "Respuesta recomendada" not in detail.text
    assert '<a href="/#intake">Analizar archivo</a>' in detail.text
    assert '<a href="#runs">Análisis recientes</a>' not in detail.text
    assert 'class="eyebrow"' not in detail.text
    _assert_accessible_html(detail.text)

    exported = client.get(f"{detail_url}/export.json")
    payload = exported.json()
    assert "stored_path" not in payload["metadata"]
    assert "ips" in payload["summary"]
    assert all(isinstance(item["related_event_ids"], list) for item in payload["detections"])

    csv_export = client.get(f"{detail_url}/export.csv")
    assert csv_export.status_code == 200
    assert "related_event_ids" in csv_export.text.splitlines()[0]


@pytest.mark.parametrize(("fixture_name", "expected_format", "expected_lines"), SUPPORTED_UPLOAD_FORMATS)
def test_every_supported_log_format_completes_the_upload_pipeline(
    client: TestClient,
    fixture_name: str,
    expected_format: str,
    expected_lines: int,
) -> None:
    fixture = FORMAT_FIXTURES / fixture_name

    created = client.post(
        "/upload",
        files={"file": (fixture.name, fixture.read_bytes(), "text/plain")},
        follow_redirects=False,
    )

    assert created.status_code == 303
    detail_url = created.headers["location"]
    detail = client.get(detail_url, headers={"accept": "text/html"})
    exported_json = client.get(f"{detail_url}/export.json")
    exported_csv = client.get(f"{detail_url}/export.csv")

    assert detail.status_code == 200
    assert "Análisis completado" in detail.text
    assert fixture.name in detail.text
    assert exported_json.status_code == 200
    assert exported_json.headers["content-type"].startswith("application/json")
    assert exported_csv.status_code == 200
    assert exported_csv.headers["content-type"].startswith("text/csv")
    assert "related_event_ids" in exported_csv.text.splitlines()[0]

    metadata = exported_json.json()["metadata"]
    assert metadata["status"] == "completed"
    assert metadata["detected_format"] == expected_format
    assert metadata["total_lines"] == expected_lines
    assert metadata["parsed_lines"] == (0 if expected_format == "generic" else expected_lines)


def test_browser_errors_use_the_forensic_error_page(client: TestClient) -> None:
    missing = client.get("/runs/999999", headers={"accept": "text/html"})
    invalid_filter = client.get("/runs/1?status_code=abc", headers={"accept": "text/html"})
    empty = client.post(
        "/upload",
        files={"file": ("empty.log", b"", "text/plain")},
        headers={"accept": "text/html"},
    )
    binary = client.post(
        "/upload",
        files={"file": ("binary.log", b"\x00\x01\x02payload", "application/octet-stream")},
        headers={"accept": "text/html"},
    )

    assert missing.status_code == 404 and "Recurso no encontrado" in missing.text
    assert invalid_filter.status_code == 422 and "Filtros o datos no válidos" in invalid_filter.text
    assert empty.status_code == 400 and "Solicitud no válida" in empty.text
    assert binary.status_code == 415 and "Archivo no compatible" in binary.text


def test_api_style_errors_remain_json(client: TestClient) -> None:
    response = client.get("/runs/999999", headers={"accept": "application/json"})

    assert response.status_code == 404
    assert response.json() == {"detail": "Ejecución no encontrada."}


def test_findings_are_paginated_server_side(client: TestClient) -> None:
    lines = [
        f"192.0.2.{(index % 200) + 1} - - [26/May/2026:14:12:{index % 60:02d} +0000] "
        f'"GET /search?q=1+union+select+{index} HTTP/1.1" 200 10 "-" "Mozilla/5.0"'
        for index in range(60)
    ]
    created = client.post(
        "/upload",
        files={"file": ("many.log", "\n".join(lines).encode(), "text/plain")},
        follow_redirects=False,
    )
    detail_url = created.headers["location"]

    first = client.get(detail_url, headers={"accept": "text/html"})
    second = client.get(f"{detail_url}?page=2", headers={"accept": "text/html"})

    assert first.status_code == second.status_code == 200
    assert "Página 1 de 2" in first.text
    assert "Página 2 de 2" in second.text
    assert first.text.count('<article class="finding ') == 50
    assert second.text.count('<article class="finding ') == 10

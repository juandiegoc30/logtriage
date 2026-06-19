from app.exporters import _csv_safe
from app.sanitizer import mask_sensitive, safe_excerpt


def test_masks_common_header_query_and_json_secrets() -> None:
    value = (
        "Authorization: Basic dXNlcjpzZWNyZXQ= "
        '"password": "json-secret" api_key=query-secret '
        "Cookie: sessionid=cookie-secret; theme=dark"
    )

    masked = mask_sensitive(value)

    for secret in ("dXNlcjpzZWNyZXQ=", "json-secret", "query-secret", "cookie-secret"):
        assert secret not in masked
    assert masked.count("[masked]") >= 3


def test_safe_excerpt_masks_before_truncating() -> None:
    value = "password=never-show " + ("x" * 500)

    excerpt = safe_excerpt(value, 80)

    assert "never-show" not in excerpt
    assert len(excerpt) == 80
    assert excerpt.endswith("…")


def test_csv_formula_injection_is_neutralized() -> None:
    assert _csv_safe('=HYPERLINK("https://example.invalid")').startswith("'=")
    assert _csv_safe(" @SUM(1,1)").startswith("' ")
    assert _csv_safe("/normal/path") == "/normal/path"
    assert _csv_safe(500) == 500

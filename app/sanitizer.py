from __future__ import annotations

import html
import re

CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
KEY_VALUE_SECRET = re.compile(
    r"""(?ix)
    (?P<prefix>
        ["']?(?:token|access[_-]?token|refresh[_-]?token|api[_-]?key|apikey|
        client[_-]?secret|secret|password|passwd|pwd|sessionid|laravel_session|
        xsrf-token|remember_web_[^=\s"']+)["']?\s*(?:=|:)\s*
    )
    (?P<quote>["']?)
    (?P<value>[^\s&,;"'}]+|[^"']*?(?=["']))
    (?P=quote)
    """,
)
AUTHORIZATION_SECRET = re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[A-Za-z0-9._~+/=\-]+")
COOKIE_HEADER = re.compile(r"(?i)(cookie\s*:\s*)[^\r\n]+")
AWS_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
PRIVATE_KEY = re.compile(
    r"-----BEGIN(?: [A-Z0-9]+)? PRIVATE KEY-----.*?-----END(?: [A-Z0-9]+)? PRIVATE KEY-----",
    re.IGNORECASE | re.DOTALL,
)
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def mask_sensitive(value: str | None) -> str | None:
    if value is None:
        return None
    text = str(value)
    text = CONTROL_CHARS.sub("�", text)
    text = PRIVATE_KEY.sub("[masked private key]", text)
    text = AUTHORIZATION_SECRET.sub(r"\1[masked]", text)
    text = COOKIE_HEADER.sub(r"\1[masked]", text)
    text = KEY_VALUE_SECRET.sub(lambda match: f"{match.group('prefix')}[masked]", text)
    text = AWS_ACCESS_KEY.sub("[masked aws key]", text)
    text = EMAIL_PATTERN.sub(lambda m: _mask_email(m.group(0)), text)
    return text


def safe_excerpt(value: str | None, max_length: int = 320) -> str:
    """Enmascara y limita texto no confiable antes de persistirlo o mostrarlo."""

    masked = mask_sensitive(value) or ""
    if len(masked) <= max_length:
        return masked
    return f"{masked[: max(0, max_length - 1)].rstrip()}…"


def escape_for_html(value: str | None) -> str | None:
    masked = mask_sensitive(value)
    if masked is None:
        return None
    return html.escape(masked, quote=True)


def _mask_email(email: str) -> str:
    local, domain = email.split("@", 1)
    local_masked = (local[0] + "***" if local else "***") if len(local) <= 2 else f"{local[0]}***{local[-1]}"
    return f"{local_masked}@{domain}"

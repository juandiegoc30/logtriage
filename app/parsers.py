from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from urllib.parse import unquote, unquote_plus, urlsplit

from .models import NormalizedEvent
from .sanitizer import mask_sensitive

APACHE_NGINX_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+"
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)
LARAVEL_RE = re.compile(r"^\[(?P<ts>[^\]]+)\]\s+(?P<env>[A-Za-z0-9_\-]+)\.(?P<level>[A-Z]+):\s*(?P<message>.*)$")
SYSLOG_AUTH_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<service>[\w./@\-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
REQUEST_RE = re.compile(r'"(?P<method>[A-Za-z]+)\s+(?P<target>\S+)\s+(?P<protocol>HTTP/[^"\s]+)"')
STATUS_RE = re.compile(
    r'(?i)(?:["\']?(?:status(?:_code)?|code|response)["\']?(?:\s*[:=]\s*|\s+)["\']?(?P<status>[1-5]\d{2})'
    r'|HTTP/[^"\s]+"\s+(?P<status_after>[1-5]\d{2}))'
)
WAF_HINT_RE = re.compile(
    r"(?i)\b(?:modsecurity|web\s*application\s*firewall|waf|rule\s*id|anomaly\s*score|"
    r"attack\s+detected|access\s+denied\s+with\s+code)\b"
)
AUTH_HINT_RE = re.compile(
    r"(?i)\b(?:failed password|failed publickey|invalid user|authentication fail(?:ed|ure)|"
    r"login failed|invalid credentials|maximum authentication attempts exceeded)\b"
)
CRI_RE = re.compile(
    r"^(?P<ts>\S+)\s+(?P<stream>stdout|stderr)\s+(?P<tag>[FP])(?:\s(?P<payload>.*))?$",
    re.IGNORECASE,
)
IIS_DATA_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+")
HTTP_METHODS = {
    "CONNECT",
    "DELETE",
    "GET",
    "HEAD",
    "OPTIONS",
    "PATCH",
    "POST",
    "PROPFIND",
    "PUT",
    "TRACE",
}
MONTHS = {
    month: index
    for index, month in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}


@dataclass(slots=True)
class ParseContext:
    """Estado explícito para formatos que dependen de líneas anteriores.

    Un contexto puede reutilizarse al recorrer un archivo IIS o CRI. ``parse_line``
    sigue siendo compatible con las tres posiciones históricas; los consumidores
    que no necesiten estado pueden omitirlo.
    """

    iis_fields: tuple[str, ...] | None = None
    reference_time: datetime = field(default_factory=lambda: datetime.now(UTC))
    recursion_depth: int = 0
    cri_fragments: dict[str, str] = field(default_factory=dict)

    def nested(self) -> ParseContext:
        return ParseContext(
            iis_fields=self.iis_fields,
            reference_time=self.reference_time,
            recursion_depth=self.recursion_depth + 1,
            cri_fragments=self.cri_fragments,
        )

    def observe(self, raw_line: str) -> None:
        if raw_line.lower().startswith("#fields:"):
            fields_text = raw_line.split(":", 1)[1].strip()
            self.iis_fields = tuple(fields_text.split()) or None


@dataclass(frozen=True, slots=True)
class ParserProbe:
    format_name: str
    confidence: int


class LogParser(Protocol):
    priority: int

    def probe(self, raw_line: str, context: ParseContext) -> ParserProbe | None: ...

    def parse(
        self,
        raw_line: str,
        line_number: int,
        raw_hash: str,
        context: ParseContext,
        registry: ParserRegistry,
    ) -> NormalizedEvent | None: ...


class ParserRegistry:
    """Selecciona parsers por confianza y especificidad, no por orden accidental."""

    def __init__(self) -> None:
        self._parsers: list[LogParser] = []

    def register(self, parser: LogParser) -> LogParser:
        self._parsers.append(parser)
        return parser

    def candidates(
        self,
        raw_line: str,
        context: ParseContext,
        preferred_format: str = "unknown",
    ) -> list[tuple[LogParser, ParserProbe]]:
        context.observe(raw_line)
        candidates: list[tuple[int, LogParser, ParserProbe]] = []
        for registration_order, parser in enumerate(self._parsers):
            probe = parser.probe(raw_line, context)
            if probe is not None and probe.confidence > 0:
                candidates.append((registration_order, parser, probe))
        candidates.sort(
            key=lambda item: (
                -item[2].confidence,
                -item[1].priority,
                -(1 if item[2].format_name == preferred_format else 0),
                item[0],
            )
        )
        return [(parser, probe) for _, parser, probe in candidates]

    def detect(
        self,
        raw_line: str,
        context: ParseContext,
        preferred_format: str = "unknown",
    ) -> ParserProbe | None:
        candidates = self.candidates(raw_line, context, preferred_format)
        return candidates[0][1] if candidates else None

    def parse(
        self,
        raw_line: str,
        line_number: int,
        preferred_format: str = "unknown",
        context: ParseContext | None = None,
    ) -> NormalizedEvent:
        active_context = context or ParseContext()
        raw_hash = line_hash(raw_line)
        for parser, _ in self.candidates(raw_line, active_context, preferred_format):
            event = parser.parse(raw_line, line_number, raw_hash, active_context, self)
            if event is not None:
                return event
        return _parse_generic(raw_line, line_number, raw_hash)


def line_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def file_hash_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def detect_format_from_lines(lines: list[str]) -> str:
    """Detecta un formato dominante sin ocultar conjuntos materialmente mixtos."""

    counters: Counter[str] = Counter()
    context = ParseContext()
    for raw_line in lines[:200]:
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        probe = PARSER_REGISTRY.detect(line, context)
        counters[probe.format_name if probe is not None else "generic"] += 1

    if not counters:
        return "unknown"
    if len(counters) == 1:
        return next(iter(counters))

    generic_count = counters.get("generic", 0)
    specific = Counter({key: value for key, value in counters.items() if key != "generic"})
    if not specific:
        return "generic"

    ordered = specific.most_common()
    top_format, top_count = ordered[0]
    specific_total = sum(specific.values())
    if len(ordered) > 1:
        second_count = ordered[1][1]
        if (second_count >= 2 or second_count == top_count) and second_count / specific_total >= 0.20:
            return "mixed"

    total = specific_total + generic_count
    if generic_count >= top_count:
        if top_count >= 2 and top_count / total >= 0.25:
            return "mixed"
        return "generic"
    if generic_count >= 2 and generic_count / total >= 0.40:
        return "mixed"
    return top_format


def parse_line(
    raw_line: str,
    line_number: int,
    preferred_format: str = "unknown",
    context: ParseContext | None = None,
) -> NormalizedEvent:
    line = raw_line.rstrip("\r\n")
    return PARSER_REGISTRY.parse(line, line_number, preferred_format, context)


class JsonLogParser:
    priority = 100

    def probe(self, raw_line: str, context: ParseContext) -> ParserProbe | None:
        data = _load_json_object(raw_line)
        if data is None:
            return None
        format_name = _json_format(data)
        if format_name == "docker_json" and context.recursion_depth > 0:
            format_name = "json"
        confidence = {
            "cloudflare": 100,
            "aws_waf": 100,
            "kubernetes_audit": 100,
            "docker_json": 100,
            "ecs_json": 92,
            "json": 72,
        }[format_name]
        return ParserProbe(format_name, confidence)

    def parse(
        self,
        raw_line: str,
        line_number: int,
        raw_hash: str,
        context: ParseContext,
        registry: ParserRegistry,
    ) -> NormalizedEvent | None:
        data = _load_json_object(raw_line)
        if data is None:
            return None
        format_name = _json_format(data)
        if format_name == "docker_json" and context.recursion_depth == 0:
            return _parse_docker_json(data, raw_line, line_number, raw_hash, context, registry)
        if format_name == "cloudflare":
            return _parse_cloudflare(data, raw_line, line_number, raw_hash)
        if format_name == "aws_waf":
            return _parse_aws_waf(data, raw_line, line_number, raw_hash)
        if format_name == "kubernetes_audit":
            return _parse_kubernetes_audit(data, raw_line, line_number, raw_hash)
        return _parse_json_generic(data, raw_line, line_number, raw_hash, format_name)


class IISW3CParser:
    priority = 95

    def probe(self, raw_line: str, context: ParseContext) -> ParserProbe | None:
        lowered = raw_line.lower()
        if lowered.startswith(("#software:", "#version:", "#date:", "#fields:")):
            return ParserProbe("iis_w3c", 100)
        if context.iis_fields and _looks_like_iis_data(raw_line, context.iis_fields):
            return ParserProbe("iis_w3c", 98)
        if IIS_DATA_RE.match(raw_line) and _contains_http_method(raw_line):
            return ParserProbe("iis_w3c", 78)
        return None

    def parse(
        self,
        raw_line: str,
        line_number: int,
        raw_hash: str,
        context: ParseContext,
        registry: ParserRegistry,
    ) -> NormalizedEvent | None:
        if raw_line.startswith("#"):
            context.observe(raw_line)
            timestamp = raw_line.split(":", 1)[1].strip() if raw_line.lower().startswith("#date:") else None
            return _new_event(
                raw_line,
                line_number,
                raw_hash,
                timestamp_original=timestamp,
                timestamp_normalized=_parse_timestamp(timestamp),
                source="iis_metadata",
                detected_format="iis_w3c",
                level="INFO",
                message=raw_line,
            )

        if context.iis_fields:
            tokens = raw_line.split()
            if len(tokens) < len(context.iis_fields):
                return None
            values = dict(zip(context.iis_fields, tokens, strict=False))
            return _iis_event_from_values(values, raw_line, line_number, raw_hash)
        return _parse_iis_heuristic(raw_line, line_number, raw_hash)


class KubernetesCRIParser:
    priority = 94

    def probe(self, raw_line: str, context: ParseContext) -> ParserProbe | None:
        if context.recursion_depth > 0:
            return None
        return ParserProbe("kubernetes_cri", 97) if CRI_RE.match(raw_line) else None

    def parse(
        self,
        raw_line: str,
        line_number: int,
        raw_hash: str,
        context: ParseContext,
        registry: ParserRegistry,
    ) -> NormalizedEvent | None:
        match = CRI_RE.match(raw_line)
        if not match:
            return None
        stream = match.group("stream").lower()
        payload = match.group("payload") or ""
        if match.group("tag").upper() == "P":
            context.cri_fragments[stream] = context.cri_fragments.get(stream, "") + payload
            combined_payload = context.cri_fragments[stream]
        else:
            combined_payload = context.cri_fragments.pop(stream, "") + payload
        inner = registry.parse(combined_payload, line_number, context=context.nested())
        timestamp = match.group("ts")
        return _wrap_container_event(
            inner,
            raw_line,
            line_number,
            raw_hash,
            source="kubernetes_cri",
            detected_format="kubernetes_cri",
            timestamp_original=timestamp,
            timestamp_normalized=_parse_timestamp(timestamp),
            message=combined_payload,
            default_level="ERROR" if stream == "stderr" else ("PARTIAL" if match.group("tag").upper() == "P" else None),
        )


class WebAccessParser:
    priority = 90

    def probe(self, raw_line: str, context: ParseContext) -> ParserProbe | None:
        return ParserProbe("web_access", 96) if APACHE_NGINX_RE.match(raw_line) else None

    def parse(
        self,
        raw_line: str,
        line_number: int,
        raw_hash: str,
        context: ParseContext,
        registry: ParserRegistry,
    ) -> NormalizedEvent | None:
        return _parse_web_access(raw_line, line_number, raw_hash)


class LaravelParser:
    priority = 85

    def probe(self, raw_line: str, context: ParseContext) -> ParserProbe | None:
        return ParserProbe("laravel", 94) if LARAVEL_RE.match(raw_line) else None

    def parse(
        self,
        raw_line: str,
        line_number: int,
        raw_hash: str,
        context: ParseContext,
        registry: ParserRegistry,
    ) -> NormalizedEvent | None:
        return _parse_laravel(raw_line, line_number, raw_hash)


class AuthParser:
    priority = 80

    def probe(self, raw_line: str, context: ParseContext) -> ParserProbe | None:
        if SYSLOG_AUTH_RE.match(raw_line) and AUTH_HINT_RE.search(raw_line):
            return ParserProbe("auth", 92)
        return None

    def parse(
        self,
        raw_line: str,
        line_number: int,
        raw_hash: str,
        context: ParseContext,
        registry: ParserRegistry,
    ) -> NormalizedEvent | None:
        return _parse_auth(raw_line, line_number, raw_hash, context)


class WAFTextParser:
    priority = 40

    def probe(self, raw_line: str, context: ParseContext) -> ParserProbe | None:
        return ParserProbe("waf", 70) if WAF_HINT_RE.search(raw_line) else None

    def parse(
        self,
        raw_line: str,
        line_number: int,
        raw_hash: str,
        context: ParseContext,
        registry: ParserRegistry,
    ) -> NormalizedEvent | None:
        return _parse_waf_generic(raw_line, line_number, raw_hash)


def _parse_web_access(raw_line: str, line_number: int, raw_hash: str) -> NormalizedEvent | None:
    match = APACHE_NGINX_RE.match(raw_line)
    if not match:
        return None
    request = match.group("request") or ""
    method, target, protocol = _split_request(request)
    path, query = _split_target(target)
    bytes_raw = match.group("bytes")
    return _new_event(
        raw_line,
        line_number,
        raw_hash,
        timestamp_original=match.group("ts"),
        timestamp_normalized=_parse_web_timestamp(match.group("ts")),
        source="access_log",
        detected_format="web_access",
        ip=_normalize_ip(match.group("ip")),
        user=_none_if_dash(match.group("user")),
        method=method,
        path=path,
        query_string=query,
        protocol=protocol,
        status_code=_status_or_none(match.group("status")),
        bytes_sent=None if bytes_raw == "-" else _int_or_none(bytes_raw),
        referer=_none_if_dash(match.group("referer")),
        user_agent=_none_if_dash(match.group("ua")),
        message=request,
    )


def _parse_laravel(raw_line: str, line_number: int, raw_hash: str) -> NormalizedEvent | None:
    match = LARAVEL_RE.match(raw_line)
    if not match:
        return None
    message = match.group("message") or ""
    method, target, protocol = _request_from_text(message)
    path, query = _split_target(target)
    return _new_event(
        raw_line,
        line_number,
        raw_hash,
        timestamp_original=match.group("ts"),
        timestamp_normalized=_parse_timestamp(match.group("ts")),
        source="application_log",
        detected_format="laravel",
        ip=_first_ip(message),
        method=method,
        path=path,
        query_string=query,
        protocol=protocol,
        status_code=_status_from_text(message),
        level=match.group("level"),
        message=message,
    )


def _parse_auth(
    raw_line: str,
    line_number: int,
    raw_hash: str,
    context: ParseContext,
) -> NormalizedEvent | None:
    match = SYSLOG_AUTH_RE.match(raw_line)
    if not match or not AUTH_HINT_RE.search(raw_line):
        return None
    message = match.group("message") or ""
    timestamp = f"{match.group('month')} {match.group('day')} {match.group('time')}"
    return _new_event(
        raw_line,
        line_number,
        raw_hash,
        timestamp_original=timestamp,
        timestamp_normalized=_parse_syslog_timestamp(
            match.group("month"), match.group("day"), match.group("time"), context.reference_time
        ),
        source="authentication_log",
        detected_format="auth",
        ip=_first_ip(message),
        user=_extract_user_from_auth(message),
        status_code=_status_from_text(message),
        level="WARNING",
        message=message,
    )


def _parse_waf_generic(raw_line: str, line_number: int, raw_hash: str) -> NormalizedEvent | None:
    if not WAF_HINT_RE.search(raw_line):
        return None
    method, target, protocol = _request_from_text(raw_line)
    path, query = _split_target(target or _extract_uri(raw_line))
    timestamp = _first_timestamp_text(raw_line)
    return _new_event(
        raw_line,
        line_number,
        raw_hash,
        timestamp_original=timestamp,
        timestamp_normalized=_parse_timestamp(timestamp),
        source="waf_log",
        detected_format="waf",
        ip=_first_ip(raw_line),
        method=method,
        path=path,
        query_string=query,
        protocol=protocol,
        status_code=_status_from_text(raw_line),
        level="ALERT" if re.search(r"(?i)\b(?:blocked|denied|attack)\b", raw_line) else "INFO",
        message=raw_line,
    )


def _parse_generic(raw_line: str, line_number: int, raw_hash: str) -> NormalizedEvent:
    method, target, protocol = _request_from_text(raw_line)
    path, query = _split_target(target)
    return _new_event(
        raw_line,
        line_number,
        raw_hash,
        source="generic_log",
        detected_format="generic",
        ip=_first_ip(raw_line),
        method=method,
        path=path,
        query_string=query,
        protocol=protocol,
        status_code=_status_from_text(raw_line),
        message=raw_line,
    )


def _parse_cloudflare(data: dict[str, Any], raw_line: str, line_number: int, raw_hash: str) -> NormalizedEvent:
    target = _as_text(data.get("ClientRequestURI"))
    path, query = _split_target(target)
    timestamp_value = _first_value(data, "EdgeStartTimestamp", "EdgeStartTime", "ClientRequestStart", "Timestamp")
    return _new_event(
        raw_line,
        line_number,
        raw_hash,
        timestamp_original=_as_text(timestamp_value),
        timestamp_normalized=_parse_timestamp(timestamp_value),
        source="cloudflare_log",
        detected_format="cloudflare",
        ip=_normalize_ip(_as_text(data.get("ClientIP"))),
        user=_as_text(data.get("ClientRequestUser")),
        method=_upper_or_none(data.get("ClientRequestMethod")),
        path=path,
        query_string=query,
        protocol=_as_text(data.get("ClientRequestProtocol")),
        status_code=_status_or_none(_first_value(data, "EdgeResponseStatus", "OriginResponseStatus")),
        bytes_sent=_int_or_none(_as_text(_first_value(data, "EdgeResponseBytes", "ClientRequestBytes"))),
        user_agent=_as_text(data.get("ClientRequestUserAgent")),
        referer=_as_text(data.get("ClientRequestReferer")),
        level="WARNING" if _status_or_none(data.get("EdgeResponseStatus")) in {401, 403} else "INFO",
        message=raw_line,
    )


def _parse_aws_waf(data: dict[str, Any], raw_line: str, line_number: int, raw_hash: str) -> NormalizedEvent:
    request = data.get("httpRequest") if isinstance(data.get("httpRequest"), dict) else {}
    uri = _as_text(request.get("uri"))
    explicit_query = _as_text(request.get("args"))
    path, query = _split_target(uri)
    if explicit_query not in (None, "-"):
        query = _decode_query(explicit_query)
    action = (_as_text(data.get("action")) or "UNKNOWN").upper()
    rule_id = _as_text(data.get("terminatingRuleId")) or _as_text(data.get("webaclId")) or "unknown"
    headers = _headers_by_name(request.get("headers"))
    timestamp_value = data.get("timestamp")
    return _new_event(
        raw_line,
        line_number,
        raw_hash,
        timestamp_original=_as_text(timestamp_value),
        timestamp_normalized=_parse_timestamp(timestamp_value),
        source="aws_waf_log",
        detected_format="aws_waf",
        ip=_normalize_ip(_as_text(request.get("clientIp"))),
        method=_upper_or_none(request.get("httpMethod")),
        path=path,
        query_string=query,
        protocol=_as_text(request.get("httpVersion")),
        status_code=_status_or_none(data.get("responseCodeSent")),
        user_agent=headers.get("user-agent"),
        referer=headers.get("referer"),
        level="ALERT" if action in {"BLOCK", "CAPTCHA", "CHALLENGE"} else "INFO",
        message=f"AWS WAF action={action} rule_id={rule_id}; {raw_line}",
    )


def _parse_kubernetes_audit(data: dict[str, Any], raw_line: str, line_number: int, raw_hash: str) -> NormalizedEvent:
    user_data = data.get("user") if isinstance(data.get("user"), dict) else {}
    response = data.get("responseStatus") if isinstance(data.get("responseStatus"), dict) else {}
    source_ips = data.get("sourceIPs") if isinstance(data.get("sourceIPs"), list) else []
    target = _as_text(data.get("requestURI"))
    path, query = _split_target(target)
    timestamp_value = _first_value(data, "stageTimestamp", "requestReceivedTimestamp", "timestamp")
    status = _status_or_none(response.get("code"))
    user = _as_text(user_data.get("username"))
    verb = _as_text(data.get("verb")) or "unknown"
    stage = _as_text(data.get("stage")) or "unknown"
    level = "WARNING" if (status and status >= 400) or user == "system:anonymous" else "INFO"
    return _new_event(
        raw_line,
        line_number,
        raw_hash,
        timestamp_original=_as_text(timestamp_value),
        timestamp_normalized=_parse_timestamp(timestamp_value),
        source="kubernetes_audit",
        detected_format="kubernetes_audit",
        ip=_normalize_ip(_as_text(source_ips[0])) if source_ips else None,
        user=user,
        method=verb.upper(),
        path=path,
        query_string=query,
        status_code=status,
        level=level,
        message=f"Kubernetes audit verb={verb} user={user or 'unknown'} stage={stage} uri={target or '-'}; {raw_line}",
    )


def _parse_json_generic(
    data: dict[str, Any],
    raw_line: str,
    line_number: int,
    raw_hash: str,
    format_name: str,
) -> NormalizedEvent:
    timestamp_value = _first_nested_value(
        data,
        ("@timestamp",),
        ("timestamp",),
        ("time",),
        ("ts",),
        ("event", "created"),
    )
    target = _as_text(
        _first_nested_value(
            data,
            ("url", "original"),
            ("url", "path"),
            ("request", "uri"),
            ("request_uri",),
            ("uri",),
            ("path",),
        )
    )
    explicit_query = _as_text(
        _first_nested_value(data, ("url", "query"), ("query",), ("args",), ("http", "request", "query"))
    )
    path, query = _split_target(target)
    if explicit_query not in (None, "-"):
        query = _decode_query(explicit_query)
    message_value = _first_nested_value(
        data, ("message",), ("msg",), ("event", "original"), ("error", "message"), ("log", "original")
    )
    ip_value = _first_nested_value(
        data,
        ("source", "ip"),
        ("client", "ip"),
        ("client_ip",),
        ("remote_addr",),
        ("remote_ip",),
        ("ip",),
    )
    source = "ecs_log" if format_name == "ecs_json" else "json_log"
    return _new_event(
        raw_line,
        line_number,
        raw_hash,
        timestamp_original=_as_text(timestamp_value),
        timestamp_normalized=_parse_timestamp(timestamp_value),
        source=source,
        detected_format=format_name,
        ip=_normalize_ip(_as_text(ip_value)),
        user=_as_text(_first_nested_value(data, ("user", "name"), ("username",), ("user_name",))),
        method=_upper_or_none(
            _first_nested_value(data, ("http", "request", "method"), ("request", "method"), ("method",))
        ),
        path=path,
        query_string=query,
        protocol=_as_text(_first_nested_value(data, ("http", "version"), ("protocol",), ("request", "protocol"))),
        status_code=_status_or_none(
            _first_nested_value(
                data,
                ("http", "response", "status_code"),
                ("response", "status"),
                ("status_code",),
                ("status",),
            )
        ),
        bytes_sent=_int_or_none(
            _as_text(
                _first_nested_value(data, ("http", "response", "body", "bytes"), ("bytes_sent",), ("response_bytes",))
            )
        ),
        user_agent=_as_text(
            _first_nested_value(data, ("user_agent", "original"), ("user_agent",), ("http", "user_agent"))
        ),
        referer=_as_text(_first_nested_value(data, ("http", "request", "referrer"), ("referer",))),
        level=_upper_or_none(_first_nested_value(data, ("log", "level"), ("level",), ("severity",))),
        message=_as_text(message_value) or raw_line,
    )


def _parse_docker_json(
    data: dict[str, Any],
    raw_line: str,
    line_number: int,
    raw_hash: str,
    context: ParseContext,
    registry: ParserRegistry,
) -> NormalizedEvent:
    payload = _as_text(data.get("log")) or ""
    payload = payload.rstrip("\r\n")
    inner = registry.parse(payload, line_number, context=context.nested())
    timestamp_value = _first_value(data, "time", "timestamp")
    stream = (_as_text(data.get("stream")) or "stdout").lower()
    return _wrap_container_event(
        inner,
        raw_line,
        line_number,
        raw_hash,
        source="docker_log",
        detected_format="docker_json",
        timestamp_original=_as_text(timestamp_value),
        timestamp_normalized=_parse_timestamp(timestamp_value) or inner.timestamp_normalized,
        message=payload,
        default_level="ERROR" if stream == "stderr" else None,
    )


def _wrap_container_event(
    inner: NormalizedEvent,
    raw_line: str,
    line_number: int,
    raw_hash: str,
    *,
    source: str,
    detected_format: str,
    timestamp_original: str | None,
    timestamp_normalized: str | None,
    message: str,
    default_level: str | None,
) -> NormalizedEvent:
    return _new_event(
        raw_line,
        line_number,
        raw_hash,
        timestamp_original=timestamp_original or inner.timestamp_original,
        timestamp_normalized=timestamp_normalized or inner.timestamp_normalized,
        source=source,
        detected_format=detected_format,
        ip=inner.ip,
        user=inner.user,
        method=inner.method,
        path=inner.path,
        query_string=inner.query_string,
        protocol=inner.protocol,
        status_code=inner.status_code,
        bytes_sent=inner.bytes_sent,
        user_agent=inner.user_agent,
        referer=inner.referer,
        level=inner.level or default_level,
        message=inner.message or message,
    )


def _iis_event_from_values(values: dict[str, str], raw_line: str, line_number: int, raw_hash: str) -> NormalizedEvent:
    lowered = {key.lower(): value for key, value in values.items()}
    timestamp = " ".join(part for part in (lowered.get("date"), lowered.get("time")) if part)
    target = _none_if_dash(lowered.get("cs-uri-stem"))
    path, embedded_query = _split_target(target)
    query_value = _none_if_dash(lowered.get("cs-uri-query"))
    query = _decode_query(query_value) if query_value else embedded_query
    method = _upper_or_none(lowered.get("cs-method"))
    protocol = _none_if_dash(lowered.get("cs-version"))
    return _new_event(
        raw_line,
        line_number,
        raw_hash,
        timestamp_original=timestamp or None,
        timestamp_normalized=_parse_timestamp(timestamp),
        source="iis_access_log",
        detected_format="iis_w3c",
        ip=_normalize_ip(lowered.get("c-ip")),
        user=_none_if_dash(lowered.get("cs-username")),
        method=method,
        path=path,
        query_string=query,
        protocol=protocol,
        status_code=_status_or_none(lowered.get("sc-status")),
        bytes_sent=_int_or_none(_none_if_dash(lowered.get("sc-bytes"))),
        user_agent=_decode_query(_none_if_dash(lowered.get("cs(user-agent)"))),
        referer=_decode_query(_none_if_dash(lowered.get("cs(referer)"))),
        message=" ".join(part for part in (method, target, protocol) if part),
    )


def _parse_iis_heuristic(raw_line: str, line_number: int, raw_hash: str) -> NormalizedEvent | None:
    if not IIS_DATA_RE.match(raw_line):
        return None
    tokens = raw_line.split()
    method_index = next((index for index, token in enumerate(tokens) if token.upper() in HTTP_METHODS), None)
    if method_index is None or method_index + 1 >= len(tokens):
        return None
    method = tokens[method_index].upper()
    target = tokens[method_index + 1]
    query_token = tokens[method_index + 2] if method_index + 2 < len(tokens) else None
    path, query = _split_target(target)
    if query_token and query_token != "-" and not query:
        query = _decode_query(query_token)
    candidate_ips = [_normalize_ip(token) for token in tokens[2:method_index]]
    candidate_ips = [item for item in candidate_ips if item]
    timestamp = f"{tokens[0]} {tokens[1]}"
    return _new_event(
        raw_line,
        line_number,
        raw_hash,
        timestamp_original=timestamp,
        timestamp_normalized=_parse_timestamp(timestamp),
        source="iis_access_log",
        detected_format="iis_w3c",
        ip=candidate_ips[-1] if candidate_ips else None,
        method=method,
        path=path,
        query_string=query,
        message=f"{method} {target}",
    )


def _new_event(
    raw_line: str,
    line_number: int,
    raw_hash: str,
    **values: Any,
) -> NormalizedEvent:
    return NormalizedEvent(
        run_id=None,
        raw_line_id=None,
        line_number=line_number,
        raw_text=raw_line,
        raw_hash=raw_hash,
        sanitized=mask_sensitive(raw_line),
        **values,
    )


def _load_json_object(raw_line: str) -> dict[str, Any] | None:
    if not raw_line.lstrip().startswith("{"):
        return None
    try:
        value = json.loads(raw_line)
    except (json.JSONDecodeError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _json_format(data: dict[str, Any]) -> str:
    if "log" in data and "stream" in data and ("time" in data or "timestamp" in data):
        return "docker_json"
    if "ClientRequestURI" in data and ("ClientIP" in data or "EdgeResponseStatus" in data):
        return "cloudflare"
    if isinstance(data.get("httpRequest"), dict) and any(
        key in data for key in ("webaclId", "terminatingRuleId", "formatVersion", "action")
    ):
        return "aws_waf"
    api_version = _as_text(data.get("apiVersion")) or ""
    if "auditID" in data or api_version.startswith("audit.k8s.io/"):
        return "kubernetes_audit"
    if any(key in data for key in ("@timestamp", "ecs", "event", "log")) or any(
        isinstance(data.get(key), dict) for key in ("http", "source", "url", "user_agent")
    ):
        return "ecs_json"
    return "json"


def _headers_by_name(value: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    if not isinstance(value, list):
        return result
    for item in value:
        if not isinstance(item, dict):
            continue
        name = _as_text(item.get("name"))
        header_value = _as_text(item.get("value"))
        if name and header_value is not None:
            result.setdefault(name.lower(), header_value)
    return result


def _first_nested_value(data: dict[str, Any], *paths: tuple[str, ...]) -> Any:
    for path in paths:
        current: Any = data
        for part in path:
            if not isinstance(current, dict) or part not in current:
                current = None
                break
            current = current[part]
        if current is not None:
            return current
    return None


def _first_value(data: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if data.get(key) is not None:
            return data[key]
    return None


def _as_text(value: Any) -> str | None:
    if value is None or isinstance(value, dict | list):
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _upper_or_none(value: Any) -> str | None:
    text = _as_text(value)
    return text.upper() if text and text != "-" else None


def _none_if_dash(value: str | None) -> str | None:
    return None if value in (None, "", "-") else value


def _contains_http_method(value: str) -> bool:
    return any(token.upper() in HTTP_METHODS for token in value.split())


def _looks_like_iis_data(raw_line: str, fields: tuple[str, ...]) -> bool:
    tokens = raw_line.split()
    if len(tokens) < len(fields):
        return False
    values = {key.lower(): value for key, value in zip(fields, tokens, strict=False)}
    method = values.get("cs-method", "").upper()
    date_value = values.get("date", "")
    time_value = values.get("time", "")
    return (
        method in HTTP_METHODS
        and bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", date_value))
        and bool(re.fullmatch(r"\d{2}:\d{2}:\d{2}", time_value))
    )


def _request_from_text(value: str) -> tuple[str | None, str | None, str | None]:
    match = REQUEST_RE.search(value)
    if not match:
        return None, None, None
    return match.group("method").upper(), match.group("target"), match.group("protocol")


def _split_request(request: str) -> tuple[str | None, str | None, str | None]:
    parts = request.split()
    if len(parts) >= 3:
        return parts[0].upper(), parts[1], parts[2]
    if len(parts) == 2:
        return parts[0].upper(), parts[1], None
    return None, None, None


def _split_target(target: str | None) -> tuple[str | None, str | None]:
    if not target or target == "-":
        return None, None
    try:
        parsed = urlsplit(target)
        path_raw = parsed.path or target.split("?", 1)[0]
        query_raw = parsed.query if "?" in target else None
    except (TypeError, ValueError):
        path_raw, separator, query_raw = target.partition("?")
        query_raw = query_raw if separator else None
    return _decode_path(path_raw), _decode_query(query_raw)


def _decode_path(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return unquote(value)
    except (TypeError, UnicodeError):
        return value


def _decode_query(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return unquote_plus(value)
    except (TypeError, UnicodeError):
        return value


def _parse_web_timestamp(value: str | None) -> str | None:
    if not value:
        return None
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            return _to_utc_iso(datetime.strptime(value, fmt))
        except ValueError:
            continue
    return None


def _parse_timestamp(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int | float) or (isinstance(value, str) and re.fullmatch(r"\d+(?:\.\d+)?", value.strip())):
        try:
            numeric = float(value)
            absolute = abs(numeric)
            if absolute >= 1e17:
                numeric /= 1_000_000_000
            elif absolute >= 1e14:
                numeric /= 1_000_000
            elif absolute >= 1e11:
                numeric /= 1_000
            return _to_utc_iso(datetime.fromtimestamp(numeric, tz=UTC))
        except (OSError, OverflowError, ValueError):
            return None

    text = str(value).strip()
    if not text:
        return None
    normalized = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    for candidate in (normalized, normalized.replace("/", "-", 2)):
        try:
            return _to_utc_iso(datetime.fromisoformat(candidate))
        except ValueError:
            continue
    for fmt in ("%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S,%f"):
        try:
            return _to_utc_iso(datetime.strptime(text, fmt))
        except ValueError:
            continue
    return None


def _parse_syslog_timestamp(
    month: str,
    day: str,
    time_value: str,
    reference_time: datetime | None = None,
) -> str | None:
    try:
        reference = reference_time or datetime.now(UTC)
        if reference.tzinfo is None:
            reference = reference.replace(tzinfo=UTC)
        hour, minute, second = (int(part) for part in time_value.split(":"))
        candidate = datetime(reference.year, MONTHS[month], int(day), hour, minute, second, tzinfo=UTC)
        if candidate - reference.astimezone(UTC) > timedelta(days=31):
            candidate = candidate.replace(year=candidate.year - 1)
        return _to_utc_iso(candidate)
    except (KeyError, TypeError, ValueError):
        return None


def _to_utc_iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _normalize_ip(value: str | None) -> str | None:
    if not value:
        return None
    candidate = value.strip().strip("\"'")
    if candidate.lower().startswith("for="):
        candidate = candidate[4:].strip("\"'")
    candidate = candidate.split(",", 1)[0].strip()
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1 : candidate.index("]")]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    if candidate.count(":") == 1:
        host, port = candidate.rsplit(":", 1)
        if port.isdigit():
            try:
                return str(ipaddress.ip_address(host))
            except ValueError:
                return None
    return None


def _first_ip(value: str) -> str | None:
    candidate_re = re.compile(
        r"\[[0-9A-Fa-f:.%]+\](?::\d+)?|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|"
        r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f:.%]*(?![0-9A-Fa-f:])"
    )
    for match in candidate_re.finditer(value):
        normalized = _normalize_ip(match.group(0))
        if normalized:
            return normalized
    return None


def _status_from_text(value: str) -> int | None:
    match = STATUS_RE.search(value)
    if not match:
        return None
    return _status_or_none(match.group("status") or match.group("status_after"))


def _status_or_none(value: Any) -> int | None:
    try:
        status = int(value)
    except (TypeError, ValueError):
        return None
    return status if 100 <= status <= 599 else None


def _extract_user_from_auth(message: str) -> str | None:
    patterns = (
        r"(?i)invalid user\s+(?P<user>[^\s]+)",
        r"(?i)for\s+(?P<user>[^\s]+)\s+from",
        r"(?i)user[=:]\s*(?P<user>[^\s,;]+)",
    )
    for pattern in patterns:
        match = re.search(pattern, message)
        if match:
            return match.group("user")
    return None


def _extract_uri(text: str) -> str | None:
    patterns = (
        r'(?i)uri\s+["\']?(?P<uri>/[^"\'\s]+)',
        r'(?i)request\s+["\']?(?P<uri>/[^"\'\s]+)',
    )
    for pattern in patterns:
        match = re.search(pattern, text)
        if match:
            return match.group("uri")
    return None


def _first_timestamp_text(text: str) -> str | None:
    match = re.search(r"\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?", text)
    return match.group(0) if match else None


def _int_or_none(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


PARSER_REGISTRY = ParserRegistry()
for _parser in (
    JsonLogParser(),
    IISW3CParser(),
    KubernetesCRIParser(),
    WebAccessParser(),
    LaravelParser(),
    AuthParser(),
    WAFTextParser(),
):
    PARSER_REGISTRY.register(_parser)

from __future__ import annotations

import csv
import io
import json
from contextlib import suppress
from pathlib import Path
from typing import Any

from .config import DB_PATH
from .database import fetch_export_rows, fetch_run, fetch_summary
from .sanitizer import mask_sensitive


def export_run_json(run_id: int, db_path: Path | str = DB_PATH) -> str:
    run = fetch_run(run_id, db_path)
    if run is None:
        return json.dumps({"error": "run_not_found"}, ensure_ascii=False)
    rows = fetch_export_rows(run_id, db_path)
    summary = fetch_summary(run_id, db_path)
    payload: dict[str, Any] = {
        "metadata": {key: value for key, value in dict(run).items() if key != "stored_path"},
        "summary": {
            "severity": [dict(row) for row in summary["severity"]],
            "family": [dict(row) for row in summary["family"]],
            "status": [dict(row) for row in summary["status"]],
            "ips": [dict(row) for row in summary["ips"]],
        },
        "detections": [_row_to_export(row) for row in rows],
        "notice": "Los hallazgos indican patrones compatibles y prioridades de revisión; no constituyen confirmación automática de explotación.",
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def export_run_csv(run_id: int, db_path: Path | str = DB_PATH) -> str:
    rows = fetch_export_rows(run_id, db_path)
    output = io.StringIO()
    fieldnames = [
        "detection_id",
        "family",
        "severity",
        "confidence",
        "score",
        "rule_id",
        "rule_name",
        "related_event_ids",
        "line_number",
        "timestamp_normalized",
        "ip",
        "method",
        "path",
        "query_string",
        "status_code",
        "evidence",
        "interpretation",
        "recommendation",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        export_row = _row_to_export(row)
        writer.writerow({k: _csv_safe(export_row.get(k)) for k in fieldnames})
    return output.getvalue()


def _row_to_export(row) -> dict[str, Any]:
    data = dict(row)
    if data.get("related_event_ids"):
        with suppress(TypeError, json.JSONDecodeError):
            data["related_event_ids"] = json.loads(data["related_event_ids"])
    for key, value in data.items():
        if isinstance(value, str):
            data[key] = mask_sensitive(value)
    return data


def _csv_safe(value: Any) -> Any:
    """Neutraliza fórmulas al abrir el CSV en una hoja de cálculo."""

    if isinstance(value, list | dict):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return f"'{value}"
    return value

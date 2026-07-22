#!/usr/bin/env python3
"""Calcula precisión, exhaustividad y F1 por familia para LogTriage.

Uso desde la raíz del repositorio:
    python scripts/calculate_metrics.py . \
        samples/corpus_validacion.log samples/corpus_ground_truth.csv

Una línea maliciosa cuenta como verdadero positivo de su familia cuando una
detección individual o correlacionada la señala con esa familia. Los falsos
positivos incluyen detecciones sobre líneas benignas o etiquetadas con otra
familia. El análisis utiliza una base SQLite temporal y no modifica los datos
operativos del proyecto.
"""

from __future__ import annotations

import argparse
import csv
import json
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

FAMILY_MAP = {
    "SQL injection": "sql_injection",
    "XSS": "xss",
    "Path traversal": "path_traversal",
    "Fuerza bruta": "brute_force",
    "Acceso sospechoso": "suspicious_access",
    "Error HTTP crítico": "http_error",
    "Alerta WAF": "waf_alert",
    "Inclusión local de archivos": "path_traversal",
}

FAMILY_NAMES = {
    "sql_injection": "SQL injection",
    "xss": "XSS",
    "brute_force": "Fuerza bruta",
    "path_traversal": "Path traversal",
    "suspicious_access": "Acceso sospechoso",
    "http_error": "Error HTTP crítico",
    "waf_alert": "Alerta WAF",
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Calcula métricas de detección sobre el corpus etiquetado.")
    parser.add_argument("repo", type=Path, help="Raíz del repositorio de LogTriage")
    parser.add_argument("log", type=Path, help="Archivo de log del corpus")
    parser.add_argument("ground_truth", type=Path, help="Etiquetas de referencia en CSV")
    return parser.parse_args()


def load_ground_truth(path: Path) -> tuple[dict[int, str], dict[int, bool]]:
    ground_truth: dict[int, str] = {}
    obfuscated: dict[int, bool] = {}
    with path.open(encoding="utf-8", newline="") as source:
        for row in csv.DictReader(source):
            line_number = int(row["line_number"])
            ground_truth[line_number] = row["family"]
            obfuscated[line_number] = row["obfuscated"] == "1"
    return ground_truth, obfuscated


def collect_detections(repo: Path, log_path: Path) -> dict[int, set[str]]:
    sys.path.insert(0, str(repo))
    from app.services import AnalysisService

    detected: dict[int, set[str]] = defaultdict(set)
    with TemporaryDirectory(prefix="logtriage-metrics-") as temp_dir:
        db_path = Path(temp_dir) / "metrics.db"
        run_id = AnalysisService(db_path).analyze_file(log_path, log_path.name)

        with sqlite3.connect(db_path) as connection:
            connection.row_factory = sqlite3.Row
            event_lines = {
                row["id"]: row["line_number"]
                for row in connection.execute("SELECT id, line_number FROM events WHERE run_id = ?", (run_id,))
            }

            for detection in connection.execute("SELECT * FROM detections WHERE run_id = ?", (run_id,)):
                family = FAMILY_MAP.get(detection["family"])
                if family is None:
                    continue

                line_numbers: set[int] = set()
                if detection["event_id"]:
                    line_numbers.add(event_lines[detection["event_id"]])
                if detection["related_event_ids"]:
                    line_numbers.update(
                        event_lines[event_id] for event_id in json.loads(detection["related_event_ids"])
                    )
                for line_number in line_numbers:
                    detected[line_number].add(family)
    return detected


def print_metrics(
    ground_truth: dict[int, str],
    obfuscated: dict[int, bool],
    detected: dict[int, set[str]],
) -> None:
    families = sorted(set(ground_truth.values()) - {"benign"})
    print(f"\n{'Familia':<20}{'TP':>4}{'FP':>4}{'FN':>4}{'Prec':>7}{'Exh':>7}{'F1':>7}")

    total_tp = total_fp = total_fn = 0
    for family in families:
        tp = sum(
            1 for line, expected in ground_truth.items() if expected == family and family in detected.get(line, set())
        )
        fn = sum(
            1
            for line, expected in ground_truth.items()
            if expected == family and family not in detected.get(line, set())
        )
        fp = sum(1 for line, actual in detected.items() if family in actual and ground_truth.get(line) != family)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        total_tp += tp
        total_fp += fp
        total_fn += fn
        print(f"{FAMILY_NAMES.get(family, family):<20}{tp:>4}{fp:>4}{fn:>4}{precision:>7.2f}{recall:>7.2f}{f1:>7.2f}")

    precision = total_tp / (total_tp + total_fp) if total_tp + total_fp else 0.0
    recall = total_tp / (total_tp + total_fn) if total_tp + total_fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    print(f"{'Global (micro)':<20}{total_tp:>4}{total_fp:>4}{total_fn:>4}{precision:>7.2f}{recall:>7.2f}{f1:>7.2f}")

    malicious = [line for line, family in ground_truth.items() if family != "benign"]
    groups = (
        ("No ofuscadas", [line for line in malicious if not obfuscated[line]]),
        ("Ofuscadas", [line for line in malicious if obfuscated[line]]),
    )
    for label, subset in groups:
        if subset:
            hits = sum(1 for line in subset if ground_truth[line] in detected.get(line, set()))
            print(f"{label}: {hits}/{len(subset)} detectadas ({hits / len(subset):.0%})")

    benign_count = sum(1 for family in ground_truth.values() if family == "benign")
    benign_fp = sum(1 for line, actual in detected.items() if actual and ground_truth.get(line) == "benign")
    any_hit = sum(1 for line in malicious if detected.get(line))
    print(f"Líneas benignas con detección: {benign_fp} de {benign_count}")
    print(f"Líneas maliciosas con al menos una detección: {any_hit}/{len(malicious)} ({any_hit / len(malicious):.0%})")


def main() -> None:
    args = parse_args()
    repo = args.repo.resolve()
    log_path = args.log.resolve()
    ground_truth_path = args.ground_truth.resolve()

    ground_truth, obfuscated = load_ground_truth(ground_truth_path)
    log_line_count = sum(1 for _ in log_path.open(encoding="utf-8", errors="replace"))
    if log_line_count != len(ground_truth):
        raise ValueError(
            "El número de líneas del corpus no coincide con el ground truth: "
            f"{log_line_count} frente a {len(ground_truth)}."
        )

    detected = collect_detections(repo, log_path)
    print_metrics(ground_truth, obfuscated, detected)


if __name__ == "__main__":
    main()

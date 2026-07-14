from __future__ import annotations

import hashlib
import sqlite3
import stat
from io import BytesIO

import pytest

from app import __version__, database
from app.config import ENGINE_VERSION
from app.models import Rule
from app.services import AnalysisFailedError, AnalysisService
from app.uploads import BinaryUploadError, EmptyUploadError, UploadStore, UploadTooLargeError


def test_legacy_database_migration_is_additive_and_idempotent(tmp_path) -> None:
    db_path = tmp_path / "legacy.db"
    with sqlite3.connect(db_path) as connection:
        connection.executescript(
            """
            CREATE TABLE import_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                stored_path TEXT,
                file_hash TEXT NOT NULL,
                detected_format TEXT NOT NULL DEFAULT 'unknown',
                total_lines INTEGER NOT NULL DEFAULT 0,
                parsed_lines INTEGER NOT NULL DEFAULT 0,
                suspicious_lines INTEGER NOT NULL DEFAULT 0,
                started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                finished_at TEXT
            );
            INSERT INTO import_runs (filename, file_hash, finished_at)
            VALUES ('legacy.log', 'abc', CURRENT_TIMESTAMP);
            """
        )

    database.init_db(db_path)
    database.init_db(db_path)

    with database.connect(db_path) as connection:
        run = connection.execute("SELECT * FROM import_runs WHERE id=1").fetchone()
        version = connection.execute("PRAGMA user_version").fetchone()[0]
    columns = set(run.keys())
    assert run["status"] == "completed"
    assert run["detection_count"] == 0
    assert "engine_version" in columns
    assert "ruleset_hash" in columns
    assert version == 2


def test_analysis_service_persists_consistent_metrics(tmp_path) -> None:
    source = tmp_path / "security.log"
    source.write_text(
        "\n".join(
            [
                '192.0.2.10 - - [26/May/2026:14:12:01 +0000] "GET /login?user=admin%27+OR+%271%27=%271 HTTP/1.1" 500 642 "-" "Mozilla/5.0"',
                "una línea sin estructura conocida",
            ]
        ),
        encoding="utf-8",
    )
    db_path = tmp_path / "triage.db"
    service = AnalysisService(db_path)

    run_id = service.analyze_file(source)
    run = database.fetch_run(run_id, db_path)

    assert run is not None
    assert run["status"] == "completed"
    assert run["total_lines"] == 2
    assert run["parsed_lines"] == 1
    assert run["engine_version"] == "1.0.0"
    assert len(run["ruleset_hash"]) == 64
    assert stat.S_IMODE(db_path.stat().st_mode) & 0o077 == 0
    assert 0 <= run["suspicious_lines"] <= run["total_lines"]
    with database.connect(db_path) as connection:
        persisted_count = connection.execute("SELECT COUNT(*) FROM detections WHERE run_id=?", (run_id,)).fetchone()[0]
    assert run["detection_count"] == persisted_count


def test_line_hash_preserves_invalid_utf8_bytes(tmp_path) -> None:
    source = tmp_path / "invalid-utf8.log"
    source.write_bytes(b"prefix-\xff-suffix\n")
    db_path = tmp_path / "triage.db"

    run_id = AnalysisService(db_path).analyze_file(source)

    with database.connect(db_path) as connection:
        raw_hash = connection.execute("SELECT raw_hash FROM raw_lines WHERE run_id=?", (run_id,)).fetchone()[0]
    assert raw_hash == hashlib.sha256(b"prefix-\xff-suffix").hexdigest()


def test_failed_analysis_rolls_back_events_and_marks_the_run(tmp_path) -> None:
    source = tmp_path / "bad-rule.log"
    source.write_text("marker", encoding="utf-8")
    db_path = tmp_path / "triage.db"
    invalid_rule = Rule(
        rule_id="BROKEN-001",
        name="Patrón inválido",
        family="Prueba",
        target_fields=("message",),
        patterns=("(",),
        weight=10,
        severity_base="Media",
        confidence_base="Media",
        description="Regla deliberadamente inválida.",
        recommendation="Corregir la expresión.",
    )
    service = AnalysisService(db_path, rules=(invalid_rule,))

    with pytest.raises(AnalysisFailedError) as caught:
        service.analyze_file(source)

    run = database.fetch_run(caught.value.run_id, db_path)
    assert run is not None
    assert run["status"] == "failed"
    assert run["error_message"]
    with database.connect(db_path) as connection:
        assert (
            connection.execute("SELECT COUNT(*) FROM events WHERE run_id=?", (caught.value.run_id,)).fetchone()[0] == 0
        )


def test_upload_store_uses_unique_names_and_preserves_hash(tmp_path) -> None:
    store = UploadStore(tmp_path, max_bytes=1024, chunk_size=4)

    first = store.save_stream(BytesIO(b"hello log\n"), "../security.log")
    second = store.save_stream(BytesIO(b"hello log\n"), r"C:\\fakepath\\security.log")

    assert first.original_filename == "security.log"
    assert second.original_filename == "security.log"
    assert first.path != second.path
    assert first.file_hash == second.file_hash
    assert first.path.read_bytes() == b"hello log\n"
    assert stat.S_IMODE(first.path.stat().st_mode) & 0o077 == 0


@pytest.mark.parametrize(
    ("payload", "max_bytes", "error"),
    [
        (b"", 32, EmptyUploadError),
        (b"\x00\x01binary", 32, BinaryUploadError),
        (b"too-large", 5, UploadTooLargeError),
    ],
)
def test_invalid_upload_removes_partial_file(tmp_path, payload, max_bytes, error) -> None:
    store = UploadStore(tmp_path, max_bytes=max_bytes, chunk_size=2)

    with pytest.raises(error):
        store.save_stream(BytesIO(payload), "input.log")

    assert list(tmp_path.iterdir()) == []


def test_package_and_engine_versions_are_consistent() -> None:
    assert __version__ == ENGINE_VERSION == "1.0.0"

import sqlite3
import sys
from pathlib import Path

import pytest

from backend import activity_history


def test_history_records_summary_search_export_and_clear(tmp_path, monkeypatch):
    monkeypatch.setenv("ASTEG_HISTORY_DB", str(tmp_path / "history.sqlite3"))
    activity_history.record(operation="encode", input_name="cover.wav", output_name="encoded.wav",
                            payload_size=120, file_count=2, duration_seconds=1.25)
    activity_history.record(operation="decode", input_name="encoded.wav", output_name="report.txt",
                            payload_size=120, file_count=2, duration_seconds=0.5)
    assert activity_history.summary() == {
        "encodes": 1, "decodes": 1, "operations": 2, "hidden_bytes": 120, "files_processed": 4,
    }
    assert len(activity_history.list_records(search="encoded", operation="decode")) == 1
    exported = activity_history.csv_export()
    assert "encoded.wav" in exported
    assert "password" not in exported.lower()
    activity_history.clear()
    assert activity_history.list_records() == []


def test_history_job_id_status_filters_pagination_and_sorting(tmp_path, monkeypatch):
    monkeypatch.setenv("ASTEG_HISTORY_DB", str(tmp_path / "history.sqlite3"))
    first = activity_history.record(operation="encode", input_name="first.wav", output_name="encoded.wav",
                                    job_id="job-encode-001", payload_version=7, file_size=2048,
                                    status="success", duration_seconds=2.0,
                                    details={"audio": {"format": "WAV"}})
    second = activity_history.record(operation="batch_encode", input_name="batch audio files", output_name="batch.zip",
                                     job_id="job-batch-partial", payload_version=None, file_size=512,
                                     status="partial", duration_seconds=5.0,
                                     details={"batch_summary": True})
    third = activity_history.record(operation="watermark_verify", input_name="marked.aiff", job_id="job-watermark",
                                    encryption="None", integrity="valid", status="failed", duration_seconds=0.2)
    assert [row["id"] for row in activity_history.list_records(search="job-encode", limit=10)] == [first]
    assert [row["id"] for row in activity_history.list_records(search="marked", operation="watermark", limit=10)] == [third]
    assert activity_history.list_records(operation="batch", status="partial", limit=10)[0]["id"] == second
    assert [row["id"] for row in activity_history.list_records(status="completed", sort="size", limit=10)] == [first]
    assert [row["id"] for row in activity_history.list_records(sort="oldest", offset=1, limit=1)] == [second]
    assert activity_history.count_records(operation="watermark") == 1
    detail = activity_history.get_record(first)
    assert detail["job_id"] == "job-encode-001" and detail["payload_version"] == 7
    assert detail["file_size"] == 2048 and '"WAV"' in detail["details_json"]


def test_history_date_range_and_legacy_database_migration(tmp_path, monkeypatch):
    db_path = tmp_path / "history.sqlite3"
    monkeypatch.setenv("ASTEG_HISTORY_DB", str(db_path))
    db = sqlite3.connect(db_path)
    db.execute("""CREATE TABLE activity (id INTEGER PRIMARY KEY AUTOINCREMENT, operation TEXT NOT NULL,
                occurred_at TEXT NOT NULL, input_name TEXT NOT NULL, output_name TEXT NOT NULL,
                payload_size INTEGER NOT NULL DEFAULT 0, file_count INTEGER NOT NULL DEFAULT 0,
                audio_format TEXT NOT NULL, encryption TEXT NOT NULL, status TEXT NOT NULL,
                duration_seconds REAL NOT NULL DEFAULT 0)""")
    db.execute("INSERT INTO activity(operation,occurred_at,input_name,output_name,audio_format,encryption,status) VALUES(?,?,?,?,?,?,?)",
               ("encode", "2025-01-15T12:00:00+00:00", "legacy.wav", "", "PCM WAV", "Fernet", "success"))
    db.commit(); db.close()
    activity_history.record(operation="decode", input_name="later.wav", job_id="later-id")
    assert activity_history.list_records(start_date="2025-01-01", end_date="2025-01-31", limit=10)[0]["input_name"] == "legacy.wav"
    assert activity_history.get_record(1)["job_id"] == ""
    assert "job_id" in activity_history.csv_export()


def test_history_api_pagination_detail_and_associated_report(tmp_path, monkeypatch):
    monkeypatch.setenv("ASTEG_HISTORY_DB", str(tmp_path / "history.sqlite3"))
    monkeypatch.setenv("ASTEG_REPORT_DIR", str(tmp_path / "permanent_reports"))
    backend_path = Path(__file__).resolve().parents[1] / "backend"
    sys.path.insert(0, str(backend_path))
    try:
        import main as app_main
        jid = "a" * 32
        history_id = activity_history.record(operation="encode", input_name="cover.wav", output_name="encoded.wav",
                                             job_id=jid, payload_version=7, status="failed", integrity="Failed",
                                             details={"error": "Wrong password or damaged data"})
        app_main.JOBS[jid] = {"id": jid, "dir": tmp_path / "job", "status": "error", "created_at": None,
                             "finished_at": None, "duration_seconds": 0.4, "result": None,
                             "error": "Wrong password or damaged data",
                             "report_context": {"operation": "decode", "audio_path": None, "filename": "encoded.wav"}}
        app_main.JOBS[jid]["dir"].mkdir()
        page = app_main.get_history_page(search=jid, limit=1, offset=0)
        assert page["total"] == 1 and not page["has_more"]
        detail = app_main.history_detail(history_id)
        assert detail["job_id"] == jid and detail["report_available"]
        assert detail["details"]["error"] == "Wrong password or damaged data"
        preview = app_main.history_report(history_id)
        download = app_main.history_report(history_id, download=True)
        assert preview.media_type == "application/pdf" and preview.headers["content-disposition"].startswith("inline")
        assert download.headers["content-disposition"].startswith("attachment")
        assert preview.path == download.path
        app_main.report_storage.create(app_main.JOBS[jid], activity_id=history_id)
        report_rows = app_main.history_reports(history_id)["items"]
        assert len(report_rows) == 2 and all(item["job_id"] == jid for item in report_rows)
        assert len({item["report_id"] for item in report_rows}) == 2
        assert len({item["file_name"] for item in report_rows}) == 2
        assert report_rows[0]["file_size"] > 0 and report_rows[0]["status"] == "ready"
        app_main.permanent_report(report_rows[0]["report_id"])
        app_main.JOBS.pop(jid)
        after_restart = app_main.history_report(history_id)
        assert after_restart.media_type == "application/pdf" and Path(after_restart.path).read_bytes().startswith(b"%PDF-")
        report_path = Path(after_restart.path)
        report_path.write_bytes(b"not a PDF")
        from fastapi import HTTPException
        with pytest.raises(HTTPException) as corrupted:
            app_main.permanent_report(report_rows[0]["report_id"])
        assert corrupted.value.status_code == 422
        Path(app_main.report_storage.storage_root() / activity_history.get_report(report_rows[1]["report_id"])["relative_path"]).unlink()
        with pytest.raises(HTTPException) as absent:
            app_main.permanent_report(report_rows[1]["report_id"])
        assert absent.value.status_code == 410
        with pytest.raises(HTTPException) as missing:
            app_main.permanent_report("f" * 32)
        assert missing.value.status_code == 404
    finally:
        if "main" in sys.modules:
            sys.modules["main"].JOBS.pop("a" * 32, None)
        sys.path.remove(str(backend_path))


def test_report_storage_failure_is_a_clear_api_error(tmp_path, monkeypatch):
    monkeypatch.setenv("ASTEG_HISTORY_DB", str(tmp_path / "history.sqlite3"))
    blocked_root = tmp_path / "not-a-directory"
    blocked_root.write_text("block", encoding="utf-8")
    monkeypatch.setenv("ASTEG_REPORT_DIR", str(blocked_root))
    backend_path = Path(__file__).resolve().parents[1] / "backend"
    sys.path.insert(0, str(backend_path))
    try:
        import main as app_main
        jid = "d" * 32
        app_main.JOBS[jid] = {"id": jid, "dir": tmp_path / "job", "status": "error", "created_at": None,
                             "finished_at": None, "duration_seconds": 0, "result": None,
                             "report_context": {"operation": "decode", "filename": "broken.wav"}}
        app_main.JOBS[jid]["dir"].mkdir()
        record_id = activity_history.record(operation="decode", input_name="broken.wav", job_id=jid,
                                             status="failed")
        from fastapi import HTTPException
        with pytest.raises(HTTPException) as error:
            app_main.history_report(record_id)
        assert error.value.status_code == 500
        assert "PDF report could not be generated" in error.value.detail
    finally:
        if "main" in sys.modules:
            sys.modules["main"].JOBS.pop("d" * 32, None)
        sys.path.remove(str(backend_path))

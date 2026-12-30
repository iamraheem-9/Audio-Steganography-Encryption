"""Persistent operation metadata. Secret payload contents and credentials are never stored."""
from datetime import datetime, timezone
import csv
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import sqlite3


def database_path() -> Path:
    override = os.environ.get("ASTEG_HISTORY_DB")
    if override:
        return Path(override)
    root = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "AudioSteganography"
    root.mkdir(parents=True, exist_ok=True)
    return root / "activity.sqlite3"


def _connect() -> sqlite3.Connection:
    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("""CREATE TABLE IF NOT EXISTS activity (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        operation TEXT NOT NULL,
        occurred_at TEXT NOT NULL,
        input_name TEXT NOT NULL,
        output_name TEXT NOT NULL,
        payload_size INTEGER NOT NULL DEFAULT 0,
        file_count INTEGER NOT NULL DEFAULT 0,
        audio_format TEXT NOT NULL,
        encryption TEXT NOT NULL,
        status TEXT NOT NULL,
        duration_seconds REAL NOT NULL DEFAULT 0,
        job_id TEXT NOT NULL DEFAULT '',
        payload_version INTEGER,
        file_size INTEGER NOT NULL DEFAULT 0,
        started_at TEXT NOT NULL DEFAULT '',
        finished_at TEXT NOT NULL DEFAULT '',
        compression TEXT NOT NULL DEFAULT '',
        integrity TEXT NOT NULL DEFAULT '',
        details_json TEXT NOT NULL DEFAULT '{}'
    )""")
    existing = {row["name"] for row in db.execute("PRAGMA table_info(activity)")}
    migrations = {
        "job_id": "TEXT NOT NULL DEFAULT ''", "payload_version": "INTEGER",
        "file_size": "INTEGER NOT NULL DEFAULT 0", "started_at": "TEXT NOT NULL DEFAULT ''",
        "finished_at": "TEXT NOT NULL DEFAULT ''", "compression": "TEXT NOT NULL DEFAULT ''",
        "integrity": "TEXT NOT NULL DEFAULT ''", "details_json": "TEXT NOT NULL DEFAULT '{}'",
    }
    for name, declaration in migrations.items():
        if name not in existing:
            db.execute(f"ALTER TABLE activity ADD COLUMN {name} {declaration}")
    db.execute("CREATE INDEX IF NOT EXISTS activity_job_id_idx ON activity(job_id)")
    db.execute("CREATE INDEX IF NOT EXISTS activity_occurred_idx ON activity(occurred_at DESC, id DESC)")
    db.execute("""CREATE TABLE IF NOT EXISTS reports (
        report_id TEXT PRIMARY KEY,
        job_id TEXT NOT NULL,
        activity_id INTEGER,
        item_index INTEGER,
        operation TEXT NOT NULL,
        created_at TEXT NOT NULL,
        file_name TEXT NOT NULL,
        relative_path TEXT NOT NULL UNIQUE,
        file_size INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'ready'
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS reports_job_idx ON reports(job_id, item_index, created_at)")
    db.execute("CREATE INDEX IF NOT EXISTS reports_activity_idx ON reports(activity_id, created_at)")
    return db


@contextmanager
def _session():
    db = _connect()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def record(*, operation: str, input_name: str, output_name: str = "", payload_size: int = 0,
           file_count: int = 0, audio_format: str = "PCM WAV", encryption: str = "Fernet",
           status: str = "success", duration_seconds: float = 0, job_id: str = "",
           payload_version: int | None = None, file_size: int = 0, started_at: str = "",
           finished_at: str = "", compression: str = "", integrity: str = "",
           details: dict | None = None) -> int:
    """Store safe metadata and return its stable history row ID."""
    safe_details = details if isinstance(details, dict) else {}
    with _session() as db:
        cursor = db.execute(
            """INSERT INTO activity(operation,occurred_at,input_name,output_name,payload_size,file_count,
               audio_format,encryption,status,duration_seconds,job_id,payload_version,file_size,started_at,
               finished_at,compression,integrity,details_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (operation, datetime.now(timezone.utc).isoformat(timespec="seconds"), Path(input_name).name,
             Path(output_name).name if output_name else "", max(0, int(payload_size)), max(0, int(file_count)),
             audio_format, encryption, status, max(0.0, float(duration_seconds)), job_id or "",
             int(payload_version) if payload_version is not None else None, max(0, int(file_size)),
             started_at or "", finished_at or "", compression or "", integrity or "",
             json.dumps(safe_details, ensure_ascii=False, separators=(",", ":"))))
        return int(cursor.lastrowid)


def _where(search: str = "", operation: str = "all", status: str = "all",
           start_date: str = "", end_date: str = "") -> tuple[str, list]:
    clauses, params = [], []
    if operation == "watermark":
        clauses.append("operation IN ('watermark_embed','watermark_extract','watermark_verify')")
    elif operation == "batch":
        clauses.append("operation IN ('batch_encode','batch_decode')")
    elif operation != "all":
        clauses.append("operation = ?")
        params.append(operation)
    if status == "completed":
        clauses.append("status = 'success'")
    elif status in ("failed", "partial"):
        clauses.append("status = ?")
        params.append(status)
    elif status != "all":
        clauses.append("status = ?")
        params.append(status)
    query = (search or "").strip()
    if query:
        q = f"%{query}%"
        clauses.append("(job_id LIKE ? OR input_name LIKE ? OR output_name LIKE ? OR operation LIKE ?)")
        params.extend((q, q, q, q))
    if start_date:
        clauses.append("occurred_at >= ?")
        params.append(start_date + "T00:00:00")
    if end_date:
        clauses.append("occurred_at <= ?")
        params.append(end_date + "T23:59:59.999999")
    return (" WHERE " + " AND ".join(clauses) if clauses else "", params)


def count_records(search: str = "", operation: str = "all", status: str = "all",
                  start_date: str = "", end_date: str = "") -> int:
    where, params = _where(search, operation, status, start_date, end_date)
    with _session() as db:
        return int(db.execute("SELECT COUNT(*) FROM activity" + where, params).fetchone()[0])


def list_records(search: str = "", operation: str = "all", limit: int = 500,
                 start_date: str = "", end_date: str = "", sort: str = "newest",
                 status: str = "all", offset: int = 0) -> list[dict]:
    where, params = _where(search, operation, status, start_date, end_date)
    order = {"oldest": "occurred_at ASC, id ASC", "largest": "payload_size DESC, id DESC",
             "size": "file_size DESC, id DESC", "duration": "duration_seconds DESC, id DESC"}.get(
                 sort, "occurred_at DESC, id DESC")
    limit = max(1, min(int(limit), 1000))
    offset = max(0, int(offset))
    with _session() as db:
        return [dict(row) for row in db.execute(
            "SELECT * FROM activity" + where + " ORDER BY " + order + " LIMIT ? OFFSET ?",
            [*params, limit, offset]).fetchall()]


def get_record(record_id: int) -> dict | None:
    with _session() as db:
        row = db.execute("SELECT * FROM activity WHERE id=?", (int(record_id),)).fetchone()
        return dict(row) if row else None


def find_record_id_for_job(job_id: str, item_index: int | None = None) -> int | None:
    with _session() as db:
        rows = db.execute("SELECT id, details_json FROM activity WHERE job_id=? ORDER BY id DESC", (job_id,)).fetchall()
    for row in rows:
        try:
            details = json.loads(row["details_json"] or "{}")
        except (TypeError, ValueError):
            details = {}
        if details.get("item_index") == item_index:
            return int(row["id"])
    return None


def save_report(*, report_id: str, job_id: str, activity_id: int | None, item_index: int | None,
                operation: str, created_at: str, file_name: str, relative_path: str,
                file_size: int, sha256: str) -> None:
    with _session() as db:
        db.execute("""INSERT INTO reports(report_id,job_id,activity_id,item_index,operation,created_at,
                   file_name,relative_path,file_size,sha256,status) VALUES(?,?,?,?,?,?,?,?,?,?,'ready')""",
                   (report_id, job_id, activity_id, item_index, operation, created_at, file_name,
                    relative_path, int(file_size), sha256))


def get_report(report_id: str) -> dict | None:
    with _session() as db:
        row = db.execute("SELECT * FROM reports WHERE report_id=?", (report_id,)).fetchone()
        return dict(row) if row else None


def list_reports(*, activity_id: int | None = None, job_id: str | None = None,
                 item_index: int | None = None) -> list[dict]:
    clauses, params = [], []
    if activity_id is not None:
        clauses.append("activity_id=?"); params.append(int(activity_id))
    if job_id is not None:
        clauses.append("job_id=?"); params.append(job_id)
    if item_index is not None:
        clauses.append("item_index=?"); params.append(int(item_index))
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with _session() as db:
        return [dict(row) for row in db.execute("SELECT * FROM reports" + where +
                " ORDER BY created_at DESC, report_id DESC", params).fetchall()]


def update_report_status(report_id: str, status: str) -> None:
    with _session() as db:
        db.execute("UPDATE reports SET status=? WHERE report_id=?", (status, report_id))


def summary() -> dict:
    with _session() as db:
        row = db.execute("""SELECT
          SUM(CASE WHEN operation IN ('encode','batch_encode') AND status='success' THEN 1 ELSE 0 END) AS encodes,
          SUM(CASE WHEN operation IN ('decode','batch_decode') AND status='success' THEN 1 ELSE 0 END) AS decodes,
          SUM(CASE WHEN status='success' THEN 1 ELSE 0 END) AS operations,
          SUM(CASE WHEN operation IN ('encode','batch_encode') AND status='success' THEN payload_size ELSE 0 END) AS hidden_bytes,
          SUM(CASE WHEN status='success' THEN file_count ELSE 0 END) AS files_processed
          FROM activity""").fetchone()
        return {key: int(row[key] or 0) for key in ("encodes", "decodes", "operations", "hidden_bytes", "files_processed")}


def clear() -> None:
    with _session() as db:
        db.execute("DELETE FROM activity")


def csv_export() -> str:
    output = io.StringIO()
    fields = ("id", "job_id", "operation", "occurred_at", "input_name", "output_name", "payload_size",
              "file_size", "file_count", "audio_format", "encryption", "payload_version", "compression",
              "integrity", "status", "duration_seconds")
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for row in list_records(limit=1000):
        values = {key: row.get(key, "") for key in fields}
        for key, value in values.items():
            if isinstance(value, str) and value.startswith(("=", "+", "-", "@")):
                values[key] = "'" + value
        writer.writerow(values)
    return output.getvalue()

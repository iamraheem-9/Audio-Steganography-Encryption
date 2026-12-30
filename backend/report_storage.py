"""Permanent, integrity-checked PDF report storage."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import uuid

try:
    from . import activity_history, reporting
except ImportError:  # desktop.py imports backend modules from its bundled path
    import activity_history
    import reporting


def storage_root() -> Path:
    override = os.environ.get("ASTEG_REPORT_DIR")
    if override:
        root = Path(override).expanduser()
    else:
        root = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "AudioSteganography" / "reports"
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def _category(operation: str) -> str:
    if operation in ("batch", "batch_encode", "batch_decode"):
        return "batch"
    if operation.startswith("watermark"):
        return "watermark"
    if operation in ("encode", "decode"):
        return operation
    return "other"


def _is_pdf(path: Path) -> bool:
    try:
        if path.stat().st_size < 16:
            return False
        with path.open("rb") as stream:
            header = stream.read(8)
            stream.seek(max(0, path.stat().st_size - 2048))
            tail = stream.read()
        return header.startswith(b"%PDF-") and b"%%EOF" in tail
    except OSError:
        return False


def create(job: dict, *, activity_id: int | None = None, item_index: int | None = None) -> dict:
    context = job.get("report_context") or {}
    operation = str(context.get("operation") or "other")
    report_id = uuid.uuid4().hex
    category = _category(operation)
    folder = storage_root() / category
    folder.mkdir(parents=True, exist_ok=True)
    file_name = f"audio_report_{report_id}.pdf"
    final_path = folder / file_name
    temporary_path = folder / f".{report_id}.tmp.pdf"
    try:
        if item_index is None:
            reporting.generate_pdf(job, temporary_path)
        else:
            reporting.generate_batch_item_pdf(job, item_index, temporary_path)
        if not _is_pdf(temporary_path):
            raise ValueError("Generated report is not a readable PDF.")
        digest = hashlib.sha256(temporary_path.read_bytes()).hexdigest()
        size = temporary_path.stat().st_size
        os.replace(temporary_path, final_path)
        relative_path = final_path.relative_to(storage_root()).as_posix()
        try:
            activity_history.save_report(report_id=report_id, job_id=str(job["id"]), activity_id=activity_id,
                                         item_index=item_index, operation=operation,
                                         created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                         file_name=file_name, relative_path=relative_path,
                                         file_size=size, sha256=digest)
        except Exception:
            final_path.unlink(missing_ok=True)
            raise
        return activity_history.get_report(report_id) or {}
    finally:
        temporary_path.unlink(missing_ok=True)


def resolve(report_id: str) -> tuple[dict | None, Path | None, str | None]:
    if not re.fullmatch(r"[0-9a-f]{32}", str(report_id)):
        return None, None, "not_found"
    row = activity_history.get_report(report_id)
    if not row:
        return None, None, "not_found"
    root = storage_root()
    path = (root / row["relative_path"]).resolve()
    if not path.is_relative_to(root):
        activity_history.update_report_status(report_id, "corrupt")
        return row, None, "corrupt"
    if not path.is_file():
        activity_history.update_report_status(report_id, "missing")
        return {**row, "status": "missing"}, None, "missing"
    try:
        data = path.read_bytes()
    except OSError:
        activity_history.update_report_status(report_id, "missing")
        return {**row, "status": "missing"}, None, "missing"
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != int(row["file_size"]) or digest != row["sha256"] or not data.startswith(b"%PDF-") or b"%%EOF" not in data[-2048:]:
        activity_history.update_report_status(report_id, "corrupt")
        return {**row, "status": "corrupt"}, None, "corrupt"
    if row["status"] != "ready":
        activity_history.update_report_status(report_id, "ready")
        row["status"] = "ready"
    return row, path, None


def public_metadata(row: dict) -> dict:
    report_id = row["report_id"]
    return {"report_id": report_id, "job_id": row["job_id"], "activity_id": row.get("activity_id"),
            "item_index": row.get("item_index"), "operation": row["operation"], "created_at": row["created_at"],
            "file_name": row["file_name"], "file_size": row["file_size"], "status": row["status"],
            "preview_url": f"/api/reports/{report_id}", "download_url": f"/api/reports/{report_id}?download=true"}

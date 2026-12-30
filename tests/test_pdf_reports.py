from datetime import datetime, timezone
import sys
from pathlib import Path

import numpy as np
import pytest
import soundfile as sf

from backend.reporting import generate_batch_item_pdf, generate_pdf
from backend.steganography import engine, watermarking


CASES = [("wav", "WAV", "PCM_16", "Fernet", "fernet"),
         ("flac", "FLAC", "PCM_24", "AES-256-GCM", "aes-256-gcm"),
         ("aiff", "AIFF", "PCM_16", "Fernet", "fernet")]


def cover_file(path, fmt, subtype, frames=16000):
    bits = int(subtype.split("_")[-1])
    step = 1 << (32 - bits)
    t = np.arange(frames, dtype=np.float64) / 24000
    values = 0.32 * np.sin(2 * np.pi * 431 * t) + 0.17 * np.sin(2 * np.pi * 997 * t)
    values += 0.025 * np.sin(2 * np.pi * 3113 * t)
    samples = (np.rint(values * (1 << (bits - 1))).astype(np.int32) * step).reshape(-1, 1)
    sf.write(str(path), samples, 24000, format=fmt, subtype=subtype)


@pytest.mark.parametrize("ext,fmt,subtype,algorithm,mode", CASES)
def test_pdf_report_uses_real_metadata_and_never_includes_secrets(tmp_path, ext, fmt, subtype, algorithm, mode):
    cover = tmp_path / f"cover.{ext}"
    cover_file(cover, fmt, subtype)
    secret = tmp_path / "confidential_name.txt"
    secret.write_text("PDF_SECRET_CONTENT_48bf90", encoding="utf-8")
    password = "PDF_PASSWORD_17d534"
    output = engine.encode(tmp_path / "job", cover, password, "PDF_MESSAGE_SECRET_7219", [secret],
                           lambda _: None, 6, True, mode)
    job = {
        "id": "a5b0f6f90f6d4a93b8b20957d2a30c04", "dir": tmp_path / "job", "status": "done",
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "duration_seconds": 2.5,
        "result": {"file": Path(output).name},
        "report_context": {"operation": "encode", "audio_path": str(cover), "filename": cover.name,
                           "payload_size": 412, "encryption": algorithm, "compression": 6, "verify": True},
    }
    pdf = generate_pdf(job, tmp_path / "job" / "report.pdf")
    content = pdf.read_bytes()
    assert content.startswith(b"%PDF-")
    assert b"AUDIO STEGANOGRAPHY" in content
    assert b"Operation ID" in content and b"MSE" in content and b"PSNR" in content
    assert b"Audio Steganography Using Encryption" in content
    assert b"Payload version" in content and b"Key derivation" in content
    assert b"Input file size" in content and b"Authentication verification" in content
    assert fmt.encode() in content and algorithm.encode() in content
    assert b"24000 Hz" in content and b"16 bit" in content or (bits_marker(subtype) in content)
    assert b"cover." in content
    assert b"Capacity utilization" in content and b"Waveform comparison" in content
    assert password.encode() not in content
    assert b"PDF_MESSAGE_SECRET_7219" not in content
    assert b"PDF_SECRET_CONTENT_48bf90" not in content
    assert b"confidential_name.txt" not in content
    assert b"/Title" in content and b"/Author" in content


def bits_marker(subtype):
    return f"{subtype.split('_')[-1]} bit".encode()


def test_missing_metrics_and_failed_operation_are_reported_without_error_details(tmp_path):
    failure_marker = "SENSITIVE_ERROR_DETAIL_9182"
    job = {"id": "failed-operation-id", "dir": tmp_path, "status": "error", "error": failure_marker,
           "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "duration_seconds": 0.3,
           "result": None, "report_context": {"operation": "decode", "filename": "encoded.wav", "audio_path": None}}
    pdf = generate_pdf(job, tmp_path / "failed.pdf")
    content = pdf.read_bytes()
    assert b"Failed" in content
    assert b"Not available" in content
    assert b"MSE" in content and b"RMSE" in content
    assert failure_marker.encode() not in content

    running = {**job, "status": "running"}
    with pytest.raises(ValueError, match="still running"):
        generate_pdf(running, tmp_path / "running.pdf")


def test_batch_report_contains_real_audio_metadata_and_status(tmp_path):
    cover = tmp_path / "batch_cover.aiff"
    cover_file(cover, "AIFF", "PCM_16")
    job = {"id": "batch-operation-id", "dir": tmp_path, "status": "done", "created_at": None,
           "duration_seconds": 3.1, "result": {"items": [{"input": cover.name, "status": "success", "payload_size": 245}]},
           "report_context": {"operation": "batch", "batch_operation": "decode", "covers": [
               {"path": str(cover), "filename": cover.name}], "encryption": "fernet", "compression": 6}}
    content = generate_pdf(job, tmp_path / "batch.pdf").read_bytes()
    assert b"Batch results" in content and b"batch_cover.aiff" in content
    assert b"AIFF" in content and b"24000 Hz" in content and b"Success" in content
    assert b"Fernet" in content and b"245 bytes" in content


def test_report_endpoint_returns_safe_pdf_and_rejects_running_job(tmp_path, monkeypatch):
    monkeypatch.setenv("ASTEG_HISTORY_DB", str(tmp_path / "history.sqlite3"))
    monkeypatch.setenv("ASTEG_REPORT_DIR", str(tmp_path / "reports"))
    backend_path = Path(__file__).resolve().parents[1] / "backend"
    sys.path.insert(0, str(backend_path))
    try:
        import main as app_main
        jid = "c" * 32
        app_main.JOBS[jid] = {"id": jid, "dir": tmp_path, "status": "error", "created_at": None,
                             "duration_seconds": 0, "result": None,
                             "report_context": {"operation": "decode", "audio_path": None, "filename": "encoded.aiff"}}
        response = app_main.operation_report(jid)
        assert response.media_type == "application/pdf"
        assert response.headers["content-disposition"].startswith("inline")
        assert response.headers["cache-control"] == "no-store"
        assert Path(response.path).read_bytes().startswith(b"%PDF-")
        download = app_main.operation_report(jid, download=True)
        assert download.headers["content-disposition"].startswith("attachment")
        assert Path(response.path) == Path(download.path)
        app_main.JOBS[jid]["status"] = "running"
        from fastapi import HTTPException
        with pytest.raises(HTTPException) as error:
            app_main.operation_report(jid)
        assert error.value.status_code == 409
    finally:
        if "main" in sys.modules:
            app_main.JOBS.pop("c" * 32, None)
        sys.path.remove(str(backend_path))


def test_batch_item_reports_are_job_scoped_and_include_partial_failures(tmp_path):
    cover = tmp_path / "batch_cover.wav"
    cover_file(cover, "WAV", "PCM_16")
    job_dir = tmp_path / "job"
    output = engine.encode(job_dir / "encode_0", cover, "report passphrase 75", "BATCH_SECRET_DO_NOT_PRINT", [],
                          lambda _: None, encryption="aes-256-gcm")
    result = {"items": [
        {"input": cover.name, "status": "success", "payload_size": 32, "payload_version": 7,
         "encryption": "AES-256-GCM", "integrity": "Verified", "file_size": Path(output).stat().st_size},
        {"input": "failed.wav", "status": "failed", "error": "Capacity failure", "payload_size": 0,
         "payload_version": None, "encryption": "AES-256-GCM", "integrity": "Failed", "file_size": 0},
    ], "succeeded": 1, "failed": 1, "pending": 0}
    job = {"id": "per-item-batch", "dir": job_dir, "status": "done", "created_at": datetime.now(timezone.utc).isoformat(),
           "finished_at": datetime.now(timezone.utc).isoformat(), "duration_seconds": 1.2, "result": result,
           "report_context": {"operation": "batch", "batch_operation": "encode", "encryption": "aes-256-gcm",
                              "compression": 6, "covers": [{"path": str(cover), "filename": cover.name},
                                                               {"path": str(tmp_path / "missing.wav"), "filename": "failed.wav"}]}}
    assert generate_batch_item_pdf(job, 0, tmp_path / "success-item.pdf").read_bytes().startswith(b"%PDF-")
    failed_bytes = generate_batch_item_pdf(job, 1, tmp_path / "failed-item.pdf").read_bytes()
    assert failed_bytes.startswith(b"%PDF-") and b"Failed" in failed_bytes and b"Capacity failure" not in failed_bytes
    whole_report = generate_pdf(job, tmp_path / "partial-batch.pdf").read_bytes()
    assert b"Partially Completed" in whole_report
    assert b"BATCH_SECRET_DO_NOT_PRINT" not in whole_report


def test_watermark_embed_report_contains_actual_watermark_metadata(tmp_path):
    cover = tmp_path / "cover.wav"
    cover_file(cover, "WAV", "PCM_16", frames=240000)
    output = tmp_path / "out" / "watermarked_cover.wav"
    output.parent.mkdir(parents=True, exist_ok=True)
    metadata = {"owner": "Report Owner", "copyright": "Report Copyright", "project_id": "REPORT-7",
                "timestamp": "2026-12-26T00:00:00+00:00"}
    result = watermarking.embed(cover, output, metadata["owner"], metadata["copyright"], metadata["project_id"], metadata["timestamp"])
    job = {"id": "watermark-report", "dir": tmp_path, "status": "done", "created_at": datetime.now(timezone.utc).isoformat(),
           "finished_at": datetime.now(timezone.utc).isoformat(), "duration_seconds": .5,
           "result": {"file": output.name, "metadata": result["metadata"], "watermark_version": result["watermark_version"],
                      "verification": result["verification"]},
           "report_context": {"operation": "watermark_embed", "audio_path": str(cover), "filename": cover.name}}
    content = generate_pdf(job, tmp_path / "watermark.pdf").read_bytes()
    assert b"Report Owner" in content and b"REPORT-7" in content and b"Watermark detected" in content
    assert b"Watermark embedding SNR" in content and b"Watermarked audio size" in content

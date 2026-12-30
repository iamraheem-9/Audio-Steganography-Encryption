import zipfile

import numpy as np
import pytest
import soundfile as sf

from backend import batch_processing
from backend.reporting import generate_pdf
from backend.steganography import engine, watermarking

try:
    import av
except ImportError:
    av = None


def test_batch_encode_keeps_processing_after_one_file_fails(tmp_path, monkeypatch):
    covers = [tmp_path / "first.wav", tmp_path / "second.wav"]
    for cover in covers:
        cover.write_bytes(b"cover")
    calls = []

    def fake_encode(job_dir, cover, password, message, files, progress, compression, verify, encryption):
        calls.append(cover.name)
        if cover.name == "second.wav":
            raise ValueError("insufficient capacity")
        output = job_dir / "out" / cover.name
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b"encoded")
        progress(100)
        return output

    monkeypatch.setattr(batch_processing.engine, "encode", fake_encode)
    result = batch_processing.process("encode", covers, "long-enough-password", "secret", [],
                                      tmp_path / "job", lambda _: None, lambda: False)
    assert calls == ["first.wav", "second.wav"]
    assert result["total"] == 2
    assert result["completed"] == 2
    assert result["pending"] == 0
    assert result["succeeded"] == 1
    assert result["failed"] == 1
    assert result["items"][0]["downloads"][0]["name"] == "encoded_1_first.wav"
    assert (tmp_path / "job" / "out" / "encoded_1_first.wav").read_bytes() == b"encoded"
    with zipfile.ZipFile(tmp_path / "job" / "out" / result["archive"]) as archive:
        assert archive.namelist() == ["encoded/1_first.wav"]


def test_empty_batch_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="at least one"):
        batch_processing.process("encode", [], "long-enough-password", "secret", [], tmp_path / "job",
                                 lambda *_: None, lambda: False)


def test_duplicate_input_names_produce_distinct_downloads_and_zip_paths(tmp_path, monkeypatch):
    covers = [tmp_path / "one" / "same.wav", tmp_path / "two" / "same.wav"]
    for index, cover in enumerate(covers):
        cover.parent.mkdir()
        cover.write_bytes(f"cover-{index}".encode())

    def fake_encode(job_dir, cover, password, message, files, progress, compression, verify, encryption):
        output = job_dir / "out" / cover.name
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(cover.read_bytes())
        return output

    monkeypatch.setattr(batch_processing.engine, "encode", fake_encode)
    result = batch_processing.process("encode", covers, "long-enough-password", "secret", [], tmp_path / "job",
                                      lambda *_: None, lambda: False)
    names = [item["downloads"][0]["name"] for item in result["items"]]
    assert len(set(names)) == 2
    assert all((tmp_path / "job" / "out" / name).is_file() for name in names)
    with zipfile.ZipFile(tmp_path / "job" / "out" / result["archive"]) as archive:
        assert len(archive.namelist()) == 2
        assert len(set(archive.namelist())) == 2


def _cover(path, frames=90000):
    t = np.arange(frames, dtype=np.float64) / 16000
    signal = .32 * np.sin(2 * np.pi * 431 * t) + .17 * np.sin(2 * np.pi * 997 * t)
    signal += .025 * np.sin(2 * np.pi * 3113 * t)
    sf.write(str(path), signal, 16000, format="WAV", subtype="PCM_16")


def test_batch_keeps_successes_when_audio_format_or_capacity_is_invalid(tmp_path):
    valid = tmp_path / "good.wav"
    _cover(valid)
    unsupported = tmp_path / "bad.txt"
    unsupported.write_bytes(b"not actually mp3")
    short = tmp_path / "short.wav"
    _cover(short, frames=300)
    result = batch_processing.process("encode", [valid, unsupported, short], "long-enough-password", "batch secret", [],
                                      tmp_path / "job", lambda *_: None, lambda: False, encryption="aes-256-gcm")
    assert result["total"] == 3 and result["completed"] == 3 and result["pending"] == 0
    assert [item["status"] for item in result["items"]] == ["success", "failed", "failed"]
    assert "Unsupported audio format" in result["items"][1]["error"]


@pytest.mark.skipif(av is None, reason="PyAV is required for MP3 batch encoding")
def test_batch_encode_converts_mp3_and_continues_after_invalid_mp3(tmp_path):
    from tests.test_audio_conversion import _write_mp3

    valid, invalid = tmp_path / "good.mp3", tmp_path / "bad.mp3"
    _write_mp3(valid, channels=1)
    invalid.write_bytes(b"not an mp3")
    result = batch_processing.process("encode", [valid, invalid], "long-enough-password", "batch secret", [],
                                      tmp_path / "job", lambda *_: None, lambda: False, encryption="aes-256-gcm")
    assert [item["status"] for item in result["items"]] == ["success", "failed"]
    assert result["items"][0]["audio_format"] == "MP3 (converted to PCM WAV)"
    assert result["items"][0]["audio_info"]["duration"] > 0
    assert result["items"][0]["engine_file"].endswith(".wav")
    assert not list((tmp_path / "job").rglob(".mp3-decode-*.wav"))


def test_batch_decode_continues_after_wrong_password_and_preserves_recovered_names(tmp_path):
    first, second = tmp_path / "first.wav", tmp_path / "second.wav"
    _cover(first); _cover(second)
    payload = tmp_path / "secret report.txt"
    payload.write_text("batch decode content", encoding="utf-8")
    encoded_good = engine.encode(tmp_path / "single-good", first, "correct horse battery", "shared text", [payload],
                                 lambda _: None, encryption="aes-256-gcm")
    encoded_wrong = engine.encode(tmp_path / "single-wrong", second, "different password", "wrong password item", [],
                                  lambda _: None, encryption="aes-256-gcm")
    result = batch_processing.process("decode", [encoded_good, encoded_wrong], "correct horse battery", "", [],
                                      tmp_path / "batch-decode", lambda *_: None, lambda: False)
    assert result["succeeded"] == 1 and result["failed"] == 1
    assert result["items"][1]["error"].startswith("Wrong password")
    downloads = result["items"][0]["downloads"]
    assert {item["name"] for item in downloads} == {"decoded_1_1_decoded_message.txt", "decoded_1_2_secret report.txt"}
    assert (tmp_path / "batch-decode" / "out" / "decoded_1_2_secret report.txt").read_text(encoding="utf-8") == payload.read_text(encoding="utf-8")
    assert not (tmp_path / "batch-decode" / "decode_1").exists()
    with zipfile.ZipFile(tmp_path / "batch-decode" / "out" / result["archive"]) as archive:
        assert "decoded/1_first/secret report.txt" in archive.namelist()


def test_batch_progress_reports_individual_states_and_counters(tmp_path, monkeypatch):
    covers = [tmp_path / "a.wav", tmp_path / "b.wav"]
    for cover in covers:
        cover.write_bytes(b"cover")
    details = []

    def fake_encode(job_dir, cover, password, message, files, progress, compression, verify, encryption):
        output = job_dir / "out" / cover.name
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b"encoded")
        return output

    monkeypatch.setattr(batch_processing.engine, "encode", fake_encode)
    result = batch_processing.process("encode", covers, "long-enough-password", "secret", [], tmp_path / "job",
                                      lambda _, detail: details.append(detail), lambda: False)
    assert any(item.get("processing") == 1 for item in details)
    assert details[-1]["completed"] == 2 and details[-1]["pending"] == 0
    assert result["succeeded"] == 2


def test_batch_watermarked_cover_remains_compatible_with_secret_payload(tmp_path):
    source, marked = tmp_path / "cover.wav", tmp_path / "marked.wav"
    _cover(source, frames=160000)
    watermarking.embed(source, marked, "Batch owner", "Batch copyright", "BATCH-PHASE6")
    encoded = batch_processing.process("encode", [marked], "correct horse battery", "separate secret", [],
                                       tmp_path / "batch-encode", lambda *_: None, lambda: False,
                                       encryption="aes-256-gcm")
    output = tmp_path / "batch-encode" / "out" / encoded["items"][0]["downloads"][0]["name"]
    decoded = batch_processing.process("decode", [output], "correct horse battery", "", [],
                                       tmp_path / "batch-decode", lambda *_: None, lambda: False)
    assert decoded["succeeded"] == 1
    assert (tmp_path / "batch-decode" / "out" / "decoded_1_1_decoded_message.txt").read_text(encoding="utf-8") == "separate secret"


def test_large_audio_batch_output_has_individual_download_and_real_pdf(tmp_path):
    cover = tmp_path / "long-session.wav"
    _cover(cover, frames=500000)
    result = batch_processing.process("encode", [cover], "correct horse battery", "long audio payload", [],
                                      tmp_path / "batch", lambda *_: None, lambda: False,
                                      encryption="aes-256-gcm")
    assert result["succeeded"] == 1
    item = result["items"][0]
    download_path = tmp_path / "batch" / "out" / item["downloads"][0]["name"]
    assert sf.info(str(download_path)).frames == 500000
    job = {"id": "actual-batch-report", "dir": tmp_path / "batch", "status": "done",
           "created_at": "2026-12-26T00:00:00+00:00", "duration_seconds": 1.0, "result": result,
           "report_context": {"operation": "batch", "batch_operation": "encode", "encryption": "aes-256-gcm",
                              "compression": 6, "covers": [{"path": str(cover), "filename": cover.name}]}}
    pdf = generate_pdf(job, tmp_path / "batch" / "report.pdf")
    assert pdf.read_bytes().startswith(b"%PDF-")
    assert b"long-session.wav" in pdf.read_bytes()

import wave

import pytest

from backend.steganography.security_analysis import analyze_wav


def write_samples(path, values, rate=8000):
    raw = b"".join(int(v).to_bytes(2, "little", signed=True) for v in values)
    with wave.open(str(path), "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(rate)
        wav.writeframes(raw)


def encoded_samples(count=1000, payload_bytes=20):
    header = b"ASTEG" + bytes([6]) + bytes(range(16)) + payload_bytes.to_bytes(4, "big")
    bits = [(byte >> shift) & 1 for byte in header for shift in range(7, -1, -1)]
    samples = [0] * count
    for i, bit in enumerate(bits):
        samples[i] = bit
    return samples


def test_reports_header_and_sample_stats_without_password(tmp_path):
    cover, encoded = tmp_path / "cover.wav", tmp_path / "encoded.wav"
    write_samples(cover, [0] * 1000)
    write_samples(encoded, encoded_samples())
    result = analyze_wav(encoded, cover)
    assert result["version"] == 6
    assert result["encryption"].startswith("Fernet")
    assert result["pbkdf2_iterations"] == 600000
    assert result["payload_bytes"] == 20
    assert result["embedded_bits"] == 160
    assert result["comparison_available"] is True
    assert result["sample_modification_percent"] > 0
    assert len(result["sample_histogram"]) == 32
    assert "password" not in str(result).lower()


def test_rejects_audio_without_payload_header(tmp_path):
    path = tmp_path / "plain.wav"
    write_samples(path, [0] * 1000)
    with pytest.raises(ValueError, match="No supported"):
        analyze_wav(path)


def test_rejects_mismatched_original(tmp_path):
    cover, encoded = tmp_path / "cover.wav", tmp_path / "encoded.wav"
    write_samples(cover, [0] * 1000, rate=16000)
    write_samples(encoded, encoded_samples(), rate=8000)
    with pytest.raises(ValueError, match="must match exactly"):
        analyze_wav(encoded, cover)

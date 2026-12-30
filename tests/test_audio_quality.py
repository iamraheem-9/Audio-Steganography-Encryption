import wave

import pytest

from backend.steganography.audio_quality import compare_wav


def write_pcm(path, values, width=2, rate=8000, channels=1):
    if width == 1:
        raw = bytes((int(v) + 128) & 255 for v in values)
    elif width == 2:
        raw = b"".join(int(v).to_bytes(2, "little", signed=True) for v in values)
    elif width == 3:
        raw = b"".join((int(v) & 0xFFFFFF).to_bytes(3, "little") for v in values)
    elif width == 4:
        raw = b"".join(int(v).to_bytes(4, "little", signed=True) for v in values)
    else:
        raise AssertionError("unsupported fixture width")
    with wave.open(str(path), "wb") as f:
        f.setnchannels(channels)
        f.setsampwidth(width)
        f.setframerate(rate)
        f.writeframes(raw)


def test_identical_wav_has_zero_error(tmp_path):
    original, encoded = tmp_path / "original.wav", tmp_path / "encoded.wav"
    write_pcm(original, [-1000, 0, 1000, 3000])
    write_pcm(encoded, [-1000, 0, 1000, 3000])
    result = compare_wav(original, encoded)
    assert result["mse"] == 0
    assert result["rmse"] == 0
    assert result["perfect_match"] is True
    assert result["psnr_db"] is None
    assert result["modified_percent"] == 0
    assert result["sample_count"] == 4


def test_single_sample_difference_metrics(tmp_path):
    original, encoded = tmp_path / "original.wav", tmp_path / "encoded.wav"
    write_pcm(original, [0, 0, 0, 0])
    write_pcm(encoded, [0, 1, 0, 0])
    result = compare_wav(original, encoded)
    assert result["max_abs_difference"] == 1
    assert result["modified_percent"] == 25
    assert result["mse"] == pytest.approx(1 / (4 * 32768**2))
    assert result["psnr_db"] is not None
    assert result["silent_original"] is True
    assert result["snr_db"] is None


@pytest.mark.parametrize("width,values", [
    (1, [-128, -1, 0, 127]),
    (3, [-(1 << 23), -1, 0, (1 << 23) - 1]),
    (4, [-(1 << 31), -1, 0, (1 << 31) - 1]),
])
def test_pcm_widths_are_compared(tmp_path, width, values):
    original, encoded = tmp_path / "original.wav", tmp_path / "encoded.wav"
    write_pcm(original, values, width=width, channels=2)
    write_pcm(encoded, values, width=width, channels=2)
    result = compare_wav(original, encoded)
    assert result["perfect_match"] is True
    assert result["bit_depth"] == width * 8
    assert result["channels"] == 2


def test_rejects_mismatched_sample_rate(tmp_path):
    original, encoded = tmp_path / "original.wav", tmp_path / "encoded.wav"
    write_pcm(original, [0, 1, 2, 3], rate=8000)
    write_pcm(encoded, [0, 1, 2, 3], rate=16000)
    with pytest.raises(ValueError, match="matching channels"):
        compare_wav(original, encoded)

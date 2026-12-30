import numpy as np
import pytest
import soundfile as sf

from backend.steganography import engine, pcm_audio
from backend.batch_processing import process as process_batch
from backend.steganography.audio_quality import compare_wav
from backend.steganography.security_analysis import analyze_wav


CASES = [
    ("wav", "WAV", "PCM_U8", 8),
    ("wav", "WAV", "PCM_16", 16),
    ("wav", "WAV", "PCM_24", 24),
    ("wav", "WAV", "PCM_32", 32),
    ("flac", "FLAC", "PCM_S8", 8),
    ("flac", "FLAC", "PCM_16", 16),
    ("flac", "FLAC", "PCM_24", 24),
    ("aiff", "AIFF", "PCM_S8", 8),
    ("aiff", "AIFF", "PCM_16", 16),
    ("aiff", "AIFF", "PCM_24", 24),
    ("aiff", "AIFF", "PCM_32", 32),
]


def make_cover(path, fmt, subtype, channels, frames=18000, rate=22050):
    bits = int(subtype.split("_")[-1].replace("S", "").replace("U", ""))
    step = 1 << (32 - bits)
    max_value = (1 << (bits - 1)) - 1
    source = (((np.arange(frames * channels, dtype=np.int64) * 7919) % (2 * max_value)) - max_value) * step
    samples = source.astype(np.int32).reshape(frames, channels)
    sf.write(str(path), samples, rate, format=fmt, subtype=subtype)
    return samples


@pytest.mark.parametrize("ext,fmt,subtype,bits", CASES)
@pytest.mark.parametrize("channels", [1, 2])
def test_text_and_multiple_file_round_trip_preserves_pcm_metadata_and_samples(
        tmp_path, ext, fmt, subtype, bits, channels):
    cover = tmp_path / f"cover.{ext}"
    original_samples = make_cover(cover, fmt, subtype, channels)
    secret_one, secret_two = tmp_path / "one.bin", tmp_path / "two.txt"
    secret_one.write_bytes(bytes(range(256)) * 3)
    secret_two.write_text("second hidden file ☂", encoding="utf-8")

    output = engine.encode(tmp_path / "encode", cover, "correct horse battery", "format round trip",
                           [secret_one, secret_two], lambda _: None, 6, True, "aes-256-gcm")
    info = sf.info(str(output))
    assert info.format == fmt
    assert info.subtype == subtype
    assert info.samplerate == 22050
    assert info.channels == channels
    assert info.frames == original_samples.shape[0]
    encoded_samples, _ = sf.read(str(output), dtype="int32", always_2d=True)
    step = 1 << (32 - bits)
    assert np.max(np.abs(encoded_samples.astype(np.int64) - original_samples.astype(np.int64))) <= step

    decoded = engine.decode(tmp_path / "decode", output, "correct horse battery", lambda _: None)
    assert decoded["text"] == "format round trip"
    assert decoded["integrity_ok"] is True
    assert {file["name"] for file in decoded["files"]} == {"one.bin", "two.txt"}
    decoded_dir = tmp_path / "decode" / "decoded"
    assert (decoded_dir / "one.bin").read_bytes() == secret_one.read_bytes()
    assert (decoded_dir / "two.txt").read_bytes() == secret_two.read_bytes()
    quality = compare_wav(cover, output)
    assert quality["channels"] == channels and quality["bit_depth"] == bits
    assert quality["sample_rate"] == 22050 and quality["format"] == fmt
    security = analyze_wav(output, cover)
    assert security["audio_format"] == fmt and security["bit_depth"] == bits
    assert security["channels"] == channels and security["sample_rate"] == 22050

    capacity, actual_channels, rate, actual_bits = engine.capacity(cover)
    assert capacity == (info.frames * channels - 208) // 8
    assert (actual_channels, rate, actual_bits) == (channels, 22050, bits)
    with pytest.raises(ValueError, match="Wrong password"):
        engine.decode(tmp_path / "wrong", output, "incorrect password", lambda _: None)


@pytest.mark.parametrize("ext,fmt,subtype", [("wav", "WAV", "PCM_16"), ("flac", "FLAC", "PCM_16"), ("aiff", "AIFF", "PCM_16")])
def test_small_cover_rejects_payload_for_capacity(tmp_path, ext, fmt, subtype):
    cover = tmp_path / f"small.{ext}"
    make_cover(cover, fmt, subtype, 1, frames=300)
    with pytest.raises(ValueError, match="Insufficient"):
        engine.encode(tmp_path / "encode", cover, "correct horse battery", "this will not fit", [],
                      lambda _: None, 6, True, "fernet")


def test_corrupt_container_and_lossy_or_mismatched_inputs_are_rejected(tmp_path):
    cover = tmp_path / "cover.flac"
    make_cover(cover, "FLAC", "PCM_16", 1)
    encoded = engine.encode(tmp_path / "encode", cover, "correct horse battery", "damage check", [],
                            lambda _: None, 6, True, "fernet")
    info, raw = pcm_audio.read(encoded)
    raw[0] ^= 1
    corrupted = tmp_path / "corrupted.flac"
    pcm_audio.write(corrupted, info, raw)
    with pytest.raises(ValueError, match="No hidden data"):
        engine.decode(tmp_path / "corrupt-decode", corrupted, "correct horse battery", lambda _: None)

    float_audio = tmp_path / "lossy.wav"
    sf.write(str(float_audio), np.zeros((4096, 1), dtype=np.float32), 16000, subtype="FLOAT")
    with pytest.raises(ValueError, match="Unsupported or lossy"):
        engine.capacity(float_audio)
    fake_flac = tmp_path / "wrong_extension.flac"
    sf.write(str(fake_flac), np.zeros((4096, 1), dtype=np.int32), 16000, format="WAV", subtype="PCM_16")
    with pytest.raises(ValueError, match="extension does not match"):
        engine.capacity(fake_flac)


def test_batch_encode_and_decode_mixed_supported_formats(tmp_path):
    covers = []
    for ext, fmt, subtype in (("wav", "WAV", "PCM_16"), ("flac", "FLAC", "PCM_24"), ("aiff", "AIFF", "PCM_16")):
        cover = tmp_path / f"cover.{ext}"
        make_cover(cover, fmt, subtype, channels=2)
        covers.append(cover)
    secret = tmp_path / "batch-secret.txt"
    secret.write_text("shared batch payload", encoding="utf-8")

    encoded_job = tmp_path / "batch-encode"
    encoded_result = process_batch("encode", covers, "correct horse battery", "batch text", [secret], encoded_job,
                                   lambda _: None, lambda: False, encryption="aes-256-gcm")
    assert encoded_result["succeeded"] == 3 and encoded_result["failed"] == 0
    encoded_covers = [encoded_job / f"encode_{i}" / "out" / cover.name for i, cover in enumerate(covers)]
    assert all(path.exists() for path in encoded_covers)

    decoded_result = process_batch("decode", encoded_covers, "correct horse battery", "", [], tmp_path / "batch-decode",
                                   lambda _: None, lambda: False)
    assert decoded_result["succeeded"] == 3 and decoded_result["failed"] == 0


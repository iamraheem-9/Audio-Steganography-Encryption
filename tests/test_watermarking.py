import shutil
import subprocess
from pathlib import Path

import numpy as np
import pytest
import soundfile as sf

from backend.steganography import engine, pcm_audio, watermarking


METADATA = {"owner": "KITS Audio Lab", "copyright": "Copyright 2026 KITS",
            "project_id": "KITS-WM-0042", "timestamp": "2026-12-25T12:30:00+00:00"}


def write_tone(path, fmt="WAV", subtype="PCM_16", rate=44100, channels=1, duration=4.0, samples=None,
               signal_kind="multitone"):
    if samples is None:
        t = np.arange(round(rate * duration), dtype=np.float64) / rate
        if signal_kind == "chirp":
            mono = 0.4 * np.sin(2 * np.pi * (230 * t + 420 * t * t))
        elif signal_kind == "dual_tone":
            mono = 0.30 * np.sin(2 * np.pi * 617 * t) + 0.16 * np.sin(2 * np.pi * 1733 * t)
        else:
            mono = 0.32 * np.sin(2 * np.pi * 431 * t) + 0.17 * np.sin(2 * np.pi * 997 * t)
            mono += 0.025 * np.sin(2 * np.pi * 3113 * t)
        values = np.column_stack([mono + (c * 0.015) for c in range(channels)])
        bits = int(subtype.split("_")[-1].replace("S", "").replace("U", ""))
        samples = np.rint(values * (1 << (bits - 1))).astype(np.int32)
        if bits < 32:
            samples = samples << (32 - bits)
    sf.write(str(path), samples, rate, format=fmt, subtype=subtype)
    return samples


def read_metadata(path):
    result = watermarking.extract(path)
    assert result["status"] == "valid", result
    return result["metadata"]


@pytest.mark.parametrize("ext,fmt,subtype", [("wav", "WAV", "PCM_16"),
                                               ("flac", "FLAC", "PCM_24"),
                                               ("aiff", "AIFF", "PCM_16")])
@pytest.mark.parametrize("channels", [1, 2])
def test_watermark_embed_extract_metadata_and_preserve_audio_metadata(tmp_path, ext, fmt, subtype, channels):
    source, output = tmp_path / f"source.{ext}", tmp_path / f"watermarked.{ext}"
    write_tone(source, fmt, subtype, rate=48000, channels=channels)
    result = watermarking.embed(source, output, **{"owner": METADATA["owner"],
                                 "copyright": METADATA["copyright"], "project_id": METADATA["project_id"],
                                 "timestamp": METADATA["timestamp"]})
    assert result["metadata"] == METADATA
    assert result["watermark_version"] == 1
    assert read_metadata(output) == METADATA
    assert watermarking.verify(output)["status"] == "valid"
    before, after = sf.info(str(source)), sf.info(str(output))
    assert (before.format, before.subtype, before.samplerate, before.channels, before.frames) == (
        after.format, after.subtype, after.samplerate, after.channels, after.frames)


@pytest.mark.parametrize("rate", [16000, 32000, 44100, 48000])
def test_watermark_supported_sample_rates(tmp_path, rate):
    source, output = tmp_path / "in.wav", tmp_path / "out.wav"
    write_tone(source, rate=rate, duration=8)
    watermarking.embed(source, output, **METADATA)
    assert read_metadata(output) == METADATA


def test_no_watermark_and_too_short_are_distinguished(tmp_path):
    source = tmp_path / "plain.wav"
    write_tone(source, duration=4)
    assert watermarking.verify(source)["status"] == "not_detected"
    short = tmp_path / "short.wav"
    write_tone(short, duration=0.2)
    with pytest.raises(ValueError, match="too short"):
        watermarking.embed(short, tmp_path / "short-watermarked.wav", **METADATA)


def test_timestamp_is_generated_and_recovered(tmp_path):
    source, output = tmp_path / "source.wav", tmp_path / "marked.wav"
    write_tone(source, duration=5)
    result = watermarking.embed(source, output, METADATA["owner"], METADATA["copyright"], METADATA["project_id"])
    assert result["metadata"]["timestamp"].endswith("+00:00")
    assert read_metadata(output) == result["metadata"]


@pytest.mark.parametrize("owner,copyright,project,timestamp,match", [
    ("", "Copyright", "ID", None, "Owner identification is required"),
    ("Owner", "", "ID", None, "Copyright information is required"),
    ("Owner", "Copyright", "", None, "Project ID is required"),
    ("Owner", "Copyright", "ID", "yesterday", "ISO-8601"),
    ("Owner", "Copyright", "ID", "2026-12-25T12:30:00", "timezone"),
])
def test_invalid_metadata_is_rejected_before_audio_changes(tmp_path, owner, copyright, project, timestamp, match):
    source, output = tmp_path / "source.wav", tmp_path / "marked.wav"
    write_tone(source, duration=4)
    with pytest.raises(ValueError, match=match):
        watermarking.embed(source, output, owner, copyright, project, timestamp)
    assert not output.exists()


def test_extraction_reports_unsupported_version_and_bad_schema(monkeypatch):
    info = pcm_audio.PCMInfo("WAV", "PCM_16", 1, 44100, 16, 44100 * 4)
    monkeypatch.setattr(watermarking, "_decode_bits", lambda *_: np.unpackbits(
        np.frombuffer(b"ASTW\x02\x00\x01", dtype=np.uint8), bitorder="big"))
    result = watermarking._extract_at_rate(np.zeros(info.frames), info)
    assert result["status"] == "invalid" and "version" in result["error"].lower()


def test_truncated_watermark_is_not_reported_valid(tmp_path):
    source, marked, truncated = tmp_path / "source.wav", tmp_path / "marked.wav", tmp_path / "truncated.wav"
    write_tone(source, duration=5)
    watermarking.embed(source, marked, **METADATA)
    samples, rate = sf.read(str(marked), dtype="int32", always_2d=True)
    sf.write(str(truncated), samples[:rate], rate, format="WAV", subtype="PCM_16")
    result = watermarking.verify(truncated)
    assert result["status"] != "valid"


@pytest.mark.parametrize("fmt,subtype", [("WAV", "PCM_16"), ("WAV", "PCM_24"), ("WAV", "PCM_32"),
                                           ("AIFF", "PCM_16"), ("AIFF", "PCM_24"),
                                           ("FLAC", "PCM_16"), ("FLAC", "PCM_24")])
@pytest.mark.parametrize("channels,duration", [(1, 4.0), (2, 5.0)])
def test_supported_widths_channels_and_durations(tmp_path, fmt, subtype, channels, duration):
    extension = {"WAV": "wav", "FLAC": "flac", "AIFF": "aiff"}[fmt]
    source, marked = tmp_path / f"source.{extension}", tmp_path / f"marked.{extension}"
    write_tone(source, fmt, subtype, rate=32000, channels=channels, duration=duration)
    result = watermarking.embed(source, marked, **METADATA)
    assert watermarking.verify(marked)["status"] == "valid"
    assert (sf.info(str(source)).samplerate, sf.info(str(source)).channels, sf.info(str(source)).subtype) == (
        sf.info(str(marked)).samplerate, sf.info(str(marked)).channels, sf.info(str(marked)).subtype)
    assert result["quality"]["original_size_bytes"] == source.stat().st_size
    assert result["quality"]["watermarked_size_bytes"] == marked.stat().st_size
    assert result["quality"]["mse"] >= 0 and result["quality"]["rmse"] >= 0
    assert result["quality"]["snr_db"] is not None and result["quality"]["psnr_db"] is not None


def test_watermark_then_confidential_payload_remains_separate_and_extractable(tmp_path):
    source, watermarked = tmp_path / "cover.wav", tmp_path / "watermarked.wav"
    write_tone(source, duration=5)
    watermarking.embed(source, watermarked, **METADATA)
    hidden = engine.encode(tmp_path / "encode", watermarked, "correct horse battery", "separate payload", [],
                           lambda _: None, 6, True, "aes-256-gcm")
    assert engine.decode(tmp_path / "decode", hidden, "correct horse battery", lambda _: None)["text"] == "separate payload"
    assert read_metadata(hidden) == METADATA


def tamper_payload_bit(source: Path, output: Path, bit_index: int):
    """Invert one spread bit across its repetitions while leaving the header intact."""
    info, raw = pcm_audio.read(source)
    samples = watermarking._as_pcm(raw, info)
    matrix, approx, detail, block_count, usable = watermarking._blocks(samples, info)
    blocks = approx[:block_count * watermarking.BLOCK].reshape(block_count, watermarking.BLOCK).copy()
    bits = watermarking._fec_encode(watermarking._bits(watermarking._pack(**METADATA)[0]))
    group = bit_index // watermarking.BITS_PER_BLOCK
    bit_in_group = bit_index % watermarking.BITS_PER_BLOCK
    for repetition in range(watermarking.REPEATS):
        index = group * watermarking.REPEATS + repetition
        coeffs, rms = watermarking._frame_coeffs(blocks[index])
        chips = coeffs[watermarking.COEFF_START:watermarking.COEFF_START + watermarking.COEFFICIENTS].reshape(
            watermarking.BITS_PER_BLOCK, watermarking.CHIPS_PER_BIT)
        sign = 1 if bits[group * watermarking.BITS_PER_BLOCK + bit_in_group] else -1
        chips[bit_in_group] -= 2 * watermarking.EMBED_STRENGTH * rms * sign * watermarking.PN[bit_in_group]
        coeffs[watermarking.COEFF_START:watermarking.COEFF_START + watermarking.COEFFICIENTS] = chips.reshape(-1)
        blocks[index] = watermarking.DCT.T @ coeffs
    approx[:block_count * watermarking.BLOCK] = blocks.reshape(-1)
    changed = watermarking._haar_inverse(approx, detail)
    delta = np.zeros(info.frames)
    delta[:usable] = changed - matrix[:usable].mean(axis=1)
    samples_out = matrix + delta[:, None]
    pcm_audio.write(output, info, watermarking._from_pcm(samples_out.reshape(-1), info))


def test_corrupted_watermark_is_invalid_and_no_watermark_is_not_detected(tmp_path):
    source, encoded, damaged = tmp_path / "source.wav", tmp_path / "encoded.wav", tmp_path / "damaged.wav"
    write_tone(source, duration=4)
    watermarking.embed(source, encoded, **METADATA)
    first_data_codeword = ((7 * 8) // 4) * 7
    previous = encoded
    for code_bit in range(first_data_codeword, first_data_codeword + 7):
        target = damaged if code_bit == first_data_codeword + 6 else tmp_path / f"damaged-{code_bit}.wav"
        tamper_payload_bit(previous, target, code_bit)
        previous = target
    assert watermarking.verify(damaged)["status"] == "invalid"
    assert watermarking.verify(source)["status"] == "not_detected"


def resample(input_path, output_path, new_rate):
    values, old_rate = sf.read(str(input_path), dtype="float64", always_2d=True)
    count = round(len(values) * new_rate / old_rate)
    old_positions = np.arange(len(values), dtype=np.float64)
    new_positions = np.arange(count, dtype=np.float64) * old_rate / new_rate
    transformed = np.column_stack([np.interp(new_positions, old_positions, values[:, c]) for c in range(values.shape[1])])
    sf.write(str(output_path), transformed, new_rate, format="WAV", subtype="PCM_16")


def test_transform_experiment_results_are_measured_and_recorded(tmp_path):
    source, marked = tmp_path / "source.wav", tmp_path / "marked.wav"
    write_tone(source, duration=5)
    watermarking.embed(source, marked, **METADATA)
    results = {"original": watermarking.verify(marked)["status"]}
    original_pcm, rate = sf.read(str(source), dtype="float64", always_2d=True)
    marked_pcm, _ = sf.read(str(marked), dtype="float64", always_2d=True)
    watermark_snr = 10 * np.log10(np.mean(original_pcm ** 2) / np.mean((original_pcm - marked_pcm) ** 2))
    print(f"Watermark test-signal SNR: {watermark_snr:.2f} dB")

    for fmt, ext, subtype in (("FLAC", "flac", "PCM_16"), ("AIFF", "aiff", "PCM_16")):
        converted = tmp_path / f"converted.{ext}"
        values, rate = sf.read(str(marked), dtype="int32", always_2d=True)
        sf.write(str(converted), values, rate, format=fmt, subtype=subtype)
        results[f"{fmt.lower()} conversion"] = watermarking.verify(converted)["status"]

    saved = tmp_path / "resaved.wav"
    values, rate = sf.read(str(marked), dtype="int32", always_2d=True)
    sf.write(str(saved), values, rate, format="WAV", subtype="PCM_16")
    results["playback and re-save"] = watermarking.verify(saved)["status"]

    gain = tmp_path / "gain.wav"
    values, rate = sf.read(str(marked), dtype="float64", always_2d=True)
    sf.write(str(gain), values * 0.55, rate, format="WAV", subtype="PCM_16")
    results["volume change"] = watermarking.verify(gain)["status"]

    noisy = tmp_path / "noise.wav"
    rng = np.random.default_rng(197)
    sf.write(str(noisy), values + rng.normal(0, 0.002, values.shape), rate, format="WAV", subtype="PCM_16")
    results["added noise (0.2% FS RMS)"] = watermarking.verify(noisy)["status"]

    sampled = tmp_path / "resampled.wav"
    resample(marked, sampled, 48000)
    results["resampled 44.1 to 48 kHz"] = watermarking.verify(sampled)["status"]

    ffmpeg = shutil.which("ffmpeg")
    if ffmpeg:
        mp3 = tmp_path / "transcoded.mp3"
        pcm_after = tmp_path / "after-mp3.wav"
        subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-i", str(marked), "-b:a", "192k", str(mp3)], check=True)
        subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-i", str(mp3), str(pcm_after)], check=True)
        results["MP3 192 kbps experimental"] = watermarking.verify(pcm_after)["status"]
    else:
        results["MP3 192 kbps experimental"] = "not tested (ffmpeg unavailable)"

    assert results["original"] == "valid"
    assert results["flac conversion"] == "valid"
    assert results["aiff conversion"] == "valid"
    assert results["playback and re-save"] == "valid"
    print("Watermark transformation experiment:", results)


@pytest.mark.parametrize("signal_kind", ["multitone", "dual_tone", "chirp"])
def test_generated_signals_and_transformation_matrix(tmp_path, signal_kind):
    source, marked = tmp_path / f"source-{signal_kind}.wav", tmp_path / f"marked-{signal_kind}.wav"
    write_tone(source, duration=5, signal_kind=signal_kind)
    watermarking.embed(source, marked, **METADATA)
    results = {"original": watermarking.verify(marked)["status"]}
    base, rate = sf.read(str(marked), dtype="float64", always_2d=True)
    for label, scale in (("increase", 1.25), ("decrease", 0.35)):
        path = tmp_path / f"{signal_kind}-{label}.wav"
        sf.write(str(path), base * scale, rate, format="WAV", subtype="PCM_16")
        results[f"volume {label}"] = watermarking.verify(path)["status"]
    rng = np.random.default_rng(832)
    for level in (0.0005, 0.002, 0.01):
        path = tmp_path / f"{signal_kind}-noise-{level}.wav"
        sf.write(str(path), base + rng.normal(0, level, base.shape), rate, format="WAV", subtype="PCM_16")
        results[f"Gaussian noise {level:g}"] = watermarking.verify(path)["status"]
    for source_rate, target_rate in ((44100, 48000), (48000, 44100)):
        in_path, out_path = tmp_path / f"{signal_kind}-{source_rate}.wav", tmp_path / f"{signal_kind}-{target_rate}.wav"
        write_tone(in_path, rate=source_rate, duration=5, signal_kind=signal_kind)
        watermarking.embed(in_path, out_path, **METADATA)
        changed = tmp_path / f"{signal_kind}-{source_rate}-to-{target_rate}.wav"
        resample(out_path, changed, target_rate)
        results[f"resample {source_rate} to {target_rate}"] = watermarking.verify(changed)["status"]
    print(f"Watermark transformation matrix for {signal_kind}:", results)
    assert results["original"] == "valid"
    assert results["resample 44100 to 48000"] == "valid"
    assert results["resample 48000 to 44100"] == "valid"


def test_payload_and_watermark_operation_order_is_measured(tmp_path):
    source, marked = tmp_path / "source.wav", tmp_path / "marked.wav"
    write_tone(source, duration=6)
    watermarking.embed(source, marked, **METADATA)
    payload_first = engine.encode(tmp_path / "payload-first", source, "correct horse battery", "ordering check", [],
                                  lambda _: None, 6, True, "aes-256-gcm")
    wm_after_payload = tmp_path / "watermark-after-payload.wav"
    after_result = watermarking.embed(payload_first, wm_after_payload, **METADATA)
    try:
        decoded_after = engine.decode(tmp_path / "decode-after", wm_after_payload, "correct horse battery", lambda _: None)
        payload_after_status = "success" if decoded_after["text"] == "ordering check" else "incorrect content"
    except Exception:
        payload_after_status = "failed"
    marked_payload = engine.encode(tmp_path / "watermark-first", marked, "correct horse battery", "ordering check", [],
                                   lambda _: None, 6, True, "aes-256-gcm")
    decoded_before = engine.decode(tmp_path / "decode-before", marked_payload, "correct horse battery", lambda _: None)
    watermark_before_status = watermarking.verify(marked_payload)["status"]
    print("Operation order experiment:", {"payload-first then watermark": payload_after_status,
                                           "watermark-first then payload": "payload recovered; watermark " + watermark_before_status,
                                           "post-payload watermark": after_result["verification"]})
    assert decoded_before["text"] == "ordering check"
    assert watermark_before_status == "valid"
    assert payload_after_status == "failed"


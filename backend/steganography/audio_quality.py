"""PCM comparison helpers for WAV, FLAC, and AIFF audio."""
from pathlib import Path
import math

import numpy as np
import soundfile as sf

from . import pcm_audio


def _samples(raw: bytes, width: int) -> tuple[np.ndarray, int]:
    if width == 1:
        return np.frombuffer(raw, dtype=np.uint8).astype(np.int64) - 128, 128
    if width == 2:
        return np.frombuffer(raw, dtype="<i2").astype(np.int64), 1 << 15
    if width == 3:
        b = np.frombuffer(raw, dtype=np.uint8).reshape(-1, 3).astype(np.int64)
        values = b[:, 0] | (b[:, 1] << 8) | (b[:, 2] << 16)
        return (values ^ (1 << 23)) - (1 << 23), 1 << 23
    if width == 4:
        return np.frombuffer(raw, dtype="<i4").astype(np.int64), 1 << 31
    raise ValueError("Only 8, 16, 24, and 32-bit integer PCM audio is supported.")


def compare_wav(original_path: str | Path, encoded_path: str | Path) -> dict:
    """Compare equal-format PCM audio and return signal metrics and waveform bins."""
    original_path, encoded_path = Path(original_path), Path(encoded_path)
    a, b = pcm_audio.inspect(original_path), pcm_audio.inspect(encoded_path)
    if (a.format, a.subtype, a.channels, a.sample_width, a.sample_rate, a.frames) != (
            b.format, b.subtype, b.channels, b.sample_width, b.sample_rate, b.frames):
        raise ValueError("Audio files must have matching channels, format, bit depth, sample rate, and duration.")
    if not a.frames:
        raise ValueError("The audio files contain no samples.")
    total_samples = a.frames * a.channels
    bins = min(900, total_samples)
    amin = np.full(bins, np.inf, dtype=np.float64)
    amax = np.full(bins, -np.inf, dtype=np.float64)
    bmin = np.full(bins, np.inf, dtype=np.float64)
    bmax = np.full(bins, -np.inf, dtype=np.float64)
    signal_sq = error_sq = 0.0
    max_diff = changed = processed = 0
    with sf.SoundFile(str(original_path), "r") as original, sf.SoundFile(str(encoded_path), "r") as encoded:
        while True:
            oa = original.read(65536, dtype="int32", always_2d=True)
            ob = encoded.read(65536, dtype="int32", always_2d=True)
            if oa.size == 0 and ob.size == 0:
                break
            av, peak = _samples(pcm_audio.samples_to_bytes(oa, a), a.sample_width)
            bv, _ = _samples(pcm_audio.samples_to_bytes(ob, b), b.sample_width)
            if av.size != bv.size:
                raise ValueError("Audio files have different sample counts.")
            diff = av - bv
            signal, noise = av.astype(np.float64) / peak, diff.astype(np.float64) / peak
            signal_sq += float(np.dot(signal, signal))
            error_sq += float(np.dot(noise, noise))
            max_diff = max(max_diff, int(np.max(np.abs(diff), initial=0)))
            changed += int(np.count_nonzero(diff))
            indexes = (np.arange(processed, processed + av.size, dtype=np.int64) * bins) // total_samples
            an, bn = av.astype(np.float64) / peak, bv.astype(np.float64) / peak
            np.minimum.at(amin, indexes, an); np.maximum.at(amax, indexes, an)
            np.minimum.at(bmin, indexes, bn); np.maximum.at(bmax, indexes, bn)
            processed += av.size
    if processed != total_samples:
        raise ValueError("One of the audio files is truncated.")
    mse = error_sq / total_samples
    return {
        "mse": mse,
        "psnr_db": None if mse == 0 else 10 * math.log10(1.0 / mse),
        "snr_db": None if error_sq == 0 or signal_sq == 0 else 10 * math.log10(signal_sq / error_sq),
        "perfect_match": error_sq == 0,
        "silent_original": signal_sq == 0,
        "rmse": math.sqrt(mse),
        "max_abs_difference": max_diff,
        "modified_percent": changed * 100.0 / total_samples,
        "original_size": original_path.stat().st_size,
        "encoded_size": encoded_path.stat().st_size,
        "duration_seconds": a.frames / a.sample_rate,
        "sample_rate": a.sample_rate,
        "channels": a.channels,
        "bit_depth": a.bit_depth,
        "sample_count": total_samples,
        "format": a.format,
        "waveform": {"original_min": amin.tolist(), "original_max": amax.tolist(),
                     "encoded_min": bmin.tolist(), "encoded_max": bmax.tolist()},
    }

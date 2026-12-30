"""Non-invasive payload and sample statistics for supported PCM audio."""
from pathlib import Path

import numpy as np
import soundfile as sf

from . import engine, pcm_audio
from .audio_quality import _samples


def _header(path: Path, width: int) -> bytes:
    meta = pcm_audio.inspect(path)
    with sf.SoundFile(str(path), "r") as audio:
        samples = audio.read(208, dtype="int32", always_2d=True)
    raw = pcm_audio.samples_to_bytes(samples, meta)
    return engine.A.read_header(raw[:208 * width], width)


def analyze_wav(encoded_path: str | Path, original_path: str | Path | None = None) -> dict:
    encoded_path = Path(encoded_path)
    original_path = Path(original_path) if original_path else None
    ep = pcm_audio.inspect(encoded_path)
    header = _header(encoded_path, ep.sample_width)
    if header[:5] != b"ASTEG" or len(header) < 26:
        raise ValueError("No supported Audio Steganography payload header was found.")
    version = header[5]
    if version not in (1, 2, 3, 4, 5, 6, 7):
        raise ValueError(f"Unsupported payload version 0x{version:02X}.")
    payload_bytes = int.from_bytes(header[22:26], "big")
    total_samples = ep.frames * ep.channels
    current_sample_header = version in (5, 6, 7)
    capacity_bits = max(0, total_samples - 208) if current_sample_header else max(0, total_samples * ep.sample_width - 26)
    if payload_bytes <= 0 or payload_bytes * 8 > capacity_bits:
        raise ValueError("The payload length in the audio header is invalid.")

    op = None
    if original_path:
        op = pcm_audio.inspect(original_path)
        if (op.format, op.subtype, op.channels, op.sample_width, op.sample_rate, op.frames) != (
                ep.format, ep.subtype, ep.channels, ep.sample_width, ep.sample_rate, ep.frames):
            raise ValueError("Original and encoded audio formats must match exactly.")

    encoded_hist = np.zeros(32, dtype=np.int64)
    encoded_lsb = np.zeros(2, dtype=np.int64)
    original_hist = np.zeros(32, dtype=np.int64)
    original_lsb = np.zeros(2, dtype=np.int64)
    changed = processed = 0
    with sf.SoundFile(str(encoded_path), "r") as encoded:
        original = sf.SoundFile(str(original_path), "r") if original_path else None
        try:
            while True:
                es = encoded.read(65536, dtype="int32", always_2d=True)
                if not es.size:
                    break
                ev, peak = _samples(pcm_audio.samples_to_bytes(es, ep), ep.sample_width)
                encoded_hist += np.histogram(ev.astype(np.float64) / peak, bins=32, range=(-1, 1))[0]
                encoded_lsb += np.bincount(ev & 1, minlength=2)[:2]
                if original:
                    osamples = original.read(65536, dtype="int32", always_2d=True)
                    ov, _ = _samples(pcm_audio.samples_to_bytes(osamples, op), op.sample_width)
                    if ov.size != ev.size:
                        raise ValueError("The original audio is truncated.")
                    original_hist += np.histogram(ov.astype(np.float64) / peak, bins=32, range=(-1, 1))[0]
                    original_lsb += np.bincount(ov & 1, minlength=2)[:2]
                    changed += int(np.count_nonzero(ov != ev))
                processed += ev.size
            if processed != total_samples:
                raise ValueError("The encoded audio is truncated.")
        finally:
            if original:
                original.close()

    is_current = version in (5, 6, 7)
    encryption = "AES-256-GCM (authenticated encryption)" if version == 7 else "Fernet (authenticated encryption)"
    hist_total = max(1, int(encoded_hist.sum()))
    return {
        "version": version, "encryption": encryption, "kdf": "PBKDF2-HMAC-SHA256",
        "pbkdf2_iterations": 600000 if is_current else 100000,
        "salt_bytes": len(header[6:22]), "salt_randomized": True,
        "compression": "Zlib" if version >= 3 else "None (legacy format)",
        "integrity": "Fernet authentication plus SHA-256 payload checks" if version >= 3 else "Fernet authentication (legacy payload)",
        "payload_bytes": payload_bytes, "embedded_bits": payload_bytes * 8,
        "available_embedding_bits": capacity_bits,
        "capacity_utilization_percent": payload_bytes * 800.0 / capacity_bits,
        "sample_count": total_samples, "sample_rate": ep.sample_rate,
        "channels": ep.channels, "bit_depth": ep.bit_depth, "audio_format": ep.format,
        "sample_histogram": (encoded_hist / hist_total).tolist(),
        "lsb_zero_percent": int(encoded_lsb[0]) * 100.0 / total_samples,
        "lsb_one_percent": int(encoded_lsb[1]) * 100.0 / total_samples,
        "comparison_available": original_path is not None,
        "sample_modification_percent": changed * 100.0 / total_samples if original_path else None,
        "lsb_histogram_delta_percent": [(int(encoded_lsb[i]) - int(original_lsb[i])) * 100.0 / total_samples for i in range(2)] if original_path else None,
        "original_sample_histogram": (original_hist / max(1, int(original_hist.sum()))).tolist() if original_path else None,
    }

"""Blind transform-domain audio ownership watermark, independent of payload LSBs."""
from __future__ import annotations

import json
import math
import struct
import zlib
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from . import pcm_audio


MAGIC = b"ASTW"
VERSION = 1
MAX_METADATA_BYTES = 1024
BLOCK = 128                    # one DWT approximation block = 256 source samples
REPEATS = 3
CHIPS_PER_BIT = 3
COEFFICIENTS = 48
COEFF_START = 40                # mid/high DCT band avoids dominant low-frequency tones
BITS_PER_BLOCK = COEFFICIENTS // CHIPS_PER_BIT
EMBED_STRENGTH = 0.12          # relative to each block's RMS level; Hamming coding backs the lower-energy mark
PN = np.random.default_rng(0xA57E_2026).choice((-1.0, 1.0), size=(BITS_PER_BLOCK, CHIPS_PER_BIT))
SYNC_SAMPLE_RATES = (8000, 11025, 12000, 16000, 22050, 24000, 32000, 44100, 48000,
                     88200, 96000, 176400, 192000)


def _dct_matrix(size: int) -> np.ndarray:
    n = np.arange(size, dtype=np.float64)
    k = np.arange(size, dtype=np.float64)[:, None]
    basis = np.cos((math.pi / size) * (n + 0.5) * k) * math.sqrt(2.0 / size)
    basis[0] = math.sqrt(1.0 / size)
    return basis


DCT = _dct_matrix(BLOCK)


def _metadata_bytes(owner: str, copyright: str, project_id: str, timestamp: str | None) -> bytes:
    for label, value, limit in (("Owner identification", owner, 96), ("Copyright information", copyright, 160),
                                ("Project ID", project_id, 96)):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{label} is required.")
        if len(value.strip()) > limit:
            raise ValueError(f"{label} must be {limit} characters or fewer.")
    timestamp = timestamp or datetime.now(timezone.utc).isoformat(timespec="seconds")
    if not isinstance(timestamp, str):
        raise ValueError("Timestamp must be an ISO-8601 date and time.")
    try:
        parsed_timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Timestamp must be a valid ISO-8601 date and time.") from exc
    if parsed_timestamp.tzinfo is None:
        raise ValueError("Timestamp must include a timezone.")
    metadata = {"owner": owner.strip(), "copyright": copyright.strip(),
                "project_id": project_id.strip(), "timestamp": timestamp}
    raw = json.dumps(metadata, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_METADATA_BYTES:
        raise ValueError("Watermark metadata is too large.")
    return raw


def _pack(owner: str, copyright: str, project_id: str, timestamp: str | None) -> tuple[bytes, dict]:
    raw = _metadata_bytes(owner, copyright, project_id, timestamp)
    body = bytes([VERSION]) + len(raw).to_bytes(2, "big") + raw
    blob = MAGIC + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
    result = json.loads(raw.decode("utf-8"))
    return blob, result


def _as_pcm(raw: bytes | bytearray, meta: pcm_audio.PCMInfo) -> np.ndarray:
    width = meta.sample_width
    if width == 1:
        return np.frombuffer(raw, dtype=np.uint8).astype(np.float64) - 128
    if width == 2:
        return np.frombuffer(raw, dtype="<i2").astype(np.float64)
    if width == 3:
        b = np.frombuffer(raw, dtype=np.uint8).reshape(-1, 3).astype(np.int64)
        x = b[:, 0] | (b[:, 1] << 8) | (b[:, 2] << 16)
        return ((x ^ (1 << 23)) - (1 << 23)).astype(np.float64)
    return np.frombuffer(raw, dtype="<i4").astype(np.float64)


def _from_pcm(samples: np.ndarray, meta: pcm_audio.PCMInfo) -> bytearray:
    width = meta.sample_width
    peak = float(1 << (meta.bit_depth - 1))
    values = np.clip(np.rint(samples), -peak, peak - 1).astype(np.int64)
    if width == 1:
        return bytearray((values + 128).astype(np.uint8).tobytes())
    if width == 2:
        return bytearray(values.astype("<i2").tobytes())
    if width == 3:
        u = values & 0xFFFFFF
        packed = np.empty((u.size, 3), dtype=np.uint8)
        packed[:, 0] = u & 255; packed[:, 1] = (u >> 8) & 255; packed[:, 2] = (u >> 16) & 255
        return bytearray(packed.tobytes())
    return bytearray(values.astype("<i4").tobytes())


def _bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8), bitorder="big")


def _fec_encode(bits: np.ndarray) -> np.ndarray:
    """Hamming(7,4) protects the serialized bytes against isolated chip errors."""
    padded = np.pad(bits.astype(np.uint8), (0, (-bits.size) % 4)).reshape(-1, 4)
    d1, d2, d3, d4 = padded.T
    p1, p2, p3 = d1 ^ d2 ^ d4, d1 ^ d3 ^ d4, d2 ^ d3 ^ d4
    return np.column_stack((p1, p2, d1, p3, d2, d3, d4)).reshape(-1)


def _fec_decode(bits: np.ndarray, output_count: int) -> np.ndarray:
    code = bits.astype(np.uint8).reshape(-1, 7).copy()
    c1, c2, c3, c4, c5, c6, c7 = code.T
    s1, s2, s3 = c1 ^ c3 ^ c5 ^ c7, c2 ^ c3 ^ c6 ^ c7, c4 ^ c5 ^ c6 ^ c7
    syndrome = s1 + 2 * s2 + 4 * s3
    for position in range(1, 8):
        code[syndrome == position, position - 1] ^= 1
    decoded = code[:, (2, 4, 5, 6)].reshape(-1)
    return decoded[:output_count]


def _haar_forward(mono: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    even, odd = mono[0::2], mono[1::2]
    scale = math.sqrt(2.0)
    return (even + odd) / scale, (even - odd) / scale


def _haar_inverse(approx: np.ndarray, detail: np.ndarray) -> np.ndarray:
    out = np.empty((approx.size * 2,), dtype=np.float64)
    scale = math.sqrt(2.0)
    out[0::2] = (approx + detail) / scale
    out[1::2] = (approx - detail) / scale
    return out


def _blocks(samples: np.ndarray, meta: pcm_audio.PCMInfo):
    matrix = samples.reshape(meta.frames, meta.channels)
    # A mono watermark is added equally to both channels to retain the stereo image.
    mono = matrix.mean(axis=1)
    usable = mono[:mono.size - (mono.size % 2)]
    approx, detail = _haar_forward(usable)
    count = approx.size // BLOCK
    return matrix, approx, detail, count, usable.size


def _frame_coeffs(block: np.ndarray) -> tuple[np.ndarray, float]:
    rms = math.sqrt(float(np.mean(block * block)))
    coeffs = DCT @ block
    return coeffs, max(rms, 1e-12)


def embed(path: str | Path, output: str | Path, owner: str, copyright: str,
          project_id: str, timestamp: str | None = None) -> dict:
    """Embed versioned owner metadata and return metadata + audio information."""
    info, raw = pcm_audio.read(path)
    blob, metadata = _pack(owner, copyright, project_id, timestamp)
    payload_bits = _fec_encode(_bits(blob))
    groups = math.ceil(payload_bits.size / BITS_PER_BLOCK)
    needed_blocks = groups * REPEATS
    samples = _as_pcm(raw, info)
    matrix, approx, detail, available_blocks, usable_samples = _blocks(samples, info)
    if needed_blocks > available_blocks:
        needed_samples = needed_blocks * BLOCK * 2
        needed_seconds = needed_samples / info.sample_rate
        raise ValueError(f"Audio is too short for this watermark. Need about {needed_seconds:.1f} seconds at {info.sample_rate} Hz.")

    padded = np.zeros(groups * BITS_PER_BLOCK, dtype=np.uint8)
    padded[:payload_bits.size] = payload_bits
    bit_groups = padded.reshape(groups, BITS_PER_BLOCK)
    modified = approx[:available_blocks * BLOCK].reshape(available_blocks, BLOCK).copy()
    for group_index, bits in enumerate(bit_groups):
        for repetition in range(REPEATS):
            block_index = group_index * REPEATS + repetition
            coeffs, rms = _frame_coeffs(modified[block_index])
            chips = coeffs[COEFF_START:COEFF_START + COEFFICIENTS].reshape(BITS_PER_BLOCK, CHIPS_PER_BIT)
            signs = bits.astype(np.float64)[:, None] * 2.0 - 1.0
            chips += EMBED_STRENGTH * rms * signs * PN
            coeffs[COEFF_START:COEFF_START + COEFFICIENTS] = chips.reshape(-1)
            modified[block_index] = DCT.T @ coeffs

    reconstructed_approx = approx.copy()
    reconstructed_approx[:needed_blocks * BLOCK] = modified[:needed_blocks].reshape(-1)
    delta_mono = np.zeros(info.frames, dtype=np.float64)
    delta_mono[:usable_samples] = (_haar_inverse(reconstructed_approx.reshape(-1), detail) -
                                   matrix[:usable_samples].mean(axis=1))
    samples_out = matrix + delta_mono[:, None]
    out_raw = _from_pcm(samples_out.reshape(-1), info)
    pcm_audio.write(output, info, out_raw)
    verification = verify(output)
    if verification["status"] != "valid" or verification["metadata"] != metadata:
        raise ValueError("Watermark could not be verified after writing. Use a longer or cleaner source file.")
    original = samples.reshape(info.frames, info.channels).astype(np.float64)
    marked = _as_pcm(out_raw, info).reshape(info.frames, info.channels).astype(np.float64)
    noise_power = float(np.mean((marked - original) ** 2))
    signal_power = float(np.mean(original ** 2))
    snr = None if noise_power <= 0 or signal_power <= 0 else 10.0 * math.log10(signal_power / noise_power)
    mse = noise_power
    rmse = math.sqrt(mse)
    peak = float(1 << (info.bit_depth - 1))
    psnr = None if mse <= 0 else 10.0 * math.log10((peak * peak) / mse)
    output_path = Path(output)
    return {"metadata": metadata, "format": info.format, "sample_rate": info.sample_rate,
            "bit_depth": info.bit_depth, "channels": info.channels, "duration": info.frames / info.sample_rate,
            "watermark_version": VERSION, "capacity_blocks_used": needed_blocks,
            "verification": verification["verification"],
            "quality": {"original_size_bytes": Path(path).stat().st_size,
                        "watermarked_size_bytes": output_path.stat().st_size,
                        "mse": mse, "rmse": rmse, "snr_db": snr, "psnr_db": psnr}}


def _decode_bits(samples: np.ndarray, meta: pcm_audio.PCMInfo, bit_count: int) -> np.ndarray | None:
    coded_count = math.ceil(bit_count / 4) * 7
    group_count = math.ceil(coded_count / BITS_PER_BLOCK)
    required_blocks = group_count * REPEATS
    matrix = samples.reshape(meta.frames, meta.channels)
    mono = matrix.mean(axis=1)
    mono = mono[:mono.size - (mono.size % 2)]
    approx, _ = _haar_forward(mono)
    block_count = approx.size // BLOCK
    if block_count < required_blocks:
        return None
    decoded_groups = np.zeros((group_count, BITS_PER_BLOCK), dtype=np.uint8)
    for group_index in range(group_count):
        score = np.zeros(BITS_PER_BLOCK, dtype=np.float64)
        for repetition in range(REPEATS):
            block = approx[(group_index * REPEATS + repetition) * BLOCK:(group_index * REPEATS + repetition + 1) * BLOCK]
            coeffs, rms = _frame_coeffs(block)
            chips = coeffs[COEFF_START:COEFF_START + COEFFICIENTS].reshape(BITS_PER_BLOCK, CHIPS_PER_BIT)
            score += np.sum(chips * PN, axis=1) / rms
        decoded_groups[group_index] = (score >= 0).astype(np.uint8)
    coded = decoded_groups.reshape(-1)[:coded_count]
    return _fec_decode(coded, bit_count)


def _extract_at_rate(samples: np.ndarray, info: pcm_audio.PCMInfo) -> dict:
    header_bits = _decode_bits(samples, info, 7 * 8)
    if header_bits is None:
        return {"status": "not_detected", "metadata": None, "version": None,
                "error": "Watermark header is incomplete or was not detected."}
    header = np.packbits(header_bits, bitorder="big").tobytes()
    if header[:4] != MAGIC:
        return {"status": "not_detected", "metadata": None, "version": None,
                "error": "No supported watermark marker was detected."}
    if len(header) < 7 or header[4] != VERSION:
        version = header[4] if len(header) > 4 else None
        return {"status": "invalid", "metadata": None, "version": version,
                "error": f"Unsupported or corrupted watermark version: {version}."}
    length = int.from_bytes(header[5:7], "big")
    if not 1 <= length <= MAX_METADATA_BYTES:
        return {"status": "invalid", "metadata": None, "version": header[4],
                "error": "Watermark metadata length is invalid."}
    total_bytes = 7 + length + 4
    all_bits = _decode_bits(samples, info, total_bytes * 8)
    if all_bits is None:
        return {"status": "invalid", "metadata": None, "version": header[4],
                "error": "Watermark data is truncated or incomplete."}
    blob = np.packbits(all_bits, bitorder="big").tobytes()
    body, checksum = blob[4:-4], int.from_bytes(blob[-4:], "big")
    if zlib.crc32(body) & 0xFFFFFFFF != checksum:
        return {"status": "invalid", "metadata": None, "version": header[4],
                "error": "Watermark checksum failed; data may be corrupted or modified."}
    try:
        metadata = json.loads(blob[7:7 + length].decode("utf-8"))
        if not isinstance(metadata, dict) or set(metadata) != {"owner", "copyright", "project_id", "timestamp"} or not all(
                isinstance(metadata[k], str) and metadata[k].strip() for k in metadata):
            raise ValueError("Unexpected watermark metadata schema.")
        for key, limit in (("owner", 96), ("copyright", 160), ("project_id", 96)):
            if len(metadata[key].strip()) > limit:
                raise ValueError("Watermark metadata field is too long.")
        timestamp = datetime.fromisoformat(metadata["timestamp"].replace("Z", "+00:00"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
        return {"status": "invalid", "metadata": None, "version": header[4],
                "error": "Watermark data is corrupt or contains invalid metadata."}
    return {"status": "valid", "metadata": metadata, "version": header[4], "error": None}


def _resample_for_sync(samples: np.ndarray, info: pcm_audio.PCMInfo, target_rate: int):
    """Resample only an in-memory detection copy; the user's file is never rewritten."""
    matrix = samples.reshape(info.frames, info.channels).astype(np.float64)
    target_frames = max(1, round(info.frames * target_rate / info.sample_rate))
    source_positions = np.arange(info.frames, dtype=np.float64)
    target_positions = np.arange(target_frames, dtype=np.float64) * info.sample_rate / target_rate
    target_positions = np.minimum(target_positions, max(0, info.frames - 1))
    converted = np.column_stack([np.interp(target_positions, source_positions, matrix[:, channel])
                                 for channel in range(info.channels)])
    sync_info = replace(info, sample_rate=target_rate, frames=target_frames)
    return converted.reshape(-1), sync_info


def extract(path: str | Path) -> dict:
    """Blindly detect metadata, retrying common source rates for resampling sync."""
    info, raw = pcm_audio.read(path)
    samples = _as_pcm(raw, info)
    result = _extract_at_rate(samples, info)
    if result["status"] != "not_detected":
        return result
    invalid_candidate = None
    for target_rate in SYNC_SAMPLE_RATES:
        if target_rate == info.sample_rate:
            continue
        synced, sync_info = _resample_for_sync(samples, info, target_rate)
        candidate = _extract_at_rate(synced, sync_info)
        if candidate["status"] == "valid":
            candidate["synchronization"] = {"method": "in-memory sample-rate search",
                                            "detected_source_rate_hz": target_rate,
                                            "input_rate_hz": info.sample_rate}
            return candidate
        if candidate["status"] == "invalid" and invalid_candidate is None:
            invalid_candidate = candidate
    if invalid_candidate:
        return invalid_candidate
    return result


def verify(path: str | Path) -> dict:
    """Return a clear verification state without asserting ownership."""
    result = extract(path)
    result["verification"] = {"valid": "Watermark detected; metadata structure and CRC32 checksum passed. This does not authenticate ownership.",
                              "invalid": result.get("error") or "Watermark marker found, but metadata validation failed.",
                              "not_detected": result.get("error") or "No supported watermark was detected."}[result["status"]]
    return result


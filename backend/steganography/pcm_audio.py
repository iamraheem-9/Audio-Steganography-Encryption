"""Lossless PCM container adapter for WAV, FLAC, and AIFF.

The steganography engine operates on little-endian interleaved sample bytes.
This module translates supported PCM files to and from that representation
without resampling or changing the PCM subtype.
"""
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import soundfile as sf


FORMATS = {".wav": "WAV", ".flac": "FLAC", ".aif": "AIFF", ".aiff": "AIFF"}
SUPPORTED_SUBTYPES = {
    "WAV": {"PCM_U8": 1, "PCM_16": 2, "PCM_24": 3, "PCM_32": 4},
    "FLAC": {"PCM_S8": 1, "PCM_16": 2, "PCM_24": 3},
    "AIFF": {"PCM_S8": 1, "PCM_16": 2, "PCM_24": 3, "PCM_32": 4},
}
MAX_SAMPLE_RATE = 384000


@dataclass(frozen=True)
class PCMInfo:
    format: str
    subtype: str
    channels: int
    sample_rate: int
    bit_depth: int
    frames: int

    @property
    def sample_width(self):
        return self.bit_depth // 8


def _validate(path: str | Path, info=None) -> PCMInfo:
    path = Path(path)
    expected = FORMATS.get(path.suffix.lower())
    if expected is None:
        raise ValueError("Unsupported audio format. Use PCM WAV, FLAC, or AIFF.")
    try:
        info = info or sf.info(str(path))
    except (RuntimeError, OSError, sf.LibsndfileError) as exc:
        raise ValueError("Audio file is corrupted or unreadable.") from exc
    if info.format != expected:
        raise ValueError(f"File extension does not match its audio content; expected {expected} audio.")
    supported = SUPPORTED_SUBTYPES[expected]
    if info.subtype not in supported:
        raise ValueError(f"Unsupported or lossy audio subtype '{info.subtype}'. Use integer PCM WAV, FLAC, or AIFF.")
    if info.channels not in (1, 2):
        raise ValueError("Only mono and stereo audio are supported.")
    if not 1 <= info.samplerate <= MAX_SAMPLE_RATE:
        raise ValueError(f"Sample rate must be between 1 and {MAX_SAMPLE_RATE} Hz.")
    if info.frames <= 0:
        raise ValueError("Audio file contains no sample frames.")
    return PCMInfo(expected, info.subtype, info.channels, info.samplerate,
                   supported[info.subtype] * 8, info.frames)


def inspect(path: str | Path) -> PCMInfo:
    """Validate a supported audio file and return its PCM metadata."""
    return _validate(path)


def samples_to_bytes(samples: np.ndarray, meta: PCMInfo) -> bytes:
    """Convert libsndfile's left-aligned int32 samples to engine PCM bytes."""
    width = meta.sample_width
    flat = samples.reshape(-1).astype(np.int64)
    if width == 1:
        return ((flat >> 24) + 128).astype(np.uint8).tobytes()
    values = flat >> (32 - width * 8)
    if width == 3:
        unsigned = values & 0xFFFFFF
        packed = np.empty((unsigned.size, 3), dtype=np.uint8)
        packed[:, 0] = unsigned & 0xFF
        packed[:, 1] = (unsigned >> 8) & 0xFF
        packed[:, 2] = (unsigned >> 16) & 0xFF
        return packed.tobytes()
    return values.astype("<i2" if width == 2 else "<i4", copy=False).tobytes()


def read(path: str | Path) -> tuple[PCMInfo, bytearray]:
    """Read an entire supported file as the engine's interleaved PCM bytes."""
    path = Path(path)
    meta = _validate(path)
    try:
        with sf.SoundFile(str(path), "r") as audio:
            samples = audio.read(dtype="int32", always_2d=True)
            if samples.shape != (meta.frames, meta.channels):
                raise ValueError("Audio file is truncated or has an invalid sample count.")
    except (RuntimeError, OSError, sf.LibsndfileError) as exc:
        raise ValueError("Audio file is corrupted or unreadable.") from exc

    width = meta.sample_width
    raw = samples_to_bytes(samples, meta)
    expected_bytes = meta.frames * meta.channels * width
    if len(raw) != expected_bytes:
        raise ValueError("Audio file is truncated or has an invalid sample count.")
    return meta, bytearray(raw)


def write(path: str | Path, meta: PCMInfo, raw: bytes | bytearray) -> None:
    """Write engine PCM bytes using the input's exact format and PCM subtype."""
    path = Path(path)
    if FORMATS.get(path.suffix.lower()) != meta.format:
        raise ValueError("Output extension must match the original audio format.")
    width = meta.sample_width
    expected = meta.frames * meta.channels * width
    if len(raw) != expected:
        raise ValueError("Audio sample count changed during processing.")
    if width == 1:
        values = (np.frombuffer(raw, dtype=np.uint8).astype(np.int64) - 128) << 24
    elif width == 3:
        packed = np.frombuffer(raw, dtype=np.uint8).reshape(-1, 3).astype(np.int64)
        values = packed[:, 0] | (packed[:, 1] << 8) | (packed[:, 2] << 16)
        signed = (values ^ (1 << 23)) - (1 << 23)
        values = signed << 8
    else:
        values = np.frombuffer(raw, dtype=np.dtype(f"<i{width}")).astype(np.int64) << (32 - width * 8)
    samples = values.astype(np.int32).reshape(meta.frames, meta.channels)
    try:
        sf.write(str(path), samples, meta.sample_rate, format=meta.format, subtype=meta.subtype)
    except (RuntimeError, OSError, sf.LibsndfileError) as exc:
        raise ValueError(f"Could not write lossless {meta.format} PCM audio.") from exc
    written = _validate(path)
    if (written.format, written.subtype, written.channels, written.sample_rate, written.frames) != (
            meta.format, meta.subtype, meta.channels, meta.sample_rate, meta.frames):
        raise ValueError("Audio metadata changed while writing the encoded file.")


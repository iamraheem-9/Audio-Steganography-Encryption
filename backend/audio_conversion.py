"""Offline MP3 decoding to validated, temporary PCM WAV carriers."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
from typing import Callable

import numpy as np
import soundfile as sf

try:
    from .steganography import pcm_audio
except ImportError:  # desktop.py imports backend modules from its bundled path
    from steganography import pcm_audio


class ConversionCancelled(ValueError):
    pass


def convert_mp3_to_wav(source: str | Path, destination: str | Path,
                       cancelled: Callable[[], bool] | None = None) -> pcm_audio.PCMInfo:
    """Decode an MP3 to 16-bit PCM WAV without resampling or normalizing it."""
    source, destination = Path(source), Path(destination)
    if source.suffix.lower() != ".mp3":
        raise ValueError("Choose an MP3 file for conversion.")
    try:
        if not source.is_file() or source.stat().st_size <= 0:
            raise ValueError("The MP3 file is empty or unavailable.")
    except OSError as exc:
        raise ValueError("The MP3 file is unavailable.") from exc

    try:
        import av
    except ImportError as exc:
        raise RuntimeError("MP3 decoding support is missing. Reinstall the desktop application dependencies.") from exc

    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = None
    try:
        with tempfile.NamedTemporaryFile(prefix=".mp3-decode-", suffix=".wav", dir=destination.parent,
                                         delete=False) as temp:
            partial = Path(temp.name)
        decoded_frames = 0
        with av.open(str(source), mode="r") as container:
            stream = next((item for item in container.streams if item.type == "audio"), None)
            if stream is None:
                raise ValueError("The MP3 file does not contain an audio stream.")
            rate = int(stream.codec_context.sample_rate or stream.rate or 0)
            layout_info = stream.codec_context.layout
            channels = int(layout_info.nb_channels if layout_info else 0)
            if channels not in (1, 2):
                raise ValueError("Only mono and stereo MP3 audio are supported.")
            if not 1 <= rate <= pcm_audio.MAX_SAMPLE_RATE:
                raise ValueError(f"The MP3 sample rate must be between 1 and {pcm_audio.MAX_SAMPLE_RATE} Hz.")
            layout = "mono" if channels == 1 else "stereo"
            resampler = av.AudioResampler(format="s16", layout=layout, rate=rate)

            with sf.SoundFile(str(partial), mode="w", samplerate=rate, channels=channels,
                              format="WAV", subtype="PCM_16") as output:
                for source_frame in container.decode(stream):
                    if cancelled is not None and cancelled():
                        raise ConversionCancelled("MP3 conversion cancelled.")
                    for frame in resampler.resample(source_frame):
                        values = np.asarray(frame.to_ndarray(), dtype=np.int16).reshape(-1)
                        required = int(frame.samples) * channels
                        if values.size < required:
                            raise ValueError("The MP3 decoder produced an incomplete audio frame.")
                        output.write(values[:required].reshape(int(frame.samples), channels))
                        decoded_frames += int(frame.samples)
                for frame in resampler.resample(None):
                    values = np.asarray(frame.to_ndarray(), dtype=np.int16).reshape(-1)
                    required = int(frame.samples) * channels
                    if values.size < required:
                        raise ValueError("The MP3 decoder produced an incomplete audio frame.")
                    output.write(values[:required].reshape(int(frame.samples), channels))
                    decoded_frames += int(frame.samples)

        if decoded_frames <= 0:
            raise ValueError("The MP3 file contains no decodable audio frames.")
        info = pcm_audio.inspect(partial)
        if info.format != "WAV" or info.subtype != "PCM_16" or info.channels != channels or info.sample_rate != rate or info.frames != decoded_frames:
            raise ValueError("The converted WAV failed PCM validation.")
        os.replace(partial, destination)
        partial = None
        return info
    except (OSError, RuntimeError, sf.LibsndfileError, av.error.FFmpegError) as exc:
        raise ValueError("Could not decode this MP3. The file may be corrupted or use an unsupported audio stream.") from exc
    except ValueError:
        raise
    finally:
        if partial is not None:
            partial.unlink(missing_ok=True)


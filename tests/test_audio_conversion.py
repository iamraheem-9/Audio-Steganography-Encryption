import numpy as np
import pytest
import soundfile as sf

av = pytest.importorskip("av")

from backend.audio_conversion import convert_mp3_to_wav
from backend.steganography import engine


def _write_mp3(path, channels=1, rate=22050, bitrate=96000):
    count = rate * 2
    time = np.arange(count, dtype=np.float64) / rate
    samples = [(.35 * np.sin(2 * np.pi * 440 * time) * 32767).astype(np.int16)]
    if channels == 2:
        samples.append((.25 * np.sin(2 * np.pi * 733 * time) * 32767).astype(np.int16))
    packed = np.stack(samples, axis=1).reshape(1, -1)
    container = av.open(str(path), mode="w", format="mp3")
    stream = container.add_stream("libmp3lame", rate=rate)
    stream.codec_context.bit_rate = bitrate
    stream.codec_context.layout = "mono" if channels == 1 else "stereo"
    frame = av.AudioFrame.from_ndarray(packed, format="s16", layout=stream.codec_context.layout.name)
    frame.sample_rate = rate
    for packet in stream.encode(frame):
        container.mux(packet)
    for packet in stream.encode(None):
        container.mux(packet)
    container.close()


@pytest.mark.parametrize("channels,rate,bitrate", [(1, 22050, 64000), (2, 44100, 192000)])
def test_mp3_conversion_writes_valid_pcm16_without_changing_source(tmp_path, channels, rate, bitrate):
    source, destination = tmp_path / "input.mp3", tmp_path / "converted.wav"
    _write_mp3(source, channels, rate, bitrate)
    original = source.read_bytes()
    info = convert_mp3_to_wav(source, destination)
    assert info.format == "WAV" and info.subtype == "PCM_16"
    assert (info.channels, info.sample_rate, info.bit_depth) == (channels, rate, 16)
    assert info.frames > 0
    assert source.read_bytes() == original
    assert not list(tmp_path.glob(".mp3-decode-*.wav"))
    with sf.SoundFile(destination) as audio:
        assert audio.frames == info.frames


def test_mp3_conversion_failure_removes_partial_output(tmp_path):
    source, destination = tmp_path / "broken.mp3", tmp_path / "converted.wav"
    source.write_bytes(b"not an mp3 stream")
    with pytest.raises(ValueError, match="decode"):
        convert_mp3_to_wav(source, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(".mp3-decode-*.wav"))


def test_converted_mp3_can_be_encoded_and_decoded_by_existing_engine(tmp_path):
    source, carrier, secret = tmp_path / "input.mp3", tmp_path / "carrier.wav", tmp_path / "secret.txt"
    _write_mp3(source, channels=1)
    convert_mp3_to_wav(source, carrier)
    secret.write_text("round trip", encoding="utf-8")
    encoded = engine.encode(tmp_path / "job", carrier, "correct horse battery", "from mp3", [],
                            lambda _: None, 6, True, "aes-256-gcm")
    recovered = engine.decode(tmp_path / "decode", encoded, "correct horse battery", lambda _: None)
    assert recovered["text"] == "from mp3"
    assert recovered["integrity_ok"]


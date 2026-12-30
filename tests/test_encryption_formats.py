import base64
import hashlib
import json
import os
import wave
import zlib
from pathlib import Path

import pytest

from backend.steganography import engine
from backend.steganography.security_analysis import analyze_wav
from backend.steganography import pcm_audio


def write_cover(path, frames=12000):
    values = [((i * 97) % 30000) - 15000 for i in range(frames)]
    raw = b"".join(value.to_bytes(2, "little", signed=True) for value in values)
    with wave.open(str(path), "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(16000)
        wav.writeframes(raw)


@pytest.mark.parametrize("encryption,expected_version", [("fernet", 6), ("aes-256-gcm", 7)])
def test_new_encryption_formats_round_trip_and_wrong_password_fails(tmp_path, encryption, expected_version):
    cover = tmp_path / "cover.wav"
    write_cover(cover)
    output = engine.encode(tmp_path / "encode", cover, "correct horse battery", "quality check", [],
                           lambda _: None, 6, True, encryption)
    with wave.open(str(output), "rb") as wav:
        from backend.steganography.audio_steganography import read_header
        header = read_header(bytearray(wav.readframes(wav.getnframes())), wav.getsampwidth())
    assert header[5] == expected_version
    estimate = engine.estimate_payload("quality check", [], 6, encryption)
    assert estimate["encrypted_bytes"] == int.from_bytes(header[22:26], "big")
    decoded = engine.decode(tmp_path / "decode", output, "correct horse battery", lambda _: None)
    assert decoded["text"] == "quality check"
    assert decoded["payload_version"] == expected_version
    report = analyze_wav(output, cover)
    assert report["version"] == expected_version
    assert ("AES-256-GCM" in report["encryption"]) == (encryption == "aes-256-gcm")
    with pytest.raises(ValueError, match="Wrong password"):
        engine.decode(tmp_path / "wrong", output, "incorrect password", lambda _: None)


def _extract_v7(path):
    info, frames = pcm_audio.read(path)
    a = engine.A
    header = a.read_header(frames, info.sample_width)
    _, position_key = a.derive_keys_v7("correct horse battery", bytes(header[6:22]))
    payload_len = int.from_bytes(header[22:26], "big")
    payload = a.transfer_samples(frames, info.sample_width,
                                 a.position_chunks(position_key, payload_len * 8, info.frames * info.channels),
                                 length=payload_len)
    return info, frames, header, position_key, payload


@pytest.mark.parametrize("tamper_index", [16, -1], ids=["ciphertext", "authentication-tag"])
def test_aes_gcm_rejects_modified_ciphertext_and_tag(tmp_path, tamper_index):
    cover = tmp_path / "cover.wav"
    write_cover(cover, frames=50000)
    encoded = engine.encode(tmp_path / "encode", cover, "correct horse battery", "secret integrity", [],
                           lambda _: None, 6, True, "aes-256-gcm")
    info, frames, header, position_key, payload = _extract_v7(encoded)
    damaged = bytearray(payload)
    damaged[tamper_index] ^= 0x01
    engine.A.transfer_samples(frames, info.sample_width,
                              engine.A.position_chunks(position_key, len(damaged) * 8, info.frames * info.channels),
                              data=bytes(damaged))
    modified = tmp_path / f"modified-{tamper_index}.wav"
    pcm_audio.write(modified, info, frames)
    with pytest.raises(ValueError, match="Wrong password|modified"):
        engine.decode(tmp_path / f"decode-{tamper_index}", modified, "correct horse battery", lambda _: None)


def test_aes_gcm_uses_unique_salt_and_nonce_each_time(tmp_path):
    cover = tmp_path / "cover.wav"
    write_cover(cover, frames=50000)
    envelope_parts = []
    for index in range(2):
        encoded = engine.encode(tmp_path / f"encode-{index}", cover, "correct horse battery", "same text", [],
                                lambda _: None, 6, True, "aes-256-gcm")
        _, _, header, _, payload = _extract_v7(encoded)
        assert payload[:4] == b"AGCM"
        assert len(payload[4:16]) == 12
        envelope_parts.append((bytes(header[6:22]), payload[4:16]))
    assert envelope_parts[0][0] != envelope_parts[1][0]
    assert envelope_parts[0][1] != envelope_parts[1][1]


def test_aes_gcm_recovers_multiple_files_and_large_file(tmp_path):
    cover = tmp_path / "cover.wav"
    write_cover(cover, frames=500000)
    source = tmp_path / "payloads"
    source.mkdir()
    expected = {}
    for name, size in (("large.bin", 32768), ("second.bin", 3100), ("third.bin", 1700)):
        data = os.urandom(size)
        (source / name).write_bytes(data)
        expected[name] = data
    encoded = engine.encode(tmp_path / "encode", cover, "correct horse battery", "multi-file AES", list(source.iterdir()),
                            lambda _: None, 6, True, "aes-256-gcm")
    recovered = engine.decode(tmp_path / "decode", encoded, "correct horse battery", lambda _: None)
    assert recovered["text"] == "multi-file AES"
    assert recovered["payload_version"] == 7
    assert recovered["integrity_ok"] is True
    output_dir = tmp_path / "decode" / "decoded"
    assert {p.name: p.read_bytes() for p in output_dir.iterdir()} == expected


@pytest.mark.parametrize("version", range(1, 8))
def test_versions_one_through_seven_remain_decodable(tmp_path, version):
    """Build small authentic-format fixtures to exercise each supported decoder branch."""
    cover = tmp_path / "legacy-cover.wav"
    write_cover(cover, frames=50000)
    info, frames = pcm_audio.read(cover)
    a = engine.A
    password, salt, text = "compatibility password", os.urandom(16), f"legacy-v{version}"
    raw_text = text.encode("utf-8")
    metadata = json.dumps({"type": "text", "data": base64.b64encode(raw_text).decode("ascii"),
                           "sha256": hashlib.sha256(raw_text).hexdigest()}, separators=(",", ":")).encode()
    if version <= 2:
        payload = a.Fernet(a.derive_key(password, salt, a.PBKDF2_ITERS)).encrypt(metadata)
    else:
        compressed = zlib.compress(metadata, 6)
        if version == 7:
            aes_key, position_key = a.derive_keys_v7(password, salt)
            nonce = os.urandom(12)
            payload = b"AGCM" + nonce + a.AESGCM(aes_key).encrypt(
                nonce, compressed, a.MAGIC + bytes([version]) + salt)
        else:
            iterations = a.PBKDF2_ITERS_NEW if version >= 5 else a.PBKDF2_ITERS
            if version == 6:
                fernet_key, position_key = a.derive_keys_v6(password, salt)
            elif version == 5:
                fernet_key = a.derive_key(password, salt, iterations)
                position_key = None
            else:
                fernet_key = a.derive_key(password, salt, iterations)
                position_key = None
            payload = a.Fernet(fernet_key).encrypt(compressed)
    header = a.MAGIC + bytes([version]) + salt + len(payload).to_bytes(4, "big")
    if version in a.NEW_STYLE_FORMATS:
        if version == 5:
            positions = a.chunked(a.legacy_affine_positions(salt, password, len(payload) * 8, info.frames * info.channels))
        elif version == 6:
            _, position_key = a.derive_keys_v6(password, salt)
            positions = a.position_chunks(position_key, len(payload) * 8, info.frames * info.channels)
        else:
            _, position_key = a.derive_keys_v7(password, salt)
            positions = a.position_chunks(position_key, len(payload) * 8, info.frames * info.channels)
        a.transfer_samples(frames, info.sample_width, a.header_chunks(), data=header)
        a.transfer_samples(frames, info.sample_width, positions, data=payload)
    else:
        frames[:a.HEADER_BYTES] = header
        positions = a.get_lsb_positions(salt, password, len(payload) * 8, len(frames))
        for bit_index, position in enumerate(positions):
            bit = (payload[bit_index >> 3] >> (7 - (bit_index & 7))) & 1
            frames[position] = (frames[position] & 0xFE) | bit
    fixture = tmp_path / f"v{version}.wav"
    pcm_audio.write(fixture, info, frames)
    recovered = engine.decode(tmp_path / f"decoded-v{version}", fixture, password, lambda _: None)
    assert recovered["text"] == text
    assert recovered["payload_version"] == version


def test_empty_password_is_rejected_without_affecting_legacy_decode(tmp_path):
    cover = tmp_path / "cover.wav"
    write_cover(cover)
    with pytest.raises(ValueError, match="at least 8 characters"):
        engine.encode(tmp_path / "encode", cover, "", "secret", [], lambda _: None, encryption="aes-256-gcm")
    encoded = engine.encode(tmp_path / "encode", cover, "correct horse battery", "secret", [], lambda _: None)
    with pytest.raises(ValueError, match="Enter the password"):
        engine.decode(tmp_path / "decode", encoded, "", lambda _: None)

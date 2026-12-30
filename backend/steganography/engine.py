"""Thin wrapper around the ORIGINAL audio_steganography.py (unmodified).
Only the processing functions are used; the Tkinter GUI is never started."""
import base64, hashlib, json, os, sys, threading, types, wave, zlib
from pathlib import Path
try:
    from . import pcm_audio as PCM
except ImportError:
    import pcm_audio as PCM

try:
    import tkinter  # noqa: F401  (present on normal Windows Python)
except Exception:   # headless Python: the original file only needs the names to import
    tk = types.ModuleType("tkinter")
    for n in ("messagebox", "filedialog", "ttk", "scrolledtext"):
        setattr(tk, n, types.ModuleType("tkinter." + n))
    sys.modules["tkinter"] = tk

sys.path.insert(0, str(Path(__file__).parent))
import audio_steganography as A  # noqa: E402

LOCK = threading.Lock()  # the original keeps its settings in a global dict


def info():
    return dict(pbkdf2=A.PBKDF2_ITERS_NEW, zlib=A.settings["compression"],
                fmt=A.NEW_FORMAT, max_payload=A.MAX_PAYLOAD,
                encryption_options=["fernet", "aes-256-gcm"])


def capacity(path):
    info, _ = PCM.read(path)
    return max(0, (info.frames * info.channels - A.HEADER_BYTES * 8) // 8), info.channels, info.sample_rate, info.bit_depth


def estimate_payload(message, files, compression=6, encryption="fernet"):
    """Return exact serialized/compressed/encrypted payload lengths before embedding."""
    if compression not in (1, 6, 9) or encryption not in ("fernet", "aes-256-gcm"):
        raise ValueError("Unsupported compression or encryption option.")
    if not message and not files:
        return dict(raw_bytes=0, compressed_bytes=0, encrypted_bytes=0)
    mode = "both" if message and files else "text" if message else "file"
    with LOCK:
        previous = A.settings["compression"]
        A.settings["compression"] = compression
        try:
            raw = json.dumps(A.build_payload_v5(mode, message, [str(f) for f in files]),
                             separators=(",", ":")).encode("utf-8")
            compressed = zlib.compress(raw, level=compression)
        finally:
            A.settings["compression"] = previous
    if encryption == "aes-256-gcm":
        encrypted_bytes = len(compressed) + 32
    else:
        ciphertext = (len(compressed) // 16 + 1) * 16
        encrypted_bytes = 4 * ((57 + ciphertext + 2) // 3)
    return dict(raw_bytes=len(raw), compressed_bytes=len(compressed), encrypted_bytes=encrypted_bytes)


def encode(job_dir, audio, password, message, files, progress, compression=6, verify=True, encryption="fernet"):
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")
    if encryption not in ("fernet", "aes-256-gcm"):
        raise ValueError("Unsupported encryption option.")
    mode = "both" if message and files else "text" if message else "file"
    out = Path(job_dir) / "out"
    with LOCK:
        A.settings.update(output=str(out), compression=compression, verify=verify)
        path, err = A._encode_core(str(audio), password, mode, message, [str(f) for f in files], progress, encryption)
    if err:
        raise ValueError(err)
    return path


def send_email(sender, app_pw, to, decode_pw, path, subject, body, include_pw, timeout, progress):
    """Uses the original send_mail(); returns (ok, error_text)."""
    with LOCK:
        A.settings.update(include_password=include_pw, timeout=timeout)
        return A.send_mail(sender, app_pw, to, decode_pw, str(path), subject, body, progress)


def decode(job_dir, audio, password, progress):
    if not isinstance(password, str) or not password:
        raise ValueError("Enter the password used to encode this audio.")
    p = progress
    try:
        audio_info, frames = PCM.read(audio)
        width = audio_info.sample_width
    except (wave.Error, EOFError) as e:
        raise ValueError(f"Unsupported or corrupted audio file: {e}")
    p(10)
    if len(frames) < A.HEADER_BYTES:
        raise ValueError("File too short to contain hidden data.")
    h = A.read_header(frames, width)
    if h[:5] != A.MAGIC:
        raise ValueError("No hidden data found. Use an audio file encoded by this app that was not converted or re-saved.")
    fv, salt, plen = h[5], bytes(h[6:22]), int.from_bytes(h[22:26], "big")
    if fv not in (1, 2, 3, 4, A.LEGACY_AFFINE_FORMAT, A.NEW_FORMAT, A.AES_GCM_FORMAT):
        raise ValueError(f"Unsupported encoding version 0x{fv:02X}.")
    new = fv in A.NEW_STYLE_FORMATS
    if plen <= 0 or plen > A.MAX_PAYLOAD or plen * 8 > (len(frames) // width - A.HEADER_BYTES * 8 if new else len(frames) - A.HEADER_BYTES):
        raise ValueError("Hidden data header is corrupted or the file was modified.")
    nbits, key, total = plen * 8, None, len(frames) // width
    if fv == A.NEW_FORMAT:
        key, pk = A.derive_keys_v6(password, salt)
        pos = A.position_chunks(pk, nbits, total)
    elif fv == A.AES_GCM_FORMAT:
        key, pk = A.derive_keys_v7(password, salt)
        pos = A.position_chunks(pk, nbits, total)
    elif fv == A.LEGACY_AFFINE_FORMAT:
        pos = A.chunked(A.legacy_affine_positions(salt, password, nbits, total))
    else:
        pos = A.get_lsb_positions(salt, password, nbits, len(frames))
    p(20)
    enc = (A.transfer_samples(frames, width, pos, length=plen, progress=lambda v: p(20 + int((v - 40) * 52 / 30)))
           if new else A._extract_lsb(frames, pos, plen, progress_cb=p))
    p(72)
    try:
        meta = json.loads(A.decrypt_and_decompress(bytes(enc), password, salt, fv, key).decode("utf-8"))
    except A.InvalidToken:
        raise ValueError("Wrong password or the authenticated payload was modified.")
    except (zlib.error, ValueError):
        raise ValueError("Could not read the hidden data (wrong password or incompatible version).")
    p(85)
    outdir = Path(job_dir) / "decoded"
    outdir.mkdir(parents=True, exist_ok=True)
    ok, text, notes = True, None, []
    b64 = lambda s: base64.b64decode(s or "")
    sha = lambda b: hashlib.sha256(b).hexdigest()
    if meta.get("has_text"):
        tb = b64(meta.get("text_data"))
        if sha(tb) == meta.get("text_sha256"):
            text = tb.decode("utf-8")
        else:
            ok = False; notes.append("Text SHA-256 mismatch: data may be corrupted.")
    entries = (meta.get("files") if meta.get("has_files") else
               [dict(filename=meta.get("filename", "decoded_file"), file_data=meta.get("file_data"), file_sha256=meta.get("file_sha256"))]
               if meta.get("has_file") else [])
    if not meta.get("has_text") and not entries and meta.get("data"):  # v1/v2 payload
        pb = b64(meta["data"])
        if meta.get("type", "text") == "text" and sha(pb) == meta.get("sha256"):
            text = pb.decode("utf-8")
        else:
            entries = [dict(filename=meta.get("filename", "decoded_file"), file_data=meta["data"], file_sha256=meta.get("sha256"))]
    saved = []
    for e in entries:
        fb, res = b64(e.get("file_data")), []
        if A._save_entry(str(outdir), e.get("filename", "decoded_file"), fb, e.get("file_sha256", ""), res):
            saved.append(dict(name=Path(res[0].split("Saved: ")[-1]).name, size=len(fb)))
        else:
            ok = False; notes.append(res[0].lstrip("⚠ ").strip() if res else "File skipped.")
    p(95)
    return dict(text=text, files=saved, integrity_ok=ok, notes=notes, payload_version=fv)

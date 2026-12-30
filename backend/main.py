import shutil, sys, tempfile, threading, time, uuid
from datetime import datetime, timezone
from pathlib import Path

import uvicorn
import anyio
from fastapi import FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

import activity_history
import authentication
import audio_conversion
import batch_processing
import reporting
import report_storage
from steganography import audio_quality, engine, pcm_audio, security_analysis, watermarking

# PyInstaller unpacks bundled files into sys._MEIPASS
BASE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
ROOT = Path(tempfile.gettempdir()) / "astg_desktop"
MAX_AUDIO, MAX_FILES, TTL = 300 * 2**20, 50 * 2**20, 20 * 60
JOBS = {}
shutil.rmtree(ROOT, ignore_errors=True)
ROOT.mkdir(parents=True)
app = FastAPI(title="Audio Steganography")


@app.middleware("http")
async def require_local_session(request: Request, call_next):
    path = request.url.path
    public_paths = {"/api/info", "/api/auth/register", "/api/auth/login", "/api/auth/session",
                    "/api/auth/reset-password"}
    if path.startswith("/api/") and path not in public_paths:
        user = authentication.get_session(request.cookies.get(authentication.COOKIE_NAME))
        if user is None:
            return PlainTextResponse("Authentication required.", status_code=401)
        request.state.user = user
    return await call_next(request)


@app.post("/api/auth/register")
def auth_register(payload: dict):
    values = (payload.get("full_name"), payload.get("username"), payload.get("email"), payload.get("password"))
    if not all(isinstance(value, str) for value in values):
        raise HTTPException(400, "Complete all required fields.")
    try:
        result = authentication.register(*values)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"message": "Account created. Save this recovery code now; it will only be shown once.",
            "account": result["account"], "recovery_code": result["recovery_code"]}


@app.post("/api/auth/login")
def auth_login(payload: dict, response: Response):
    identity, password = payload.get("identity"), payload.get("password")
    if not isinstance(identity, str) or not isinstance(password, str) or not identity or not password:
        raise HTTPException(400, "Enter your username or email and password.")
    user = authentication.authenticate(identity, password)
    if user is None:
        raise HTTPException(401, "The username/email or password is incorrect.")
    token = authentication.create_session(user)
    response.set_cookie(authentication.COOKIE_NAME, token, max_age=authentication.SESSION_SECONDS,
                        httponly=True, samesite="strict", secure=False, path="/")
    return {"user": user}


@app.get("/api/auth/session")
def auth_session(request: Request):
    user = authentication.get_session(request.cookies.get(authentication.COOKIE_NAME))
    return {"authenticated": user is not None, "user": user}


@app.post("/api/auth/logout")
def auth_logout(request: Request, response: Response):
    authentication.delete_session(request.cookies.get(authentication.COOKIE_NAME))
    response.delete_cookie(authentication.COOKIE_NAME, path="/", httponly=True, samesite="strict")
    return {"ok": True}


@app.post("/api/auth/recovery-code")
def auth_recovery_code(request: Request):
    user = request.state.user
    try:
        code = authentication.rotate_recovery_code(user["id"])
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    return {"recovery_code": code}


@app.post("/api/auth/reset-password")
def auth_reset_password(payload: dict):
    email, code = payload.get("email"), payload.get("recovery_code")
    password, confirm = payload.get("new_password"), payload.get("confirm_password")
    if not all(isinstance(value, str) for value in (email, code, password, confirm)):
        raise HTTPException(400, "Complete every password recovery field.")
    try:
        result = authentication.reset_password(email, code, password, confirm)
    except authentication.RecoveryRateLimitError as exc:
        raise HTTPException(429, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"message": "Password updated. Save your replacement recovery code now.",
            "user": result["user"], "recovery_code": result["recovery_code"]}


def cleaner():  # temporary files never outlive TTL
    while True:
        time.sleep(60)
        for k, j in list(JOBS.items()):
            if time.time() - j["t"] > TTL:
                JOBS.pop(k, None)
                for path in j.get("temporary_audio_paths", []):
                    Path(path).unlink(missing_ok=True)
                for path in j.get("temporary_audio_dirs", []):
                    shutil.rmtree(path, ignore_errors=True)
                shutil.rmtree(j["dir"], ignore_errors=True)


threading.Thread(target=cleaner, daemon=True).start()


async def save(up: UploadFile, dest: Path, limit: int):
    n = 0
    with open(dest, "wb") as f:
        while chunk := await up.read(1 << 20):
            n += len(chunk)
            if n > limit:
                raise HTTPException(413, "File is too large.")
            f.write(chunk)
    return n


def new_job():
    jid = uuid.uuid4().hex
    d = ROOT / jid
    d.mkdir()
    JOBS[jid] = dict(id=jid, dir=d, pct=0, stage="Queued", status="running", t=time.time(),
                     started=time.monotonic(), created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     cancel_event=threading.Event(), error=None, result=None, progress_detail=None)
    return jid, d


def run(jid, fn):
    job = JOBS[jid]

    def prog(v, detail=None):
        job["pct"] = max(job["pct"], min(int(v), 99))
        job["stage"] = ("Building payload" if v < 22 else "Encrypting" if v < 36 else "Embedding bits" if v < 90 else "Finalising")
        if detail is not None:
            job["progress_detail"] = detail

    def go():
        try:
            job["result"] = fn(prog)
            job["pct"], job["stage"], job["status"] = 100, "Complete", "done"
        except Exception as e:  # message is user-facing; passwords are never included
            job["error"], job["status"] = str(e), "error"
        job["duration_seconds"] = time.monotonic() - job["started"]
        job["finished_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        details = job.get("history")
        if details:
            result = job.get("result") or {}
            if details["operation"] == "decode" and job["status"] == "done":
                extracted = result.get("files", [])
                details["payload_size"] = sum(int(f.get("size", 0)) for f in extracted)
                details["payload_size"] += len((result.get("text") or "").encode("utf-8"))
                details["file_count"] = 1 + len(extracted)
                details["output_name"] = "; ".join(f.get("name", "") for f in extracted) or ("Hidden message" if result.get("text") else "")
                details["encryption"] = "AES-256-GCM" if result.get("payload_version") == 7 else "Fernet"
                details["payload_version"] = result.get("payload_version")
                details["integrity"] = "Verified" if result.get("integrity_ok") else "Failed"
                details["file_size"] = details["payload_size"]
            elif details["operation"] == "encode" and job["status"] == "done":
                details["output_name"] = result.get("file", "")
                details["file_size"] = int(result.get("size", 0))
                details["payload_version"] = result.get("payload_version")
                details["integrity"] = "Verified" if job.get("report_context", {}).get("verify", True) else "Not requested"
            elif details["operation"] == "watermark_embed" and job["status"] == "done":
                details["output_name"] = result.get("file", "")
                details["file_size"] = int(result.get("size", 0))
                details["integrity"] = result.get("verification", "Not available")
                details["payload_version"] = result.get("watermark_version")
            context = job.get("report_context") or {}
            source = context.get("audio_path")
            audio = context.get("original_audio_info")
            output_audio = None
            if source and audio is None:
                try:
                    info = pcm_audio.inspect(source)
                    audio = {"format": info.format, "sample_rate": info.sample_rate,
                             "channels": info.channels, "bit_depth": info.bit_depth,
                             "duration_seconds": info.frames / info.sample_rate}
                    details.setdefault("file_size", context.get("input_file_size") or Path(source).stat().st_size)
                except (OSError, ValueError):
                    audio = None
            if result.get("file") and details["operation"] in ("encode", "watermark_embed"):
                output_path = job["dir"] / "out" / result["file"]
                try:
                    output_info = pcm_audio.inspect(output_path)
                    output_audio = {"format": output_info.format, "sample_rate": output_info.sample_rate,
                                    "channels": output_info.channels, "bit_depth": output_info.bit_depth,
                                    "duration_seconds": output_info.frames / output_info.sample_rate}
                except (OSError, ValueError):
                    output_audio = None
            if job["status"] != "done":
                details["integrity"] = "Failed"
            details["job_id"] = jid
            details["started_at"] = job.get("created_at", "")
            details["finished_at"] = job.get("finished_at", "")
            details["compression"] = "Zlib" if context.get("compression") else ("None" if details.get("payload_version", 0) in (1, 2) else "")
            details["details"] = {"audio": audio, "output_audio": output_audio,
                                   "error": job.get("error") if job["status"] != "done" else "",
                                   "watermark": result.get("metadata") if details["operation"] == "watermark_embed" else None,
                                   "watermark_status": result.get("verification") if details["operation"] == "watermark_embed" else ""}
            try:
                activity_history.record(**details, status="success" if job["status"] == "done" else "failed",
                                         duration_seconds=job["duration_seconds"])
            except Exception:
                pass
        for path in job.pop("temporary_audio_paths", []):
            Path(path).unlink(missing_ok=True)
        for path in job.pop("temporary_audio_dirs", []):
            shutil.rmtree(path, ignore_errors=True)
    threading.Thread(target=go, daemon=True).start()


def audio_ok(name, *, allow_mp3=False):
    supported = {".wav", ".flac", ".aif", ".aiff"}
    if allow_mp3:
        supported.add(".mp3")
    if Path(name or "").suffix.lower() not in supported:
        formats = "PCM WAV, FLAC, AIFF, or MP3" if allow_mp3 else "PCM WAV, FLAC, or AIFF"
        raise HTTPException(400, f"Unsupported audio format. Upload {formats} audio.")


def audio_label(name):
    return {".wav": "PCM WAV", ".flac": "FLAC", ".aif": "AIFF", ".aiff": "AIFF",
            ".mp3": "MP3 (converted to PCM WAV)"}.get(Path(name or "").suffix.lower(), "Unknown")


def upload_name(name: str | None, fallback: str) -> str:
    base = Path((name or "").replace("\\", "/")).name
    base = "".join("_" if c in '/\\:*?"<>|' or ord(c) < 32 else c for c in base).strip(" .")
    if not base or base in (".", ".."):
        return fallback
    if base.split(".", 1)[0].upper() in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}:
        base = "upload_" + base
    return base[:180]


@app.get("/api/info")
def info():
    return engine.info()


@app.post("/api/capacity")
async def capacity(audio: UploadFile = File(...)):
    audio_ok(audio.filename, allow_mp3=True)
    d = Path(tempfile.mkdtemp(prefix="capacity-", dir=ROOT))
    try:
        probe = d / f"probe{Path(audio.filename).suffix.lower()}"
        await save(audio, probe, MAX_AUDIO)
        carrier = probe
        if probe.suffix.lower() == ".mp3":
            carrier = d / "converted.wav"
            await anyio.to_thread.run_sync(audio_conversion.convert_mp3_to_wav, probe, carrier)
        cap, ch, rate, bits = await anyio.to_thread.run_sync(engine.capacity, carrier)
        return dict(capacity=cap, channels=ch, rate=rate, bits=bits,
                    converted=probe.suffix.lower() == ".mp3")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(400, str(exc) or "Audio must be valid mono or stereo PCM WAV, FLAC, AIFF, or MP3.") from exc
    finally:
        shutil.rmtree(d, ignore_errors=True)


@app.post("/api/estimate")
async def estimate(message: str = Form(""), files: list[UploadFile] = File(default=[]),
                   compression: int = Form(6), encryption: str = Form("fernet")):
    if compression not in (1, 6, 9) or encryption not in ("fernet", "aes-256-gcm"):
        raise HTTPException(400, "Invalid capacity estimate settings.")
    d = Path(tempfile.mkdtemp(prefix="estimate-", dir=ROOT))
    try:
        saved, total = [], 0
        for index, item in enumerate(f for f in files if f.filename):
            target = d / f"{index + 1}_{upload_name(item.filename, 'payload.bin')}"
            total += await save(item, target, MAX_FILES - total)
            saved.append(target)
        import anyio
        return await anyio.to_thread.run_sync(engine.estimate_payload, message, saved, compression, encryption)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, str(e) or "Could not estimate the payload.")
    finally:
        shutil.rmtree(d, ignore_errors=True)


@app.post("/api/quality")
async def quality(original: UploadFile = File(...), encoded: UploadFile = File(...)):
    audio_ok(original.filename)
    audio_ok(encoded.filename)
    d = Path(tempfile.mkdtemp(prefix="quality-", dir=ROOT))
    try:
        original_path = d / f"original{Path(original.filename).suffix.lower()}"
        encoded_path = d / f"encoded{Path(encoded.filename).suffix.lower()}"
        await save(original, original_path, MAX_AUDIO)
        await save(encoded, encoded_path, MAX_AUDIO)
        import anyio
        return await anyio.to_thread.run_sync(audio_quality.compare_wav, original_path, encoded_path)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, str(e) or "Could not analyze these PCM audio files.")
    finally:
        shutil.rmtree(d, ignore_errors=True)


@app.post("/api/security")
async def security(encoded: UploadFile = File(...), original: UploadFile | None = File(default=None)):
    audio_ok(encoded.filename)
    if original and original.filename:
        audio_ok(original.filename)
    d = Path(tempfile.mkdtemp(prefix="security-", dir=ROOT))
    try:
        encoded_path = d / f"encoded{Path(encoded.filename).suffix.lower()}"
        await save(encoded, encoded_path, MAX_AUDIO)
        original_path = None
        if original and original.filename:
            original_path = d / f"original{Path(original.filename).suffix.lower()}"
            await save(original, original_path, MAX_AUDIO)
        import anyio
        return await anyio.to_thread.run_sync(security_analysis.analyze_wav, encoded_path, original_path)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, str(e) or "Could not analyze the encoded audio.")
    finally:
        shutil.rmtree(d, ignore_errors=True)


@app.post("/api/watermark/embed")
async def watermark_embed(audio: UploadFile = File(...), owner: str = Form(...),
                          copyright_info: str = Form(...), project_id: str = Form(...)):
    audio_ok(audio.filename)
    jid, d = new_job()
    try:
        input_dir, output_dir = d / "in", d / "out"
        input_dir.mkdir(); output_dir.mkdir()
        name = upload_name(audio.filename, "cover.wav")
        source = input_dir / name
        await save(audio, source, MAX_AUDIO)
        await anyio.to_thread.run_sync(pcm_audio.inspect, source)
    except HTTPException:
        JOBS.pop(jid, None); shutil.rmtree(d, ignore_errors=True)
        raise
    except Exception as exc:
        JOBS.pop(jid, None); shutil.rmtree(d, ignore_errors=True)
        raise HTTPException(400, str(exc) or "Choose valid PCM WAV, FLAC, or AIFF audio.") from exc

    def work(progress):
        progress(5)
        target = output_dir / f"watermarked_{name}"
        result = watermarking.embed(source, target, owner, copyright_info, project_id)
        progress(99)
        return {"file": target.name, "size": target.stat().st_size,
                "watermark_version": result["watermark_version"], "metadata": result["metadata"],
                "verification": result["verification"], "quality": result.get("quality"),
                "audio": {key: result[key] for key in ("format", "sample_rate", "bit_depth", "channels", "duration")}}
    JOBS[jid]["history"] = dict(operation="watermark_embed", input_name=name, output_name="",
                                 payload_size=0, file_count=1, audio_format=audio_label(name),
                                 encryption="None", payload_version=1)
    JOBS[jid]["report_context"] = dict(operation="watermark_embed", audio_path=str(source), filename=name,
                                       compression=None, verify=True)
    run(jid, work)
    return {"job": jid}


async def _watermark_check(audio: UploadFile, verify_only: bool):
    audio_ok(audio.filename)
    d = Path(tempfile.mkdtemp(prefix="watermark-", dir=ROOT))
    source = d / f"input{Path(audio.filename).suffix.lower()}"
    try:
        await save(audio, source, MAX_AUDIO)
        try:
            await anyio.to_thread.run_sync(pcm_audio.inspect, source)
        except Exception as exc:
            raise HTTPException(400, str(exc) or "Choose valid PCM WAV, FLAC, or AIFF audio.") from exc
        fn = watermarking.verify if verify_only else watermarking.extract
        started = time.monotonic()
        result = await anyio.to_thread.run_sync(fn, source)
        operation = "watermark_verify" if verify_only else "watermark_extract"
        metadata = result.get("metadata") or {}
        try:
            info = pcm_audio.inspect(source)
            audio_details = {"format": info.format, "sample_rate": info.sample_rate, "channels": info.channels,
                             "bit_depth": info.bit_depth, "duration_seconds": info.frames / info.sample_rate}
        except (OSError, ValueError):
            audio_details = None
        try:
            activity_history.record(operation=operation, input_name=upload_name(audio.filename, "watermark_audio"),
                                    audio_format=audio_label(audio.filename), encryption="None", status="success",
                                    duration_seconds=time.monotonic() - started, job_id=uuid.uuid4().hex,
                                    payload_version=result.get("watermark_version"), file_size=source.stat().st_size,
                                    integrity=result.get("status", "Not detected"),
                                    details={"audio": audio_details, "watermark_status": result.get("status"),
                                             "watermark": metadata})
        except Exception:
            pass
        return result
    finally:
        shutil.rmtree(d, ignore_errors=True)


@app.post("/api/watermark/extract")
async def watermark_extract(audio: UploadFile = File(...)):
    return await _watermark_check(audio, False)


@app.post("/api/watermark/verify")
async def watermark_verify(audio: UploadFile = File(...)):
    return await _watermark_check(audio, True)


@app.post("/api/encode")
async def encode(audio: UploadFile = File(...), password: str = Form(...), message: str = Form(""),
                 files: list[UploadFile] = File(default=[]), compression: int = Form(6), verify: bool = Form(True),
                 encryption: str = Form("fernet"),
                 timeout: int = Form(60), include_password: bool = Form(False), send: bool = Form(False),
                 recipient: str = Form(""), gmail: str = Form(""), app_password: str = Form(""),
                 subject: str = Form(""), body: str = Form("")):
    audio_ok(audio.filename, allow_mp3=True)
    if not password or len(password) < 8:
        raise HTTPException(400, "Password must be at least 8 characters.")
    if compression not in (1, 6, 9) or timeout not in (15, 30, 60, 120, 180, 300) or encryption not in ("fernet", "aes-256-gcm"):
        raise HTTPException(400, "Invalid settings.")
    if send and not ("@" in recipient and "@" in gmail and app_password):
        raise HTTPException(400, "Enter the recipient, your Gmail and the Gmail app password.")
    files = [f for f in files if f.filename]
    if not message and not files:
        raise HTTPException(400, "Enter a message or choose files to hide.")
    jid, d = new_job()
    source_name = upload_name(audio.filename, "cover.wav")
    is_mp3 = Path(source_name).suffix.lower() == ".mp3"
    converted_dir = None
    try:
        (d / "in").mkdir()
        (d / "files").mkdir()
        uploaded_audio = d / "in" / source_name
        await save(audio, uploaded_audio, MAX_AUDIO)
        wav = uploaded_audio
        converted_info = None
        if is_mp3:
            converted_dir = Path(tempfile.mkdtemp(prefix="mp3-encode-", dir=ROOT))
            wav = converted_dir / (Path(source_name).stem + ".wav")
            converted_info = await anyio.to_thread.run_sync(audio_conversion.convert_mp3_to_wav, uploaded_audio, wav)
            JOBS[jid]["temporary_audio_paths"] = [uploaded_audio, wav]
            JOBS[jid]["temporary_audio_dirs"] = [converted_dir]
        saved, budget = [], MAX_FILES
        for i, f in enumerate(files):
            sub = d / "files" / str(i)
            sub.mkdir()
            p = sub / upload_name(f.filename, f"payload_{i + 1}.bin")
            budget -= await save(f, p, budget)
            saved.append(p)
    except HTTPException:
        if converted_dir:
            shutil.rmtree(converted_dir, ignore_errors=True)
        shutil.rmtree(d, ignore_errors=True); JOBS.pop(jid, None)
        raise
    except Exception as exc:
        if converted_dir:
            shutil.rmtree(converted_dir, ignore_errors=True)
        shutil.rmtree(d, ignore_errors=True); JOBS.pop(jid, None)
        raise HTTPException(400, str(exc) or "Could not prepare this audio for encoding.") from exc

    def work(prog):
        out = engine.encode(d, wav, password, message, saved, prog, compression, verify, encryption)
        if converted_info:
            converted_audio_info = {"filename": source_name, "format": "MP3 decoded to PCM WAV",
                                    "sample_rate": converted_info.sample_rate, "bit_depth": converted_info.bit_depth,
                                    "channels": converted_info.channels,
                                    "duration": converted_info.frames / converted_info.sample_rate,
                                    "path": str(wav)}
            try:
                report_context = JOBS[jid]["report_context"]
                report_context["original_audio_info"] = converted_audio_info
                report_context["input_file_size"] = uploaded_audio.stat().st_size
                report_context["quality_metrics"] = audio_quality.compare_wav(wav, out)
                report_context["security_metrics"] = security_analysis.analyze_wav(out, wav)
            except (OSError, ValueError):
                pass
        shutil.rmtree(d / "files", ignore_errors=True)
        res = dict(file=Path(out).name, size=Path(out).stat().st_size,
                   encryption="AES-256-GCM" if encryption == "aes-256-gcm" else "Fernet",
                   payload_version=7 if encryption == "aes-256-gcm" else 6,
                   encryption_status="Authenticated encryption completed",
                   email=None, email_error=None)
        if send:  # credentials are used once, never stored or logged
            job = JOBS[jid]

            def mprog(p, t):
                job["pct"] = max(job["pct"], min(int(p), 99))
                job["stage"] = t
            ok, err = engine.send_email(gmail.strip(), app_password, recipient.strip(), password, out,
                                        subject or "Encoded audio file", body, include_password, timeout, mprog)
            res["email"], res["email_error"] = ("sent", None) if ok else ("failed", err)
        return res
    JOBS[jid]["history"] = dict(operation="encode", input_name=source_name,
                                output_name="", payload_size=len(message.encode("utf-8")) + sum(p.stat().st_size for p in saved),
                                file_count=1 + len(saved), audio_format=audio_label(audio.filename),
                                encryption="AES-256-GCM" if encryption == "aes-256-gcm" else "Fernet")
    JOBS[jid]["report_context"] = dict(operation="encode", audio_path=str(wav), filename=source_name,
                                       payload_size=JOBS[jid]["history"]["payload_size"],
                                       encryption="AES-256-GCM" if encryption == "aes-256-gcm" else "Fernet",
                                       compression=compression, verify=verify, is_mp3=is_mp3)
    run(jid, work)
    return dict(job=jid)


@app.post("/api/decode")
async def decode(audio: UploadFile = File(...), password: str = Form(...)):
    audio_ok(audio.filename)
    if not password:
        raise HTTPException(400, "Enter the password used to encode this audio.")
    jid, d = new_job()
    try:
        wav = d / "encoded" / upload_name(audio.filename, "encoded.wav")
        wav.parent.mkdir(parents=True, exist_ok=True)
        await save(audio, wav, MAX_AUDIO)
    except HTTPException:
        shutil.rmtree(d, ignore_errors=True); JOBS.pop(jid, None)
        raise
    JOBS[jid]["history"] = dict(operation="decode", input_name=upload_name(audio.filename, "encoded.wav"),
                                output_name="", payload_size=0, file_count=1, audio_format=audio_label(audio.filename), encryption="Fernet")
    JOBS[jid]["report_context"] = dict(operation="decode", audio_path=str(wav), filename=upload_name(audio.filename, "encoded.wav"))
    run(jid, lambda prog: engine.decode(d, wav, password, prog))
    return dict(job=jid)


@app.post("/api/batch")
async def batch(operation: str = Form(...), covers: list[UploadFile] = File(default=[]), password: str = Form(...),
                message: str = Form(""), files: list[UploadFile] = File(default=[]),
                compression: int = Form(6), verify: bool = Form(True), encryption: str = Form("fernet")):
    if operation not in ("encode", "decode"):
        raise HTTPException(400, "Choose encode or decode.")
    if not 1 <= len(covers) <= 20:
        raise HTTPException(400, "Choose between 1 and 20 audio carriers.")
    if not password or (operation == "encode" and len(password) < 8):
        raise HTTPException(400, "Enter a password of at least 8 characters for encoding.")
    if operation == "encode" and not message and not any(f.filename for f in files):
        raise HTTPException(400, "Enter a message or choose files to hide.")
    if compression not in (1, 6, 9) or encryption not in ("fernet", "aes-256-gcm"):
        raise HTTPException(400, "Invalid compression setting.")

    jid, d = new_job()
    cover_paths, cover_errors, total = [], [], 0
    try:
        in_dir = d / "batch_in"
        in_dir.mkdir()
        for index, cover in enumerate(covers):
            safe_name = upload_name(cover.filename, f"cover_{index + 1}.wav")
            target_dir = in_dir / str(index + 1)
            target_dir.mkdir()
            target = target_dir / safe_name
            supported = {".wav", ".flac", ".aif", ".aiff"}
            if operation == "encode":
                supported.add(".mp3")
            format_error = "" if target.suffix.lower() in supported else (
                "Batch encoding accepts WAV, FLAC, AIFF, or MP3 carriers; decoding accepts WAV, FLAC, or AIFF.")
            try:
                total += await save(cover, target, min(MAX_AUDIO, 500 * 2**20 - total))
                cover_errors.append(format_error)
            except HTTPException as exc:
                if exc.status_code != 413:
                    raise
                target.write_bytes(b"")
                cover_errors.append(format_error or "Audio file exceeds the 300 MiB per-file or remaining 500 MiB batch upload limit.")
            cover_paths.append(target)
        secret_dir = d / "secret"
        secret_dir.mkdir()
        secret_paths, secret_total = [], 0
        if operation == "encode":
            for index, item in enumerate(f for f in files if f.filename):
                target_dir = secret_dir / str(index + 1)
                target_dir.mkdir()
                target = target_dir / upload_name(item.filename, f"payload_{index + 1}.bin")
                secret_total += await save(item, target, min(MAX_FILES - secret_total, 50 * 2**20))
                secret_paths.append(target)
    except HTTPException:
        JOBS.pop(jid, None)
        shutil.rmtree(d, ignore_errors=True)
        raise

    cancel_event = JOBS[jid]["cancel_event"]

    def work(prog):
        started = time.monotonic()
        result = batch_processing.process(operation, cover_paths, password, message, secret_paths, d,
                                          prog, cancel_event.is_set, compression, verify, encryption, cover_errors)
        JOBS[jid]["report_context"]["covers"] = [
            {"path": str(cover_paths[index]), "filename": item.get("input", cover_paths[index].name),
             "audio_info": item.get("audio_info")}
            for index, item in enumerate(result.get("items", [])) if index < len(cover_paths)
        ]
        succeeded = result.get("succeeded", 0)
        failed = result.get("failed", 0)
        parent_status = "partial" if (succeeded and (failed or result.get("pending"))) else ("success" if succeeded else "failed")
        parent_details = {"batch_summary": True, "total": result.get("total", len(cover_paths)),
                          "completed": result.get("completed", len(result["items"])),
                          "succeeded": succeeded, "failed": failed, "pending": result.get("pending", 0),
                          "cancelled": result.get("cancelled", False)}
        try:
            activity_history.record(operation=f"batch_{operation}", input_name=f"{len(cover_paths)} audio files",
                                    output_name=result.get("archive", ""),
                                    payload_size=sum(int(item.get("payload_size", 0)) for item in result["items"]),
                                    file_count=len(cover_paths), encryption="AES-256-GCM" if encryption == "aes-256-gcm" else "Fernet",
                                    status=parent_status, duration_seconds=time.monotonic() - started, job_id=jid,
                                    file_size=sum(int(item.get("file_size", 0)) for item in result["items"]),
                                    started_at=JOBS[jid].get("created_at", ""),
                                    finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                    compression="Zlib" if operation == "encode" else "",
                                    integrity="Per-item checks completed", details=parent_details)
        except Exception:
            pass
        for index, item in enumerate(result["items"]):
            cover_info = item.get("audio_info")
            if cover_info is None:
                try:
                    info = pcm_audio.inspect(cover_paths[index])
                    cover_info = {"format": info.format, "sample_rate": info.sample_rate, "channels": info.channels,
                                  "bit_depth": info.bit_depth, "duration_seconds": info.frames / info.sample_rate}
                except (OSError, ValueError, IndexError):
                    pass
            try:
                activity_history.record(operation=f"batch_{operation}", input_name=item["input"], output_name=item["output"],
                                        payload_size=item.get("payload_size", 0), file_count=item.get("file_count", 1),
                                        audio_format=item.get("audio_format", "Unknown"),
                                        encryption=item.get("encryption", "Fernet"), status=item["status"],
                                        duration_seconds=(time.monotonic() - started) / max(1, len(result["items"])),
                                        job_id=jid, payload_version=item.get("payload_version"),
                                        file_size=item.get("file_size", 0), started_at=JOBS[jid].get("created_at", ""),
                                        finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                        compression="Zlib" if operation == "encode" else "",
                                        integrity=item.get("integrity", "Not available"),
                                        details={"item_index": index, "error": item.get("error", ""),
                                                 "audio": cover_info, "output_names": [d.get("name", "") for d in item.get("downloads", [])]})
            except Exception:
                pass
        return result
    JOBS[jid]["report_context"] = dict(operation="batch", encryption=encryption, compression=compression,
                                       batch_operation=operation,
                                       covers=[{"path": str(p), "filename": p.name} for p in cover_paths])
    run(jid, work)
    return {"job": jid}


@app.post("/api/jobs/{jid}/cancel")
def cancel_job(jid: str):
    job = JOBS.get(jid)
    if not job:
        raise HTTPException(404, "Job expired or not found.")
    if job["status"] != "running":
        return {"cancelled": False, "status": job["status"]}
    job["cancel_event"].set()
    return {"cancelled": True}


@app.get("/api/history")
def get_history(search: str = "", operation: str = "all", limit: int = 500,
                start_date: str = "", end_date: str = "", sort: str = "newest",
                status: str = "all", offset: int = 0):
    validate_history_filters(operation, status, start_date, end_date, sort)
    return activity_history.list_records(search, operation, limit, start_date, end_date, sort, status, offset)


def validate_history_filters(operation: str, status: str, start_date: str, end_date: str, sort: str):
    if operation not in ("all", "encode", "decode", "batch_encode", "batch_decode", "batch", "watermark"):
        raise HTTPException(400, "Invalid history operation filter.")
    if status not in ("all", "completed", "failed", "partial", "success"):
        raise HTTPException(400, "Invalid history status filter.")
    if sort not in ("newest", "oldest", "duration", "size", "largest"):
        raise HTTPException(400, "Invalid history sort option.")
    try:
        if start_date:
            datetime.strptime(start_date, "%Y-%m-%d")
        if end_date:
            datetime.strptime(end_date, "%Y-%m-%d")
    except ValueError as exc:
        raise HTTPException(400, "Dates must use YYYY-MM-DD format.") from exc
    if start_date and end_date and start_date > end_date:
        raise HTTPException(400, "Start date must be on or before end date.")


def _history_report_available(row: dict) -> bool:
    if row.get("operation") in ("watermark_extract", "watermark_verify"):
        return False
    if row.get("id") is not None:
        reports = activity_history.list_reports(activity_id=int(row["id"]))
        for report in reports:
            _, _, error = report_storage.resolve(report["report_id"])
            if error is None:
                return True
    current = JOBS.get(row.get("job_id", ""))
    return bool(current and current.get("status") != "running")


@app.get("/api/history/page")
def get_history_page(search: str = "", operation: str = "all", status: str = "all",
                     start_date: str = "", end_date: str = "", sort: str = "newest",
                     limit: int = 50, offset: int = 0):
    validate_history_filters(operation, status, start_date, end_date, sort)
    if not 1 <= limit <= 100 or offset < 0:
        raise HTTPException(400, "History page size must be 1–100 and offset cannot be negative.")
    total = activity_history.count_records(search, operation, status, start_date, end_date)
    items = activity_history.list_records(search, operation, limit, start_date, end_date, sort, status, offset)
    for item in items:
        item["report_available"] = _history_report_available(item)
    return {"items": items, "total": total, "offset": offset, "limit": limit,
            "has_more": offset + len(items) < total}


@app.get("/api/history/summary")
def get_history_summary():
    return activity_history.summary()


@app.get("/api/history/export")
def export_history():
    return PlainTextResponse(activity_history.csv_export(), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=audio_steganography_history.csv"})


@app.delete("/api/history")
def delete_history():
    activity_history.clear()
    return {"deleted": True}


@app.get("/api/history/{record_id}")
def history_detail(record_id: int):
    row = activity_history.get_record(record_id)
    if not row:
        raise HTTPException(404, "History record not found.")
    import json
    try:
        row["details"] = json.loads(row.pop("details_json", "{}"))
    except (TypeError, ValueError):
        row["details"] = {}
    row["report_available"] = _history_report_available(row)
    return row


@app.get("/api/history/{record_id}/report")
def history_report(record_id: int, download: bool = False):
    row = activity_history.get_record(record_id)
    if not row:
        raise HTTPException(404, "History record not found.")
    import json
    try:
        detail = json.loads(row.get("details_json", "{}"))
    except (TypeError, ValueError):
        detail = {}
    return _job_report_response(row["job_id"], download=download, item_index=detail.get("item_index"),
                                activity_id=int(row["id"]))


@app.get("/api/history/{record_id}/reports")
def history_reports(record_id: int):
    row = activity_history.get_record(record_id)
    if not row:
        raise HTTPException(404, "History record not found.")
    reports = []
    for report in activity_history.list_reports(activity_id=int(row["id"])):
        checked, _, error = report_storage.resolve(report["report_id"])
        if checked:
            reports.append(report_storage.public_metadata(checked))
    return {"items": reports}


@app.get("/api/reports/{report_id}")
def permanent_report(report_id: str, download: bool = False):
    row, path, error = report_storage.resolve(report_id)
    if error == "not_found":
        raise HTTPException(404, "Report not found.")
    if error == "missing":
        raise HTTPException(410, "This report file is missing from persistent storage.")
    if error == "corrupt":
        raise HTTPException(422, "This report file failed its integrity check.")
    return FileResponse(path, media_type="application/pdf", filename=row["file_name"],
                        headers={"Cache-Control": "no-store"},
                        content_disposition_type="attachment" if download else "inline")


@app.get("/api/jobs/{jid}")
def job(jid: str):
    j = JOBS.get(jid)
    if not j:
        raise HTTPException(404, "Job expired or not found.")
    return {k: j[k] for k in ("pct", "stage", "status", "error", "result", "progress_detail")}


def _job_report_response(jid: str, *, download: bool = False, item_index: int | None = None,
                         activity_id: int | None = None):
    if activity_id is None:
        activity_id = activity_history.find_record_id_for_job(jid, item_index)
    j = JOBS.get(jid)
    if j and j["status"] == "running":
        raise HTTPException(409, "Wait for the operation to finish before generating its report.")
    existing = activity_history.list_reports(activity_id=activity_id) if activity_id is not None else activity_history.list_reports(job_id=jid)
    existing = [report for report in existing if report.get("item_index") == item_index]
    for report in existing:
        row, path, error = report_storage.resolve(report["report_id"])
        if error is None:
            return FileResponse(path, media_type="application/pdf", filename=row["file_name"],
                                headers={"Cache-Control": "no-store"},
                                content_disposition_type="attachment" if download else "inline")
    if not j:
        if existing:
            state = existing[0].get("status", "missing")
            if state == "corrupt":
                raise HTTPException(422, "The stored PDF report failed its integrity check.")
            raise HTTPException(410, "The stored PDF report file is missing.")
        raise HTTPException(410, "No saved report is available and the original operation has expired.")
    try:
        report = report_storage.create(j, activity_id=activity_id, item_index=item_index)
        row, report_path, error = report_storage.resolve(report["report_id"])
        if error or not row or not report_path:
            raise OSError("Stored report could not be verified.")
    except Exception as exc:
        # Keep internal paths and input details out of the client-facing error.
        raise HTTPException(500, "The PDF report could not be generated. Please try again.") from exc
    return FileResponse(report_path, media_type="application/pdf", filename=row["file_name"],
                        headers={"Cache-Control": "no-store"},
                        content_disposition_type="attachment" if download else "inline")


@app.get("/api/jobs/{jid}/report")
def operation_report(jid: str, download: bool = False, item_index: int | None = None):
    return _job_report_response(jid, download=download, item_index=item_index)


@app.get("/api/jobs/{jid}/download/{kind}/{name}")
def download(jid: str, kind: str, name: str):
    j = JOBS.get(jid)
    if not j or kind not in ("out", "decoded"):
        raise HTTPException(404, "Not found.")
    d = j["dir"] / kind
    match = next((p for p in d.glob("*") if p.is_file() and p.name == name), None)
    if not match:
        raise HTTPException(404, "File not found.")
    return FileResponse(match, filename=match.name)


app.mount("/assets", StaticFiles(directory=BASE / "assets"), name="assets")
app.mount("/", StaticFiles(directory=BASE / "frontend", html=True), name="site")

if __name__ == "__main__":
    print("\n  Open http://localhost:8000 in your browser\n")
    uvicorn.run(app, host="127.0.0.1", port=8000)

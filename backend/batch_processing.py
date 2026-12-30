"""Isolated per-file batch operations with partial-success reporting."""
import shutil
import zipfile
from pathlib import Path

try:
    from steganography import engine
    from audio_conversion import convert_mp3_to_wav
except ModuleNotFoundError:
    from .steganography import engine
    from .audio_conversion import convert_mp3_to_wav
try:
    from steganography import pcm_audio
except ModuleNotFoundError:
    from .steganography import pcm_audio


MAX_BATCH_OUTPUT = 500 * 2**20


def _safe_component(value: str, fallback: str) -> str:
    """Return a single portable filename component for downloads and ZIP paths."""
    name = Path(str(value or "").replace("\\", "/")).name
    name = "".join("_" if c in '/\\:*?"<>|' or ord(c) < 32 else c for c in name).strip(" .")
    if not name or name in (".", ".."):
        return fallback
    return name[:180]


def _snapshot(total: int, results: list[dict], current: dict | None = None) -> dict:
    items = [dict(input=item["input"], status=item["status"], error=item.get("error", "")) for item in results]
    if current:
        items.append(current)
    succeeded = sum(item["status"] == "success" for item in results)
    failed = sum(item["status"] == "failed" for item in results)
    completed = succeeded + failed
    processing = sum(item["status"] == "processing" for item in items)
    return {"total": total, "completed": completed, "succeeded": succeeded, "failed": failed,
            "processing": processing, "pending": max(0, total - completed - processing), "items": items}


def _copy_download(source: Path, output_dir: Path, name: str) -> dict:
    name = _safe_component(name, "recovered_file.bin")
    target = output_dir / name
    if target.exists():
        stem, suffix = target.stem, target.suffix
        serial = 2
        while target.exists():
            target = output_dir / f"{stem}_{serial}{suffix}"
            serial += 1
    shutil.copy2(source, target)
    return {"name": target.name, "size": target.stat().st_size}


def process(operation: str, covers: list[Path], password: str, message: str, secret_files: list[Path],
            job_dir: Path, progress, is_cancelled, compression: int = 6, verify: bool = True,
            encryption: str = "fernet", cover_errors: list[str] | None = None) -> dict:
    if operation not in ("encode", "decode"):
        raise ValueError("Choose encode or decode.")
    if not covers:
        raise ValueError("Choose at least one supported audio file.")

    covers = [Path(cover) for cover in covers]
    secret_files = [Path(path) for path in secret_files]
    job_dir, output_dir = Path(job_dir), Path(job_dir) / "out"
    output_dir.mkdir(parents=True, exist_ok=True)
    results: list[dict] = []
    archive_items: list[tuple[Path, str]] = []
    output_bytes = 0
    total = len(covers)

    def emit(percent: float, detail: dict):
        try:
            progress(percent, detail)
        except TypeError:
            # Keep the public helper compatible with older one-argument callers.
            progress(percent)

    def report_progress(index: int, current: dict | None = None):
        detail = _snapshot(total, results, current)
        percent = ((index + (1 if current and current["status"] == "processing" else 0)) / total) * 98
        emit(min(98, percent), detail)

    for index, cover in enumerate(covers):
        if is_cancelled():
            break
        safe_cover = _safe_component(cover.name, f"audio_{index + 1}")
        report_progress(index, {"input": safe_cover, "status": "processing", "error": ""})
        file_dir = job_dir / (f"encode_{index}" if operation == "encode" else f"decode_{index}")
        created_downloads: list[Path] = []
        temporary_cover = None
        archive_start, prior_output_bytes = len(archive_items), output_bytes
        try:
            if cover_errors and index < len(cover_errors) and cover_errors[index]:
                raise ValueError(cover_errors[index])
            if operation == "encode":
                file_dir.mkdir(exist_ok=True)
                encode_cover = cover
                converted_info = None
                if cover.suffix.lower() == ".mp3":
                    temporary_cover = file_dir / (cover.stem + ".wav")
                    converted_info = convert_mp3_to_wav(cover, temporary_cover, cancelled=is_cancelled)
                    encode_cover = temporary_cover
                path = Path(engine.encode(file_dir, encode_cover, password, message, secret_files,
                                          lambda pct: emit((index + pct / 100) / total * 98,
                                                           _snapshot(total, results, {"input": safe_cover, "status": "processing", "error": ""})),
                                          compression, verify, encryption))
                size = path.stat().st_size
                if output_bytes + size > MAX_BATCH_OUTPUT:
                    raise ValueError("Batch output safety limit exceeded (500 MiB).")
                download = _copy_download(path, output_dir, f"encoded_{index + 1}_{path.name}")
                created_downloads.append(output_dir / download["name"])
                archive_items.append((path, f"encoded/{index + 1}_{_safe_component(path.name, 'encoded_audio.wav')}"))
                output_bytes += size
                result_item = {"input": safe_cover, "status": "success", "output": download["name"], "error": "",
                               "downloads": [download],
                               "audio_format": {".wav": "PCM WAV", ".flac": "FLAC", ".aif": "AIFF", ".aiff": "AIFF",
                                                ".mp3": "MP3 (converted to PCM WAV)"}.get(cover.suffix.lower(), "Unknown"),
                               "payload_size": len(message.encode("utf-8")) + sum(p.stat().st_size for p in secret_files),
                               "file_size": size, "payload_version": 7 if encryption == "aes-256-gcm" else 6,
                               "engine_file": path.name,
                               "audio_info": ({"filename": safe_cover, "format": "MP3 decoded to PCM WAV",
                                               "sample_rate": converted_info.sample_rate,
                                               "channels": converted_info.channels,
                                               "bit_depth": converted_info.bit_depth,
                                               "duration": converted_info.frames / converted_info.sample_rate,
                                               "duration_seconds": converted_info.frames / converted_info.sample_rate}
                                              if converted_info else None),
                               "integrity": "Verified" if verify else "Not requested",
                               "file_count": 1 + len(secret_files),
                               "encryption": "AES-256-GCM" if encryption == "aes-256-gcm" else "Fernet"}
            else:
                decoded = engine.decode(file_dir, cover, password,
                                        lambda pct: emit((index + pct / 100) / total * 98,
                                                         _snapshot(total, results, {"input": safe_cover, "status": "processing", "error": ""})))
                decoded_dir = file_dir / "decoded"
                if decoded.get("text") is not None:
                    decoded_dir.mkdir(parents=True, exist_ok=True)
                    text_path = decoded_dir / "decoded_message.txt"
                    suffix = 1
                    while text_path.exists():
                        text_path = decoded_dir / f"decoded_message_{suffix}.txt"
                        suffix += 1
                    text_path.write_text(decoded["text"], encoding="utf-8")
                if not decoded.get("integrity_ok", True):
                    raise ValueError("Integrity verification failed for extracted data.")
                files = sorted(path for path in decoded_dir.iterdir() if path.is_file()) if decoded_dir.exists() else []
                size = sum(path.stat().st_size for path in files)
                if output_bytes + size > MAX_BATCH_OUTPUT:
                    raise ValueError("Batch output safety limit exceeded (500 MiB).")
                downloads = []
                for file_index, path in enumerate(files, start=1):
                    name = f"decoded_{index + 1}_{file_index}_{_safe_component(path.name, 'recovered_file.bin')}"
                    download = _copy_download(path, output_dir, name)
                    created_downloads.append(output_dir / download["name"])
                    downloads.append(download)
                    zip_cover = _safe_component(Path(safe_cover).stem, f"audio_{index + 1}")
                    archive_items.append((path, f"decoded/{index + 1}_{zip_cover}/{_safe_component(path.name, 'recovered_file.bin')}"))
                output_bytes += size
                result_item = {"input": safe_cover, "status": "success", "output": f"{len(files)} extracted item(s)", "error": "",
                               "downloads": downloads,
                               "audio_format": {".wav": "PCM WAV", ".flac": "FLAC", ".aif": "AIFF", ".aiff": "AIFF"}.get(cover.suffix.lower(), "Unknown"),
                               "payload_size": size,
                               "file_size": size, "payload_version": decoded.get("payload_version"),
                               "integrity": "Verified" if decoded.get("integrity_ok") else "Failed",
                               "file_count": 1 + len(files),
                               "encryption": "AES-256-GCM" if decoded.get("payload_version") == 7 else "Fernet"}
            results.append(result_item)
        except Exception as exc:
            for created in created_downloads:
                created.unlink(missing_ok=True)
            del archive_items[archive_start:]
            output_bytes = prior_output_bytes
            shutil.rmtree(file_dir, ignore_errors=True)
            results.append({"input": safe_cover, "status": "failed", "output": "", "error": str(exc),
                            "downloads": [], "payload_size": 0, "file_count": 1, "file_size": 0,
                            "payload_version": None, "integrity": "Failed",
                            "encryption": "AES-256-GCM" if encryption == "aes-256-gcm" else "Fernet"})
        finally:
            if temporary_cover is not None:
                temporary_cover.unlink(missing_ok=True)
        report_progress(index + 1)

    archive_name = ""
    if archive_items:
        archive = output_dir / "batch_results.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for path, name in archive_items:
                zf.write(path, name)
        archive_name = archive.name
    emit(99, _snapshot(total, results))
    summary = _snapshot(total, results)
    return {"items": results, "archive": archive_name, "cancelled": is_cancelled(),
            "total": summary["total"], "completed": summary["completed"],
            "succeeded": summary["succeeded"], "failed": summary["failed"],
            "processing": summary["processing"], "pending": summary["pending"]}

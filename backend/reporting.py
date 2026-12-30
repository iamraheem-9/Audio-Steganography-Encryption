"""Generate privacy-safe PDF reports from completed desktop jobs."""
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Flowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

try:
    from steganography import audio_quality, pcm_audio, security_analysis
except ModuleNotFoundError:
    from .steganography import audio_quality, pcm_audio, security_analysis


APP_NAME = "AUDIO STEGANOGRAPHY"
PROJECT_TITLE = "Audio Steganography Using Encryption"
NAVY = colors.HexColor("#10223A")
INK = colors.HexColor("#1D2A39")
MUTED = colors.HexColor("#657487")
TEAL = colors.HexColor("#68C9B0")
PALE = colors.HexColor("#EEF3F7")
LINE = colors.HexColor("#D7E0E8")


def _audio_details(path: str | Path | None, filename: str | None = None) -> dict | None:
    if not path or not Path(path).is_file():
        return None
    try:
        info = pcm_audio.inspect(path)
    except (OSError, ValueError):
        return None
    return {
        "filename": Path(filename or path).name,
        "format": info.format,
        "sample_rate": info.sample_rate,
        "bit_depth": info.bit_depth,
        "channels": info.channels,
        "duration": info.frames / info.sample_rate,
        "path": str(path),
    }


def _report_data(job: dict) -> dict:
    context = job.get("report_context") or {}
    result = job.get("result") or {}
    operation = context.get("operation", "operation")
    data = {
        "operation_id": job.get("id", "Unavailable"),
        "operation": operation,
        "project_title": PROJECT_TITLE,
        "created_at": job.get("created_at"),
        "finished_at": job.get("finished_at"),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_seconds": job.get("duration_seconds"),
        "status": "Success" if job.get("status") == "done" else "Failed",
        "payload_size": context.get("payload_size", 0),
        "encryption": context.get("encryption", "Not available"),
        "compression": "Zlib" if context.get("compression", 6) else "Not available",
        "integrity": "Not available",
        "original_audio": None,
        "encoded_audio": None,
        "quality": None,
        "capacity_utilization": None,
        "payload_version": context.get("payload_version"),
        "key_derivation": None,
        "authentication": "Not available",
        "input_file_size": None,
        "output_file_size": None,
        "watermark": None,
        "batch_items": [],
    }
    if operation == "encode":
        data["original_audio"] = context.get("original_audio_info") or _audio_details(context.get("audio_path"), context.get("filename"))
        output_path = Path(context["output_audio_path"]) if context.get("output_audio_path") else (
            Path(job["dir"]) / "out" / result.get("file", "") if result.get("file") else None)
        data["encoded_audio"] = _audio_details(output_path, result.get("file"))
        data["integrity"] = ("Failed" if job.get("status") != "done" else
                              "Verified" if context.get("verify") and data["encoded_audio"] else
                              "Not requested" if not context.get("verify") else "Not verified")
        data["authentication"] = "Payload encrypted; tag is verified on decode" if result else "Not available"
        if data["original_audio"] and data["encoded_audio"]:
            audio_path = Path(context.get("audio_path", ""))
            data["input_file_size"] = context.get("input_file_size") or (audio_path.stat().st_size if audio_path.is_file() else None)
            data["output_file_size"] = Path(output_path).stat().st_size
            try:
                data["quality"] = context.get("quality_metrics") or (
                    audio_quality.compare_wav(audio_path, output_path) if audio_path.is_file() else None)
                security = context.get("security_metrics") or (
                    security_analysis.analyze_wav(output_path, audio_path) if audio_path.is_file() else None)
                if security:
                    data["capacity_utilization"] = security["capacity_utilization_percent"]
                    data["encryption"] = "AES-256-GCM" if security["version"] == 7 else "Fernet"
                    data["payload_version"] = security["version"]
                    data["key_derivation"] = f"{security['kdf']} · {security['pbkdf2_iterations']:,} rounds"
            except (OSError, ValueError):
                pass
    elif operation == "decode":
        data["encoded_audio"] = _audio_details(context.get("audio_path"), context.get("filename"))
        data["integrity"] = "Verified" if result.get("integrity_ok") else (
            "Failed" if result else "Not available")
        if result and not result.get("integrity_ok"):
            data["status"] = "Integrity failure"
        data["payload_size"] = len((result.get("text") or "").encode("utf-8")) + sum(
            int(item.get("size", 0)) for item in result.get("files", []))
        version = result.get("payload_version")
        if version:
            data["payload_version"] = version
            data["encryption"] = "AES-256-GCM" if version == 7 else "Fernet"
            data["compression"] = "Zlib" if version >= 3 else "None (legacy payload)"
            data["authentication"] = "Verified" if result.get("integrity_ok") else "Failed"
        if data["encoded_audio"]:
            data["input_file_size"] = Path(context["audio_path"]).stat().st_size
            try:
                security = security_analysis.analyze_wav(context["audio_path"])
                data["capacity_utilization"] = security["capacity_utilization_percent"]
                data["key_derivation"] = f"{security['kdf']} · {security['pbkdf2_iterations']:,} rounds"
            except (OSError, ValueError):
                pass
            data["output_file_size"] = data["payload_size"]
    elif operation == "batch":
        items = result.get("items", [])
        succeeded = sum(item.get("status") == "success" for item in items)
        failed = sum(item.get("status") != "success" for item in items)
        pending = int(result.get("pending", 0) or 0)
        data["status"] = "Success" if failed == 0 and pending == 0 and succeeded else (
            "Failed" if not succeeded else "Partially Completed")
        data["payload_size"] = sum(int(item.get("payload_size", 0)) for item in items if item.get("status") == "success")
        data["output_file_size"] = sum(int(item.get("file_size", 0)) for item in items if item.get("status") == "success")
        data["input_file_size"] = sum(Path(item.get("path", "")).stat().st_size for item in context.get("covers", [])
                                       if item.get("path") and Path(item["path"]).is_file()) or None
        data["encryption"] = "AES-256-GCM" if context.get("encryption") == "aes-256-gcm" else "Fernet"
        data["integrity"] = "Per-file checks completed; see batch results."
        versions = {item.get("payload_version") for item in items if item.get("payload_version") is not None}
        data["payload_version"] = next(iter(versions)) if len(versions) == 1 else ("Mixed" if versions else None)
        covers = context.get("covers", [])
        for index, item in enumerate(items):
            cover = covers[index] if index < len(covers) else {}
            try:
                info = cover.get("audio_info") or _audio_details(cover.get("path"), cover.get("filename"))
            except (OSError, ValueError):
                info = None
            output_path = (Path(job["dir"]) / f"encode_{index}" / "out" / item.get("engine_file", Path(item.get("input", "")).name)
                           if context.get("batch_operation") == "encode" and item.get("status") == "success" else None)
            encoded_info = _audio_details(output_path, Path(item.get("output", "")).name) if output_path else None
            data["batch_items"].append({
                "filename": Path(item.get("input", "Audio file")).name,
                "status": "Success" if item.get("status") == "success" else "Failed",
                "original_audio": info, "encoded_audio": encoded_info,
                "payload_version": item.get("payload_version"),
                "error": item.get("error", ""),
            })
    elif operation == "watermark_embed":
        data["original_audio"] = _audio_details(context.get("audio_path"), context.get("filename"))
        output_path = Path(job["dir"]) / "out" / result.get("file", "") if result.get("file") else None
        data["encoded_audio"] = _audio_details(output_path, result.get("file"))
        data["input_file_size"] = Path(context["audio_path"]).stat().st_size if context.get("audio_path") and Path(context["audio_path"]).is_file() else None
        data["output_file_size"] = output_path.stat().st_size if output_path and output_path.is_file() else None
        data["watermark"] = result.get("metadata")
        data["watermark_version"] = result.get("watermark_version")
        data["authentication"] = result.get("verification", "Not available")
        data["integrity"] = result.get("verification", "Not available")
        data["watermark_quality"] = result.get("quality")
        if data["original_audio"] and data["encoded_audio"]:
            try:
                data["quality"] = audio_quality.compare_wav(context["audio_path"], output_path)
            except (OSError, ValueError):
                pass
    return data


def _fmt(value, suffix=""):
    return "Not available" if value is None else f"{value}{suffix}"


def _paragraph(value, style):
    return Paragraph(escape(str(value)), style)


class WaveformChart(Flowable):
    def __init__(self, waveform):
        super().__init__()
        self.waveform = waveform
        self.width = 470
        self.height = 128

    def draw(self):
        c = self.canv
        c.setFillColor(PALE)
        c.roundRect(0, 0, self.width, self.height, 8, fill=1, stroke=0)
        left, right, center, scale = 34, self.width - 15, self.height / 2, self.height * 0.34
        c.setStrokeColor(LINE)
        c.line(left, center, right, center)
        original_min = self.waveform.get("original_min", [])
        original_max = self.waveform.get("original_max", [])
        encoded_min = self.waveform.get("encoded_min", [])
        encoded_max = self.waveform.get("encoded_max", [])
        count = min(map(len, (original_min, original_max, encoded_min, encoded_max)), default=0)
        if not count:
            return
        step = max(1, count // 420)
        for i in range(0, count, step):
            x = left + (right - left) * i / max(1, count - 1)
            c.setStrokeColor(colors.HexColor("#2E9B82")); c.setLineWidth(0.8)
            c.line(x, center + original_min[i] * scale, x, center + original_max[i] * scale)
            c.setStrokeColor(colors.HexColor("#486A9B")); c.setLineWidth(0.6)
            c.line(x, center + encoded_min[i] * scale, x, center + encoded_max[i] * scale)
        c.setFont("Helvetica", 8)
        c.setFillColor(colors.HexColor("#2E9B82")); c.drawString(left, 8, "Original")
        c.setFillColor(colors.HexColor("#486A9B")); c.drawString(left + 65, 8, "Encoded")


def _audio_table(title, detail, styles):
    rows = [[_paragraph("Property", styles["table_head"]), _paragraph(title, styles["table_head"])]]
    if detail:
        values = [
            ("Filename", detail["filename"]), ("Format", detail["format"]),
            ("Sample rate", f"{detail['sample_rate']:,} Hz"), ("Bit depth", f"{detail['bit_depth']} bit"),
            ("Channels", f"{detail['channels']} (" + ("Mono" if detail["channels"] == 1 else "Stereo") + ")"),
            ("Duration", f"{detail['duration']:.3f} seconds"),
        ]
    else:
        values = [("Details", "Not available for this operation")]
    rows.extend([_paragraph(k, styles["table_key"]), _paragraph(v, styles["table_value"])] for k, v in values)
    table = Table(rows, colWidths=[1.7 * inch, 4.65 * inch], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (0, -1), PALE), ("GRID", (0, 0), (-1, -1), 0.35, LINE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9), ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    return table


def generate_pdf(job: dict, output_path: str | Path) -> Path:
    """Write a PDF report for a finished encode, decode, or batch job."""
    if job.get("status") == "running":
        raise ValueError("The operation is still running.")
    data = _report_data(job)
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=21,
                              leading=25, textColor=NAVY, alignment=TA_LEFT, spaceAfter=4))
    styles.add(ParagraphStyle(name="SubTitle", parent=styles["Normal"], fontSize=9, leading=13, textColor=MUTED))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=12,
                              leading=15, textColor=NAVY, spaceBefore=12, spaceAfter=7))
    styles.add(ParagraphStyle(name="table_head", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8,
                              textColor=colors.white, leading=10))
    styles.add(ParagraphStyle(name="table_key", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8,
                              textColor=INK, leading=11))
    styles.add(ParagraphStyle(name="table_value", parent=styles["Normal"], fontSize=8, textColor=INK, leading=11,
                              wordWrap="CJK"))
    styles.add(ParagraphStyle(name="body_small", parent=styles["Normal"], fontSize=8, leading=11, textColor=MUTED))

    generated = datetime.fromisoformat(data["generated_at"]).strftime("%Y-%m-%d %H:%M:%S UTC")
    created = data.get("created_at") or data["generated_at"]
    try:
        created = datetime.fromisoformat(created).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError):
        created = "Not available"

    def page_chrome(canvas, doc):
        canvas.saveState()
        width, height = letter
        canvas.setFillColor(NAVY)
        canvas.rect(0, height - 62, width, 62, fill=1, stroke=0)
        # Vector audio mark used as the app logo in the report.
        canvas.setStrokeColor(TEAL)
        for index, bar_height in enumerate((9, 18, 27, 14, 22)):
            x = 42 + index * 6
            canvas.setLineWidth(2)
            canvas.line(x, height - 43 - bar_height / 2, x, height - 43 + bar_height / 2)
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 11)
        canvas.drawString(86, height - 39, "AUDIO STEGANOGRAPHY")
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#B8C6D6"))
        canvas.drawString(86, height - 51, "KITS  |  OPERATION REPORT")
        canvas.setStrokeColor(LINE)
        canvas.line(0.65 * inch, 0.52 * inch, width - 0.65 * inch, 0.52 * inch)
        canvas.setFillColor(MUTED)
        canvas.setFont("Helvetica", 7)
        canvas.drawString(0.65 * inch, 0.35 * inch, f"Generated {generated}")
        canvas.drawRightString(width - 0.65 * inch, 0.35 * inch, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(str(output_path), pagesize=letter, rightMargin=0.65 * inch,
                            leftMargin=0.65 * inch, topMargin=0.95 * inch, bottomMargin=0.75 * inch,
                            title=f"{APP_NAME} Operation Report", author=APP_NAME,
                            subject="Audio steganography operation and quality report")
    story = [Paragraph("Operation Report", styles["ReportTitle"]),
             Paragraph(escape(data["project_title"]), styles["SubTitle"]),
             Paragraph(f"{escape(data['operation'].title())} · {escape(str(data['operation_id']))}", styles["SubTitle"]),
             Spacer(1, 10)]
    status_color = colors.HexColor("#187A62") if data["status"] == "Success" else (
        colors.HexColor("#9C4A25") if data["status"] == "Partially Completed" else colors.HexColor("#A33B43"))
    status_table = Table([[Paragraph("FINAL STATUS", styles["table_head"]),
                           Paragraph(f'<font color="{status_color.hexval()}"><b>{escape(data["status"])}</b></font>', styles["table_value"]),
                           Paragraph("OPERATION TIME", styles["table_head"]),
                           Paragraph(escape(created), styles["table_value"])]], colWidths=[1.15 * inch, 1.35 * inch, 1.35 * inch, 2.5 * inch])
    status_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), PALE), ("BOX", (0, 0), (-1, -1), 0.5, LINE),
                                      ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 8),
                                      ("RIGHTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 9),
                                      ("BOTTOMPADDING", (0, 0), (-1, -1), 9)]))
    story.extend([status_table, Paragraph("Operation details", styles["Section"])])
    details = [
        ("Project", data["project_title"]),
        ("Operation ID", data["operation_id"]),
        ("Start timestamp", data.get("created_at") or "Not available"),
        ("Completion timestamp", data.get("finished_at") or "Not available"),
        ("Payload version", f"v{data['payload_version']}" if isinstance(data.get("payload_version"), int) else (data.get("payload_version") or "Not available")),
        ("Payload size", f"{int(data.get('payload_size') or 0):,} bytes"),
        ("Encryption", data.get("encryption") or "Not available"),
        ("Key derivation", data.get("key_derivation") or "Not available"),
        ("Compression", data.get("compression") or "Not available"),
        ("Integrity verification", data.get("integrity") or "Not available"),
        ("Authentication verification", data.get("authentication") or "Not available"),
        ("Capacity utilization", _fmt(data.get("capacity_utilization"), "%")),
        ("Processing duration", _fmt(data.get("duration_seconds"), " seconds")),
        ("Input file size", _fmt(data.get("input_file_size"), " bytes")),
        ("Output/recovered file size", _fmt(data.get("output_file_size"), " bytes")),
    ]
    if data.get("watermark"):
        watermark = data["watermark"]
        details.extend([("Watermark version", f"v{data.get('watermark_version') or 1}"),
                        ("Watermark owner", watermark.get("owner", "Not available")),
                        ("Copyright", watermark.get("copyright", "Not available")),
                        ("Project ID", watermark.get("project_id", "Not available")),
                        ("Watermark timestamp", watermark.get("timestamp", "Not available"))])
        watermark_quality = data.get("watermark_quality") or {}
        details.extend([("Watermark embedding SNR", _fmt(watermark_quality.get("snr_db"), " dB")),
                        ("Watermark embedding MSE", _fmt(watermark_quality.get("mse"))),
                        ("Watermark embedding RMSE", _fmt(watermark_quality.get("rmse"))),
                        ("Original audio size", _fmt(watermark_quality.get("original_size_bytes"), " bytes")),
                        ("Watermarked audio size", _fmt(watermark_quality.get("watermarked_size_bytes"), " bytes"))])
    table = Table([[ _paragraph(k, styles["table_key"]), _paragraph(v, styles["table_value"])] for k, v in details],
                  colWidths=[2.1 * inch, 4.25 * inch])
    table.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, -1), PALE), ("GRID", (0, 0), (-1, -1), 0.35, LINE),
                               ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 9),
                               ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    story.extend([table, Paragraph("Audio information", styles["Section"]),
                  _audio_table("Original audio", data.get("original_audio"), styles), Spacer(1, 8),
                  _audio_table("Encoded audio", data.get("encoded_audio"), styles)])

    if data.get("batch_items"):
        story.append(Paragraph("Batch results", styles["Section"]))
        rows = [[_paragraph("Cover audio", styles["table_head"]), _paragraph("PCM metadata", styles["table_head"]),
                 _paragraph("Status", styles["table_head"])]]
        for item in data["batch_items"]:
            details = item.get("encoded_audio") or item.get("original_audio")
            metadata = (f"{details['format']} · {details['sample_rate']} Hz · {details['bit_depth']} bit · "
                        f"{details['channels']} ch · {details['duration']:.3f} sec") if details else "Not available"
            rows.append([_paragraph(item["filename"], styles["table_value"]),
                         _paragraph(metadata, styles["table_value"]), _paragraph(item["status"], styles["table_value"])])
        batch_table = Table(rows, colWidths=[2.1 * inch, 3.0 * inch, 1.25 * inch], repeatRows=1)
        batch_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), 0.35, LINE),
                                         ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 9),
                                         ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
        story.append(batch_table)

    quality = data.get("quality")
    story.append(Paragraph("Audio quality analysis", styles["Section"]))
    qvalues = [
        ("MSE", _fmt(quality.get("mse") if quality else None)),
        ("PSNR", _fmt(quality.get("psnr_db") if quality else None, " dB")),
        ("SNR", _fmt(quality.get("snr_db") if quality else None, " dB")),
        ("RMSE", _fmt(quality.get("rmse") if quality else None)),
    ]
    qtable = Table([[_paragraph(k, styles["table_key"]), _paragraph(v, styles["table_value"])] for k, v in qvalues],
                   colWidths=[2.1 * inch, 4.25 * inch])
    qtable.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, -1), PALE), ("GRID", (0, 0), (-1, -1), 0.35, LINE),
                                ("LEFTPADDING", (0, 0), (-1, -1), 9), ("TOPPADDING", (0, 0), (-1, -1), 7),
                                ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
    story.append(qtable)
    if quality and quality.get("waveform"):
        story.extend([Spacer(1, 10), Paragraph("Waveform comparison", styles["Section"]),
                      WaveformChart(quality["waveform"])])
    else:
        story.append(Paragraph("Quality comparison metrics are not available for this operation.", styles["body_small"]))
    story.append(Spacer(1, 12))
    story.append(Paragraph("This report contains operation metadata and signal measurements only. It excludes passwords, keys, message text, and hidden file contents.", styles["body_small"]))

    def canvas_factory(*args, **kwargs):
        from reportlab.pdfgen.canvas import Canvas
        kwargs["pageCompression"] = 0
        return Canvas(*args, **kwargs)

    doc.build(story, onFirstPage=page_chrome, onLaterPages=page_chrome, canvasmaker=canvas_factory)
    return output_path


def generate_batch_item_pdf(job: dict, item_index: int, output_path: str | Path) -> Path:
    """Generate a report scoped to one actual batch item, including failed items."""
    context = job.get("report_context") or {}
    items = (job.get("result") or {}).get("items", [])
    if context.get("operation") != "batch" or not 0 <= int(item_index) < len(items):
        raise ValueError("Batch report item was not found.")
    item_index = int(item_index)
    item = items[item_index]
    covers = context.get("covers", [])
    cover = covers[item_index] if item_index < len(covers) else {}
    source_path = cover.get("path")
    mode = context.get("batch_operation")
    success = item.get("status") == "success"
    report_context = {"operation": "encode" if mode == "encode" else "decode",
                      "audio_path": source_path, "filename": cover.get("filename") or item.get("input"),
                      "original_audio_info": cover.get("audio_info"),
                      "input_file_size": Path(source_path).stat().st_size if source_path and Path(source_path).is_file() else None,
                      "payload_size": item.get("payload_size", 0), "encryption": item.get("encryption", "Not available"),
                      "compression": context.get("compression", 6), "verify": item.get("integrity") == "Verified"}
    result = {"payload_version": item.get("payload_version"),
              "integrity_ok": item.get("integrity") == "Verified", "files": [], "text": None}
    if mode == "encode" and success:
        output_audio = Path(job["dir"]) / f"encode_{item_index}" / "out" / item.get("engine_file", Path(item.get("input", "")).name)
        report_context["output_audio_path"] = str(output_audio)
        result["file"] = output_audio.name
    mini_job = {**job, "status": "done" if success else "error", "result": result,
                "error": item.get("error", ""), "report_context": report_context}
    return generate_pdf(mini_job, output_path)


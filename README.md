# AUDIO STEGANOGRAPHY

The locally operated Audio Steganography application in its own desktop window. Processing and account storage run on your computer.

## Project overview

**Audio Steganography Using Encryption** demonstrates how to conceal confidential text and files inside supported lossless PCM audio. It compresses and encrypts payloads before placing them in audio samples, and provides a separate transform-domain watermark workflow for owner/project metadata. The project addresses the need to move a confidential payload in an ordinary audio container while keeping recovery password-protected and exposing measurable audio changes for review.

Objectives are to provide a usable local desktop interface, retain decoding compatibility with existing payload versions, support batch operations and lossless audio containers, keep secrets out of history/reports, and validate functionality with offline automated tests. The proposed solution combines a browser-based frontend served locally by FastAPI with the existing sample-processing engine and a PyWebView desktop shell.

## Features
- Hide text and multiple files in PCM WAV, FLAC, AIFF, or MP3 audio. MP3 carriers are decoded locally to temporary PCM16 WAV files for encoding.
- Recover payloads from supported legacy formats and current formats v6 (Fernet) and v7 (AES-256-GCM).
- Select Fernet or AES-256-GCM authenticated encryption with PBKDF2-HMAC-SHA256, Zlib compression, and SHA-256 payload checks.
- Compare matching PCM WAV, FLAC, or AIFF files with MSE, PSNR, SNR, RMSE, changed-sample percentage, and waveform display.
- Play the original and encoded audio locally in the desktop window.
- Inspect payload version, encryption/KDF parameters, payload size, capacity use, LSB balance, and sample statistics without entering a password.
- Compare encoded sample statistics with the original cover and view the distribution chart.
- Review persistent local operation history with job IDs, search, operation/status/date filters, sorting, pagination, per-record details, dashboard totals, clear history, and CSV export.
- Encode or decode batches of up to 20 supported audio files, cancel between files, continue after per-file failures, and download successful results as a ZIP. Batch Encode accepts PCM WAV, FLAC, AIFF, and MP3; Batch Decode accepts PCM WAV, FLAC, and AIFF.
- Estimate compressed and encrypted payload size before enabling Encode; the estimate includes JSON, Zlib, and the selected cipher overhead.
- Password confirmation, a strength indicator, generated passwords, and visibility controls.
- Gmail delivery is optional. The decode password is not included by default; use a separate channel to share it.
- Generate privacy-safe PDF reports from completed encode/decode, batch, and watermark-embed operations; save them permanently for preview/download across restarts.
- Embed, extract, and verify digital owner watermarks in a separate workflow from confidential-message LSB embedding.

## Architecture
- `desktop.py` starts a loopback-only FastAPI server and opens it in PyWebView.
- `frontend/` provides the dark glass interface, local Sign In/Sign Up screens, and looping video background; FastAPI serves these static files.
- `backend/main.py` handles local authentication, uploads, job progress, downloads, history, analysis, reports, and watermark endpoints.
- `backend/authentication.py` stores PBKDF2-HMAC-SHA256 password verifiers and account details in a dedicated SQLite database. Processing APIs require an active local session.
- `backend/steganography/pcm_audio.py` adapts integer PCM WAV, FLAC, and AIFF to the existing sample-processing engine without changing payload formats.
- `backend/audio_conversion.py` uses PyAV's bundled decoder to convert MP3 input to validated PCM16 WAV for Encode and Batch Encode only; temporary conversion files are deleted after processing.
- `backend/steganography/engine.py` handles confidential payload packing, sample access, compression, encryption, and backward-compatible decoding.
- `backend/steganography/watermarking.py` implements a versioned transform-domain watermark, separate from payload LSB operations.
- `backend/reporting.py` creates PDF reports from actual operation files and metrics.
- `backend/activity_history.py` stores searchable jobs, per-file batch records, and permanent report metadata in SQLite; history details expose safe metadata only.
- `backend/report_storage.py` atomically saves generated PDFs under the local application-data directory and checks file size, PDF structure, and SHA-256 before serving.
- `original_project/` keeps the original Tkinter project and report.
- Activity history is stored in `%LOCALAPPDATA%\AudioSteganography\activity.sqlite3` on Windows. Reports are stored under `%LOCALAPPDATA%\AudioSteganography\reports\{encode,decode,batch,watermark}`.
- Local accounts are stored separately in `%LOCALAPPDATA%\AudioSteganography\accounts.sqlite3`. Passwords are never stored in plaintext. Session cookies are HttpOnly and expire after 12 hours; signing out invalidates the current session. Account data is not part of temporary job cleanup. Account creation displays a secure offline recovery code once; save it somewhere private. Use **Forgot Password?** with the registered email and recovery code to reset a password. Successful recovery rotates the code and invalidates active sessions. Signed-in users can rotate or create a code from the **Recovery code** button.
- The startup animation uses `assets/audio_logo.mp4`, then opens Sign In or the active local session. The KITS logo video is not used. The full-window background uses the supplied `assets/application_background.mp4`; it loops muted behind the UI with a dark readability overlay. If the background asset cannot load, the app keeps its dark fallback.

The report database keeps a unique report ID, job ID, optional history row and batch item index, operation, timestamp, safe filename, relative storage reference, byte size, SHA-256 digest, and status. A report is first generated to a temporary sibling file, checked, atomically moved into its category folder, then committed to SQLite. Reports remain after job expiry and server restart. History “Generate PDF Report” creates a report while a completed job is available; saved reports can later be previewed/downloaded from history or `/api/reports/{report_id}`. Multiple reports for a history record are listed separately. Missing and modified files return clear errors. There is no automatic report expiration or cleanup.

For backup, close the application and copy both `%LOCALAPPDATA%\AudioSteganography\activity.sqlite3` and the entire `%LOCALAPPDATA%\AudioSteganography\reports` directory together. Do not remove report files independently if their database records should remain usable. Deleting activity history from the UI does not automatically delete reports.

## Technologies

- Python 3.10–3.13, FastAPI, Uvicorn, PyWebView, and `python-multipart` for the desktop/API layer.
- NumPy, SoundFile/libsndfile, and the project's PCM adapters for lossless sample processing.
- PyAV for offline MP3 decoding; its packaged FFmpeg libraries are included in the Windows desktop build.
- `cryptography` for Fernet and AES-256-GCM/PBKDF2-HMAC-SHA256.
- ReportLab for PDF generation; SQLite from Python's standard library for history/report metadata.
- HTML, CSS, and browser JavaScript for the frontend; PyInstaller is used by the Windows packaging script.
- Pytest for the automated test suite.

## Install and run (Windows 10/11)

Install Python 3.10–3.13 and select **Add Python to PATH**. The desktop window requires Microsoft Edge WebView2 Runtime (usually already installed). Internet is needed only to install Python packages and download Google Fonts; the core workflows, including MP3 decoding, run locally.

From PowerShell in the project directory:

```powershell
py -3.11 -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

To run the desktop interface, double-click `run_desktop.bat` (it creates the virtual environment and installs desktop requirements if needed), or run `python desktop.py` from the activated environment. The first launch plays the audio logo and then shows Sign In; select **Create Account** to set up a local account and save its one-time recovery code. If you forget the password, select **Forgot Password?** and use the registered email and recovery code; save the replacement code shown after reset. To run without a native window, use `python -m uvicorn main:app --app-dir backend --host 127.0.0.1 --port 8765` and open `http://127.0.0.1:8765`. Keep `assets/application_background.mp4` in the assets folder for the moving background; the dark fallback remains available if it is absent.

For tests, run `python -m pip install -r requirements-dev.txt`, then `python -m pytest -v`. Frontend syntax can be checked with `node --check frontend/app.js`. `desktop.py --selftest` starts the local server and checks the app, auth session route, JavaScript, audio logo, background video, and watermark API routes without opening a window. `run_backend.bat` is a Windows helper that installs runtime requirements and launches Uvicorn. There is no separate Node/npm frontend build.

Optional environment variables are shown in `.env.example`. The project does not load `.env` automatically. PowerShell example for a custom report folder: `$env:ASTEG_REPORT_DIR = 'D:\AudioSteganography\reports'`. `ASTEG_HISTORY_DB` can point to a custom SQLite file. Defaults use `%LOCALAPPDATA%\AudioSteganography`.

## Usage

- **Encode a message or files:** open Encode, choose a PCM WAV/FLAC/AIFF or MP3 cover, enter message and/or select files, set and confirm a password, select Fernet or AES-256-GCM, then start encoding and download the result. MP3 is decoded to PCM16 WAV at its original sample rate and channel count; it is not normalized or resampled. MP3 is lossy, so conversion cannot restore audio information already discarded by MP3 encoding.
- **Decode:** open Decode, select the encoded audio, enter the password, and recover the message/files. Incorrect passwords and damaged authenticated payloads are reported as failures.
- **Batch:** open Batch, choose encode or decode, select up to 20 audio files, provide the shared payload/password when encoding, then monitor per-file status and download individual outputs or the ZIP.
- **Watermark:** open Watermark, enter owner, copyright, and project ID to embed; the backend adds a UTC timestamp. Use Extract or Verify to inspect a watermarked file. See the transformation table and ordering note below.
- **History and reports:** open History to search/filter jobs and batch items. Details show saved reports. Generate a report while its completed job is live, then preview/download it from History in later sessions.

## Make the .exe
Double-click `build_exe.bat`. The app appears in `dist\AudioSteganography\`.
To share it, zip that whole folder (the .exe needs the files beside it).
The other computer does not need Python.

## Digital watermarking

The watermark is a separate transform-domain workflow. Version 1 serializes owner identification, copyright information, project ID, and an automatically generated UTC timestamp. It applies one-level Haar DWT, then spreads each metadata bit over selected mid/high DCT coefficients using a fixed pseudo-noise sequence. Hamming(7,4) forward-error correction reduces isolated coefficient decision errors. Repeated blocks are combined as soft correlation scores. Extraction is blind and does not need the original audio. The serialized v1 layout and marker are unchanged.

The extracted bytes are checked with CRC32 and metadata schema/field/timestamp validation. Results distinguish no marker, invalid/corrupt data, and a valid v1 watermark, with a reason for invalid or absent detection. This detects many accidental corruptions; it is not a keyed signature, does not authenticate the claimed owner, does not establish legal ownership, and does not prevent forgery. The spreading sequence is public. Do not use watermark verification as proof of ownership.

Embedding reports source/output byte sizes, format, sample rate, channels, bit depth, duration, and measured sample-domain MSE, RMSE, SNR, and PSNR. SNR uses original decoded signal power divided by embedding-difference power; MSE/RMSE are in integer PCM sample units, and PSNR uses the source bit-depth peak. These are measurements of the embedding operation, not perceptual quality scores. Metrics that cannot be calculated are returned as unavailable. Detection can retry common source sample rates using an in-memory interpolation copy; this helps synchronize existing v1 marks after common resampling. It does not rewrite uploaded audio or guarantee recovery after arbitrary time stretching, trimming, or resampling filters.

## Encryption and password handling

New AES selections use confidential payload format v7. The payload is compressed with Zlib, then encrypted with AES-256-GCM from the `cryptography` package. PBKDF2-HMAC-SHA256 derives a 256-bit master key from the password and a fresh random 16-byte salt using 600,000 iterations. HMAC-SHA256 domain separation derives independent GCM and sample-position keys. A new random 12-byte nonce is generated for every AES-GCM encryption. The v7 envelope stores the `AGCM` marker, nonce, ciphertext, and 16-byte authentication tag; the existing audio header stores the salt, version, and envelope length. The GCM AAD binds the application magic, v7 identifier, and salt. Decryption verifies the tag before decompression or payload parsing; wrong passwords and changed ciphertext/tag fail authentication.

Encoding requires at least 8 password characters. The frontend displays a strength estimate as feedback; it does not impose character-class rules. Passwords and derived keys are not written to activity history, PDF reports, or application logs. Encode and batch password inputs are cleared after processing. The application does not retain passwords for recovery. Older v1-v6 data keeps its original decoding path; no existing payload layout was changed. Fernet remains available for newly created v6 files and existing v6 payloads.

AES-GCM authenticates the encrypted payload. It does not prevent an attacker from deleting or destroying hidden data, and older v1-v6 files have the integrity properties of their original format. Audio sample edits can damage the LSB payload before decryption is attempted.

## Batch encoding and decoding

Open **Batch** and select **Encode these cover audio files** or **Decode these encoded audio files**. Select 1–20 cover files. Batch Encode accepts PCM WAV, FLAC, AIFF, and MP3; MP3 is decoded to temporary PCM16 WAV per file. Batch Decode accepts PCM WAV, FLAC, and AIFF. Encoding applies the same message and optional hidden files to each cover independently, with the selected Fernet/v6 or AES-256-GCM/v7 payload workflow. Decoding tries each selected audio with the entered password; a wrong password or damaged payload marks only that item as failed and the rest continue.

The batch view lists source names and sizes, shows live per-file queued/processing/success/failure state and total/completed/failed/processing/pending counters, and provides a direct download for every successful output. A ZIP contains successful outputs under separate `encoded/` or per-cover `decoded/` folders. Duplicate input and recovered names get unique prefixed download names. Batch runs also create per-item activity-history records and a PDF report from the actual batch results.

The API endpoint is `POST /api/batch`; progress and item states are read from `GET /api/jobs/{job_id}`, and output files use `GET /api/jobs/{job_id}/download/out/{name}`. The endpoint accepts up to 20 cover uploads, each at most 300 MiB and at most 500 MiB combined. The shared encoding payload files are limited to 50 MiB combined. Unsupported extensions, malformed containers, lossy subtypes, and insufficient-capacity audio are reported as per-file failures when submitted in a batch. The audio engine processes integer PCM WAV, FLAC, and AIFF; MP3 is decoded to temporary PCM16 WAV before Encode only.

## Job history and PDF reports

History rows have a persistent record ID and job ID, operation/status, timestamps, source and output names, payload version and size where applicable, processing duration, compression and integrity state, and safe JSON details. Batch operations create an aggregate job record plus one record per file. The UI supports text search, operation/status/date filters, newest/oldest/duration/size sorting, 50-row incremental pagination, and an expanded detail view. CSV export includes the new identifiers and metadata; secret messages, passwords, and derived keys are never recorded.

The history report action previews or downloads permanent PDFs associated with encode/decode jobs and individual batch items. Use the history **Generate PDF Report** action while a completed job is available; the generated report then remains accessible after the 20-minute job expires or the backend restarts. Saved report IDs can also be previewed/downloaded directly through the report API. Multiple reports associated with a history item are listed individually. Watermark embed operations can produce reports; standalone watermark extraction/verification are history-only. Reports use actual operation data, label unavailable metrics, and omit confidential contents and secret error details.

Temporary batch inputs and outputs live in the application job directory and are removed when the desktop server shuts down or after the 20-minute job expiry. Permanent PDF reports are kept separately and are not removed by job cleanup.

The watermark module reads and writes the existing integer PCM WAV, FLAC, and AIFF formats while retaining sample rate, channel count, bit depth, and duration. The transform modifies the signal and can invalidate a confidential-message LSB payload if applied after that payload is embedded. In the Phase 8 ordering test, watermark-first then AES-256-GCM payload encoding recovered both the message and watermark. Payload-first then watermark embedding caused confidential payload decoding to fail. When using both features, embed the watermark first and then encode the confidential payload. Both features remain independent.

### Phase 8 robustness experiments

Measured by `tests/test_watermarking.py` on generated five-second PCM16 audio: multitone, dual-tone, and chirp. Resampling used linear interpolation; detection then tried common source rates against an in-memory copy. “PCM save and reload” means decode and write-back through libsndfile; no hardware playback loopback was measured.

| Transformation | Detection result |
| --- | --- |
| Original watermarked audio | Valid |
| Lossless FLAC conversion | Valid |
| Lossless AIFF conversion | Valid |
| PCM decode and re-save | Valid |
| Volume scaled to 55% | Valid |
| Added Gaussian noise, 0.2% full-scale RMS | Valid |
| Resampled 44.1 kHz to 48 kHz | Valid in the generated test |
| Resampled 48 kHz to 44.1 kHz | Valid in the generated test |
| Gain increased by 25% | Valid for all three generated signals |
| Gain decreased to 35% | Valid for all three generated signals |
| Gaussian noise, 0.05%, 0.2%, and 1% full-scale RMS | Valid for all three generated signals |
| MP3 at 192 kbps | Not tested: ffmpeg was unavailable |

For the generated five-second, 44.1 kHz mono PCM16 multitone, measured embedding SNR was 26.40 dB. Automated tests also cover mono/stereo, four- and five-second durations, and supported WAV/FLAC/AIFF bit depths on generated inputs. Results describe these signals and exact transforms; they are not a robustness guarantee. MP3 is supported for payload Encode only; watermark detection robustness after MP3 compression has not been tested.

## Notes
- The steganography engine accepts integer PCM WAV (8/16/24/32-bit), FLAC (8/16/24-bit), and AIFF (8/16/24/32-bit), mono or stereo, up to 384 kHz. Encode and Batch Encode additionally accept MP3 and decode it to PCM16 WAV locally. Decode, watermarking, quality comparison, and security analysis remain PCM-only.
- Gmail sending needs internet and a Gmail App Password. Everything else works offline
  (fonts fall back to system fonts).
- Quality comparisons require matching format, sample rate, channel count, bit depth, and sample count.
- Watermark capacity depends on audio duration and metadata length. Short files are rejected with an estimated minimum duration.
- PSNR is a signal-quality metric and does not establish that hidden data is undetectable.
- Security analyzer statistics are indicators and cannot prove the presence or absence of hidden data.
- `desktop.py` is the launcher. `backend/`, `frontend/`, `assets/` are your project.

## Tests
Install development dependencies with `python -m pip install -r requirements-dev.txt`, then run `python -m pytest`.

Encryption regression coverage includes generated v1-v7 decoder fixtures, AES-GCM text and multiple-file recovery, a 32 KiB file, wrong passwords, ciphertext and tag changes, and unique salt/nonce checks. Batch coverage includes mixed successes and failures, duplicate names, direct downloads, ZIP extraction, AES-GCM, watermark-first compatibility, and per-file progress/counters. Run the full suite to see the current test result for the checked-out source.

Phase 6 verification on this source completed with 80 tests passing. Phase 7 verification completed with 85 passing tests. Phase 8 verification: `python -m pytest -q` completed with **110 passed**, `node --check frontend/app.js` passed, and `python -m compileall -q backend tests` passed. `desktop.py --selftest` was attempted but the local server did not start in the restricted execution environment. The Phase 8 transformation and operation-order measurements are documented above.
#   A u d i o - S t e g a n o g r a p h y - E n c r y p t i o n  
 #   A u d i o - S t e g a n o g r a p h y - E n c r y p t i o n  
 
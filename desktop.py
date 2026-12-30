"""Desktop launcher: runs the FastAPI backend locally and shows it in a native window."""
import json, os, shutil, socket, sys, threading, time, urllib.request
from pathlib import Path

if sys.stdout is None:  # windowed .exe has no console
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")

if not getattr(sys, "frozen", False):
    sys.path.insert(0, str(Path(__file__).resolve().parent / "backend"))

import uvicorn
import main as backend

TITLE = "AUDIO STEGANOGRAPHY"


def free_port(preferred=8765):
    # A fixed port keeps saved settings between launches; fall back if it is busy.
    for port in (preferred, 0):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return s.getsockname()[1]
            except OSError:
                pass
    raise RuntimeError("No free local port.")


def start_server():
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(backend.app, host="127.0.0.1", port=port, log_config=None))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(200):
        if server.started:
            return server, f"http://127.0.0.1:{port}"
        time.sleep(0.05)
    raise RuntimeError("The local server did not start.")


def run():
    server, url = start_server()
    try:
        if "--selftest" in sys.argv:  # checks the server and bundled files, no window
            for path in ("/", "/api/info", "/api/auth/session", "/app.js", "/assets/audio_logo.mp4",
                         "/assets/application_background.mp4"):
                urllib.request.urlopen(url + path, timeout=10).read()
            routes = json.loads(urllib.request.urlopen(url + "/openapi.json", timeout=10).read())["paths"]
            for path in ("/api/watermark/embed", "/api/watermark/extract", "/api/watermark/verify"):
                if path not in routes:
                    raise RuntimeError(f"Missing desktop API route: {path}")
            print("Self-test passed.")
            return
        import webview
        webview.settings["ALLOW_DOWNLOADS"] = True  # enables the Save dialog
        webview.create_window(TITLE, url, width=1280, height=820, min_size=(900, 620),
                              background_color="#04070a")
        data = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "AudioSteganography" / "webview"
        webview.start(private_mode=False, storage_path=str(data))
    finally:
        server.should_exit = True
        shutil.rmtree(backend.ROOT, ignore_errors=True)  # remove temporary audio files


if __name__ == "__main__":
    run()

import logging
import os
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path

from app import create_app
from app.config import DATABASE_PATH
from app.extensions import socketio


def _configure_logging():
    handlers = []
    if getattr(sys, "frozen", False):
        local_app_data = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        log_dir = Path(local_app_data) / "NetworkSentinel"
        log_dir.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_dir / "network_sentinel.log", encoding="utf-8"))
    else:
        handlers.append(logging.StreamHandler())
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers
    )


def _find_free_port(host="127.0.0.1", preferred=5000):
    for port in (preferred, *range(preferred + 1, preferred + 20)):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind((host, port))
                return port
            except OSError:
                continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


def _open_browser_when_ready(url, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            try:
                sock.connect(("127.0.0.1", int(url.rsplit(":", 1)[1].rstrip("/"))))
                webbrowser.open(url)
                return
            except OSError:
                time.sleep(0.25)


def main():
    _configure_logging()
    logger = logging.getLogger("network_sentinel")
    host = os.environ.get("NETWORK_SENTINEL_HOST", "127.0.0.1")
    preferred_port = int(os.environ.get("NETWORK_SENTINEL_PORT", "5000"))
    port = _find_free_port(host, preferred_port)
    no_browser = os.environ.get("NETWORK_SENTINEL_NO_BROWSER", "").lower() in {"1", "true", "yes"}
    url = f"http://{host}:{port}/"

    logger.info("Starting Network Sentinel on %s (database: %s)", url, DATABASE_PATH)
    app = create_app()

    if not no_browser:
        threading.Thread(
            target=_open_browser_when_ready,
            args=(url,),
            daemon=True
        ).start()

    print(f"Network Sentinel is running at {url}")
    print(f"Local database: {DATABASE_PATH}")
    print("Keep this window open while using the console. Press Ctrl+C to stop.")

    socketio.run(
        app,
        host=host,
        port=port,
        use_reloader=False,
        allow_unsafe_werkzeug=True
    )


if __name__ == "__main__":
    main()

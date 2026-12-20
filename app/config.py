import os
import sys
from pathlib import Path


def _is_frozen():
    return bool(getattr(sys, "frozen", False))


def get_resource_root():
    if _is_frozen() and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parents[1]


def get_database_path():
    env_override = os.environ.get("NETWORK_SENTINEL_DB_PATH")
    if env_override:
        db_path = Path(env_override).expanduser().resolve()
        db_path.parent.mkdir(parents=True, exist_ok=True)
        return db_path

    if _is_frozen():
        local_app_data = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        app_dir = Path(local_app_data) / "NetworkSentinel"
        app_dir.mkdir(parents=True, exist_ok=True)
        return app_dir / "network_sentinel.db"

    return Path(__file__).resolve().parents[1] / "data" / "dev_network.db"


PROJECT_ROOT = get_resource_root()
DATABASE_PATH = get_database_path()


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "local-development-key")
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{DATABASE_PATH.as_posix()}"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SOCKETIO_ASYNC_MODE = "threading"
    MONITORING_QUEUE_SIZE = 1024
    MONITORING_STOP_TIMEOUT = 5

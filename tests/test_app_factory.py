from pathlib import Path

from app import create_app
from app.config import DATABASE_PATH


def test_app_factory_initializes_extensions_and_uses_dev_database(tmp_path):
    test_database = tmp_path / "dev_network.db"
    test_database_uri = f"sqlite:///{test_database.as_posix()}"
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": test_database_uri
    })

    assert app.config["TESTING"] is True
    assert app.config["SQLALCHEMY_DATABASE_URI"] == test_database_uri
    assert DATABASE_PATH.name == "dev_network.db"
    assert "sqlalchemy" in app.extensions
    assert "socketio" in app.extensions
    assert test_database.exists()
    assert app.extensions["monitoring_manager"].get_status()["state"] == "stopped"
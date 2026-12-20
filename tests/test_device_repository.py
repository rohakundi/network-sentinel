
import sqlite3

from app.database import device_repository as repo


def test_save_and_retrieve_device(tmp_path, monkeypatch):
    test_db = tmp_path / "test_network.db"

    monkeypatch.setattr(repo, "DATABASE_PATH", test_db)

    device = {
        "ip_address": "192.168.1.10",
        "mac_address": "AA:BB:CC:DD:EE:FF",
        "entry_type": "dynamic",
        "interface_ip": "192.168.1.5"
    }

    repo.save_devices([device])

    saved = repo.get_all_devices()

    assert len(saved) == 1
    assert saved[0]["ip_address"] == "192.168.1.10"
    assert saved[0]["mac_address"] == "AA:BB:CC:DD:EE:FF"


def test_duplicate_device_updates_existing_record(tmp_path, monkeypatch):
    monkeypatch.setattr(
        repo, "DATABASE_PATH", tmp_path / "test_network.db"
    )

    device = {
        "ip_address": "192.168.1.10",
        "mac_address": "AA:BB:CC:DD:EE:FF",
        "entry_type": "dynamic",
        "interface_ip": "192.168.1.5"
    }

    repo.save_devices([device, device])

    assert len(repo.get_all_devices()) == 1


def test_empty_inventory(tmp_path, monkeypatch):
    monkeypatch.setattr(
        repo, "DATABASE_PATH", tmp_path / "empty.db"
    )

    assert repo.get_all_devices() == []

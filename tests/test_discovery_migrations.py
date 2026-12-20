from datetime import datetime, timezone
import sqlite3

from sqlalchemy import inspect

from app import create_app
from app.database.models import ARPMapping, NetworkProfile, SourceObservation
from app.database.migrations import (
    upgrade_phase1_discovery_schema,
    upgrade_phase2_identity_schema
)
from app.extensions import db


def create_test_app(tmp_path):
    database_path = tmp_path / "dev_network.db"
    return create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}"
    })


def test_phase1_schema_adds_discovery_tables_safely(tmp_path):
    app = create_test_app(tmp_path)

    with app.app_context():
        legacy = ARPMapping(
            ip_address="172.16.2.30",
            interface="Legacy Interface",
            mac_address="AA:BB:CC:DD:EE:30",
            first_seen=datetime(2024, 1, 1, tzinfo=timezone.utc),
            last_seen=datetime(2024, 1, 2, tzinfo=timezone.utc),
            is_demo=False
        )
        db.session.add(legacy)
        db.session.commit()
        legacy_id = legacy.id

        upgrade_phase1_discovery_schema()

        preserved = db.session.get(ARPMapping, legacy_id)
        assert preserved.ip_address == "172.16.2.30"
        assert preserved.mac_address == "AA:BB:CC:DD:EE:30"
        assert preserved.interface == "Legacy Interface"
        assert preserved.first_seen.year == 2024
        assert preserved.last_seen.year == 2024

        table_names = set(inspect(db.engine).get_table_names())
        assert "network_profiles" in table_names
        assert "discovered_devices" in table_names
        assert "source_observations" in table_names


def test_phase2_additive_migration_preserves_existing_observations(tmp_path):
    database_path = tmp_path / "phase1.db"
    connection = sqlite3.connect(database_path)
    connection.execute("""
        CREATE TABLE source_observations (
            id INTEGER PRIMARY KEY,
            ip_address VARCHAR(45) NOT NULL,
            mac_address VARCHAR(17),
            interface VARCHAR(255) NOT NULL DEFAULT '',
            hostname VARCHAR(255),
            source_type VARCHAR(50) NOT NULL,
            source_name VARCHAR(255) NOT NULL DEFAULT '',
            network_profile_id INTEGER,
            observed_at DATETIME NOT NULL,
            visibility VARCHAR(100) NOT NULL,
            confidence FLOAT NOT NULL
        )
    """)
    connection.execute("""
        CREATE TABLE network_profiles (
            id INTEGER PRIMARY KEY,
            name VARCHAR(100) NOT NULL,
            network_type VARCHAR(20) NOT NULL DEFAULT 'unknown',
            interface VARCHAR(255) NOT NULL DEFAULT '',
            is_active BOOLEAN NOT NULL DEFAULT 1,
            created_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL
        )
    """)
    connection.execute("""
        INSERT INTO network_profiles (
            id, name, network_type, interface, is_active, created_at, updated_at
        ) VALUES (
            3, 'Existing profile', 'wifi', 'Wi-Fi', 1,
            '2025-01-01 00:00:00', '2025-01-01 00:00:00'
        )
    """)
    connection.execute("""
        INSERT INTO source_observations (
            id, ip_address, mac_address, interface, source_type,
            source_name, observed_at, visibility, confidence
        ) VALUES (
            7, '192.0.2.7', '02:00:00:00:00:07', 'Ethernet',
            'windows_arp_cache', 'Windows ARP cache',
            '2025-02-03 04:05:06', 'arp_cache', 0.75
        )
    """)
    connection.commit()
    connection.close()

    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}"
    })

    with app.app_context():
        existing = db.session.execute(
            db.select(SourceObservation).where(SourceObservation.id == 7)
        ).scalar_one()
        assert existing.ip_address == "192.0.2.7"
        assert existing.observed_at.year == 2025
        assert existing.first_seen == existing.observed_at
        assert existing.last_seen == existing.observed_at
        assert existing.observation_count == 1
        assert existing.network_device_id is None
        profile = db.session.get(NetworkProfile, 3)
        assert profile.name == "Existing profile"
        assert profile.interface == "Wi-Fi"
        assert profile.network_scope is None
        upgrade_phase2_identity_schema()
        db.session.expire_all()
        assert db.session.get(NetworkProfile, 3).name == "Existing profile"
        assert db.session.get(SourceObservation, 7).observation_count == 1

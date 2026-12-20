import sqlite3

from app import create_app
from app.database.models import ARPAlert, ARPMonitoringEvent
from app.extensions import db


def create_legacy_database(database_path):
    connection = sqlite3.connect(database_path)
    connection.executescript("""
        CREATE TABLE arp_monitoring_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            interface TEXT NOT NULL,
            mac_address TEXT NOT NULL,
            previous_mac_address TEXT,
            observed_at TIMESTAMP NOT NULL
        );
        CREATE TABLE arp_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            interface TEXT NOT NULL,
            trusted_mac_address TEXT NOT NULL,
            observed_mac_address TEXT NOT NULL,
            trusted_label TEXT NOT NULL,
            created_at TIMESTAMP NOT NULL,
            FOREIGN KEY(event_id) REFERENCES arp_monitoring_events(id)
        );
        INSERT INTO arp_monitoring_events (
            id, event_type, ip_address, interface, mac_address,
            previous_mac_address, observed_at
        ) VALUES (
            41, 'mapping_change', '192.168.1.141', 'test0',
            'AA:BB:CC:DD:EE:41', 'AA:BB:CC:DD:EE:40',
            '2026-12-08 12:00:00'
        );
        INSERT INTO arp_alerts (
            id, event_id, alert_type, severity, ip_address, interface,
            trusted_mac_address, observed_mac_address, trusted_label, created_at
        ) VALUES (
            51, 41, 'trusted_mapping_mismatch', 'high', '192.168.1.141',
            'test0', 'AA:BB:CC:DD:EE:42', 'AA:BB:CC:DD:EE:41',
            'legacy-device', '2026-12-08 12:00:00'
        );
    """)
    connection.commit()
    connection.close()


def test_phase6_migration_preserves_and_explains_legacy_rows(tmp_path):
    database_path = tmp_path / "dev_network.db"
    create_legacy_database(database_path)
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}"
    })

    with app.app_context():
        event = db.session.get(ARPMonitoringEvent, 41)
        alert = db.session.get(ARPAlert, 51)
        assert event is not None
        assert event.classification == "mapping_change"
        assert "Historical event" in event.reason
        assert alert is not None
        assert alert.ip_address == "192.168.1.141"
        assert alert.expected_mac_address == "AA:BB:CC:DD:EE:42"
        assert alert.previous_mac_address == "AA:BB:CC:DD:EE:40"
        assert "Historical alert" in alert.reason
        assert alert.observed_mac_address == "AA:BB:CC:DD:EE:41"

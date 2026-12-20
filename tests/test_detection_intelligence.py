from app import create_app
from app.database.models import ARPAlert, ARPMonitoringEvent
from app.extensions import db
from app.monitoring.arp_monitor import handle_arp_packet
from app.services.trusted_device_service import add_trusted_device
from scapy.layers.l2 import ARP


def create_test_app(tmp_path):
    database_path = tmp_path / "dev_network.db"
    return create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}"
    })


def synthetic_arp_packet(ip_address, mac_address):
    return ARP(
        op=2,
        psrc=ip_address,
        hwsrc=mac_address,
        pdst="192.168.1.1",
        hwdst="ff:ff:ff:ff:ff:ff"
    )


def test_new_device_and_normal_observation_are_distinguished(tmp_path):
    app = create_test_app(tmp_path)
    packet = synthetic_arp_packet("192.168.1.110", "aa:bb:cc:dd:ee:10")

    first = handle_arp_packet(packet, app, interface="test0")
    repeated = handle_arp_packet(packet, app, interface="test0")

    assert first.event_type == "observation"
    assert first.classification == "new_device"
    assert first.alert_created is False
    assert repeated.classification == "normal_observation"
    with app.app_context():
        events = db.session.execute(
            db.select(ARPMonitoringEvent).order_by(ARPMonitoringEvent.id)
        ).scalars().all()
        assert [event.classification for event in events] == [
            "new_device",
            "normal_observation"
        ]
        assert db.session.execute(db.select(ARPAlert)).scalars().all() == []


def test_untrusted_mapping_change_is_low_anomaly_not_attack(tmp_path):
    app = create_test_app(tmp_path)
    handle_arp_packet(
        synthetic_arp_packet("192.168.1.111", "aa:bb:cc:dd:ee:11"),
        app,
        interface="test0"
    )

    changed = handle_arp_packet(
        synthetic_arp_packet("192.168.1.111", "aa:bb:cc:dd:ee:12"),
        app,
        interface="test0"
    )

    assert changed.event_type == "mapping_change"
    assert changed.classification == "mapping_change"
    assert changed.alert_severity == "low"
    assert "not confirmed malicious activity" in changed.alert_reason
    with app.app_context():
        alert = db.session.execute(db.select(ARPAlert)).scalar_one()
        assert alert.severity == "low"
        assert alert.expected_mac_address is None
        assert alert.previous_mac_address == "AA:BB:CC:DD:EE:11"
        assert "not confirmed malicious activity" in alert.reason


def test_trusted_mismatch_escalates_only_on_mapping_transition(tmp_path):
    app = create_test_app(tmp_path)
    with app.app_context():
        add_trusted_device(
            "192.168.1.112",
            "aa:bb:cc:dd:ee:20",
            interface="test0"
        )

    first_mismatch = handle_arp_packet(
        synthetic_arp_packet("192.168.1.112", "aa:bb:cc:dd:ee:21"),
        app,
        interface="test0"
    )
    repeated = handle_arp_packet(
        synthetic_arp_packet("192.168.1.112", "aa:bb:cc:dd:ee:21"),
        app,
        interface="test0"
    )
    changed_mismatch = handle_arp_packet(
        synthetic_arp_packet("192.168.1.112", "aa:bb:cc:dd:ee:22"),
        app,
        interface="test0"
    )

    assert first_mismatch.classification == "trusted_mismatch"
    assert first_mismatch.alert_severity == "medium"
    assert repeated.alert_created is False
    assert changed_mismatch.classification == "trusted_mismatch"
    assert changed_mismatch.alert_severity == "high"
    with app.app_context():
        alerts = db.session.execute(
            db.select(ARPAlert).order_by(ARPAlert.id)
        ).scalars().all()
        assert [alert.severity for alert in alerts] == ["medium", "high"]
        assert alerts[1].expected_mac_address == "AA:BB:CC:DD:EE:20"
        assert alerts[1].previous_mac_address == "AA:BB:CC:DD:EE:21"
        assert all("not confirmed malicious activity" in alert.reason for alert in alerts)


def test_identical_repeated_mapping_change_does_not_duplicate_alert(tmp_path):
    app = create_test_app(tmp_path)
    handle_arp_packet(
        synthetic_arp_packet("192.168.1.113", "aa:bb:cc:dd:ee:30"),
        app,
        interface="test0"
    )
    first_change = handle_arp_packet(
        synthetic_arp_packet("192.168.1.113", "aa:bb:cc:dd:ee:31"),
        app,
        interface="test0"
    )
    repeated_change = handle_arp_packet(
        synthetic_arp_packet("192.168.1.113", "aa:bb:cc:dd:ee:31"),
        app,
        interface="test0"
    )

    assert first_change.alert_created is True
    assert repeated_change.alert_created is False
    with app.app_context():
        alerts = db.session.execute(db.select(ARPAlert)).scalars().all()
        assert len(alerts) == 1
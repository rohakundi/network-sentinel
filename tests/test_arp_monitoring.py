from app import create_app
from app.database.models import ARPMapping, ARPMonitoringEvent
from app.extensions import db
from app.monitoring.arp_monitor import handle_arp_packet
from scapy.layers.l2 import ARP


def create_test_app(tmp_path):
    database_path = tmp_path / "dev_network.db"
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}"
    })
    with app.app_context():
        db.create_all()
    return app


def synthetic_arp_packet(ip_address, mac_address):
    return ARP(
        op=2,
        psrc=ip_address,
        hwsrc=mac_address,
        pdst="192.168.1.1",
        hwdst="ff:ff:ff:ff:ff:ff"
    )


def test_normal_observation_is_persisted(tmp_path):
    app = create_test_app(tmp_path)

    event = handle_arp_packet(
        synthetic_arp_packet("192.168.1.10", "aa:bb:cc:dd:ee:01"),
        app,
        interface="test0"
    )

    assert event.event_type == "observation"
    assert event.previous_mac_address is None
    with app.app_context():
        mapping = db.session.execute(db.select(ARPMapping)).scalar_one()
        assert mapping.ip_address == "192.168.1.10"
        assert mapping.mac_address == "AA:BB:CC:DD:EE:01"
        assert mapping.interface == "test0"
        assert db.session.execute(
            db.select(ARPMonitoringEvent)
        ).scalar_one().event_type == "observation"


def test_changed_mapping_creates_suspicious_event(tmp_path):
    app = create_test_app(tmp_path)

    handle_arp_packet(
        synthetic_arp_packet("192.168.1.20", "aa:bb:cc:dd:ee:02"),
        app,
        interface="test0"
    )
    changed_event = handle_arp_packet(
        synthetic_arp_packet("192.168.1.20", "aa:bb:cc:dd:ee:03"),
        app,
        interface="test0"
    )

    assert changed_event.event_type == "mapping_change"
    assert changed_event.previous_mac_address == "AA:BB:CC:DD:EE:02"
    assert changed_event.mac_address == "AA:BB:CC:DD:EE:03"
    with app.app_context():
        mapping = db.session.execute(db.select(ARPMapping)).scalar_one()
        assert mapping.mac_address == "AA:BB:CC:DD:EE:03"
        events = db.session.execute(
            db.select(ARPMonitoringEvent).order_by(ARPMonitoringEvent.id)
        ).scalars().all()
        assert [event.event_type for event in events] == [
            "observation",
            "mapping_change"
        ]


def test_repeated_observation_does_not_create_mapping_change(tmp_path):
    app = create_test_app(tmp_path)
    packet = synthetic_arp_packet("192.168.1.30", "aa:bb:cc:dd:ee:04")

    first_event = handle_arp_packet(packet, app, interface="test0")
    repeated_event = handle_arp_packet(packet, app, interface="test0")

    assert first_event.event_type == "observation"
    assert repeated_event.event_type == "observation"
    with app.app_context():
        mappings = db.session.execute(db.select(ARPMapping)).scalars().all()
        events = db.session.execute(
            db.select(ARPMonitoringEvent)
        ).scalars().all()
        assert len(mappings) == 1
        assert len(events) == 2
        assert all(event.event_type == "observation" for event in events)
from app import create_app
from app.database.models import ARPAlert
from app.extensions import db
from app.monitoring.arp_monitor import handle_arp_packet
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


def test_trusted_device_can_be_added_listed_and_removed(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()

    response = client.post("/api/trusted-devices", json={
        "ip_address": "192.168.1.40",
        "mac_address": "aa:bb:cc:dd:ee:40",
        "interface": "test0",
        "label": "gateway"
    })

    assert response.status_code == 201
    device = response.get_json()
    assert device["mac_address"] == "AA:BB:CC:DD:EE:40"
    assert device["label"] == "gateway"
    assert client.get("/api/trusted-devices").get_json()["items"] == [device]

    delete_response = client.delete(
        f"/api/trusted-devices/{device['id']}"
    )

    assert delete_response.status_code == 204
    assert client.get("/api/trusted-devices").get_json()["items"] == []


def test_conflicting_trusted_mapping_is_rejected(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()
    trusted = {
        "ip_address": "192.168.1.41",
        "mac_address": "aa:bb:cc:dd:ee:41",
        "interface": "test0"
    }
    client.post("/api/trusted-devices", json=trusted)

    response = client.post("/api/trusted-devices", json={
        **trusted,
        "mac_address": "aa:bb:cc:dd:ee:42"
    })

    assert response.status_code == 409


def test_trusted_mapping_mismatch_creates_alert_and_history(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()
    client.post("/api/trusted-devices", json={
        "ip_address": "192.168.1.50",
        "mac_address": "aa:bb:cc:dd:ee:50",
        "interface": "test0",
        "label": "workstation"
    })

    event = handle_arp_packet(
        synthetic_arp_packet("192.168.1.50", "aa:bb:cc:dd:ee:99"),
        app,
        interface="test0"
    )

    alerts_response = client.get("/api/alerts")
    events_response = client.get("/api/events")
    alert = alerts_response.get_json()["items"][0]

    assert alerts_response.status_code == 200
    assert alert["event_id"] == event.event_id
    assert alert["alert_type"] == "trusted_mapping_mismatch"
    assert alert["trusted_mac_address"] == "AA:BB:CC:DD:EE:50"
    assert alert["observed_mac_address"] == "AA:BB:CC:DD:EE:99"
    assert alert["trusted_label"] == "workstation"
    assert events_response.get_json()["items"][0]["id"] == event.event_id
    assert events_response.get_json()["items"][0]["event_type"] == "observation"
    with app.app_context():
        assert db.session.execute(db.select(ARPAlert)).scalars().all()


def test_trusted_mapping_match_does_not_create_alert(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()
    client.post("/api/trusted-devices", json={
        "ip_address": "192.168.1.60",
        "mac_address": "aa:bb:cc:dd:ee:60",
        "interface": "test0"
    })

    handle_arp_packet(
        synthetic_arp_packet("192.168.1.60", "aa:bb:cc:dd:ee:60"),
        app,
        interface="test0"
    )

    assert client.get("/api/alerts").get_json()["items"] == []


def test_repeated_trusted_mismatch_keeps_one_alert(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()
    client.post("/api/trusted-devices", json={
        "ip_address": "192.168.1.70",
        "mac_address": "aa:bb:cc:dd:ee:70",
        "interface": "test0"
    })
    packet = synthetic_arp_packet("192.168.1.70", "aa:bb:cc:dd:ee:79")

    first_event = handle_arp_packet(packet, app, interface="test0")
    handle_arp_packet(packet, app, interface="test0")

    alerts = client.get("/api/alerts").get_json()["items"]
    assert len(alerts) == 1
    assert alerts[0]["event_id"] == first_event.event_id


def test_trusting_after_observation_records_existing_mismatch(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()
    observed_event = handle_arp_packet(
        synthetic_arp_packet("192.168.1.80", "aa:bb:cc:dd:ee:89"),
        app,
        interface="test0"
    )

    response = client.post("/api/trusted-devices", json={
        "ip_address": "192.168.1.80",
        "mac_address": "aa:bb:cc:dd:ee:80",
        "interface": "test0"
    })

    alerts = client.get("/api/alerts").get_json()["items"]
    assert response.status_code == 201
    assert len(alerts) == 1
    assert alerts[0]["event_id"] == observed_event.event_id
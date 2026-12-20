from app import create_app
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


def test_dashboard_data_apis_return_empty_state(tmp_path):
    client = create_test_app(tmp_path).test_client()

    devices_response = client.get("/api/devices")
    overview_response = client.get("/api/overview")

    assert devices_response.status_code == 200
    assert devices_response.get_json() == {"items": []}
    assert overview_response.status_code == 200
    overview = overview_response.get_json()
    assert overview["monitoring_status"] == "Waiting for observations"
    assert overview["last_observed_at"] is None
    assert overview["device_count"] == 0
    assert overview["trusted_count"] == 0
    assert overview["alert_count"] == 0
    assert overview["event_count"] == 0
    assert overview["charts"]["trust_distribution"]["values"] == [0, 0, 0]
    assert len(overview["charts"]["events_by_day"]["labels"]) == 7
    assert overview["charts"]["events_by_day"]["values"] == [0] * 7


def test_dashboard_pages_render_for_empty_database(tmp_path):
    client = create_test_app(tmp_path).test_client()
    pages = {
        "/": ("Overview", "No device mappings yet"),
        "/devices": ("Network devices", "No devices observed"),
        "/trusted-devices": ("Trusted devices", "No trusted devices"),
        "/alerts": ("Suspicious alerts", "No alerts match these filters"),
        "/events": ("Event history", "No event history"),
        "/reports": ("Monitoring reports", "Event total")
    }

    for path, (title, empty_state) in pages.items():
        response = client.get(path)
        assert response.status_code == 200
        assert title.encode() in response.data
        assert empty_state.encode() in response.data


def test_dashboard_summary_and_inventory_use_backend_trust_logic(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()
    client.post("/api/trusted-devices", json={
        "ip_address": "192.168.1.10",
        "mac_address": "aa:bb:cc:dd:ee:10",
        "interface": "test0"
    })
    client.post("/api/trusted-devices", json={
        "ip_address": "192.168.1.20",
        "mac_address": "aa:bb:cc:dd:ee:20",
        "interface": "test0"
    })
    handle_arp_packet(
        synthetic_arp_packet("192.168.1.10", "aa:bb:cc:dd:ee:10"),
        app,
        interface="test0"
    )
    handle_arp_packet(
        synthetic_arp_packet("192.168.1.20", "aa:bb:cc:dd:ee:99"),
        app,
        interface="test0"
    )

    overview = client.get("/api/overview").get_json()
    devices = client.get("/api/devices").get_json()["items"]

    assert overview["device_count"] == 2
    assert overview["trusted_count"] == 1
    assert overview["mismatch_count"] == 1
    assert overview["alert_count"] == 1
    assert overview["event_count"] == 2
    assert overview["charts"]["trust_distribution"]["values"] == [1, 0, 1]
    assert [device["trust_status"] for device in devices] == [
        "Trusted",
        "Mismatch"
    ]
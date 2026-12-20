from app import create_app
from app.database.models import ARPAlert, ARPMapping, ARPMonitoringEvent, TrustedDevice
from app.extensions import db
from app.detection.arp_mapping_detector import process_arp_observation
from app.services.trusted_device_service import add_trusted_device


def create_test_app(tmp_path):
    database_path = tmp_path / "dev_network.db"
    return create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}"
    })


def test_demo_load_is_idempotent_and_visible_in_all_views(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()

    first_load = client.post("/api/demo/load")
    repeated_load = client.post("/api/demo/load")

    assert first_load.status_code == 200
    assert first_load.get_json()["loaded"] is True
    assert repeated_load.status_code == 200
    assert repeated_load.get_json()["loaded"] is False
    assert "no duplicates" in repeated_load.get_json()["message"]

    overview = client.get("/api/overview").get_json()
    devices = client.get("/api/devices").get_json()["items"]
    trusted = client.get("/api/trusted-devices").get_json()["items"]
    alerts = client.get("/api/alerts").get_json()["items"]
    events = client.get("/api/events").get_json()["items"]
    report = client.get("/api/report").get_json()

    assert overview["device_count"] == 3
    assert overview["trusted_count"] == 1
    assert overview["untrusted_count"] == 1
    assert overview["mismatch_count"] == 1
    assert overview["event_count"] == 4
    assert overview["alert_count"] == 1
    assert all(device["is_demo"] for device in devices)
    assert len(trusted) == 2
    assert all(device["is_demo"] for device in trusted)
    assert len(alerts) == 1
    assert alerts[0]["event_type"] == "trusted_mismatch"
    assert alerts[0]["severity"] == "Medium"
    assert alerts[0]["expected_mac_address"] == "02:77:42:00:00:31"
    assert alerts[0]["observed_mac_address"] == "02:77:42:00:00:30"
    assert alerts[0]["is_demo"] is True
    assert {event["classification"] for event in events} == {
        "new_device",
        "normal_observation",
        "trusted_mismatch"
    }
    assert all(event["is_demo"] for event in events)
    assert report["event_total"] == 4
    assert report["alert_total"] == 1
    assert report["event_totals"]["new_device"] == 1
    assert report["event_totals"]["normal_observation"] == 2
    assert report["event_totals"]["trusted_mismatch"] == 1
    assert report["severity_totals"]["Medium"] == 1
    assert app.extensions["monitoring_manager"].get_status()["state"] == "stopped"
    dashboard = client.get("/").get_data(as_text=True)
    assert "Load Demo Data" in dashboard
    assert "Clear Demo Data" in dashboard
    assert "No packets are captured, sent, or changed" in dashboard

    for path in ("/", "/devices", "/trusted-devices", "/alerts", "/events", "/reports"):
        assert client.get(path).status_code == 200


def test_clear_demo_removes_only_demo_records(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()
    with app.app_context():
        add_trusted_device(
            "10.77.42.99",
            "02:77:42:00:00:99",
            interface="real0",
            label="Existing device"
        )
        process_arp_observation(
            "10.77.42.99",
            "02:77:42:00:00:98",
            interface="real0"
        )

    assert client.post("/api/demo/load").status_code == 200
    cleared = client.post("/api/demo/clear")

    assert cleared.status_code == 200
    assert cleared.get_json()["cleared"] == {
        "devices": 3,
        "trusted_devices": 2,
        "events": 4,
        "alerts": 1
    }
    devices = client.get("/api/devices").get_json()["items"]
    assert len(devices) == 1
    assert devices[0]["ip_address"] == "10.77.42.99"
    assert devices[0]["mac_address"] == "02:77:42:00:00:98"
    assert devices[0]["interface"] == "real0"
    assert devices[0]["trust_status"] == "Mismatch"
    assert devices[0]["is_demo"] is False
    assert len(client.get("/api/trusted-devices").get_json()["items"]) == 1
    assert client.get("/api/alerts").get_json()["items"][0]["is_demo"] is False
    assert len(client.get("/api/events").get_json()["items"]) == 1
    assert client.get("/api/overview").get_json()["event_count"] == 1
    assert client.post("/api/demo/clear").get_json()["cleared"] == {
        "devices": 0,
        "trusted_devices": 0,
        "events": 0,
        "alerts": 0
    }

    with app.app_context():
        assert db.session.query(ARPMapping).count() == 1
        assert db.session.query(TrustedDevice).count() == 1
        assert db.session.query(ARPMonitoringEvent).count() == 1
        assert db.session.query(ARPAlert).count() == 1


def test_demo_load_refuses_to_reuse_existing_fixture_mapping(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()
    with app.app_context():
        process_arp_observation(
            "10.77.42.10",
            "02:77:42:00:00:10",
            interface="Demo Mode - synthetic only"
        )

    response = client.post("/api/demo/load")

    assert response.status_code == 409
    assert "No records were changed" in response.get_json()["error"]
    assert client.get("/api/events").get_json()["items"][0]["is_demo"] is False


def test_demo_controls_are_local_only(tmp_path):
    client = create_test_app(tmp_path).test_client()

    response = client.post(
        "/api/demo/load",
        environ_base={"REMOTE_ADDR": "192.0.2.50"}
    )

    assert response.status_code == 403

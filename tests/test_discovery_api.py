from app import create_app
from app.database.models import NetworkProfile
from app.extensions import db
from app.services.device_identity_service import record_device_observation
from app.sources.registry import SourceRegistry
from app.sources.base import NetworkObservation

from datetime import datetime, timezone


def create_test_app(tmp_path):
    database_path = tmp_path / "dev_network.db"
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}"
    })
    app.extensions["discovery_registry"] = SourceRegistry()
    app.extensions["discovery_service"]._registry = SourceRegistry()
    return app


def test_discovery_status_and_run_api(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()

    status = client.get("/api/discovery/status")
    assert status.status_code == 200
    assert "limitation" in status.get_json()

    response = client.post("/api/discovery/run", json={})
    assert response.status_code == 202
    assert response.get_json()["persisted"] == 0


def test_discovery_status_handles_registered_sources_without_observations(tmp_path):
    class StatusSource:
        source_type = "synthetic_status"
        source_name = "Synthetic status source"

        def is_available(self):
            return True

    app = create_test_app(tmp_path)
    registry = SourceRegistry()
    registry.register(StatusSource())
    app.extensions["discovery_registry"] = registry
    app.extensions["discovery_service"]._registry = registry

    response = app.test_client().get("/api/discovery/status")

    assert response.status_code == 200
    source = response.get_json()["sources"][0]
    assert source["source_type"] == "synthetic_status"
    assert source["available"] is True
    assert source["last_observation"] is None


def test_discovery_controls_reject_non_loopback_requests(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()
    client.environ_base["REMOTE_ADDR"] = "192.0.2.10"

    response = client.post("/api/discovery/run", json={})

    assert response.status_code == 403


def test_network_profile_api_and_validation(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()

    created = client.post("/api/network-profiles", json={
        "name": "Office Ethernet",
        "network_type": "ethernet",
        "interface": "Ethernet",
        "network_scope": "192.0.2.1",
        "is_active": True
    })
    assert created.status_code == 201
    assert created.get_json()["network_type"] == "ethernet"
    assert created.get_json()["network_scope"] == "192.0.2.1"

    invalid = client.post("/api/network-profiles", json={
        "name": "Invalid",
        "network_type": "cellular"
    })
    assert invalid.status_code == 400
    invalid_scope = client.post("/api/network-profiles", json={
        "name": "Invalid scope",
        "network_scope": "not-an-address"
    })
    assert invalid_scope.status_code == 400

    listed = client.get("/api/network-profiles")
    assert listed.status_code == 200
    assert len(listed.get_json()["items"]) >= 1


def test_discovery_does_not_require_legacy_database(tmp_path):
    app = create_test_app(tmp_path)
    client = app.test_client()
    response = client.get("/api/devices")

    assert response.status_code == 200
    assert response.get_json()["items"] == []


def test_device_api_returns_identity_and_applies_filters(tmp_path):
    app = create_test_app(tmp_path)
    with app.app_context():
        profile = NetworkProfile(
            name="Test Wi-Fi",
            network_type="wifi",
            interface="Wi-Fi",
            is_active=True
        )
        db.session.add(profile)
        db.session.flush()
        record_device_observation(NetworkObservation(
            ip_address="192.0.2.55",
            mac_address="02:00:00:00:00:55",
            interface="Wi-Fi",
            hostname="synthetic-device",
            source_type="windows_arp_cache",
            observed_at=datetime.now(timezone.utc),
            network_profile_id=profile.id,
            visibility="arp_cache",
            confidence=0.8,
            source_name="Windows ARP cache",
            classification="likely_gateway",
            classification_reason="Matches synthetic configured route."
        ))
        db.session.commit()
        profile_id = profile.id

    client = app.test_client()
    response = client.get(
        "/api/devices?type=likely_gateway"
        f"&network_profile_id={profile_id}"
        "&source=windows_arp_cache&confidence=0.7&search=02:00:00:00:00:55"
    )
    assert response.status_code == 200
    device = response.get_json()["items"][0]
    assert device["identity"].startswith("device-")
    assert device["ip_addresses"] == ["192.0.2.55"]
    assert device["classification"] == "likely_gateway"
    assert device["classification_reason"]
    assert device["online_status"] == "unknown"

    assert client.get("/api/devices?confidence=1.5").status_code == 400
    assert client.get("/api/devices?type=router").status_code == 400

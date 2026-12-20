import json
from datetime import datetime, timezone

from sqlalchemy import select

from app import create_app
from app.database.models import (
    ARPMapping,
    DiscoveredDevice,
    NetworkDevice,
    NetworkProfile,
    SourceObservation
)
from app.extensions import db
from app.services.discovery_service import DiscoveryService
from app.sources.base import BaseNetworkSource, NetworkObservation
from app.sources.registry import SourceRegistry


def create_test_app(tmp_path):
    database_path = tmp_path / "dev_network.db"
    return create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}"
    })


class FixtureSource(BaseNetworkSource):
    source_type = "fixture"
    source_name = "Fixture source"

    def __init__(self, observations=None, error=None):
        self._observations = observations or []
        self._error = error

    def is_available(self):
        return True

    def collect(self, network_profile_id=None):
        if self._error:
            raise self._error
        return self._observations


def make_observation(
    ip_address,
    mac_address=None,
    interface="Ethernet",
    network_scope=None
):
    return NetworkObservation(
        ip_address=ip_address,
        mac_address=mac_address,
        interface=interface,
        hostname=None,
        source_type="fixture",
        observed_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        network_profile_id=1,
        visibility="authorized_fixture",
        confidence=0.8,
        source_name="Fixture source",
        network_scope=network_scope
    )


def test_discovery_normalizes_deduplicates_and_persists(tmp_path):
    app = create_test_app(tmp_path)
    registry = SourceRegistry()
    duplicate_a = make_observation("192.168.1.10", "aa-bb-cc-dd-ee-10")
    duplicate_b = make_observation("192.168.1.10", "AA:BB:CC:DD:EE:10")
    registry.register(FixtureSource([duplicate_a, duplicate_b]))
    service = DiscoveryService(app, registry)

    result = service.collect_and_persist()

    assert result["persisted"] == 1
    assert result["sources"][0]["persisted"] == 1
    with app.app_context():
        devices = db.session.execute(
            select(DiscoveredDevice)
        ).scalars().all()
        observations = db.session.execute(
            select(SourceObservation)
        ).scalars().all()
        assert len(devices) == 1
        assert len(observations) == 1
        assert devices[0].mac_address == "AA:BB:CC:DD:EE:10"
        assert devices[0].first_seen == devices[0].last_seen
        assert json.loads(devices[0].source_types) == ["fixture"]


def test_repeated_discovery_aggregates_observations_without_new_devices(tmp_path):
    app = create_test_app(tmp_path)
    registry = SourceRegistry()
    registry.register(FixtureSource([
        make_observation("192.168.1.15", "02:00:00:00:00:15")
    ]))
    service = DiscoveryService(app, registry)

    first_result = service.collect_and_persist()
    second_result = service.collect_and_persist()

    assert first_result["persisted"] == second_result["persisted"] == 1
    with app.app_context():
        device = db.session.execute(select(NetworkDevice)).scalar_one()
        observation = db.session.execute(
            select(SourceObservation)
        ).scalar_one()
        assert device.observation_count == 2
        assert observation.observation_count == 2


def test_auto_profiles_separate_same_interface_across_gateway_contexts(tmp_path):
    app = create_test_app(tmp_path)
    registry = SourceRegistry()
    registry.register(FixtureSource([
        make_observation(
            "192.0.2.10",
            "02:00:00:00:00:10",
            "Ethernet",
            "192.0.2.1"
        ),
        NetworkObservation(
            ip_address="192.0.2.10",
            mac_address="02:00:00:00:00:10",
            interface="Ethernet",
            hostname=None,
            source_type="fixture",
            observed_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            network_profile_id=None,
            visibility="authorized_fixture",
            confidence=0.8,
            source_name="Fixture source",
            network_scope="198.51.100.1"
        )
    ]))
    service = DiscoveryService(app, registry)

    service.collect_and_persist()

    with app.app_context():
        devices = db.session.execute(
            select(NetworkDevice)
        ).scalars().all()
        profiles = db.session.execute(
            select(NetworkProfile).order_by(NetworkProfile.network_scope)
        ).scalars().all()
        assert len(devices) == 2
        assert len(profiles) == 2
        assert {
            profile.network_scope for profile in profiles
        } == {"192.0.2.1", "198.51.100.1"}


def test_discovery_updates_last_seen_without_replacing_legacy_mapping(tmp_path):
    app = create_test_app(tmp_path)
    with app.app_context():
        mapping = ARPMapping(
            ip_address="10.0.0.20",
            interface="Ethernet",
            mac_address="AA:BB:CC:DD:EE:20",
            first_seen=datetime(2025, 1, 1, tzinfo=timezone.utc),
            last_seen=datetime(2025, 1, 1, tzinfo=timezone.utc),
            is_demo=False
        )
        db.session.add(mapping)
        db.session.commit()
        original_id = mapping.id

    observation = make_observation(
        "10.0.0.20",
        "AA:BB:CC:DD:EE:20",
        "Ethernet"
    )
    registry = SourceRegistry()
    registry.register(FixtureSource([observation]))
    service = DiscoveryService(app, registry)
    service.collect_and_persist()

    with app.app_context():
        mapping = db.session.get(ARPMapping, original_id)
        assert mapping.ip_address == "10.0.0.20"
        assert mapping.mac_address == "AA:BB:CC:DD:EE:20"
        assert mapping.last_seen.year == 2026
        assert mapping.source_type == "fixture"


def test_discovery_missing_mac_is_persisted(tmp_path):
    app = create_test_app(tmp_path)
    observation = make_observation("192.168.1.99", None)
    registry = SourceRegistry()
    registry.register(FixtureSource([observation]))
    service = DiscoveryService(app, registry)

    service.collect_and_persist()

    with app.app_context():
        device = db.session.execute(
            select(DiscoveredDevice)
        ).scalar_one()
        assert device.ip_address == "192.168.1.99"
        assert device.mac_address is None


def test_discovery_source_error_is_reported_and_not_raised(tmp_path):
    app = create_test_app(tmp_path)
    registry = SourceRegistry()
    registry.register(FixtureSource(error=PermissionError("denied")))
    service = DiscoveryService(app, registry)

    result = service.collect_and_persist()

    assert result["persisted"] == 0
    assert result["sources"][0]["error"]


def test_unknown_network_profile_is_rejected(tmp_path):
    app = create_test_app(tmp_path)
    service = DiscoveryService(app, SourceRegistry())

    try:
        service.collect_and_persist(network_profile_id=999)
    except ValueError as error:
        assert "network_profile_id" in str(error)
    else:
        raise AssertionError("Unknown profile should fail")

import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app import create_app
from app.database.models import (
    DeviceAddress,
    NetworkDevice,
    NetworkInterface,
    NetworkProfile,
    SourceObservation
)
from app.extensions import db
from app.services.device_identity_service import record_device_observation
from app.services.demo_mode_service import clear_demo_data
from app.sources.base import NetworkObservation
from app.sources.windows_arp_cache_source import parse_windows_default_gateways


def create_test_app(tmp_path):
    database_path = tmp_path / "identity.db"
    return create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}"
    })


def make_profile(name="Test network", interface="Ethernet"):
    profile = NetworkProfile(
        name=name,
        network_type="ethernet",
        interface=interface,
        is_active=True
    )
    db.session.add(profile)
    db.session.flush()
    return profile


def make_observation(
    ip_address="192.0.2.10",
    mac_address="02:00:00:00:00:10",
    interface="Ethernet",
    profile_id=1,
    source_type="windows_arp_cache",
    observed_at=None,
    classification="remote_observed",
    classification_reason="Observed in a synthetic fixture."
):
    return NetworkObservation(
        ip_address=ip_address,
        mac_address=mac_address,
        interface=interface,
        hostname=None,
        source_type=source_type,
        observed_at=observed_at or datetime.now(timezone.utc),
        network_profile_id=profile_id,
        visibility="synthetic_fixture",
        confidence=0.8,
        source_name=source_type,
        classification=classification,
        classification_reason=classification_reason
    )


def record(app, observation, is_demo=False):
    with app.app_context():
        device = record_device_observation(observation, is_demo=is_demo)
        db.session.commit()
        return device.id


def test_repeated_observations_update_one_identity_and_aggregate_history(tmp_path):
    app = create_test_app(tmp_path)
    with app.app_context():
        profile = make_profile()
        first = datetime(2026, 1, 1, tzinfo=timezone.utc)
        second = first + timedelta(days=1)
        observation = make_observation(
            profile_id=profile.id,
            observed_at=first
        )
        record_device_observation(observation)
        record_device_observation(make_observation(
            profile_id=profile.id,
            observed_at=second
        ))
        db.session.commit()

        device = db.session.execute(
            select(NetworkDevice)
        ).scalar_one()
        source_observation = db.session.execute(
            select(SourceObservation)
        ).scalar_one()
        address = db.session.execute(select(DeviceAddress)).scalar_one()

        assert device.observation_count == 2
        assert device.first_seen.replace(tzinfo=timezone.utc) == first
        assert device.last_seen.replace(tzinfo=timezone.utc) == second
        assert source_observation.observation_count == 2
        assert address.observation_count == 2
        assert db.session.execute(
            select(NetworkDevice.id)
        ).all() == [(device.id,)]


def test_same_ip_with_different_macs_remains_separate_devices(tmp_path):
    app = create_test_app(tmp_path)
    with app.app_context():
        profile = make_profile()
        record_device_observation(make_observation(profile_id=profile.id))
        record_device_observation(make_observation(
            profile_id=profile.id,
            mac_address="02:00:00:00:00:11"
        ))
        db.session.commit()

        devices = db.session.execute(select(NetworkDevice)).scalars().all()
        assert len(devices) == 2
        assert {device.last_mac_address for device in devices} == {
            "02:00:00:00:00:10",
            "02:00:00:00:00:11"
        }


def test_same_mac_from_different_sources_merges_with_attribution(tmp_path):
    app = create_test_app(tmp_path)
    with app.app_context():
        profile = make_profile()
        record_device_observation(make_observation(
            profile_id=profile.id,
            source_type="windows_arp_cache"
        ))
        record_device_observation(make_observation(
            profile_id=profile.id,
            source_type="passive_capture"
        ))
        db.session.commit()

        device = db.session.execute(select(NetworkDevice)).scalar_one()
        assert json.loads(device.source_types) == [
            "passive_capture",
            "windows_arp_cache"
        ]
        assert db.session.execute(
            select(SourceObservation)
        ).scalars().all().__len__() == 2


def test_profiles_and_interface_context_prevent_unwarranted_merges(tmp_path):
    app = create_test_app(tmp_path)
    with app.app_context():
        first_profile = make_profile("Network A", "Ethernet")
        second_profile = make_profile("Network B", "Ethernet")
        third_profile = make_profile("Network A, second adapter", "Wi-Fi")
        record_device_observation(make_observation(
            profile_id=first_profile.id
        ))
        record_device_observation(make_observation(
            profile_id=second_profile.id
        ))
        record_device_observation(make_observation(
            profile_id=third_profile.id,
            interface="Wi-Fi"
        ))
        db.session.commit()

        assert db.session.execute(
            select(NetworkDevice)
        ).scalars().all().__len__() == 3


def test_ip_change_retains_addresses_on_same_profile_interface_mac(tmp_path):
    app = create_test_app(tmp_path)
    with app.app_context():
        profile = make_profile()
        first = make_observation(
            ip_address="192.0.2.10",
            profile_id=profile.id,
            observed_at=datetime(2026, 1, 1, tzinfo=timezone.utc)
        )
        second = make_observation(
            ip_address="192.0.2.20",
            profile_id=profile.id,
            observed_at=datetime(2026, 1, 2, tzinfo=timezone.utc)
        )
        record_device_observation(first)
        record_device_observation(second)
        db.session.commit()

        device = db.session.execute(select(NetworkDevice)).scalar_one()
        addresses = db.session.execute(
            select(DeviceAddress).order_by(DeviceAddress.ip_address)
        ).scalars().all()
        assert device.last_ip_address == "192.0.2.20"
        assert [address.ip_address for address in addresses] == [
            "192.0.2.10",
            "192.0.2.20"
        ]
        assert all(address.network_device_id == device.id for address in addresses)


def test_mac_change_does_not_merge_using_ip_alone(tmp_path):
    app = create_test_app(tmp_path)
    with app.app_context():
        profile = make_profile()
        record_device_observation(make_observation(profile_id=profile.id))
        record_device_observation(make_observation(
            profile_id=profile.id,
            mac_address="02:00:00:00:00:99"
        ))
        db.session.commit()

        assert db.session.execute(
            select(NetworkDevice)
        ).scalars().all().__len__() == 2
        assert db.session.execute(
            select(DeviceAddress)
        ).scalars().all().__len__() == 2


def test_observation_without_mac_uses_uncertain_contextual_identity(tmp_path):
    app = create_test_app(tmp_path)
    with app.app_context():
        profile = make_profile()
        observation = make_observation(
            profile_id=profile.id,
            mac_address=None,
            classification="unknown"
        )
        first = record_device_observation(observation)
        again = record_device_observation(observation)
        db.session.commit()

        assert first.id == again.id
        assert first.identity_confidence == "uncertain"
        assert "No MAC" in first.identity_reason


def test_classification_is_explainable_and_gateway_uses_route_evidence(tmp_path):
    app = create_test_app(tmp_path)
    with app.app_context():
        profile = make_profile()
        record_device_observation(make_observation(
            profile_id=profile.id,
            classification="remote_observed",
            classification_reason="Seen in the ARP cache."
        ))
        device = record_device_observation(make_observation(
            profile_id=profile.id,
            source_type="router_api",
            classification="likely_gateway",
            classification_reason="Matches configured default route."
        ))
        db.session.commit()

        assert device.classification == "likely_gateway"
        assert "default route" in device.classification_reason

    routes = """
IPv4 Route Table
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.0.2.1       192.0.2.10     25
"""
    assert parse_windows_default_gateways(routes) == {"192.0.2.1"}
    assert parse_windows_default_gateways(
        "0.0.0.0 0.0.0.0 192.0.2.1 192.0.2.10"
    ) == set()


def test_demo_identity_is_isolated_and_cleanable(tmp_path):
    app = create_test_app(tmp_path)
    with app.app_context():
        profile = make_profile()
        observation = make_observation(profile_id=profile.id)
        live = record_device_observation(observation, is_demo=False)
        demo = record_device_observation(observation, is_demo=True)
        db.session.commit()
        assert live.id != demo.id

        clear_demo_data()

        devices = db.session.execute(select(NetworkDevice)).scalars().all()
        observations = db.session.execute(
            select(SourceObservation)
        ).scalars().all()
        addresses = db.session.execute(select(DeviceAddress)).scalars().all()
        assert len(devices) == len(observations) == len(addresses) == 1
        assert not devices[0].is_demo


def test_network_interface_is_stored_separately_from_device(tmp_path):
    app = create_test_app(tmp_path)
    with app.app_context():
        profile = make_profile()
        record_device_observation(make_observation(profile_id=profile.id))
        db.session.commit()

        assert db.session.execute(select(NetworkInterface)).scalar_one().identifier == "Ethernet"
        assert db.session.execute(select(NetworkDevice)).scalar_one().network_interface_id is not None

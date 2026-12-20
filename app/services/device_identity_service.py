import hashlib
import json
from datetime import timezone

from sqlalchemy import select

from app.database.models import (
    DeviceAddress,
    NetworkDevice,
    NetworkInterface,
    SourceObservation
)
from app.extensions import db


CLASSIFICATIONS = {
    "this_computer",
    "likely_gateway",
    "virtual_interface",
    "remote_observed",
    "unknown"
}
CLASSIFICATION_PRIORITY = {
    "unknown": 0,
    "remote_observed": 1,
    "likely_gateway": 2,
    "this_computer": 3,
    "virtual_interface": 3
}


def _utc(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _identity_parts(observation, is_demo):
    profile = str(observation.network_profile_id or "unassigned")
    interface = observation.interface or "unresolved-interface"
    if observation.mac_address:
        return (
            "mac",
            "demo" if is_demo else "live",
            profile,
            interface.casefold(),
            observation.mac_address
        )
    return (
        "uncertain",
        "demo" if is_demo else "live",
        profile,
        interface.casefold(),
        observation.source_type,
        observation.ip_address
    )


def _identity_key(observation, is_demo):
    parts = "\x1f".join(_identity_parts(observation, is_demo))
    return hashlib.sha256(parts.encode("utf-8")).hexdigest()


def _classification(observation):
    classification = (
        observation.classification
        if observation.classification in CLASSIFICATIONS
        else "unknown"
    )
    reason = observation.classification_reason.strip()
    if not reason:
        reason = "Insufficient evidence for a more specific classification."
    return classification, reason


def _get_or_create_interface(observation, is_demo):
    if not observation.interface:
        return None

    statement = select(NetworkInterface).where(
        NetworkInterface.identifier == observation.interface,
        NetworkInterface.network_profile_id
        == observation.network_profile_id,
        NetworkInterface.is_demo.is_(is_demo)
    )
    network_interface = db.session.execute(statement).scalar_one_or_none()
    if observation.classification == "virtual_interface":
        interface_type = "virtual"
    elif observation.source_type == "windows_interface":
        interface_type = "local"
    else:
        interface_type = "observed"

    if network_interface is None:
        network_interface = NetworkInterface(
            network_profile_id=observation.network_profile_id,
            identifier=observation.interface,
            label=observation.interface,
            interface_type=interface_type,
            mac_address=(
                observation.mac_address
                if observation.source_type == "windows_interface"
                else None
            ),
            last_seen=observation.observed_at,
            is_demo=is_demo
        )
        db.session.add(network_interface)
        db.session.flush()
    else:
        network_interface.last_seen = max(
            _utc(network_interface.last_seen),
            observation.observed_at
        )
        if (
            observation.mac_address
            and observation.source_type == "windows_interface"
        ):
            network_interface.mac_address = observation.mac_address
    return network_interface


def _find_source_observation(device_id, observation, is_demo):
    statement = select(SourceObservation).where(
        SourceObservation.network_device_id == device_id,
        SourceObservation.source_type == observation.source_type,
        SourceObservation.ip_address == observation.ip_address,
        SourceObservation.interface == observation.interface,
        SourceObservation.network_profile_id
        == observation.network_profile_id,
        SourceObservation.is_demo.is_(is_demo)
    )
    if observation.mac_address is None:
        statement = statement.where(SourceObservation.mac_address.is_(None))
    else:
        statement = statement.where(
            SourceObservation.mac_address == observation.mac_address
        )
    return db.session.execute(statement).scalar_one_or_none()


def record_device_observation(observation, is_demo=False):
    """Resolve and record one observation without committing the caller's unit of work."""
    observation = observation.normalized()
    identity_key = _identity_key(observation, is_demo)
    device = db.session.execute(
        select(NetworkDevice).where(
            NetworkDevice.identity_key == identity_key
        )
    ).scalar_one_or_none()
    classification, reason = _classification(observation)
    network_interface = _get_or_create_interface(observation, is_demo)

    if device is None:
        has_mac = observation.mac_address is not None
        device = NetworkDevice(
            identity_key=identity_key,
            identity_confidence="medium" if has_mac else "uncertain",
            identity_reason=(
                "Matched by MAC within the same network profile and interface context."
                if has_mac
                else (
                    "No MAC address was available; grouped only by source, "
                    "profile, interface, and IP, so identity is uncertain."
                )
            ),
            network_profile_id=observation.network_profile_id,
            network_interface_id=(
                network_interface.id if network_interface else None
            ),
            last_ip_address=observation.ip_address,
            last_mac_address=observation.mac_address,
            hostname=observation.hostname,
            classification=classification,
            classification_reason=reason,
            first_seen=observation.observed_at,
            last_seen=observation.observed_at,
            observation_count=0,
            source_types=json.dumps([observation.source_type]),
            confidence=observation.confidence,
            visibility=observation.visibility,
            online_status="unknown",
            is_demo=is_demo
        )
        db.session.add(device)
        db.session.flush()
    else:
        if observation.observed_at < _utc(device.first_seen):
            device.first_seen = observation.observed_at
        if observation.observed_at >= _utc(device.last_seen):
            device.last_seen = observation.observed_at
            device.last_ip_address = observation.ip_address
            device.last_mac_address = observation.mac_address
            if observation.hostname:
                device.hostname = observation.hostname
        if observation.confidence > device.confidence:
            device.confidence = observation.confidence
            device.visibility = observation.visibility
        if (
            CLASSIFICATION_PRIORITY[classification]
            > CLASSIFICATION_PRIORITY.get(device.classification, 0)
        ):
            device.classification = classification
            device.classification_reason = reason
        if device.network_interface_id is None and network_interface:
            device.network_interface_id = network_interface.id
        try:
            source_types = json.loads(device.source_types or "[]")
        except json.JSONDecodeError:
            source_types = []
        if observation.source_type not in source_types:
            source_types.append(observation.source_type)
        device.source_types = json.dumps(sorted(source_types))

    source_observation = _find_source_observation(
        device.id,
        observation,
        is_demo
    )
    if source_observation is None:
        source_observation = SourceObservation(
            network_device_id=device.id,
            ip_address=observation.ip_address,
            mac_address=observation.mac_address,
            interface=observation.interface,
            hostname=observation.hostname,
            source_type=observation.source_type,
            source_name=observation.source_name,
            network_profile_id=observation.network_profile_id,
            observed_at=observation.observed_at,
            first_seen=observation.observed_at,
            last_seen=observation.observed_at,
            observation_count=0,
            visibility=observation.visibility,
            confidence=observation.confidence,
            is_demo=is_demo
        )
        db.session.add(source_observation)
    source_observation.observation_count += 1
    source_observation.first_seen = min(
        _utc(source_observation.first_seen),
        observation.observed_at
    )
    if observation.observed_at >= _utc(source_observation.last_seen):
        source_observation.last_seen = observation.observed_at
        source_observation.observed_at = observation.observed_at
        source_observation.hostname = (
            observation.hostname or source_observation.hostname
        )
        source_observation.source_name = observation.source_name
        source_observation.visibility = observation.visibility
        source_observation.confidence = observation.confidence

    address = db.session.execute(
        select(DeviceAddress).where(
            DeviceAddress.network_device_id == device.id,
            DeviceAddress.ip_address == observation.ip_address,
            DeviceAddress.mac_address == observation.mac_address,
            DeviceAddress.interface == observation.interface,
            DeviceAddress.network_profile_id
            == observation.network_profile_id,
            DeviceAddress.is_demo.is_(is_demo)
        )
    ).scalar_one_or_none()
    if address is None:
        address = DeviceAddress(
            network_device_id=device.id,
            ip_address=observation.ip_address,
            mac_address=observation.mac_address,
            interface=observation.interface,
            network_profile_id=observation.network_profile_id,
            first_seen=observation.observed_at,
            last_seen=observation.observed_at,
            observation_count=0,
            is_demo=is_demo
        )
        db.session.add(address)
    address.observation_count += 1
    address.first_seen = min(
        _utc(address.first_seen),
        observation.observed_at
    )
    if observation.observed_at > _utc(address.last_seen):
        address.last_seen = observation.observed_at

    device.observation_count += 1
    return device

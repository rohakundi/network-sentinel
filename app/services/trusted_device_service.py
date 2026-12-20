from datetime import timezone

from sqlalchemy import select

from app.database.models import ARPAlert, ARPMapping, ARPMonitoringEvent, TrustedDevice
from app.detection.arp_mapping_detector import (
    assess_observation,
    normalize_observation
)
from app.extensions import db


class TrustedDeviceConflictError(Exception):
    pass


def _serialize(device):
    created_at = device.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)

    return {
        "id": device.id,
        "ip_address": device.ip_address,
        "interface": device.interface,
        "mac_address": device.mac_address,
        "label": device.label,
        "created_at": created_at.isoformat(),
        "is_demo": bool(device.is_demo)
    }


def list_trusted_devices():
    devices = db.session.execute(
        select(TrustedDevice).order_by(
            TrustedDevice.ip_address,
            TrustedDevice.interface
        )
    ).scalars().all()
    return [_serialize(device) for device in devices]


def add_trusted_device(
    ip_address,
    mac_address,
    interface=None,
    label="",
    is_demo=False
):
    ip_address, mac_address, interface = normalize_observation(
        ip_address,
        mac_address,
        interface
    )
    if not isinstance(label, str):
        raise ValueError("Label must be a string")
    label = label.strip()
    if len(label) > 100:
        raise ValueError("Label must be 100 characters or fewer")

    existing = db.session.execute(
        select(TrustedDevice).where(
            TrustedDevice.ip_address == ip_address,
            TrustedDevice.interface == interface
        )
    ).scalar_one_or_none()
    if existing is not None:
        if existing.mac_address != mac_address:
            raise TrustedDeviceConflictError(
                "A different MAC address is already trusted for this IP and interface"
            )
        return _serialize(existing), False

    device = TrustedDevice(
        ip_address=ip_address,
        mac_address=mac_address,
        interface=interface,
        label=label,
        is_demo=bool(is_demo)
    )
    db.session.add(device)

    try:
        db.session.flush()
        result = _serialize(device)
        mapping = db.session.execute(
            select(ARPMapping).where(
                ARPMapping.ip_address == ip_address,
                ARPMapping.interface == interface
            )
        ).scalar_one_or_none()
        if mapping is not None and mapping.mac_address != mac_address:
            latest_event = db.session.execute(
                select(ARPMonitoringEvent)
                .where(
                    ARPMonitoringEvent.ip_address == ip_address,
                    ARPMonitoringEvent.interface == interface
                )
                .order_by(ARPMonitoringEvent.id.desc())
                .limit(1)
            ).scalar_one_or_none()
            if latest_event is not None:
                assessment = assess_observation(
                    ip_address,
                    interface,
                    None,
                    mapping.mac_address,
                    mac_address
                )
                duplicate = db.session.execute(
                    select(ARPAlert.id).where(
                        ARPAlert.event_id == latest_event.id,
                        ARPAlert.alert_type == "trusted_mapping_mismatch",
                        ARPAlert.trusted_mac_address == mac_address,
                        ARPAlert.observed_mac_address == mapping.mac_address
                    )
                ).scalar_one_or_none()
                if duplicate is None:
                    db.session.add(ARPAlert(
                        event_id=latest_event.id,
                        alert_type="trusted_mapping_mismatch",
                        severity=assessment["severity"],
                        ip_address=ip_address,
                        interface=interface,
                        trusted_mac_address=mac_address,
                        expected_mac_address=mac_address,
                        observed_mac_address=mapping.mac_address,
                        previous_mac_address=latest_event.previous_mac_address,
                        trusted_label=label,
                        reason=(
                            "Medium: a trusted identity was added after the "
                            "current observed MAC was already present. Verify "
                            "the expected device identity; this is not "
                            "confirmed malicious activity."
                        ),
                        is_demo=bool(is_demo or mapping.is_demo)
                    ))
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise

    return result, True


def remove_trusted_device(device_id):
    device = db.session.get(TrustedDevice, device_id)
    if device is None:
        return False

    db.session.delete(device)
    db.session.commit()
    return True
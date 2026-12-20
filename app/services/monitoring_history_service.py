import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from app.database.models import (
    ARPAlert,
    ARPMapping,
    ARPMonitoringEvent,
    DeviceAddress,
    NetworkDevice,
    NetworkInterface,
    NetworkProfile,
    TrustedDevice
)
from app.extensions import db
from app.services.device_identity_service import CLASSIFICATIONS


def _bounded_limit(limit):
    return max(1, min(int(limit), 500))


def _utc_isoformat(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _parse_source_types(raw_value, fallback=None):
    try:
        parsed = json.loads(raw_value or "[]")
    except (TypeError, json.JSONDecodeError):
        parsed = []
    if not isinstance(parsed, list):
        parsed = []
    result = [str(item) for item in parsed if item]
    if not result and fallback:
        result = [str(fallback)]
    return result


def _fallback_classification(mapping):
    if mapping.is_demo:
        return (
            "unknown",
            "Synthetic Demo Mode record — not a live network observation."
        )
    if mapping.source_type == "windows_interface":
        iface_lower = (mapping.interface or "").lower()
        if any(
            token in iface_lower
            for token in ("virtual", "vethernet", "hyper-v", "wsl", "vmware", "virtualbox", "loopback")
        ):
            return (
                "virtual_interface",
                "Recorded from Windows local interfaces; adapter name indicates a virtual interface."
            )
        return (
            "this_computer",
            "Recorded from Windows local interfaces on this host."
        )
    if mapping.source_type == "windows_arp_cache":
        return (
            "remote_observed",
            "Observed in the local Windows ARP cache; peer identity is unverified."
        )
    return (
        "unknown",
        "Observed mapping; identity evidence is limited."
    )


def _trust_for_mapping(ip_address, mac_address, interface, trusted_by_key, is_demo=False):
    trusted = trusted_by_key.get((ip_address, interface))
    if trusted is None or bool(trusted.is_demo) != bool(is_demo):
        return "Untrusted", None, None
    if mac_address and trusted.mac_address == mac_address:
        return "Trusted", trusted.id, trusted.mac_address
    return "Mismatch", trusted.id, trusted.mac_address


def list_device_inventory(
    classification=None,
    network_profile_id=None,
    source=None,
    min_confidence=None,
    search=None
):
    trusted_devices = db.session.execute(select(TrustedDevice)).scalars().all()
    trusted_by_key = {
        (device.ip_address, device.interface): device
        for device in trusted_devices
    }
    profiles_by_id = {
        profile.id: profile
        for profile in db.session.execute(select(NetworkProfile)).scalars().all()
    }
    interfaces_by_id = {
        iface.id: iface
        for iface in db.session.execute(select(NetworkInterface)).scalars().all()
    }
    addresses = db.session.execute(
        select(DeviceAddress).order_by(DeviceAddress.last_seen.desc(), DeviceAddress.id.desc())
    ).scalars().all()
    addresses_by_device = {}
    for addr in addresses:
        addresses_by_device.setdefault(addr.network_device_id, []).append(addr)

    inventory = []
    represented_keys = set()

    network_devices = db.session.execute(
        select(NetworkDevice).order_by(
            NetworkDevice.is_demo,
            NetworkDevice.last_ip_address,
            NetworkDevice.id
        )
    ).scalars().all()

    for device in network_devices:
        device_addrs = addresses_by_device.get(device.id, [])
        ip_addresses = []
        for addr in device_addrs:
            if addr.ip_address and addr.ip_address not in ip_addresses:
                ip_addresses.append(addr.ip_address)
        if device.last_ip_address and device.last_ip_address not in ip_addresses:
            ip_addresses.insert(0, device.last_ip_address)

        iface_obj = interfaces_by_id.get(device.network_interface_id)
        interface = (
            iface_obj.identifier
            if iface_obj is not None
            else (device_addrs[0].interface if device_addrs else "")
        )
        profile_obj = profiles_by_id.get(device.network_profile_id)
        source_types = _parse_source_types(device.source_types)
        trust_status, trusted_id, trusted_mac = _trust_for_mapping(
            device.last_ip_address,
            device.last_mac_address,
            interface,
            trusted_by_key,
            is_demo=device.is_demo
        )

        for ip_addr in ip_addresses:
            represented_keys.add((
                ip_addr,
                interface,
                (device.last_mac_address or "").upper(),
                bool(device.is_demo)
            ))

        inventory.append({
            "id": device.id,
            "identity": f"device-{device.identity_key[:12]}",
            "identity_confidence": device.identity_confidence,
            "identity_reason": device.identity_reason,
            "ip_address": device.last_ip_address,
            "ip_addresses": ip_addresses,
            "mac_address": device.last_mac_address,
            "interface": interface,
            "hostname": device.hostname,
            "classification": device.classification,
            "classification_reason": device.classification_reason,
            "source_type": source_types[0] if source_types else "unknown",
            "source_types": source_types,
            "network_profile_id": device.network_profile_id,
            "network_profile": profile_obj.name if profile_obj else None,
            "visibility": device.visibility,
            "confidence": device.confidence,
            "online_status": device.online_status,
            "observation_count": device.observation_count,
            "first_seen": _utc_isoformat(device.first_seen),
            "last_seen": _utc_isoformat(device.last_seen),
            "trust_status": trust_status,
            "trusted_device_id": trusted_id,
            "trusted_mac_address": trusted_mac,
            "is_demo": bool(device.is_demo)
        })

    mappings = db.session.execute(
        select(ARPMapping).order_by(ARPMapping.ip_address, ARPMapping.interface)
    ).scalars().all()
    for mapping in mappings:
        key = (
            mapping.ip_address,
            mapping.interface,
            (mapping.mac_address or "").upper(),
            bool(mapping.is_demo)
        )
        if key in represented_keys:
            continue
        trust_status, trusted_id, trusted_mac = _trust_for_mapping(
            mapping.ip_address,
            mapping.mac_address,
            mapping.interface,
            trusted_by_key,
            is_demo=mapping.is_demo
        )
        profile_obj = profiles_by_id.get(mapping.network_profile_id)
        item_classification, item_reason = _fallback_classification(mapping)
        inventory.append({
            "id": mapping.id,
            "identity": f"mapping-{mapping.id}",
            "identity_confidence": "medium" if mapping.mac_address else "uncertain",
            "identity_reason": (
                "Derived from stored ARP mapping record."
                if not mapping.is_demo
                else "Synthetic Demo Mode mapping."
            ),
            "ip_address": mapping.ip_address,
            "ip_addresses": [mapping.ip_address],
            "mac_address": mapping.mac_address,
            "interface": mapping.interface,
            "hostname": mapping.hostname,
            "classification": item_classification,
            "classification_reason": item_reason,
            "source_type": mapping.source_type or "passive_capture",
            "source_types": [mapping.source_type or "passive_capture"],
            "network_profile_id": mapping.network_profile_id,
            "network_profile": profile_obj.name if profile_obj else None,
            "visibility": mapping.visibility or "observed_passively",
            "confidence": mapping.confidence if mapping.confidence is not None else 0.95,
            "online_status": "unknown",
            "observation_count": 1,
            "first_seen": _utc_isoformat(mapping.first_seen),
            "last_seen": _utc_isoformat(mapping.last_seen),
            "trust_status": trust_status,
            "trusted_device_id": trusted_id,
            "trusted_mac_address": trusted_mac,
            "is_demo": bool(mapping.is_demo)
        })

    if classification:
        inventory = [
            item for item in inventory
            if item["classification"] == classification
        ]
    if network_profile_id is not None:
        inventory = [
            item for item in inventory
            if item["network_profile_id"] == network_profile_id
        ]
    if source:
        inventory = [
            item for item in inventory
            if source in (item.get("source_types") or [])
        ]
    if min_confidence is not None:
        inventory = [
            item for item in inventory
            if (item.get("confidence") or 0.0) >= min_confidence
        ]
    if search:
        needle = search.strip().casefold()
        if needle:
            inventory = [
                item for item in inventory
                if any(
                    needle in str(value or "").casefold()
                    for value in (
                        item.get("ip_address"),
                        " ".join(item.get("ip_addresses") or []),
                        item.get("mac_address"),
                        item.get("hostname"),
                        item.get("interface"),
                        item.get("identity"),
                        item.get("network_profile")
                    )
                )
            ]

    return inventory


def get_dashboard_summary():
    inventory = list_device_inventory()
    trust_counts = {
        status: sum(device["trust_status"] == status for device in inventory)
        for status in ("Trusted", "Untrusted", "Mismatch")
    }
    demo_device_count = sum(1 for device in inventory if device["is_demo"])
    live_device_count = len(inventory) - demo_device_count
    alert_count = db.session.scalar(
        select(func.count()).select_from(ARPAlert)
    )
    event_count = db.session.scalar(
        select(func.count()).select_from(ARPMonitoringEvent)
    )
    latest_event = db.session.execute(
        select(ARPMonitoringEvent)
        .order_by(
            ARPMonitoringEvent.observed_at.desc(),
            ARPMonitoringEvent.id.desc()
        )
        .limit(1)
    ).scalar_one_or_none()

    now = datetime.now(timezone.utc)
    if latest_event is None:
        monitoring_status = "Waiting for observations"
        last_observed_at = None
    else:
        last_observed = latest_event.observed_at
        if last_observed.tzinfo is None:
            last_observed = last_observed.replace(tzinfo=timezone.utc)
        monitoring_status = (
            "Recent activity"
            if now - last_observed <= timedelta(minutes=2)
            else "No recent observations"
        )
        last_observed_at = last_observed.isoformat()

    start_date = now.date() - timedelta(days=6)
    event_rows = db.session.execute(
        select(
            func.date(ARPMonitoringEvent.observed_at),
            func.count(ARPMonitoringEvent.id)
        )
        .where(ARPMonitoringEvent.observed_at >= datetime.combine(
            start_date,
            datetime.min.time(),
            tzinfo=timezone.utc
        ))
        .group_by(func.date(ARPMonitoringEvent.observed_at))
    ).all()
    events_by_date = {str(day): count for day, count in event_rows}
    chart_dates = [start_date + timedelta(days=offset) for offset in range(7)]

    return {
        "monitoring_status": monitoring_status,
        "last_observed_at": last_observed_at,
        "device_count": len(inventory),
        "live_device_count": live_device_count,
        "demo_device_count": demo_device_count,
        "trusted_count": trust_counts["Trusted"],
        "untrusted_count": trust_counts["Untrusted"],
        "mismatch_count": trust_counts["Mismatch"],
        "alert_count": alert_count,
        "event_count": event_count,
        "charts": {
            "trust_distribution": {
                "labels": ["Trusted", "Untrusted", "Mismatch"],
                "values": [
                    trust_counts["Trusted"],
                    trust_counts["Untrusted"],
                    trust_counts["Mismatch"]
                ]
            },
            "events_by_day": {
                "labels": [day.isoformat() for day in chart_dates],
                "values": [
                    events_by_date.get(day.isoformat(), 0)
                    for day in chart_dates
                ]
            }
        }
    }


def list_alert_history(
    limit=100,
    severity=None,
    event_type=None,
    start=None,
    end=None
):
    statement = (
        select(ARPAlert, ARPMonitoringEvent.classification)
        .join(ARPMonitoringEvent, ARPAlert.event_id == ARPMonitoringEvent.id)
        .order_by(ARPAlert.created_at.desc(), ARPAlert.id.desc())
    )
    if severity:
        statement = statement.where(
            func.lower(ARPAlert.severity) == severity.lower()
        )
    if event_type:
        statement = statement.where(
            ARPMonitoringEvent.classification == event_type
        )
    if start:
        statement = statement.where(ARPAlert.created_at >= start)
    if end:
        statement = statement.where(ARPAlert.created_at <= end)

    alerts = db.session.execute(
        statement.limit(_bounded_limit(limit))
    ).all()
    return [{
        "id": alert.id,
        "event_id": alert.event_id,
        "alert_type": alert.alert_type,
        "event_type": classification,
        "severity": alert.severity.capitalize(),
        "ip_address": alert.ip_address,
        "interface": alert.interface,
        "trusted_mac_address": (
            alert.expected_mac_address
            or alert.trusted_mac_address
            or None
        ),
        "expected_mac_address": alert.expected_mac_address,
        "previous_mac_address": alert.previous_mac_address,
        "observed_mac_address": alert.observed_mac_address,
        "trusted_label": alert.trusted_label,
        "reason": alert.reason or (
            "Historical alert; no explanation was stored when this alert was created."
        ),
        "created_at": _utc_isoformat(alert.created_at),
        "is_demo": bool(alert.is_demo)
    } for alert, classification in alerts]


def list_event_history(limit=100):
    events = db.session.execute(
        select(ARPMonitoringEvent)
        .order_by(
            ARPMonitoringEvent.observed_at.desc(),
            ARPMonitoringEvent.id.desc()
        )
        .limit(_bounded_limit(limit))
    ).scalars().all()
    return [{
        "id": event.id,
        "event_type": event.event_type,
        "classification": event.classification,
        "reason": event.reason or (
            "Historical event; no explanation was stored when it was recorded."
        ),
        "ip_address": event.ip_address,
        "interface": event.interface,
        "mac_address": event.mac_address,
        "previous_mac_address": event.previous_mac_address,
        "observed_at": _utc_isoformat(event.observed_at),
        "is_demo": bool(event.is_demo)
    } for event in events]

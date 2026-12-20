import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select

from app.database.models import ARPAlert, ARPMapping, ARPMonitoringEvent, TrustedDevice
from app.extensions import db


MAC_ADDRESS_PATTERN = re.compile(r"^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$")


@dataclass(frozen=True)
class ARPObservationResult:
    event_id: int
    event_type: str
    ip_address: str
    interface: str
    mac_address: str
    previous_mac_address: str | None
    observed_at: datetime
    alert_created: bool
    alert_id: int | None
    trusted_mac_address: str | None
    classification: str
    reason: str
    alert_severity: str | None
    alert_reason: str | None
    is_demo: bool = False


def normalize_observation(ip_address, mac_address, interface=None):
    try:
        parsed_ip = ipaddress.ip_address(ip_address)
    except ValueError as error:
        raise ValueError("ARP observations require a valid IPv4 address") from error

    if not isinstance(parsed_ip, ipaddress.IPv4Address):
        raise ValueError("ARP observations require a valid IPv4 address")
    if (
        parsed_ip.is_unspecified
        or parsed_ip.is_loopback
        or parsed_ip.is_multicast
        or parsed_ip.is_reserved
    ):
        raise ValueError("ARP observations require a unicast IPv4 address")

    normalized_mac = str(mac_address).strip().replace("-", ":").upper()
    if not MAC_ADDRESS_PATTERN.fullmatch(normalized_mac):
        raise ValueError("ARP observations require a valid MAC address")
    if int(normalized_mac[:2], 16) & 1:
        raise ValueError("ARP observations require a unicast MAC address")

    normalized_interface = str(interface or "")
    if len(normalized_interface) > 255:
        raise ValueError("Interface identifier must be 255 characters or fewer")

    return str(parsed_ip), normalized_mac, normalized_interface


def assess_observation(
    ip_address,
    interface,
    previous_mac_address,
    observed_mac_address,
    trusted_mac_address
):
    """Apply deterministic, explainable rules without declaring an attack."""
    if previous_mac_address is None:
        if trusted_mac_address is None:
            return {
                "classification": "new_device",
                "reason": (
                    f"First passive IP-to-MAC observation for {ip_address} "
                    f"on {interface or 'the default interface'}; no trusted "
                    "mapping or prior observation exists."
                ),
                "severity": None,
                "alert_reason": None
            }
        if trusted_mac_address == observed_mac_address:
            return {
                "classification": "normal_observation",
                "reason": "The first observed mapping matches the trusted MAC address.",
                "severity": None,
                "alert_reason": None
            }
        return {
            "classification": "trusted_mismatch",
            "reason": (
                f"The first observed MAC {observed_mac_address} differs from "
                f"trusted MAC {trusted_mac_address} for {ip_address}; this is "
                "an anomaly for review, not confirmation of an attack."
            ),
            "severity": "medium",
            "alert_reason": (
                "Medium: first observed mapping conflicts with the configured "
                "trusted identity. Verify the device and network context; "
                "this is not confirmed malicious activity."
            )
        }

    if previous_mac_address != observed_mac_address:
        if (
            trusted_mac_address is not None
            and trusted_mac_address != observed_mac_address
        ):
            return {
                "classification": "trusted_mismatch",
                "reason": (
                    f"The mapping changed from {previous_mac_address} to "
                    f"{observed_mac_address} on "
                    f"{interface or 'the default interface'}, and the "
                    "observed MAC differs from trusted "
                    f"MAC {trusted_mac_address}; this is a high-priority "
                    "anomaly for review, not proof of an attack."
                ),
                "severity": "high",
                "alert_reason": (
                    "High: a mapping transition also conflicts with the "
                    "configured trusted identity. Verify the device, "
                    "interface, and recent network changes; this is not "
                    "confirmed malicious activity."
                )
            }
        if trusted_mac_address is None:
            return {
                "classification": "mapping_change",
                "reason": (
                    f"The MAC changed from {previous_mac_address} to "
                    f"{observed_mac_address} for {ip_address} on "
                    f"{interface or 'the default interface'} without a "
                    "trusted baseline; this is an anomaly, not proof of an attack."
                ),
                "severity": "low",
                "alert_reason": (
                    "Low: an existing IP-to-MAC mapping changed without a "
                    "trusted baseline. Review expected address changes; "
                    "this is not confirmed malicious activity."
                )
            }
        return {
            "classification": "mapping_change",
            "reason": (
                f"The mapping changed from {previous_mac_address} to "
                f"{observed_mac_address} and now matches the configured "
                "trusted MAC; recorded for context without an alert."
            ),
            "severity": None,
            "alert_reason": None
        }

    if (
        trusted_mac_address is not None
        and trusted_mac_address != observed_mac_address
    ):
        return {
            "classification": "trusted_mismatch",
            "reason": (
                f"The repeated observed MAC {observed_mac_address} still "
                f"differs from trusted MAC {trusted_mac_address} for "
                f"{ip_address}; the existing mismatch is recorded without "
                "creating a duplicate alert."
            ),
            "severity": None,
            "alert_reason": None
        }

    return {
        "classification": "normal_observation",
        "reason": "The observed mapping matches the current mapping and any configured trusted MAC.",
        "severity": None,
        "alert_reason": None
    }


def process_arp_observation(
    ip_address,
    mac_address,
    interface=None,
    is_demo=False
):
    """Persist one observed sender mapping and classify any mapping change."""
    ip_address, mac_address, interface = normalize_observation(
        ip_address,
        mac_address,
        interface
    )
    observed_at = datetime.now(timezone.utc)
    mapping = db.session.execute(
        select(ARPMapping).where(
            ARPMapping.ip_address == ip_address,
            ARPMapping.interface == interface
        )
    ).scalar_one_or_none()
    trusted_device = db.session.execute(
        select(TrustedDevice).where(
            TrustedDevice.ip_address == ip_address,
            TrustedDevice.interface == interface
        )
    ).scalar_one_or_none()
    previous_mac_address = mapping.mac_address if mapping is not None else None
    trusted_mac_address = (
        trusted_device.mac_address if trusted_device is not None else None
    )
    assessment = assess_observation(
        ip_address,
        interface,
        previous_mac_address,
        mac_address,
        trusted_mac_address
    )

    event_type = "observation"

    if mapping is None:
        mapping = ARPMapping(
            ip_address=ip_address,
            interface=interface,
            mac_address=mac_address,
            first_seen=observed_at,
            last_seen=observed_at,
            is_demo=bool(is_demo),
            source_type="passive_capture",
            source_name="Passive network capture",
            visibility="observed_passively",
            confidence=0.95
        )
        db.session.add(mapping)
    else:
        mapping.last_seen = observed_at
        if mapping.mac_address != mac_address:
            mapping.mac_address = mac_address
            event_type = "mapping_change"

    event = ARPMonitoringEvent(
        event_type=event_type,
        classification=assessment["classification"],
        reason=assessment["reason"],
        ip_address=ip_address,
        interface=interface,
        mac_address=mac_address,
        previous_mac_address=previous_mac_address,
        observed_at=observed_at,
        is_demo=bool(is_demo)
    )
    db.session.add(event)

    try:
        db.session.flush()
        alert_created = False
        alert_id = None
        alert_severity = assessment["severity"]
        alert_reason = assessment["alert_reason"]
        if alert_severity is not None:
            alert = ARPAlert(
                event_id=event.id,
                alert_type=(
                    "trusted_mapping_mismatch"
                    if trusted_mac_address is not None
                    else "mapping_change_anomaly"
                ),
                severity=alert_severity,
                ip_address=ip_address,
                interface=interface,
                trusted_mac_address=trusted_mac_address or "",
                expected_mac_address=trusted_mac_address,
                observed_mac_address=mac_address,
                previous_mac_address=previous_mac_address,
                trusted_label=(trusted_device.label if trusted_device else ""),
                reason=alert_reason,
                is_demo=bool(is_demo)
            )
            db.session.add(alert)
            db.session.flush()
            alert_created = True
            alert_id = alert.id
        event_id = event.id
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise

    return ARPObservationResult(
        event_id=event_id,
        event_type=event_type,
        ip_address=ip_address,
        interface=interface,
        mac_address=mac_address,
        previous_mac_address=previous_mac_address,
        observed_at=observed_at,
        alert_created=alert_created,
        alert_id=alert_id,
        trusted_mac_address=trusted_mac_address,
        classification=assessment["classification"],
        reason=assessment["reason"],
        alert_severity=alert_severity,
        alert_reason=alert_reason,
        is_demo=bool(is_demo)
    )
from datetime import datetime, timezone

from sqlalchemy import delete, func, select

from app.database.models import (
    ARPAlert,
    ARPMapping,
    ARPMonitoringEvent,
    DeviceAddress,
    DemoModeState,
    DiscoveredDevice,
    NetworkDevice,
    NetworkInterface,
    SourceObservation,
    TrustedDevice
)
from app.detection.arp_mapping_detector import process_arp_observation
from app.extensions import db
from app.services.trusted_device_service import add_trusted_device


DEMO_INTERFACE = "Demo Mode - synthetic only"
DEMO_FIXTURES = (
    {
        "ip_address": "10.77.42.10",
        "mac_address": "02:77:42:00:00:10",
        "kind": "new-and-normal"
    },
    {
        "ip_address": "10.77.42.20",
        "mac_address": "02:77:42:00:00:20",
        "kind": "trusted"
    },
    {
        "ip_address": "10.77.42.30",
        "mac_address": "02:77:42:00:00:30",
        "trusted_mac_address": "02:77:42:00:00:31",
        "kind": "mismatch"
    }
)


class DemoDataConflictError(Exception):
    pass


def _delete_demo_records():
    db.session.execute(
        delete(DeviceAddress).where(DeviceAddress.is_demo.is_(True))
    )
    db.session.execute(
        delete(SourceObservation).where(SourceObservation.is_demo.is_(True))
    )
    db.session.execute(
        delete(NetworkDevice).where(NetworkDevice.is_demo.is_(True))
    )
    db.session.execute(
        delete(NetworkInterface).where(NetworkInterface.is_demo.is_(True))
    )
    db.session.execute(delete(ARPAlert).where(ARPAlert.is_demo.is_(True)))
    db.session.execute(
        delete(ARPMonitoringEvent).where(ARPMonitoringEvent.is_demo.is_(True))
    )
    db.session.execute(delete(ARPMapping).where(ARPMapping.is_demo.is_(True)))
    db.session.execute(
        delete(DiscoveredDevice).where(DiscoveredDevice.is_demo.is_(True))
    )
    db.session.execute(
        delete(TrustedDevice).where(TrustedDevice.is_demo.is_(True))
    )
    db.session.execute(delete(DemoModeState))


def load_demo_data():
    state = db.session.get(DemoModeState, 1)
    if state is not None:
        if state.is_complete:
            return False
        raise DemoDataConflictError(
            "A previous demo-data load did not finish. Clear Demo Data before retrying."
        )

    fixture_keys = {
        fixture["ip_address"] for fixture in DEMO_FIXTURES
    }
    existing_mappings = db.session.execute(
        select(ARPMapping).where(
            ARPMapping.interface == DEMO_INTERFACE,
            ARPMapping.ip_address.in_(fixture_keys)
        )
    ).scalars().all()
    existing_trusted = db.session.execute(
        select(TrustedDevice).where(
            TrustedDevice.interface == DEMO_INTERFACE,
            TrustedDevice.ip_address.in_(fixture_keys)
        )
    ).scalars().all()
    if existing_mappings or existing_trusted:
        raise DemoDataConflictError(
            "Demo fixture addresses already exist on the demo interface. "
            "No records were changed."
        )

    db.session.add(DemoModeState(id=1, is_complete=False))
    db.session.commit()

    new_device = DEMO_FIXTURES[0]
    process_arp_observation(
        new_device["ip_address"],
        new_device["mac_address"],
        interface=DEMO_INTERFACE,
        is_demo=True
    )
    process_arp_observation(
        new_device["ip_address"],
        new_device["mac_address"],
        interface=DEMO_INTERFACE,
        is_demo=True
    )

    trusted_device = DEMO_FIXTURES[1]
    add_trusted_device(
        trusted_device["ip_address"],
        trusted_device["mac_address"],
        interface=DEMO_INTERFACE,
        label="Demo Mode trusted example",
        is_demo=True
    )
    process_arp_observation(
        trusted_device["ip_address"],
        trusted_device["mac_address"],
        interface=DEMO_INTERFACE,
        is_demo=True
    )

    mismatch = DEMO_FIXTURES[2]
    add_trusted_device(
        mismatch["ip_address"],
        mismatch["trusted_mac_address"],
        interface=DEMO_INTERFACE,
        label="Demo Mode mismatch example",
        is_demo=True
    )
    process_arp_observation(
        mismatch["ip_address"],
        mismatch["mac_address"],
        interface=DEMO_INTERFACE,
        is_demo=True
    )

    state = db.session.get(DemoModeState, 1)
    state.is_complete = True
    state.loaded_at = datetime.now(timezone.utc)
    db.session.commit()
    return True


def clear_demo_data():
    counts = {
        "devices": db.session.scalar(
            select(func.count()).select_from(ARPMapping)
            .where(ARPMapping.is_demo.is_(True))
        ),
        "trusted_devices": db.session.scalar(
            select(func.count()).select_from(TrustedDevice)
            .where(TrustedDevice.is_demo.is_(True))
        ),
        "events": db.session.scalar(
            select(func.count()).select_from(ARPMonitoringEvent)
            .where(ARPMonitoringEvent.is_demo.is_(True))
        ),
        "alerts": db.session.scalar(
            select(func.count()).select_from(ARPAlert)
            .where(ARPAlert.is_demo.is_(True))
        )
    }
    _delete_demo_records()
    db.session.commit()
    return counts

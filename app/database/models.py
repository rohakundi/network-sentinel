from datetime import datetime, timezone

from app.extensions import db


class NetworkProfile(db.Model):
    __tablename__ = "network_profiles"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    network_type = db.Column(db.String(20), nullable=False, default="unknown")
    interface = db.Column(db.String(255), nullable=False, default="")
    network_scope = db.Column(db.String(45))
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )


class NetworkInterface(db.Model):
    __tablename__ = "network_interfaces"

    id = db.Column(db.Integer, primary_key=True)
    network_profile_id = db.Column(
        db.Integer,
        db.ForeignKey("network_profiles.id"),
        index=True
    )
    identifier = db.Column(db.String(255), nullable=False)
    label = db.Column(db.String(255), nullable=False, default="")
    interface_type = db.Column(db.String(50), nullable=False, default="observed")
    mac_address = db.Column(db.String(17))
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)
    last_seen = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )


class NetworkDevice(db.Model):
    __tablename__ = "network_devices"

    id = db.Column(db.Integer, primary_key=True)
    identity_key = db.Column(db.String(64), nullable=False, unique=True, index=True)
    identity_confidence = db.Column(db.String(20), nullable=False, default="medium")
    identity_reason = db.Column(db.String(255), nullable=False, default="")
    network_profile_id = db.Column(
        db.Integer,
        db.ForeignKey("network_profiles.id"),
        index=True
    )
    network_interface_id = db.Column(
        db.Integer,
        db.ForeignKey("network_interfaces.id"),
        index=True
    )
    last_ip_address = db.Column(db.String(45), index=True)
    last_mac_address = db.Column(db.String(17), index=True)
    hostname = db.Column(db.String(255))
    classification = db.Column(
        db.String(32),
        nullable=False,
        default="unknown",
        index=True
    )
    classification_reason = db.Column(db.String(500), nullable=False, default="")
    first_seen = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    last_seen = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    observation_count = db.Column(db.Integer, nullable=False, default=1)
    source_types = db.Column(db.Text, nullable=False, default="[]")
    confidence = db.Column(db.Float, nullable=False, default=0.5)
    visibility = db.Column(db.String(100), nullable=False, default="unknown")
    online_status = db.Column(db.String(20), nullable=False, default="unknown")
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)


class DeviceAddress(db.Model):
    __tablename__ = "device_addresses"

    id = db.Column(db.Integer, primary_key=True)
    network_device_id = db.Column(
        db.Integer,
        db.ForeignKey("network_devices.id"),
        nullable=False,
        index=True
    )
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    mac_address = db.Column(db.String(17))
    interface = db.Column(db.String(255), nullable=False, default="")
    network_profile_id = db.Column(
        db.Integer,
        db.ForeignKey("network_profiles.id"),
        index=True
    )
    first_seen = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    last_seen = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    observation_count = db.Column(db.Integer, nullable=False, default=1)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)


class DiscoveredDevice(db.Model):
    __tablename__ = "discovered_devices"

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    mac_address = db.Column(db.String(17))
    interface = db.Column(db.String(255), nullable=False, default="")
    hostname = db.Column(db.String(255))
    source_type = db.Column(db.String(50), nullable=False, index=True)
    source_name = db.Column(db.String(255), nullable=False, default="")
    source_types = db.Column(db.Text, nullable=False, default="[]")
    network_profile_id = db.Column(
        db.Integer,
        db.ForeignKey("network_profiles.id"),
        index=True
    )
    observation_timestamp = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    first_seen = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    last_seen = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    visibility = db.Column(db.String(100), nullable=False, default="unknown")
    confidence = db.Column(db.Float, nullable=False, default=0.5)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)


class SourceObservation(db.Model):
    __tablename__ = "source_observations"

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    mac_address = db.Column(db.String(17))
    interface = db.Column(db.String(255), nullable=False, default="")
    hostname = db.Column(db.String(255))
    source_type = db.Column(db.String(50), nullable=False, index=True)
    source_name = db.Column(db.String(255), nullable=False, default="")
    network_profile_id = db.Column(
        db.Integer,
        db.ForeignKey("network_profiles.id"),
        index=True
    )
    network_device_id = db.Column(
        db.Integer,
        db.ForeignKey("network_devices.id"),
        index=True
    )
    observed_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True
    )
    first_seen = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )
    last_seen = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )
    observation_count = db.Column(db.Integer, nullable=False, default=1)
    visibility = db.Column(db.String(100), nullable=False, default="unknown")
    confidence = db.Column(db.Float, nullable=False, default=0.5)
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)


class DemoModeState(db.Model):
    __tablename__ = "demo_mode_state"

    id = db.Column(db.Integer, primary_key=True)
    is_complete = db.Column(db.Boolean, nullable=False, default=False)
    loaded_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )


class ARPMapping(db.Model):
    __tablename__ = "arp_mappings"
    __table_args__ = (
        db.UniqueConstraint(
            "ip_address",
            "interface",
            name="uq_arp_mapping_ip_interface"
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(15), nullable=False)
    interface = db.Column(db.String(255), nullable=False, default="")
    mac_address = db.Column(db.String(17), nullable=False)
    first_seen = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    last_seen = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)
    hostname = db.Column(db.String(255))
    source_type = db.Column(
        db.String(50),
        nullable=False,
        default="passive_capture"
    )
    source_name = db.Column(
        db.String(255),
        nullable=False,
        default="Passive network capture"
    )
    network_profile_id = db.Column(
        db.Integer,
        db.ForeignKey("network_profiles.id"),
        index=True
    )
    visibility = db.Column(
        db.String(100),
        nullable=False,
        default="observed_passively"
    )
    confidence = db.Column(db.Float, nullable=False, default=0.5)
    last_discovery_at = db.Column(db.DateTime(timezone=True))


class ARPMonitoringEvent(db.Model):
    __tablename__ = "arp_monitoring_events"

    id = db.Column(db.Integer, primary_key=True)
    event_type = db.Column(db.String(32), nullable=False, index=True)
    classification = db.Column(
        db.String(32),
        nullable=False,
        default="normal_observation",
        index=True
    )
    reason = db.Column(db.Text, nullable=False, default="")
    ip_address = db.Column(db.String(15), nullable=False, index=True)
    interface = db.Column(db.String(255), nullable=False, default="")
    mac_address = db.Column(db.String(17), nullable=False)
    previous_mac_address = db.Column(db.String(17))
    observed_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True
    )
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)


class TrustedDevice(db.Model):
    __tablename__ = "trusted_devices"
    __table_args__ = (
        db.UniqueConstraint(
            "ip_address",
            "interface",
            name="uq_trusted_device_ip_interface"
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(15), nullable=False)
    interface = db.Column(db.String(255), nullable=False, default="")
    mac_address = db.Column(db.String(17), nullable=False)
    label = db.Column(db.String(100), nullable=False, default="")
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)


class ARPAlert(db.Model):
    __tablename__ = "arp_alerts"

    id = db.Column(db.Integer, primary_key=True)
    event_id = db.Column(
        db.Integer,
        db.ForeignKey("arp_monitoring_events.id"),
        nullable=False,
        index=True
    )
    alert_type = db.Column(db.String(50), nullable=False, index=True)
    severity = db.Column(db.String(20), nullable=False, default="medium")
    ip_address = db.Column(db.String(15), nullable=False, index=True)
    interface = db.Column(db.String(255), nullable=False, default="")
    trusted_mac_address = db.Column(db.String(17), nullable=False)
    expected_mac_address = db.Column(db.String(17))
    observed_mac_address = db.Column(db.String(17), nullable=False)
    previous_mac_address = db.Column(db.String(17))
    trusted_label = db.Column(db.String(100), nullable=False, default="")
    reason = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True
    )
    is_demo = db.Column(db.Boolean, nullable=False, default=False, index=True)

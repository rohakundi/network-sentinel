import json
from dataclasses import replace
from datetime import timezone

from sqlalchemy import select

from app.database.models import (
    ARPMapping,
    DiscoveredDevice,
    NetworkProfile,
    SourceObservation
)
from app.extensions import db
from app.services.device_identity_service import record_device_observation
from app.services.network_profile_service import profile_for_interface
from app.sources.registry import SourceRegistry
from app.sources.windows_arp_cache_source import WindowsARPCacheSource
from app.sources.windows_interface_source import WindowsInterfaceSource


class NetworkProfileNotFoundError(ValueError):
    pass


def _as_utc(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def create_default_registry():
    registry = SourceRegistry()
    registry.register(WindowsInterfaceSource())
    registry.register(WindowsARPCacheSource())
    return registry


class DiscoveryService:
    def __init__(self, app, registry):
        self._app = app
        self._registry = registry

    def get_status(self):
        status = []
        with self._app.app_context():
            for source in self._registry.list_sources():
                try:
                    available = source.is_available()
                except Exception:
                    available = False
                latest = db.session.execute(
                    select(SourceObservation.observed_at)
                    .where(SourceObservation.source_type == source.source_type)
                    .order_by(
                        SourceObservation.observed_at.desc(),
                        SourceObservation.id.desc()
                    )
                    .limit(1)
                ).scalar_one_or_none()
                status.append({
                    "source_type": source.source_type,
                    "source_name": getattr(source, "source_name", source.source_type),
                    "available": available,
                    "last_observation": (
                        latest.isoformat() if latest is not None else None
                    )
                })
        return status

    def collect_and_persist(self, network_profile_id=None):
        with self._app.app_context():
            if (
                network_profile_id is not None
                and db.session.get(NetworkProfile, network_profile_id) is None
            ):
                raise NetworkProfileNotFoundError(
                    "network_profile_id does not exist"
                )

            results = []
            total = 0
            resolved_profile_ids = set()
            for source in self._registry.list_sources():
                source_result = {
                    "source_type": source.source_type,
                    "source_name": getattr(
                        source,
                        "source_name",
                        source.source_type
                    ),
                    "observed": 0,
                    "persisted": 0,
                    "error": None
                }
                try:
                    with db.session.begin_nested():
                        if not source.is_available():
                            source_result["error"] = (
                                "Source is not available in this environment"
                            )
                        else:
                            observations = source.collect(
                                network_profile_id=network_profile_id
                            )
                            normalized = self._associate_profiles(
                                observations,
                                network_profile_id
                            )
                            resolved_profile_ids.update(
                                item.network_profile_id
                                for item in normalized
                                if item.network_profile_id is not None
                            )
                            normalized = self._normalize_and_deduplicate(
                                normalized
                            )
                            source_result["observed"] = len(normalized)
                            persisted = self._persist(normalized)
                            source_result["persisted"] = persisted
                            total += persisted
                except Exception as error:
                    source_result["error"] = (
                        f"{type(error).__name__}: source discovery failed"
                    )
                results.append(source_result)

            db.session.commit()
            return {
                "network_profile_id": (
                    network_profile_id
                    if network_profile_id is not None
                    else (
                        min(resolved_profile_ids)
                        if len(resolved_profile_ids) == 1
                        else None
                    )
                ),
                "network_profile_ids": sorted(resolved_profile_ids),
                "persisted": total,
                "sources": results
            }

    @staticmethod
    def _associate_profiles(observations, selected_profile_id):
        associated = []
        for observation in observations or []:
            try:
                normalized = observation.normalized()
            except (AttributeError, ValueError, TypeError):
                continue
            if selected_profile_id is not None:
                profile_id = selected_profile_id
            else:
                profile = profile_for_interface(
                    normalized.interface,
                    normalized.network_scope
                )
                profile_id = profile.id
            associated.append(replace(
                normalized,
                network_profile_id=profile_id
            ))
        return associated

    @staticmethod
    def _normalize_and_deduplicate(observations):
        grouped = {}
        for observation in observations or []:
            try:
                normalized = observation.normalized()
            except (AttributeError, ValueError, TypeError):
                continue

            key = (
                normalized.ip_address,
                normalized.mac_address or "",
                normalized.interface,
                normalized.network_profile_id,
                normalized.source_type
            )
            existing = grouped.get(key)
            if existing is None:
                grouped[key] = normalized
                continue

            confidence = max(existing.confidence, normalized.confidence)
            hostname = existing.hostname or normalized.hostname
            observed_at = max(existing.observed_at, normalized.observed_at)
            if normalized.visibility == "arp_cache" and existing.visibility != "arp_cache":
                visibility = normalized.visibility
            else:
                visibility = existing.visibility
            grouped[key] = normalized.__class__(
                ip_address=existing.ip_address,
                mac_address=existing.mac_address,
                interface=existing.interface,
                hostname=hostname,
                source_type=existing.source_type,
                observed_at=observed_at,
                network_profile_id=existing.network_profile_id,
                source_name=existing.source_name,
                visibility=visibility,
                confidence=confidence,
                classification=(
                    normalized.classification
                    if normalized.classification != "unknown"
                    else existing.classification
                ),
                classification_reason=(
                    normalized.classification_reason
                    if normalized.classification != "unknown"
                    else existing.classification_reason
                )
            )

        return list(grouped.values())

    def _persist(self, observations):
        persisted = 0
        for observation in observations:
            record_device_observation(observation)

            device = db.session.execute(
                select(DiscoveredDevice).where(
                    DiscoveredDevice.ip_address == observation.ip_address,
                    DiscoveredDevice.interface == observation.interface,
                    DiscoveredDevice.network_profile_id
                    == observation.network_profile_id,
                    (
                        DiscoveredDevice.mac_address
                        == observation.mac_address
                    )
                )
            ).scalar_one_or_none()

            if device is None:
                device = DiscoveredDevice(
                    ip_address=observation.ip_address,
                    mac_address=observation.mac_address,
                    interface=observation.interface,
                    hostname=observation.hostname,
                    source_type=observation.source_type,
                    source_name=observation.source_name,
                    source_types=json.dumps([observation.source_type]),
                    network_profile_id=observation.network_profile_id,
                    observation_timestamp=observation.observed_at,
                    first_seen=observation.observed_at,
                    last_seen=observation.observed_at,
                    visibility=observation.visibility,
                    confidence=observation.confidence
                )
                db.session.add(device)
            else:
                is_newer = observation.observed_at > _as_utc(
                    device.last_seen
                )
                if device.hostname is None and observation.hostname:
                    device.hostname = observation.hostname
                if observation.confidence > device.confidence:
                    device.confidence = observation.confidence
                    device.visibility = observation.visibility
                if observation.observed_at > _as_utc(
                    device.observation_timestamp
                ):
                    device.observation_timestamp = observation.observed_at
                if observation.observed_at > _as_utc(device.last_seen):
                    device.last_seen = observation.observed_at
                try:
                    source_types = json.loads(device.source_types or "[]")
                except json.JSONDecodeError:
                    source_types = []
                if observation.source_type not in source_types:
                    source_types.append(observation.source_type)
                device.source_types = json.dumps(sorted(source_types))
                if is_newer:
                    device.last_seen = observation.observed_at
                    device.observation_timestamp = observation.observed_at
                    device.source_type = observation.source_type
                    device.source_name = observation.source_name
                    device.visibility = observation.visibility
                if observation.hostname and not device.hostname:
                    device.hostname = observation.hostname

            if observation.mac_address:
                mapping = db.session.execute(
                    select(ARPMapping).where(
                        ARPMapping.ip_address == observation.ip_address,
                        ARPMapping.interface == observation.interface
                    )
                ).scalar_one_or_none()
                if mapping is None:
                    db.session.add(ARPMapping(
                        ip_address=observation.ip_address,
                        interface=observation.interface,
                        mac_address=observation.mac_address,
                        first_seen=observation.observed_at,
                        last_seen=observation.observed_at,
                        is_demo=False,
                        hostname=observation.hostname,
                        source_type=observation.source_type,
                        source_name=observation.source_name,
                        network_profile_id=observation.network_profile_id,
                        visibility=observation.visibility,
                        confidence=observation.confidence,
                        last_discovery_at=observation.observed_at
                    ))
                elif mapping.mac_address.upper() == observation.mac_address:
                    existing_last_seen = mapping.last_seen
                    if existing_last_seen.tzinfo is None:
                        existing_last_seen = existing_last_seen.replace(
                            tzinfo=timezone.utc
                        )
                    if observation.observed_at > existing_last_seen:
                        mapping.last_seen = observation.observed_at
                    mapping.last_discovery_at = observation.observed_at
                    if observation.confidence > mapping.confidence:
                        mapping.source_type = observation.source_type
                        mapping.source_name = observation.source_name
                        mapping.network_profile_id = observation.network_profile_id
                        mapping.visibility = observation.visibility
                        mapping.confidence = observation.confidence
                    if mapping.hostname is None:
                        mapping.hostname = observation.hostname

            persisted += 1

        return persisted

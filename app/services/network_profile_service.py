from datetime import timezone

from sqlalchemy import func, select

from app.database.models import NetworkProfile
from app.extensions import db


class NetworkProfileValidationError(ValueError):
    pass


def ensure_default_profile():
    profile = db.session.execute(
        select(NetworkProfile).where(NetworkProfile.is_active.is_(True))
        .order_by(NetworkProfile.id)
        .limit(1)
    ).scalar_one_or_none()
    if profile is not None:
        return profile

    profile = NetworkProfile(
        name="Local network",
        network_type="unknown",
        interface="",
        is_active=True
    )
    db.session.add(profile)
    db.session.flush()
    return profile


def profile_for_interface(interface, network_scope=None):
    normalized_interface = str(interface or "").strip()
    normalized_scope = str(network_scope or "").strip() or None
    profile = db.session.execute(
        select(NetworkProfile).where(
            NetworkProfile.is_active.is_(True),
            NetworkProfile.interface == normalized_interface,
            NetworkProfile.network_scope == normalized_scope
        ).order_by(NetworkProfile.id).limit(1)
    ).scalar_one_or_none()
    if profile is not None:
        return profile

    existing_count = db.session.scalar(
        select(func.count()).select_from(NetworkProfile)
    ) or 0
    profile_name = (
        "Local network"
        if existing_count == 0
        else f"Local network {existing_count + 1}"
    )
    profile = NetworkProfile(
        name=profile_name,
        network_type="unknown",
        interface=normalized_interface,
        network_scope=normalized_scope,
        is_active=True
    )
    db.session.add(profile)
    db.session.flush()
    return profile


def serialize_profile(profile):
    created_at = profile.created_at
    updated_at = profile.updated_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    if updated_at.tzinfo is None:
        updated_at = updated_at.replace(tzinfo=timezone.utc)
    return {
        "id": profile.id,
        "name": profile.name,
        "network_type": profile.network_type,
        "interface": profile.interface,
        "network_scope": profile.network_scope,
        "is_active": profile.is_active,
        "created_at": created_at.isoformat(),
        "updated_at": updated_at.isoformat()
    }


def list_network_profiles():
    profiles = db.session.execute(
        select(NetworkProfile).order_by(
            NetworkProfile.is_active.desc(),
            NetworkProfile.name,
            NetworkProfile.id
        )
    ).scalars().all()
    return [serialize_profile(profile) for profile in profiles]


def create_network_profile(
    name,
    network_type="unknown",
    interface="",
    is_active=True,
    network_scope=None
):
    name = str(name or "").strip()
    if not name:
        raise NetworkProfileValidationError("Profile name is required")
    if len(name) > 100:
        raise NetworkProfileValidationError(
            "Profile name must be 100 characters or fewer"
        )

    network_type = str(network_type or "unknown").strip().lower()
    if network_type not in {"unknown", "wifi", "ethernet"}:
        raise NetworkProfileValidationError(
            "network_type must be unknown, wifi, or ethernet"
        )

    interface = str(interface or "").strip()
    if len(interface) > 255:
        raise NetworkProfileValidationError(
            "Interface identifier must be 255 characters or fewer"
        )

    network_scope = str(network_scope or "").strip() or None
    if network_scope:
        import ipaddress
        try:
            network_scope = str(ipaddress.ip_address(network_scope))
        except ValueError as error:
            raise NetworkProfileValidationError(
                "network_scope must be a valid IP address"
            ) from error

    if not isinstance(is_active, bool):
        raise NetworkProfileValidationError("is_active must be a boolean")

    profile = NetworkProfile(
        name=name,
        network_type=network_type,
        interface=interface,
        network_scope=network_scope,
        is_active=is_active
    )
    db.session.add(profile)
    db.session.commit()
    return profile

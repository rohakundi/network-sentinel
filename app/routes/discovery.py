import ipaddress

from flask import Blueprint, current_app, jsonify, request
from sqlalchemy import select

from app.services.network_profile_service import (
    NetworkProfileValidationError,
    create_network_profile,
    list_network_profiles
)
from app.services.discovery_service import NetworkProfileNotFoundError
from app.database.models import SourceObservation
from app.extensions import db


discovery_bp = Blueprint("discovery_api", __name__, url_prefix="/api")


def _is_loopback_request():
    try:
        return ipaddress.ip_address(request.remote_addr or "").is_loopback
    except ValueError:
        return False


@discovery_bp.post("/discovery/run")
def run_discovery():
    if not _is_loopback_request():
        return jsonify({
            "error": "Discovery controls are local-only"
        }), 403

    payload = request.get_json(silent=True)
    if payload is not None and not isinstance(payload, dict):
        return jsonify({"error": "A JSON object is required"}), 400

    network_profile_id = (
        payload.get("network_profile_id") if payload else None
    )
    if network_profile_id is not None:
        try:
            network_profile_id = int(network_profile_id)
        except (TypeError, ValueError):
            return jsonify({
                "error": "network_profile_id must be an integer"
            }), 400
        if network_profile_id < 1:
            return jsonify({
                "error": "network_profile_id must be positive"
            }), 400

    service = current_app.extensions["discovery_service"]
    try:
        result = service.collect_and_persist(network_profile_id)
    except NetworkProfileNotFoundError as error:
        return jsonify({"error": str(error)}), 404
    except Exception as error:
        return jsonify({
            "error": f"{type(error).__name__}: Discovery could not be completed"
        }), 503
    return jsonify(result), 202


@discovery_bp.get("/discovery/status")
def discovery_status():
    service = current_app.extensions["discovery_service"]
    observed_source_types = db.session.execute(
        select(SourceObservation.source_type)
        .distinct()
        .order_by(SourceObservation.source_type)
    ).scalars().all()
    return jsonify({
        "sources": service.get_status(),
        "observed_source_types": observed_source_types,
        "limitation": (
            "ARP cache and normal adapter visibility show observed devices only; "
            "they do not provide a complete LAN inventory."
        )
    })


@discovery_bp.get("/network-profiles")
def get_network_profiles():
    return jsonify({"items": list_network_profiles()})


@discovery_bp.post("/network-profiles")
def add_network_profile():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "A JSON object is required"}), 400
    try:
        profile = create_network_profile(
            name=payload.get("name"),
            network_type=payload.get("network_type", "unknown"),
            interface=payload.get("interface", ""),
            is_active=payload.get("is_active", True),
            network_scope=payload.get("network_scope")
        )
    except NetworkProfileValidationError as error:
        return jsonify({"error": str(error)}), 400
    from app.services.network_profile_service import serialize_profile
    return jsonify(serialize_profile(profile)), 201

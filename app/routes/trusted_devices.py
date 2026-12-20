from flask import Blueprint, jsonify, request

from app.services.trusted_device_service import (
    TrustedDeviceConflictError,
    add_trusted_device,
    list_trusted_devices,
    remove_trusted_device
)


trusted_devices_bp = Blueprint(
    "trusted_devices_api",
    __name__,
    url_prefix="/api/trusted-devices"
)


@trusted_devices_bp.get("")
def get_trusted_devices():
    return jsonify({"items": list_trusted_devices()})


@trusted_devices_bp.post("")
def create_trusted_device():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "A JSON object is required"}), 400

    try:
        device, created = add_trusted_device(
            ip_address=payload.get("ip_address"),
            mac_address=payload.get("mac_address"),
            interface=payload.get("interface"),
            label=payload.get("label", "")
        )
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except TrustedDeviceConflictError as error:
        return jsonify({"error": str(error)}), 409

    return jsonify(device), 201 if created else 200


@trusted_devices_bp.delete("/<int:device_id>")
def delete_trusted_device(device_id):
    if not remove_trusted_device(device_id):
        return jsonify({"error": "Trusted device not found"}), 404
    return "", 204
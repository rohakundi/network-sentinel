from flask import Blueprint, jsonify, request

from app.extensions import socketio

from app.services.demo_mode_service import (
    DemoDataConflictError,
    clear_demo_data,
    load_demo_data
)


demo_bp = Blueprint("demo_api", __name__, url_prefix="/api/demo")


def _is_loopback_request():
    import ipaddress

    try:
        return ipaddress.ip_address(request.remote_addr or "").is_loopback
    except ValueError:
        return False


@demo_bp.post("/load")
def load_demo():
    if not _is_loopback_request():
        return jsonify({"error": "Demo controls are local-only"}), 403
    try:
        loaded = load_demo_data()
    except DemoDataConflictError as error:
        return jsonify({"error": str(error)}), 409
    response = jsonify({
        "loaded": loaded,
        "message": (
            "Synthetic demo data loaded."
            if loaded
            else "Demo data is already loaded; no duplicates were created."
        )
    })
    if loaded:
        socketio.emit("demo_data_changed")
    return response


@demo_bp.post("/clear")
def clear_demo():
    if not _is_loopback_request():
        return jsonify({"error": "Demo controls are local-only"}), 403
    counts = clear_demo_data()
    socketio.emit("demo_data_changed")
    return jsonify({
        "cleared": counts,
        "message": "Demo data cleared. Other records were not changed."
    })

import ipaddress
from datetime import datetime, timedelta, timezone

from flask import Blueprint, Response, current_app, jsonify, request

from app.monitoring.monitoring_manager import (
    MonitoringAlreadyActiveError,
    MonitoringError,
    MonitoringInterfaceError,
    MonitoringStopTimeout
)

from app.services.device_identity_service import CLASSIFICATIONS
from app.services.monitoring_history_service import (
    get_dashboard_summary,
    list_alert_history,
    list_device_inventory,
    list_event_history
)
from app.services.reporting_service import (
    export_monitoring_report_csv,
    get_monitoring_report
)


monitoring_bp = Blueprint("monitoring_api", __name__, url_prefix="/api")


def _requested_limit():
    raw_limit = request.args.get("limit", "100")
    try:
        limit = int(raw_limit)
    except ValueError:
        return None
    if not 1 <= limit <= 500:
        return None
    return limit


def _parse_datetime(name):
    raw_value = request.args.get(name)
    if not raw_value:
        return None
    try:
        value = datetime.fromisoformat(raw_value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(f"{name} must be an ISO-8601 datetime") from error
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _report_time_range():
    end = _parse_datetime("end") or datetime.now(timezone.utc)
    start = _parse_datetime("start") or end - timedelta(hours=24)
    if start > end:
        raise ValueError("start must not be later than end")
    return start, end


@monitoring_bp.get("/overview")
def get_overview():
    return jsonify(get_dashboard_summary())


@monitoring_bp.get("/devices")
def get_device_inventory():
    device_type = request.args.get("type") or None
    if device_type and device_type not in CLASSIFICATIONS:
        return jsonify({
            "error": (
                "type must be one of: "
                + ", ".join(sorted(CLASSIFICATIONS))
            )
        }), 400

    raw_profile_id = request.args.get("network_profile_id")
    network_profile_id = None
    if raw_profile_id:
        try:
            network_profile_id = int(raw_profile_id)
        except ValueError:
            return jsonify({
                "error": "network_profile_id must be a positive integer"
            }), 400
        if network_profile_id < 1:
            return jsonify({
                "error": "network_profile_id must be a positive integer"
            }), 400

    raw_confidence = request.args.get("confidence")
    min_confidence = None
    if raw_confidence:
        try:
            min_confidence = float(raw_confidence)
        except ValueError:
            return jsonify({
                "error": "confidence must be a number between 0 and 1"
            }), 400
        if not 0.0 <= min_confidence <= 1.0:
            return jsonify({
                "error": "confidence must be a number between 0 and 1"
            }), 400

    source = request.args.get("source") or None
    search = request.args.get("search") or None

    return jsonify({
        "items": list_device_inventory(
            classification=device_type,
            network_profile_id=network_profile_id,
            source=source,
            min_confidence=min_confidence,
            search=search
        )
    })


def _is_loopback_request():
    try:
        return ipaddress.ip_address(request.remote_addr or "").is_loopback
    except ValueError:
        return False


@monitoring_bp.get("/monitoring/status")
def get_monitoring_status():
    manager = current_app.extensions["monitoring_manager"]
    return jsonify(manager.get_status())


@monitoring_bp.get("/monitoring/interfaces")
def get_monitoring_interfaces():
    manager = current_app.extensions["monitoring_manager"]
    try:
        return jsonify({"interfaces": manager.list_interfaces()})
    except MonitoringInterfaceError as error:
        return jsonify({"error": str(error)}), 503


@monitoring_bp.post("/monitoring/start")
def start_monitoring():
    if not _is_loopback_request():
        return jsonify({"error": "Monitoring controls are local-only"}), 403

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "A JSON object is required"}), 400

    manager = current_app.extensions["monitoring_manager"]
    try:
        status = manager.start(payload.get("interface"))
    except MonitoringAlreadyActiveError as error:
        return jsonify({"error": str(error), "status": manager.get_status()}), 409
    except MonitoringInterfaceError as error:
        return jsonify({"error": str(error)}), 400
    except MonitoringError as error:
        return jsonify({"error": str(error), "status": manager.get_status()}), 503
    return jsonify(status), 202


@monitoring_bp.post("/monitoring/stop")
def stop_monitoring():
    if not _is_loopback_request():
        return jsonify({"error": "Monitoring controls are local-only"}), 403

    manager = current_app.extensions["monitoring_manager"]
    try:
        return jsonify(manager.stop())
    except MonitoringStopTimeout as error:
        return jsonify({
            "error": str(error),
            "status": manager.get_status()
        }), 504
    except MonitoringError as error:
        return jsonify({"error": str(error), "status": manager.get_status()}), 503


@monitoring_bp.get("/alerts")
def get_alert_history():
    limit = _requested_limit()
    if limit is None:
        return jsonify({"error": "limit must be an integer from 1 to 500"}), 400
    severity = request.args.get("severity") or None
    if severity and severity.lower() not in {"low", "medium", "high"}:
        return jsonify({"error": "severity must be Low, Medium, or High"}), 400
    event_type = request.args.get("event_type") or None
    if event_type and event_type not in {
        "new_device",
        "normal_observation",
        "mapping_change",
        "trusted_mismatch"
    }:
        return jsonify({"error": "unsupported event_type filter"}), 400
    try:
        start = _parse_datetime("start")
        end = _parse_datetime("end")
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    if start and end and start > end:
        return jsonify({"error": "start must not be later than end"}), 400
    return jsonify({
        "items": list_alert_history(
            limit,
            severity=severity,
            event_type=event_type,
            start=start,
            end=end
        )
    })


@monitoring_bp.get("/events")
def get_event_history():
    limit = _requested_limit()
    if limit is None:
        return jsonify({"error": "limit must be an integer from 1 to 500"}), 400
    return jsonify({"items": list_event_history(limit)})


@monitoring_bp.get("/report")
def get_report():
    try:
        start, end = _report_time_range()
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    return jsonify(get_monitoring_report(start, end))


@monitoring_bp.get("/report.csv")
def download_report_csv():
    try:
        start, end = _report_time_range()
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    csv_content = export_monitoring_report_csv(start, end)
    return Response(
        csv_content,
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": (
                "attachment; filename=arp-monitoring-report.csv"
            )
        }
    )
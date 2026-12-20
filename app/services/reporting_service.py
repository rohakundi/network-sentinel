import csv
from io import StringIO

from sqlalchemy import func, select

from app.database.models import ARPAlert, ARPMonitoringEvent
from app.extensions import db
from app.services.monitoring_history_service import (
    _utc_isoformat,
    list_alert_history
)


def get_monitoring_report(start, end):
    event_totals = dict(db.session.execute(
        select(
            ARPMonitoringEvent.classification,
            func.count(ARPMonitoringEvent.id)
        )
        .where(
            ARPMonitoringEvent.observed_at >= start,
            ARPMonitoringEvent.observed_at <= end
        )
        .group_by(ARPMonitoringEvent.classification)
    ).all())
    alert_rows = db.session.execute(
        select(func.lower(ARPAlert.severity), func.count(ARPAlert.id))
        .where(ARPAlert.created_at >= start, ARPAlert.created_at <= end)
        .group_by(func.lower(ARPAlert.severity))
    ).all()
    severity_totals = {"Low": 0, "Medium": 0, "High": 0}
    for severity, count in alert_rows:
        title = severity.capitalize()
        severity_totals[title] = count

    event_count = sum(event_totals.values())
    alert_count = sum(severity_totals.values())
    return {
        "time_range": {
            "start": _utc_isoformat(start),
            "end": _utc_isoformat(end)
        },
        "event_total": event_count,
        "alert_total": alert_count,
        "event_totals": event_totals,
        "severity_totals": severity_totals,
        "evidence": list_alert_history(
            limit=500,
            start=start,
            end=end
        )
    }


def _safe_csv_value(value):
    if value is None:
        return ""
    text = str(value)
    if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return f"'{text}"
    return text


def export_monitoring_report_csv(start, end):
    rows = db.session.execute(
        select(ARPMonitoringEvent, ARPAlert)
        .outerjoin(ARPAlert, ARPAlert.event_id == ARPMonitoringEvent.id)
        .where(
            ARPMonitoringEvent.observed_at >= start,
            ARPMonitoringEvent.observed_at <= end
        )
        .order_by(ARPMonitoringEvent.observed_at, ARPMonitoringEvent.id)
        .limit(10000)
    ).all()

    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow([
        "event_id",
        "observed_at",
        "event_type",
        "classification",
        "event_reason",
        "alert_id",
        "severity",
        "alert_type",
        "alert_reason",
        "ip_address",
        "interface",
        "previous_mac_address",
        "expected_mac_address",
        "observed_mac_address"
    ])
    for event, alert in rows:
        writer.writerow([_safe_csv_value(value) for value in (
            event.id,
            _utc_isoformat(event.observed_at),
            event.event_type,
            event.classification,
            event.reason,
            alert.id if alert else None,
            alert.severity.capitalize() if alert else None,
            alert.alert_type if alert else None,
            alert.reason if alert else None,
            event.ip_address,
            event.interface,
            alert.previous_mac_address if alert else event.previous_mac_address,
            alert.expected_mac_address if alert else None,
            event.mac_address
        )])
    return output.getvalue()
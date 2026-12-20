from flask import Blueprint, render_template


dashboard_bp = Blueprint("dashboard", __name__)


def _render_page(template, title, active_page, subtitle):
    return render_template(
        template,
        page_title=title,
        active_page=active_page,
        page_subtitle=subtitle
    )


@dashboard_bp.get("/")
def overview():
    return _render_page(
        "overview.html",
        "Overview",
        "overview",
        "Network visibility at a glance."
    )


@dashboard_bp.get("/devices")
def devices():
    return _render_page(
        "devices.html",
        "Network devices",
        "devices",
        "Observed IP and MAC mappings across monitored interfaces."
    )


@dashboard_bp.get("/trusted-devices")
def trusted_devices():
    return _render_page(
        "trusted_devices.html",
        "Trusted devices",
        "trusted",
        "Expected device identities used to assess observed mappings."
    )


@dashboard_bp.get("/alerts")
def alerts():
    return _render_page(
        "alerts.html",
        "Suspicious alerts",
        "alerts",
        "Trusted mapping mismatches recorded by the monitor."
    )


@dashboard_bp.get("/events")
def events():
    return _render_page(
        "events.html",
        "Event history",
        "events",
        "Recent passive ARP observations and mapping changes."
    )


@dashboard_bp.get("/reports")
def reports():
    return _render_page(
        "reports.html",
        "Monitoring reports",
        "reports",
        "Time-bounded observation totals and alert evidence."
    )


@dashboard_bp.get("/profiles")
def profiles():
    return _render_page(
        "profiles.html",
        "Network profiles",
        "profiles",
        "Organize observations by authorized network context."
    )


@dashboard_bp.get("/settings")
def settings():
    return _render_page(
        "settings.html",
        "Settings",
        "settings",
        "Local visualization preferences and transparency details."
    )
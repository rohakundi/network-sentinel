const SCENE_MODE_KEY = "networkSentinel.sceneMode";
const SCENE_MOTION_KEY = "networkSentinel.reduceMotion";

const escapeHtml = (value) => String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
}[character]));

const formatDate = (value) => {
    if (!value) return "Never";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleString();
};

const humanizeToken = (value, fallback = "Unknown") => (
    String(value || fallback).replaceAll("_", " ")
);

let liveMonitoringStatus = { state: "stopped", running: false };
let socketConnected = false;
let trustChartInstance = null;
let activityChartInstance = null;

async function requestJson(url, options = {}) {
    const response = await fetch(url, {
        headers: { "Content-Type": "application/json", ...options.headers },
        ...options
    });
    const payload = response.status === 204 ? null : await response.json();
    if (!response.ok) throw new Error(payload?.error || `Request failed (${response.status})`);
    return payload;
}

function showFeedback(elementId, message, isError = true) {
    const element = document.getElementById(elementId);
    if (!element) return;
    element.textContent = message;
    element.classList.toggle("text-success", !isError && Boolean(message));
    element.classList.toggle("text-danger", isError && Boolean(message));
}

function renderRows(bodyId, emptyId, rows, columns, renderRow) {
    const body = document.getElementById(bodyId);
    const empty = document.getElementById(emptyId);
    if (!body || !empty) return;
    body.innerHTML = rows.length
        ? rows.map(renderRow).join("")
        : `<tr><td colspan="${columns}" class="border-0 p-0"></td></tr>`;
    empty.hidden = rows.length > 0;
    if (rows.length) body.replaceChildren(...Array.from(body.querySelectorAll("tr")));
    else body.replaceChildren();
}

function eventCell(event) {
    const kind = event.event_type === "mapping_change" ? "kind-change" : "";
    const label = event.event_type === "mapping_change" ? "Mapping change" : "Observation";
    return `<span class="event-kind ${kind}">${label}</span>`;
}

function trustBadge(status) {
    const className = status === "Trusted" ? "trusted" : status === "Mismatch" ? "mismatch" : "untrusted";
    return `<span class="trust-badge ${className}">${escapeHtml(status)}</span>`;
}

function dataOriginBadge(isDemo) {
    return isDemo
        ? '<span class="origin-badge origin-demo">DEMO</span>'
        : '<span class="origin-badge origin-live">LIVE</span>';
}

function renderMonitoringStatus(status) {
    liveMonitoringStatus = status;
    const state = status.state || "stopped";
    const active = ["starting", "running", "stopping"].includes(state);
    const globalStatus = document.getElementById("global-monitor-status");
    const globalDot = document.getElementById("global-monitor-dot");
    if (globalStatus) globalStatus.textContent = `MONITOR ${state.toUpperCase()}`;
    if (globalDot) {
        globalDot.classList.toggle("is-running", state === "running");
        globalDot.classList.toggle("is-failed", state === "failed");
    }

    const localStatus = document.getElementById("monitor-status");
    if (localStatus) {
        const labels = {
            stopped: "Stopped",
            starting: "Starting capture",
            running: "Monitoring live",
            stopping: "Stopping capture",
            failed: "Capture failed"
        };
        localStatus.textContent = labels[state] || "Status unavailable";
    }
    const lastObserved = document.getElementById("last-observed");
    if (lastObserved) {
        lastObserved.textContent = status.last_observed_at
            ? `Last packet ${formatDate(status.last_observed_at)}`
            : state === "running" || state === "starting"
                ? "Waiting for the first valid ARP observation"
                : "No packet observed in this session";
    }
    const mark = document.getElementById("monitor-state-mark");
    if (mark) {
        mark.classList.toggle("status-running", state === "running");
        mark.classList.toggle("status-failed", state === "failed");
        const icons = {
            stopped: "bi-pause-circle",
            starting: "bi-hourglass-split",
            running: "bi-broadcast-pin",
            stopping: "bi-hourglass-bottom",
            failed: "bi-exclamation-triangle"
        };
        mark.innerHTML = `<i class="bi ${icons[state] || icons.stopped}" aria-hidden="true"></i>`;
    }
    const interfaceSelect = document.getElementById("monitoring-interface");
    const startButton = document.getElementById("start-monitoring");
    const stopButton = document.getElementById("stop-monitoring");
    if (interfaceSelect) interfaceSelect.disabled = active;
    if (startButton) startButton.disabled = active || !interfaceSelect?.value;
    if (stopButton) stopButton.disabled = !active;
    if (state === "failed" && status.last_error) {
        showFeedback("monitoring-feedback", status.last_error);
    }
    window.NetworkSentinelScene?.setMonitoringStatus(status);
}

async function refreshMonitoringStatus() {
    try {
        renderMonitoringStatus(await requestJson("/api/monitoring/status"));
    } catch (error) {
        showFeedback("monitoring-feedback", error.message);
    }
}

async function loadMonitoringInterfaces() {
    const select = document.getElementById("monitoring-interface");
    if (!select) return;
    try {
        const payload = await requestJson("/api/monitoring/interfaces");
        select.replaceChildren();
        select.add(new Option("Select an interface", ""));
        for (const interfaceOption of payload.interfaces || []) {
            select.add(new Option(interfaceOption.label, interfaceOption.id));
        }
        if (select.options.length === 1) {
            select.options[0].textContent = "No interfaces available";
        }
        renderMonitoringStatus(liveMonitoringStatus);
    } catch (error) {
        select.replaceChildren(new Option("Interface list unavailable", ""));
        renderMonitoringStatus(liveMonitoringStatus);
        showFeedback("monitoring-feedback", error.message);
    }
}

function showLiveAlert(alert) {
    const notice = document.getElementById("live-alert-notice");
    if (!notice) return;
    const prefix = alert.is_demo ? "[DEMO] " : "";
    notice.textContent = `${prefix}Trusted mapping mismatch for ${alert.ip_address}: observed ${alert.observed_mac_address}, expected ${alert.trusted_mac_address}.`;
    notice.hidden = false;
    window.clearTimeout(showLiveAlert.timeoutId);
    showLiveAlert.timeoutId = window.setTimeout(() => {
        notice.hidden = true;
    }, 12000);
}

function refreshVisiblePage() {
    const page = document.body.dataset.page;
    if (page === "overview") {
        loadOverview();
        window.NetworkSentinelScene?.refresh();
    }
    if (page === "devices") loadDevices();
    if (page === "trusted") loadTrustedDevices();
    if (page === "alerts") loadAlerts();
    if (page === "events") loadEvents();
    if (page === "reports") loadReport();
    if (page === "profiles") loadProfiles();
}

function setupRealtimeUpdates() {
    if (typeof io === "function") {
        const socket = io();
        socket.on("connect", () => {
            socketConnected = true;
            refreshMonitoringStatus();
        });
        socket.on("disconnect", () => {
            socketConnected = false;
        });
        socket.on("monitoring_status", renderMonitoringStatus);
        socket.on("monitoring_update", (payload) => {
            if (payload.status) renderMonitoringStatus(payload.status);
            refreshVisiblePage();
        });
        socket.on("monitoring_alert", showLiveAlert);
        socket.on("demo_data_changed", refreshVisiblePage);
    }
    window.setInterval(async () => {
        if (socketConnected) return;
        await refreshMonitoringStatus();
        if (liveMonitoringStatus.running) {
            refreshVisiblePage();
        }
    }, 3000);
}

function setupMonitoringControls() {
    const startButton = document.getElementById("start-monitoring");
    const stopButton = document.getElementById("stop-monitoring");
    const interfaceSelect = document.getElementById("monitoring-interface");
    if (!startButton || !stopButton || !interfaceSelect) return;

    interfaceSelect.addEventListener("change", () => {
        renderMonitoringStatus(liveMonitoringStatus);
    });

    startButton.addEventListener("click", async () => {
        if (!interfaceSelect.value) {
            showFeedback("monitoring-feedback", "Select an available interface first.");
            return;
        }
        const selectedLabel = interfaceSelect.selectedOptions[0]?.textContent || "selected interface";
        if (!window.confirm(`Start passive ARP monitoring on ${selectedLabel}? Only monitor networks you are authorized to observe.`)) {
            return;
        }
        startButton.disabled = true;
        showFeedback("monitoring-feedback", "");
        try {
            const status = await requestJson("/api/monitoring/start", {
                method: "POST",
                body: JSON.stringify({ interface: interfaceSelect.value })
            });
            renderMonitoringStatus(status);
        } catch (error) {
            showFeedback("monitoring-feedback", error.message);
            await refreshMonitoringStatus();
        }
    });

    stopButton.addEventListener("click", async () => {
        stopButton.disabled = true;
        showFeedback("monitoring-feedback", "");
        try {
            renderMonitoringStatus(await requestJson("/api/monitoring/stop", {
                method: "POST"
            }));
        } catch (error) {
            showFeedback("monitoring-feedback", error.message);
            await refreshMonitoringStatus();
        }
    });
}

function setupDiscoveryControls() {
    const button = document.getElementById("run-discovery");
    if (!button) return;
    const feedbackId = document.getElementById("discovery-feedback")
        ? "discovery-feedback"
        : "monitoring-feedback";

    button.addEventListener("click", async () => {
        button.disabled = true;
        showFeedback(feedbackId, "Running local read-only discovery…", false);
        try {
            const result = await requestJson("/api/discovery/run", {
                method: "POST",
                body: JSON.stringify({})
            });
            const count = result.persisted ?? 0;
            showFeedback(
                feedbackId,
                `Discovery complete · ${count} ${count === 1 ? "observation" : "observations"} processed.`,
                false
            );
            refreshVisiblePage();
        } catch (error) {
            showFeedback(feedbackId, error.message);
        } finally {
            button.disabled = false;
        }
    });
}

function setupDemoControls() {
    const loadButton = document.getElementById("load-demo-data");
    const clearButton = document.getElementById("clear-demo-data");
    if (!loadButton && !clearButton) return;

    loadButton?.addEventListener("click", async () => {
        loadButton.disabled = true;
        showFeedback("demo-feedback", "");
        try {
            const result = await requestJson("/api/demo/load", { method: "POST" });
            showFeedback("demo-feedback", result.message || "Synthetic demo data loaded.", false);
            refreshVisiblePage();
        } catch (error) {
            showFeedback("demo-feedback", error.message);
        } finally {
            loadButton.disabled = false;
        }
    });

    clearButton?.addEventListener("click", async () => {
        clearButton.disabled = true;
        showFeedback("demo-feedback", "");
        try {
            const result = await requestJson("/api/demo/clear", { method: "POST" });
            showFeedback("demo-feedback", result.message || "Demo data cleared.", false);
            refreshVisiblePage();
        } catch (error) {
            showFeedback("demo-feedback", error.message);
        } finally {
            clearButton.disabled = false;
        }
    });
}

async function loadOverview() {
    try {
        const [summary, eventPayload] = await Promise.all([
            requestJson("/api/overview"),
            requestJson("/api/events?limit=5")
        ]);
        const setText = (id, value) => {
            const el = document.getElementById(id);
            if (el) el.textContent = value;
        };
        setText("metric-devices", summary.device_count);
        setText("metric-trusted", summary.trusted_count);
        setText("metric-mismatches", summary.mismatch_count);
        setText("metric-alerts", summary.alert_count);

        const events = eventPayload.items || [];
        renderRows("recent-events-body", "recent-events-empty", events, 6, (event) => `
            <tr class="${event.is_demo ? "row-demo" : ""}">
                <td>${eventCell(event)}</td>
                <td class="mono-cell">${escapeHtml(event.ip_address)}</td>
                <td class="mono-cell">${escapeHtml(event.mac_address)}</td>
                <td>${escapeHtml(event.interface || "Default")}</td>
                <td>${dataOriginBadge(Boolean(event.is_demo))}</td>
                <td>${escapeHtml(formatDate(event.observed_at))}</td>
            </tr>
        `);
        renderOverviewCharts(summary);
    } catch (error) {
        showFeedback("page-feedback", error.message);
    }
}

function renderOverviewCharts(summary) {
    if (typeof Chart === "undefined") return;
    if (trustChartInstance) trustChartInstance.destroy();
    if (activityChartInstance) activityChartInstance.destroy();
    const trust = summary.charts.trust_distribution;
    const trustEmpty = trust.values.every((value) => value === 0);
    const trustEmptyEl = document.getElementById("trust-chart-empty");
    const trustCanvas = document.getElementById("trust-chart");
    if (!trustEmptyEl || !trustCanvas) return;
    trustEmptyEl.hidden = !trustEmpty;
    trustCanvas.hidden = trustEmpty;
    if (!trustEmpty) {
        trustChartInstance = new Chart(trustCanvas, {
            type: "doughnut",
            data: {
                labels: trust.labels,
                datasets: [{ data: trust.values, backgroundColor: ["#37e0bd", "#60a8ff", "#ff657c"], borderWidth: 0, hoverOffset: 4 }]
            },
            options: {
                cutout: "72%",
                maintainAspectRatio: false,
                plugins: { legend: { display: false }, tooltip: { backgroundColor: "#0a1728", padding: 10 } }
            }
        });
    }
    const legend = document.getElementById("trust-legend");
    if (legend) {
        legend.innerHTML = trust.labels.map((label, index) => `
            <span class="legend-item"><span class="legend-dot" style="background:${["#37e0bd", "#60a8ff", "#ff657c"][index]}"></span>${escapeHtml(label)} <strong>${trust.values[index]}</strong></span>
        `).join("");
    }

    const activity = summary.charts.events_by_day;
    const noActivity = activity.values.every((value) => value === 0);
    const activityEmptyEl = document.getElementById("activity-chart-empty");
    const activityCanvas = document.getElementById("activity-chart");
    if (!activityEmptyEl || !activityCanvas) return;
    activityEmptyEl.hidden = !noActivity;
    activityCanvas.hidden = noActivity;
    if (!noActivity) {
        activityChartInstance = new Chart(activityCanvas, {
            type: "line",
            data: {
                labels: activity.labels.map((date) => new Date(`${date}T00:00:00`).toLocaleDateString(undefined, { month: "short", day: "numeric" })),
                datasets: [{ label: "ARP events", data: activity.values, borderColor: "#37e0bd", backgroundColor: "rgba(55,224,189,0.14)", fill: true, tension: 0.32, pointRadius: 3, pointHoverRadius: 5, pointBackgroundColor: "#37e0bd" }]
            },
            options: {
                maintainAspectRatio: false,
                plugins: { legend: { display: false }, tooltip: { backgroundColor: "#0a1728", padding: 10 } },
                scales: {
                    x: { grid: { display: false }, ticks: { color: "#8fb0c4", font: { family: "IBM Plex Mono", size: 10 } }, border: { display: false } },
                    y: { beginAtZero: true, ticks: { precision: 0, color: "#8fb0c4", font: { family: "IBM Plex Mono", size: 10 } }, grid: { color: "rgba(116, 168, 198, 0.12)" }, border: { display: false } }
                }
            }
        });
    }
}

function buildDeviceFilterQuery() {
    const query = new URLSearchParams();
    const form = document.getElementById("devices-filter-form");
    if (!form) return query;
    const values = new FormData(form);
    for (const [key, value] of values.entries()) {
        if (String(value).trim()) query.set(key, String(value).trim());
    }
    return query;
}

async function loadDevices() {
    try {
        const query = buildDeviceFilterQuery();
        const suffix = query.toString();
        const payload = await requestJson(`/api/devices${suffix ? `?${suffix}` : ""}`);
        const devices = payload.items || [];
        document.getElementById("device-count").textContent = `${devices.length} ${devices.length === 1 ? "device" : "devices"}`;
        renderRows("devices-body", "devices-empty", devices, 7, (device) => `
            <tr class="${device.is_demo ? "row-demo" : ""}">
                <td class="mono-cell">${escapeHtml(device.ip_address || "—")}${device.hostname ? `<span class="sub-cell">${escapeHtml(device.hostname)}</span>` : ""}</td>
                <td class="mono-cell">${escapeHtml(device.mac_address || "—")}</td>
                <td>${escapeHtml(device.interface || "Default")}<span class="sub-cell">${escapeHtml(device.network_profile || "Unassigned profile")}</span></td>
                <td>${escapeHtml(humanizeToken(device.classification))}<span class="sub-cell">${Math.round((device.confidence || 0) * 100)}% · ${escapeHtml(humanizeToken(device.visibility))}</span></td>
                <td>${escapeHtml((device.source_types || [device.source_type]).map((s) => humanizeToken(s)).join(", "))}</td>
                <td>${trustBadge(device.trust_status)} ${dataOriginBadge(Boolean(device.is_demo))}</td>
                <td>${escapeHtml(formatDate(device.last_seen))}</td>
            </tr>
        `);
    } catch (error) {
        showFeedback("page-feedback", error.message);
    }
}

function setupDeviceFilters() {
    const form = document.getElementById("devices-filter-form");
    if (!form) return;
    form.addEventListener("submit", (event) => {
        event.preventDefault();
        loadDevices();
    });
    document.getElementById("reset-device-filters")?.addEventListener("click", () => {
        form.reset();
        loadDevices();
    });
}

async function loadTrustedDevices() {
    try {
        const payload = await requestJson("/api/trusted-devices");
        const devices = payload.items || [];
        document.getElementById("trusted-count").textContent = `${devices.length} ${devices.length === 1 ? "entry" : "entries"}`;
        renderRows("trusted-body", "trusted-empty", devices, 4, (device) => `
            <tr class="${device.is_demo ? "row-demo" : ""}">
                <td class="device-id-cell"><strong>${escapeHtml(device.ip_address)} ${device.is_demo ? dataOriginBadge(true) : ""}</strong><small>${escapeHtml(device.mac_address)}</small></td>
                <td>${escapeHtml(device.interface || "Default")}</td>
                <td>${escapeHtml(device.label || "—")}</td>
                <td class="text-end"><button class="btn-remove-trust" type="button" data-remove-trust="${device.id}" aria-label="Remove trust for ${escapeHtml(device.ip_address)}" title="Remove trust"><i class="bi bi-shield-x" aria-hidden="true"></i></button></td>
            </tr>
        `);
    } catch (error) {
        showFeedback("trust-feedback", error.message);
    }
}

function setupTrustedDeviceForm() {
    const form = document.getElementById("trusted-device-form");
    if (!form) return;
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const values = Object.fromEntries(new FormData(form).entries());
        try {
            await requestJson("/api/trusted-devices", {
                method: "POST",
                body: JSON.stringify(values)
            });
            form.reset();
            showFeedback("trust-feedback", "Trusted mapping added.", false);
            await loadTrustedDevices();
        } catch (error) {
            showFeedback("trust-feedback", error.message);
        }
    });

    document.getElementById("trusted-body")?.addEventListener("click", async (event) => {
        const button = event.target.closest("[data-remove-trust]");
        if (!button) return;
        if (!window.confirm("Remove trust for this device mapping?")) return;
        try {
            await requestJson(`/api/trusted-devices/${button.dataset.removeTrust}`, { method: "DELETE" });
            showFeedback("trust-feedback", "Trust removed.", false);
            await loadTrustedDevices();
        } catch (error) {
            showFeedback("trust-feedback", error.message);
        }
    });
}

async function loadAlerts() {
    try {
        const query = buildDateFilterQuery("alerts-filter-form");
        query.set("limit", "500");
        const payload = await requestJson(`/api/alerts?${query.toString()}`);
        const alerts = payload.items || [];
        document.getElementById("alert-count").textContent = `${alerts.length} ${alerts.length === 1 ? "alert" : "alerts"}`;
        renderRows("alerts-body", "alerts-empty", alerts, 7, (alert) => `
            <tr class="${alert.is_demo ? "row-demo" : ""}">
                <td><span class="severity-badge severity-${escapeHtml(alert.severity.toLowerCase())}">${escapeHtml(alert.severity)}</span> ${alert.is_demo ? dataOriginBadge(true) : ""}</td>
                <td>${escapeHtml(alert.event_type.replaceAll("_", " "))}</td>
                <td class="mono-cell">${escapeHtml(alert.ip_address)}<span class="sub-cell">${escapeHtml(alert.interface || "Default")}${alert.trusted_label ? ` · ${escapeHtml(alert.trusted_label)}` : ""}</span></td>
                <td class="mono-cell">${escapeHtml(alert.previous_mac_address || "—")}<span class="sub-cell">Expected ${escapeHtml(alert.expected_mac_address || "not configured")}</span></td>
                <td class="mono-cell">${escapeHtml(alert.observed_mac_address)}</td>
                <td class="reason-cell">${escapeHtml(alert.reason)}</td>
                <td>${escapeHtml(formatDate(alert.created_at))}</td>
            </tr>
        `);
    } catch (error) {
        showFeedback("page-feedback", error.message);
    }
}

function buildDateFilterQuery(formId) {
    const query = new URLSearchParams();
    const form = document.getElementById(formId);
    if (!form) return query;
    const values = new FormData(form);
    for (const [key, value] of values.entries()) {
        if (!value) continue;
        if (key === "start") query.set(key, `${value}T00:00:00Z`);
        else if (key === "end") query.set(key, `${value}T23:59:59.999Z`);
        else query.set(key, value);
    }
    return query;
}

function setupAlertFilters() {
    const form = document.getElementById("alerts-filter-form");
    if (!form) return;
    form.addEventListener("submit", (event) => {
        event.preventDefault();
        loadAlerts();
    });
    document.getElementById("reset-alert-filters")?.addEventListener("click", () => {
        form.reset();
        loadAlerts();
    });
}

function renderReportBreakdown(elementId, values, colors) {
    const element = document.getElementById(elementId);
    if (!element) return;
    const entries = Object.entries(values || {});
    element.innerHTML = entries.length
        ? entries.map(([label, count], index) => `
            <div class="report-breakdown-row">
                <span class="report-breakdown-label"><span class="legend-dot" style="background:${colors[index % colors.length]}"></span>${escapeHtml(label.replaceAll("_", " "))}</span>
                <strong>${count}</strong>
            </div>
        `).join("")
        : `<div class="report-breakdown-empty">No records in this time range</div>`;
}

async function loadReport() {
    try {
        const query = buildDateFilterQuery("report-filter-form");
        const suffix = query.toString();
        const report = await requestJson(`/api/report${suffix ? `?${suffix}` : ""}`);
        document.getElementById("report-event-total").textContent = report.event_total;
        document.getElementById("report-alert-total").textContent = report.alert_total;
        document.getElementById("report-high-total").textContent = report.severity_totals.High || 0;
        document.getElementById("report-other-total").textContent = (
            (report.severity_totals.Low || 0) + (report.severity_totals.Medium || 0)
        );
        document.getElementById("report-window").textContent = (
            `${formatDate(report.time_range.start)} to ${formatDate(report.time_range.end)} (UTC)`
        );
        renderReportBreakdown("report-severity-breakdown", report.severity_totals, ["#ff657c", "#f0b454", "#37e0bd"]);
        renderReportBreakdown("report-event-breakdown", report.event_totals, ["#37e0bd", "#60a8ff", "#f0b454", "#ff657c"]);
        const evidence = report.evidence || [];
        document.getElementById("report-evidence-count").textContent = `${evidence.length} entries`;
        renderRows("report-evidence-body", "report-evidence-empty", evidence, 6, (alert) => `
            <tr class="${alert.is_demo ? "row-demo" : ""}">
                <td><span class="severity-badge severity-${escapeHtml(alert.severity.toLowerCase())}">${escapeHtml(alert.severity)}</span> ${alert.is_demo ? dataOriginBadge(true) : ""}</td>
                <td>${escapeHtml(alert.event_type.replaceAll("_", " "))}</td>
                <td class="mono-cell">${escapeHtml(alert.ip_address)}<span class="sub-cell">${escapeHtml(alert.interface || "Default")}</span></td>
                <td class="mono-cell">${escapeHtml(alert.expected_mac_address || "—")}</td>
                <td class="mono-cell">${escapeHtml(alert.observed_mac_address)}</td>
                <td class="reason-cell">${escapeHtml(alert.reason)}</td>
            </tr>
        `);
        document.getElementById("report-csv-link").href = `/api/report.csv${suffix ? `?${suffix}` : ""}`;
    } catch (error) {
        showFeedback("report-feedback", error.message);
    }
}

function setupReportFilters() {
    const form = document.getElementById("report-filter-form");
    if (!form) return;
    form.addEventListener("submit", (event) => {
        event.preventDefault();
        loadReport();
    });
}

async function loadEvents() {
    try {
        const payload = await requestJson("/api/events?limit=500");
        const events = payload.items || [];
        document.getElementById("event-count").textContent = `${events.length} ${events.length === 1 ? "event" : "events"}`;
        renderRows("events-body", "events-empty", events, 6, (event) => `
            <tr class="${event.is_demo ? "row-demo" : ""}">
                <td>${eventCell(event)} ${event.is_demo ? dataOriginBadge(true) : ""}</td>
                <td class="mono-cell">${escapeHtml(event.ip_address)}</td>
                <td class="mono-cell">${escapeHtml(event.mac_address)}</td>
                <td class="mono-cell">${escapeHtml(event.previous_mac_address || "—")}</td>
                <td>${escapeHtml(event.interface || "Default")}</td>
                <td>${escapeHtml(formatDate(event.observed_at))}</td>
            </tr>
        `);
    } catch (error) {
        showFeedback("page-feedback", error.message);
    }
}

async function loadProfiles() {
    try {
        const payload = await requestJson("/api/network-profiles");
        const profiles = payload.items || [];
        document.getElementById("profile-count").textContent = `${profiles.length} ${profiles.length === 1 ? "profile" : "profiles"}`;
        renderRows("profiles-body", "profiles-empty", profiles, 5, (profile) => `
            <tr>
                <td><strong>${escapeHtml(profile.name)}</strong></td>
                <td>${escapeHtml(humanizeToken(profile.network_type))}</td>
                <td class="mono-cell">${escapeHtml(profile.interface || "Any interface")}</td>
                <td class="mono-cell">${escapeHtml(profile.network_scope || "—")}</td>
                <td><span class="trust-badge ${profile.is_active ? "trusted" : "untrusted"}">${profile.is_active ? "Active" : "Inactive"}</span></td>
            </tr>
        `);
    } catch (error) {
        showFeedback("profile-feedback", error.message);
    }
}

function setupProfileForm() {
    const form = document.getElementById("network-profile-form");
    if (!form) return;
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const values = Object.fromEntries(new FormData(form).entries());
        try {
            await requestJson("/api/network-profiles", {
                method: "POST",
                body: JSON.stringify({
                    name: values.name,
                    network_type: values.network_type,
                    interface: values.interface || "",
                    network_scope: values.network_scope || null,
                    is_active: true
                })
            });
            form.reset();
            showFeedback("profile-feedback", "Network profile saved.", false);
            await loadProfiles();
        } catch (error) {
            showFeedback("profile-feedback", error.message);
        }
    });
}

function setupVisualSettings() {
    const form = document.getElementById("visual-settings-form");
    if (!form) return;
    const modeSelect = document.getElementById("preferred-scene-mode");
    const motionToggle = document.getElementById("reduce-scene-motion");
    const resetButton = document.getElementById("reset-visual-settings");

    const loadPrefs = () => {
        try {
            const savedMode = localStorage.getItem(SCENE_MODE_KEY) || "auto";
            if (modeSelect) {
                modeSelect.value = ["auto", "3d", "2d"].includes(savedMode) ? savedMode : "auto";
            }
            if (motionToggle) {
                motionToggle.checked = localStorage.getItem(SCENE_MOTION_KEY) === "true";
            }
        } catch (error) {
            showFeedback("settings-feedback", "Browser storage is unavailable; preferences apply only to this session.");
        }
    };

    loadPrefs();

    form.addEventListener("submit", (event) => {
        event.preventDefault();
        const sceneMode = modeSelect?.value || "auto";
        const reduceMotion = Boolean(motionToggle?.checked);
        try {
            localStorage.setItem(SCENE_MODE_KEY, sceneMode);
            localStorage.setItem(SCENE_MOTION_KEY, String(reduceMotion));
            showFeedback("settings-feedback", "Visualization preferences saved in this browser.", false);
        } catch (error) {
            showFeedback("settings-feedback", "Could not save preferences to browser storage.");
        }
        window.dispatchEvent(new CustomEvent("network-sentinel-settings", {
            detail: { sceneMode, reduceMotion }
        }));
    });

    resetButton?.addEventListener("click", () => {
        try {
            localStorage.removeItem(SCENE_MODE_KEY);
            localStorage.removeItem(SCENE_MOTION_KEY);
        } catch (error) {
            // ignore storage errors on reset
        }
        loadPrefs();
        showFeedback("settings-feedback", "Preferences reset to defaults.", false);
        window.dispatchEvent(new CustomEvent("network-sentinel-settings", {
            detail: { sceneMode: "auto", reduceMotion: false }
        }));
    });
}

document.addEventListener("DOMContentLoaded", () => {
    const page = document.body.dataset.page;
    setupRealtimeUpdates();
    refreshMonitoringStatus();
    if (page === "overview") {
        loadOverview();
        setupMonitoringControls();
        setupDiscoveryControls();
        setupDemoControls();
        loadMonitoringInterfaces();
        window.NetworkSentinelScene?.initialize();
    }
    if (page === "devices") {
        setupDiscoveryControls();
        setupDeviceFilters();
        loadDevices();
    }
    if (page === "trusted") {
        setupTrustedDeviceForm();
        loadTrustedDevices();
    }
    if (page === "alerts") {
        setupAlertFilters();
        loadAlerts();
    }
    if (page === "events") loadEvents();
    if (page === "reports") {
        setupReportFilters();
        loadReport();
    }
    if (page === "profiles") {
        setupProfileForm();
        loadProfiles();
    }
    if (page === "settings") {
        setupVisualSettings();
    }
});

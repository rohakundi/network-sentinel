# Project Architecture — Network Sentinel

## High-Level Overview
Network Sentinel is a **local-first, passive ARP & network-observation web console** built with Flask, Flask-SQLAlchemy (SQLite), Flask-SocketIO, Scapy, and an interactive Three.js 3D / 2D Canvas frontend.

```text
+-------------------------------------------------------------------+
|                   Browser UI (127.0.0.1:5000)                     |
|  Overview (3D/2D Scene) | Devices | Trusted | Alerts | Events     |
|  Reports (CSV Export)   | Profiles| Settings                      |
+------------------------------+------------------------------------+
                               | HTTP JSON API + Socket.IO (loopback)
+------------------------------v------------------------------------+
|                  Flask Application Factory (app/)                 |
|  Blueprints: dashboard, monitoring_api, trusted_devices_api,      |
|              discovery_api, demo_api                              |
+---------+--------------------+--------------------+---------------+
          |                    |                    |
+---------v--------+ +---------v--------+ +---------v---------------+
| Monitoring       | | Discovery        | | Reporting & Trust       |
| Manager          | | Service          | | Services                |
| (Scapy passive   | | (SourceRegistry: | | (deterministic rules,   |
|  AsyncSniffer +  | |  Windows ARP &   | |  CSV formula-escaping,  |
|  writer thread)  | |  interface read) | |  Demo Mode isolation)   |
+---------+--------+ +---------+--------+ +---------+---------------+
          |                    |                    |
+---------v--------------------v--------------------v---------------+
|                SQLite Database (SQLAlchemy ORM)                   |
|  Dev:  data/dev_network.db                                        |
|  Packaged (.exe): %LOCALAPPDATA%\NetworkSentinel\network_sentinel.db
+-------------------------------------------------------------------+
```

## Directory Structure
- `run.py` — Development launcher (`socketio.run` on `127.0.0.1:5000`).
- `desktop_launcher.py` — Standalone/PyInstaller launcher with auto-port fallback, file logging (`%LOCALAPPDATA%\NetworkSentinel\network_sentinel.log`), and automatic browser opening.
- `network_sentinel.spec` — PyInstaller build specification bundling `templates/`, `static/`, and required hidden imports.
- `packaging/network_sentinel.iss` — Inno Setup 6 installer script (ready to compile once Inno Setup 6 is installed).
- `app/`
  - `__init__.py` — Flask app factory (`create_app`), blueprint registration, extension setup, additive migrations, and `sys._MEIPASS` resource resolution.
  - `config.py` — Configuration with environment-aware database path (`data/dev_network.db` in dev, `%LOCALAPPDATA%\NetworkSentinel\network_sentinel.db` when frozen, or `NETWORK_SENTINEL_DB_PATH` override).
  - `extensions.py` — Shared `db` (SQLAlchemy) and `socketio` instances.
  - `database/`
    - `models.py` — ORM models: `ARPMapping`, `ARPMonitoringEvent`, `TrustedDevice`, `ARPAlert`, `DemoModeState`, `NetworkProfile`, `NetworkInterface`, `NetworkDevice`, `DeviceAddress`, `DiscoveredDevice`, `SourceObservation`.
    - `migrations.py` — Additive, non-destructive schema upgrades (`upgrade_phase6_schema`, `upgrade_demo_schema`, `upgrade_phase1_discovery_schema`, `upgrade_phase2_identity_schema`).
    - `device_repository.py` — Legacy repository helper retained for compatibility/tests.
  - `detection/`
    - `arp_mapping_detector.py` — Validation, normalization, deterministic anomaly assessment (`new_device`, `normal_observation`, `mapping_change`, `trusted_mismatch`), and persistence.
  - `monitoring/`
    - `monitoring_manager.py` — Thread-safe passive Scapy capture lifecycle (`stopped`, `starting`, `running`, `stopping`, `failed`), bounded packet queue, persistence worker thread, Socket.IO emitters.
    - `arp_monitor.py` — Packet handler translating valid ARP frames into observations.
    - `device_discovery.py` — Passive ARP-table filtering helpers.
  - `sources/`
    - `base.py` — `BaseNetworkSource` and normalized `NetworkObservation` dataclass.
    - `registry.py` — `SourceRegistry` plugin registry.
    - `windows_interface_source.py` — Read-only local Windows adapter visibility.
    - `windows_arp_cache_source.py` — Read-only Windows ARP cache + default gateway route parser.
  - `services/`
    - `monitoring_history_service.py` — Dashboard summary, rich filtered `/api/devices` inventory (merging `network_devices` with legacy `arp_mappings` non-destructively), alert history, event history.
    - `trusted_device_service.py` — Trusted IP/MAC CRUD and retroactive mismatch detection.
    - `discovery_service.py` — Multi-source collection, normalization, deduplication, and persistence.
    - `device_identity_service.py` — Contextual identity hashing and explainable classification (`this_computer`, `likely_gateway`, `virtual_interface`, `remote_observed`, `unknown`).
    - `network_profile_service.py` — Network profile management and validation.
    - `demo_mode_service.py` — Idempotent synthetic Demo Mode loader and selective cleaner (strictly isolated via `is_demo = True`).
    - `reporting_service.py` — Time-bounded summary reports and formula-injection-safe CSV export.
  - `routes/`
    - `pages.py` — HTML routes (`/`, `/devices`, `/trusted-devices`, `/alerts`, `/events`, `/reports`, `/profiles`, `/settings`).
    - `monitoring.py` — `/api/overview`, `/api/devices`, `/api/monitoring/*`, `/api/alerts`, `/api/events`, `/api/report`, `/api/report.csv`.
    - `trusted_devices.py` — `/api/trusted-devices` GET/POST/DELETE.
    - `discovery.py` — `/api/discovery/status`, `/api/discovery/run`, `/api/network-profiles` GET/POST.
    - `demo.py` — `/api/demo/load`, `/api/demo/clear`.
- `templates/` — Jinja2 templates (`base.html`, `partials/navigation.html`, `overview.html`, `devices.html`, `trusted_devices.html`, `alerts.html`, `events.html`, `reports.html`, `profiles.html`, `settings.html`).
- `static/`
  - `css/dashboard.css` — Dark command-center theme and responsive desktop/mobile layout.
  - `js/network_scene.js` — Interactive Three.js 3D node field + 2D HTML5 Canvas fallback with drag-vs-click selection, OrbitControls zoom/rotate, reset camera, Demo Mode purple halo/dashed distinction, and inspector synchronization.
  - `js/dashboard.js` — Shared API client, Socket.IO real-time updates, monitoring/discovery/demo controls, Chart.js overview charts, table rendering, filtering, profiles form, and browser-local visualization settings.
- `tests/` — 14 pytest modules covering 72 unit, integration, migration, API, and security-control tests.

## Data Integrity & Honesty Principles
1. **Observed devices only:** The 3D/2D scene renders nodes returned by `/api/devices` and never fabricates peer-to-peer topology links, traffic flows, or synthetic hostnames.
2. **Demo Mode isolation:** Synthetic fixture records use `is_demo = True`, the interface label `"Demo Mode - synthetic only"`, purple ringed geometry / dashed borders, and explicit `DEMO` badges across every table and inspector view. Clearing Demo Data removes only `is_demo = True` rows.
3. **Explainable detection:** Alerts are framed as review signals with deterministic reasons and severity (`Low`, `Medium`, `High`), never as confirmed proof of an attack.
4. **Loopback-only controls:** Mutating operational APIs reject non-loopback `REMOTE_ADDR` values with HTTP `403`.

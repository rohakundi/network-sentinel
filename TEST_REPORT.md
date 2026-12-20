# Test Report — Network Sentinel

**Test Date:** 2026-12-20  
**Environment:** Windows 11 (`10.0.26300`), Python `3.13.17`, pytest `9.2.0`, PyInstaller `6.22.3`  
**Database Integrity:** Existing `data\dev_network.db` records were preserved without deletion or reset (6 devices: 3 live, 3 demo; 4 events; 1 demo alert; 2 demo trusted entries; 1 network profile).

## 1. Automated Python Test Suite (`pytest`)
- **Initial run (before fixes):** Failed collection (4 import errors — missing Phase 1/2/Demo models in `app/database/models.py`).
- **Second run (after restoring models/migrations/blueprints):** `71 passed, 1 failed` (`test_discovery_updates_last_seen_without_replacing_legacy_mapping` due to `ARPMapping.confidence` column default `0.95` overriding fixture `0.8`).
- **Fix applied:** Changed `ARPMapping.confidence` column default to `0.5` in `app/database/models.py` and `app/database/migrations.py`, keeping explicit `confidence=0.95` on real passive captures in `app/detection/arp_mapping_detector.py`.
- **Verification run:** **`72 passed, 0 failed`** (`34.05s`).
- **Final post-packaging run:** **`72 passed, 0 failed`** (`33.52s`).

## 2. Static & Syntax Checks
| Check | Command | Result |
|---|---|---|
| Python compilation | `.venv\Scripts\python.exe -m compileall -q run.py app tests` | **PASS** (exit code 0) |
| JS syntax (`network_scene.js`) | `node --check static/js/network_scene.js` | **PASS** (`JS syntax OK`) |
| JS syntax (`dashboard.js`) | `node --check static/js/dashboard.js` | **PASS** (`JS syntax OK`) |

## 3. Flask Route & Existing Database Smoke Check
Verified via Flask `test_client()` against `data\dev_network.db`:
- All 8 HTML routes returned **HTTP 200**: `/`, `/devices`, `/trusted-devices`, `/alerts`, `/events`, `/reports`, `/profiles`, `/settings`.
- `/api/devices`: **6 devices** (**3 live**: `172.25.144.1`, `192.168.1.1`, `192.168.1.6`; **3 demo**: `10.77.42.10`, `10.77.42.20`, `10.77.42.30`).
- `/api/overview`: `device_count=6`, `live_device_count=3`, `demo_device_count=3`, `trusted_count=1`, `untrusted_count=4`, `mismatch_count=1`, `alert_count=1`, `event_count=4`.

## 4. Browser Verification (`http://127.0.0.1:5000`, read-only)
No database-mutating buttons (`Load Demo Data`, `Clear Demo Data`, `Start Monitoring`, `Stop Monitoring`, `Run Discovery`, form submits, or deletes) were clicked during browser testing.

| Check | Viewport | Result | Notes |
|---|---|---|---|
| Desktop `/` layout & CSS | `1440×900` | **PASS** | Dark command-center theme, no horizontal overflow (`1424.67px <= 1440px`). |
| Console errors & network requests | `1440×900` | **PASS** | **0** JS console errors; **16/16** network requests returned HTTP `200`. |
| Three.js 3D WebGL scene | `1440×900` | **PASS** | `#network-map-webgl` rendered (`681.58×428.67px`); status `"3D scene · drag to rotate · scroll to zoom · click node to inspect"`. |
| Real API counts & metric cards | `1440×900` | **PASS** | Live `3`, Demo `3`, Total `6`, Trusted `1`, Mismatches `1`, Alerts `1`. |
| Demo vs. live distinction | `1440×900` | **PASS** | Demo nodes rendered purple with ring/halo and `DEMO` / `Synthetic Demo` labels; live nodes rendered blue with shapes by classification. |
| Node Inspector (live `192.168.1.6`) | `1440×900` | **PASS** | Displayed IP `192.168.1.6`, MAC `24:B2:B9:2F:82:03`, `this computer`, `Untrusted`, `Local network · Wi-Fi`, `100% · local_interface`, `windows interface`. |
| Node Inspector (demo `10.77.42.30`) | `1440×900` | **PASS** | Displayed `DEMO DATA · SYNTHETIC`, IP `10.77.42.30`, MAC `02:77:42:00:00:30`, `Demo · Mismatch`, `Demo Mode - synthetic only`. |
| Scene filter (`live` / `demo` / `all`) | `1440×900` | **PASS** | Filtered directory to `3`, `3`, and `6` entries. |
| 3D rotate, zoom, reset view | `1440×900` | **PASS** | Drag, wheel zoom, and `#scene-reset-view` executed without errors. |
| 2D fallback & canvas click | `1440×900` | **PASS** | Switching to `2d` rendered `#network-map-fallback`; canvas clicks updated Node Inspector; switching back to `auto` restored 3D WebGL. |
| Monitoring & Demo UI controls | `1440×900` | **PASS** | Adapter dropdown populated; `Start Monitoring` disabled until interface chosen; `Stop Monitoring`, `Run Discovery`, `Load Demo Data`, `Clear Demo Data` present. |
| Charts & Recent event history | `1440×900` | **PASS** | Trust doughnut chart, 7-day line chart, and 4-row recent events table rendered cleanly. |
| `/devices` & filter bar | `1440×900` | **PASS** | 6 rows with `LIVE`/`DEMO` badges; filter `This computer` narrowed to 1 row (`192.168.1.6`), reset restored 6. |
| `/trusted-devices` | `1440×900` | **PASS** | 2 demo entries rendered with `DEMO` badges. |
| `/alerts` | `1440×900` | **PASS** | 1 `Medium` `DEMO` alert rendered with expected/observed MAC and explanation. |
| `/events` | `1440×900` | **PASS** | 4 observation rows rendered with `DEMO` badges. |
| `/reports` | `1440×900` | **PASS** | Event total `4`, Alert total `1`, breakdowns, evidence table, and `Export CSV` (`href="/api/report.csv"`) rendered. |
| `/profiles` | `1440×900` | **PASS** | Saved profile `Local network` rendered cleanly. |
| `/settings` persistence & 2D text | `1440×900` | **PASS** | Saved `"Always use 2D"`, verified `/` showed 2D canvas with `"2D view · click a node below or on the canvas"` (fixed from earlier `"2D fallback active..."` text), reset defaults back to `auto`. |
| Mobile overflow (`390×844`) | `390×844` | **PASS** | Initial check found `29.33px` horizontal overflow; fixed CSS grid/panel constraints. Re-check confirmed `body.x = 0`, `scrolledHorizontally: false`, no horizontal scrollbar. |
| Mobile scene & nav drawer | `390×844` | **PASS** | 3D scene usable (`308×298.67px`); hamburger menu opened drawer with all 8 navigation links. |

## 5. Standalone Windows Bundle Test (`dist\NetworkSentinel\NetworkSentinel.exe`)
- **Bundle size:** `32.92 MB`
- **Test method:** Launched `dist\NetworkSentinel\NetworkSentinel.exe` without VS Code or Python on port `5055` with `NETWORK_SENTINEL_NO_BROWSER=1`, isolated `LOCALAPPDATA` scratch dir, and isolated `NETWORK_SENTINEL_DB_PATH`.
- **HTTP probes:** **15 / 15 returned HTTP 200**
  - Pages: `/`, `/devices`, `/trusted-devices`, `/alerts`, `/events`, `/reports`, `/profiles`, `/settings`
  - APIs: `/api/overview`, `/api/devices`, `/api/discovery/status`, `/api/network-profiles`, `/api/monitoring/status`
  - Static assets: `/static/js/network_scene.js`, `/static/css/dashboard.css`
- **Persistence & logging:** Confirmed SQLite DB created (`TEST_DB_EXISTS=True`) and log file written under `LOCALAPPDATA\NetworkSentinel\network_sentinel.log` (`LOG_EXISTS=True`).
- **Build warnings (non-fatal):** `wpcap.dll` / libpcap not found during PyInstaller analysis (expected when Npcap is not installed or bundled; live capture requires Npcap on the target PC).

## 6. Not Tested
- Live packet capture (`Start Monitoring`) against a real network adapter (requires Npcap and authorized active capture session).
- Clicking DB-mutating buttons (`Load Demo Data`, `Clear Demo Data`, `Run Discovery`, adding/removing trusted devices, creating profiles) inside the live browser UI — those code paths are covered by automated `pytest` tests instead to preserve existing `data\dev_network.db` records.
- Compiled Inno Setup `.exe` installer (Inno Setup 6 `ISCC.exe` is not installed on this machine).
- Running `dist\NetworkSentinel\NetworkSentinel.exe` on a separate, clean Windows PC without Python, VS Code, or internet access.
- Offline CDN fallback in a disconnected browser (logic verified via `2d` mode toggle, not by unplugging internet).

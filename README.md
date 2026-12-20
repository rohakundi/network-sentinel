# Network Sentinel

A local-first, passive ARP monitoring and network-observation web console featuring an interactive **3D / 2D command-center view**, explainable anomaly alerts, trusted-device baselines, multi-source local discovery, Demo Mode isolation, and CSV reporting.

## Key Features
- **Interactive 3D Command Center (`/`)** — Powered by Three.js + OrbitControls (mouse drag to rotate, scroll wheel to zoom, click to inspect, reset camera) with an automatic **2D HTML5 Canvas fallback** when WebGL or the Three.js CDN is unavailable. Shows **observed devices only** (never invents peer-to-peer topology links).
- **Strict Demo Mode Separation** — Synthetic example fixtures are tagged with `is_demo = True`, displayed with purple ringed geometry / dashed borders and explicit `DEMO` badges across all views, and cleared selectively without affecting live observations.
- **Passive ARP Monitoring** — Thread-safe Scapy `AsyncSniffer` worker controlled from the loopback-only web console (`Start Monitoring` / `Stop Monitoring`) with real-time Socket.IO updates.
- **Read-Only Local Discovery** — Collects Windows local adapter metadata (`windows_interface`) and ARP cache / route gateway evidence (`windows_arp_cache`) without active probing.
- **Trusted Devices & Explainable Alerts** — Deterministic rules classify observations (`new_device`, `normal_observation`, `mapping_change`, `trusted_mismatch`) with severity (`Low`, `Medium`, `High`) and clear explanations noting that anomalies are review signals, not confirmed attacks.
- **Reports & CSV Export (`/reports`)** — Time-bounded event/alert totals, severity/classification breakdowns, evidence table, and formula-escaped CSV download (`/api/report.csv`).
- **Network Profiles (`/profiles`) & Settings (`/settings`)** — Context labels for authorized networks (no Wi-Fi passwords collected) and browser-local visualization preferences (3D/2D mode, reduced motion).
- **Windows Standalone Bundle** — Built with PyInstaller into `dist\NetworkSentinel\NetworkSentinel.exe` (**32.92 MB**), storing its persistent database under `%LOCALAPPDATA%\NetworkSentinel\network_sentinel.db`.

## Quick Start
### Option A: Standalone Windows Executable (no Python or VS Code required)
Double-click `dist\NetworkSentinel\NetworkSentinel.exe` (keep the entire `dist\NetworkSentinel\` folder together). Your default browser will open to the local console automatically.

### Option B: Run from Source
```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe run.py
```
Then open `http://127.0.0.1:5000`.

## Documentation
- [INSTALLATION_GUIDE.md](INSTALLATION_GUIDE.md) — Running from bundle, source, rebuilding PyInstaller, Inno Setup, and optional Npcap setup.
- [USER_MANUAL.md](USER_MANUAL.md) — Complete walkthrough of all 8 pages, 3D/2D controls, Demo Mode, discovery, alerts, and reports.
- [SYSTEM_REQUIREMENTS.md](SYSTEM_REQUIREMENTS.md) — OS, hardware, software, and permission requirements.
- [TEST_REPORT.md](TEST_REPORT.md) — Exact pytest, compile, JS syntax, browser verification, and standalone `.exe` test results.
- [PROJECT_ARCHITECTURE.md](PROJECT_ARCHITECTURE.md) — Module layout, data flow, API surface, and honesty/isolation principles.

## Safety & Limitations
- Only monitor networks you own or are explicitly authorized to observe.
- An empty alert list does not guarantee network safety.
- Peer-to-peer topology links between observed devices are **not** inferred by the current data model.
- Inno Setup 6 is **not** installed on the build machine, so the Setup installer (`packaging\network_sentinel.iss`) has been prepared as a script but not compiled yet.
- Standalone `.exe` execution was tested on this build machine; independent clean-PC compatibility has **not** been tested yet.

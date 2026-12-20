# User Manual — Network Sentinel

## Starting Network Sentinel
- **From source:** Run `.venv\Scripts\python.exe run.py` and open `http://127.0.0.1:5000`.
- **From standalone Windows bundle:** Double-click `dist\NetworkSentinel\NetworkSentinel.exe`. A console window opens showing the local URL and database path, and your default browser opens automatically. Keep the console window open while using the app; press `Ctrl+C` to stop.

## Navigation Pages
All 8 pages are available from the left sidebar (desktop) or the menu button `☰` (mobile):

1. **Overview (`/`)**
   - **Observation Status Banner:** Shows live monitor state (`Stopped`, `Starting capture`, `Monitoring live`, `Stopping capture`, or `Capture failed`), interface selector, **Start Monitoring**, **Stop Monitoring**, and **Run Discovery**.
   - **Command Center Field (3D / 2D Scene):**
     - Displays **observed devices only** (no invented peer-to-peer links).
     - **Color / shape legend:**
       - Teal / cyan: Trusted live device
       - Blue: Observed (untrusted) live device
       - Coral / red with ring: Mismatch / active alert
       - Purple with wireframe halo (3D) or dashed ring (2D): **Demo Mode (synthetic)** record
     - **Controls:** Data filter (`All records`, `Live only`, `Demo only`), Rendering mode (`Auto (3D/2D)`, `3D View`, `2D View`), **Reset camera view** (crosshair icon), and **Refresh scene data**.
     - **Mouse controls (3D):** Drag to rotate, scroll wheel to zoom, click a node to inspect. Dragging more than 6 px does not accidentally select a node.
     - **2D Fallback:** Automatically activates if WebGL or the Three.js CDN is unavailable, or when manually selected. Click nodes on the canvas or in the directory to inspect.
   - **Node Inspector:** Displays IP(s), MAC address, classification, trust status, network profile/interface, last observed timestamp, confidence, visibility, and data origin (`DEMO DATA · SYNTHETIC` for demo records).
   - **Recorded Nodes Directory & Recent Signals:** Quick clickable lists synced to the Node Inspector.
   - **Demo Mode Banner:** **Load Demo Data** (idempotent synthetic fixtures) and **Clear Demo Data** (deletes only `is_demo` rows; never modifies real records). No packets are captured, sent, or changed.
   - **Metrics, Charts & Recent Event History:** Summary counts, Trust doughnut chart, 7-day ARP events line chart, and the latest 5 events.

2. **Network Devices (`/devices`)**
   - Displays all recorded devices with `LIVE` / `DEMO` origin badges, trust status, classification, confidence, visibility, interface, and network profile.
   - Filter by **Search** (IP, MAC, hostname, interface), **Classification**, or **Source**.
   - Includes a **Run Discovery** button for read-only local interface and ARP cache collection.

3. **Trusted Devices (`/trusted-devices`)**
   - Add expected `IP -> MAC` identities (with optional interface and label).
   - If an already-observed mapping disagrees with the newly trusted MAC, a `Medium` mismatch alert is recorded automatically.
   - Remove trusted mappings with the shield-X button. Demo entries are marked `DEMO`.

4. **Suspicious Alerts (`/alerts`)**
   - Reviewable anomalies recorded by the detector, filterable by **Severity** (`High`, `Medium`, `Low`), **Event type** (`Trusted mismatch`, `Mapping change`), and **From / To** dates.
   - Includes previous/expected/observed MAC addresses and plain-language explanations noting that anomalies are review signals, not confirmed attacks.

5. **Event History (`/events`)**
   - Chronological log of passive ARP observations and mapping transitions with `DEMO` labels where applicable.

6. **Monitoring Reports (`/reports`)**
   - Time-bounded totals (events, alerts, High, Medium+Low), severity and classification breakdowns, alert evidence table, and **Export CSV** (`/api/report.csv`). CSV cells are formula-escaped for safe spreadsheet viewing.

7. **Network Profiles (`/profiles`)**
   - Create named network context labels (type: `Wi-Fi`, `Ethernet`, or `Other / unknown`; optional interface identifier and gateway IP hint). No Wi-Fi passwords or credentials are collected.

8. **Settings (`/settings`)**
   - Browser-local visualization preferences (stored in `localStorage`; does not alter database records or monitoring):
     - **Preferred rendering:** `Automatic`, `Prefer 3D`, or `Always use 2D`.
     - **Reduce scene motion:** Disables OrbitControls damping and respects reduced-motion preferences.
     - **Save preferences** / **Reset defaults**.

## Safety Notes
- Only monitor networks you own or are explicitly authorized to observe.
- An empty alert list or green status is **not** a guarantee of network safety — ARP cache and passive capture see observed traffic only.

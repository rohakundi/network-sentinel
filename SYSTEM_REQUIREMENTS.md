# System Requirements — Network Sentinel

## Supported Operating System
- **Primary / tested platform:** Windows 11 (build `10.0.26300`, 64-bit)
- **Expected compatibility:** Windows 10 (64-bit) — *not independently tested on a separate PC yet*
- **Non-Windows systems:** Core Flask dashboard, SQLite storage, reporting, and Demo Mode run cross-platform in Python, but Windows-specific discovery sources (`windows_interface`, `windows_arp_cache`) are only available on Windows.

## Hardware Requirements
- **CPU:** Dual-core x64 processor or newer
- **RAM:** 4 GB minimum (8 GB recommended for smooth browser 3D WebGL rendering)
- **Disk space:**
  - Source + virtual environment: ~150 MB
  - Packaged PyInstaller bundle (`dist/NetworkSentinel/`): ~100–200 MB (exact measured size reported in `TEST_REPORT.md`)
  - Local SQLite database: < 10 MB for typical home/office observation logs
- **Display:**
  - Desktop browser viewport: 1280×720 or higher recommended (tested at 1440×900)
  - Mobile / narrow viewport: 390×844 supported via responsive layout and collapsible sidebar drawer

## Software Requirements

### Running from the Standalone Windows Bundle (`NetworkSentinel.exe`)
- No Python installation required
- No VS Code installation required
- Modern web browser (Chrome, Edge, Firefox) with JavaScript enabled
- Optional: **Npcap** (with WinPcap API-compatible mode) if you plan to use live passive ARP packet capture (**Start Monitoring**)
- Optional: Internet access for CDN-hosted frontend assets (Three.js 3D scene, Bootstrap, Bootstrap Icons, Chart.js, Socket.IO client, Google Fonts). When WebGL or the Three.js CDN is unavailable, the interactive **2D canvas fallback** remains available.

### Running from Source (Developer / Academic Evaluation)
- **Python:** 3.11+ (tested on Python 3.13.17)
- **Python packages** (`requirements.txt`):
  - `Flask >= 3.1, < 4.0`
  - `Flask-SQLAlchemy >= 3.1, < 4.0`
  - `Flask-SocketIO >= 5.5, < 6.0`
  - `scapy >= 2.6, < 3.0`
  - `pytest >= 8.0, < 10.0`
- **Packaging tools (optional, for rebuilding):**
  - `PyInstaller >= 6.0` (tested with PyInstaller 6.22.3)
  - **Inno Setup 6** (optional, to compile `packaging/network_sentinel.iss` into a Setup executable; not currently installed on the build machine)
- **Node.js (optional):** Only used for `node --check` JavaScript syntax verification.

## Network & Security Permissions
- Network Sentinel binds strictly to **`127.0.0.1`** (loopback only).
- Control endpoints (`/api/monitoring/start`, `/api/monitoring/stop`, `/api/discovery/run`, `/api/demo/load`, `/api/demo/clear`) explicitly reject non-loopback requests with HTTP `403`.
- **Passive observation only:** The app does not send ARP spoofing traffic, modify network settings, or collect Wi-Fi passwords.
- Live packet capture on Windows requires Npcap and appropriate local permissions. Read-only discovery (`windows_interface`, `windows_arp_cache`) uses standard local OS visibility without active probing.

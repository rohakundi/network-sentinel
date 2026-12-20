# Installation Guide — Network Sentinel

## Option 1: Run the Standalone Windows Bundle (No Python or VS Code Required)
1. Copy the entire `dist\NetworkSentinel\` folder to the target Windows machine (for example, `C:\Users\<You>\Apps\NetworkSentinel\`).
2. Keep all files inside `NetworkSentinel\` together — do **not** move `NetworkSentinel.exe` out of its folder without `_internal\`.
3. Double-click `NetworkSentinel.exe`.
4. A console window displays the local URL (typically `http://127.0.0.1:5000/`) and the persistent writable database path:
   ```text
   %LOCALAPPDATA%\NetworkSentinel\network_sentinel.db
   ```
   Logs are saved alongside it in `%LOCALAPPDATA%\NetworkSentinel\network_sentinel.log`.
5. Your default browser opens automatically. To disable auto-opening, set `NETWORK_SENTINEL_NO_BROWSER=1`.
6. To stop the app, press `Ctrl+C` in the console window or close it.

> **Important:** Independent-PC compatibility has **not** been tested on a separate clean Windows PC yet. On Windows PCs without Npcap, the dashboard, Demo Mode, reporting, and read-only local discovery still run, but live packet capture (**Start Monitoring**) requires Npcap.

## Option 2: Run from Source (Python)
1. Ensure Python 3.11+ is installed.
2. Open PowerShell in the project folder:
   ```powershell
   python -m venv .venv
   .venv\Scripts\python.exe -m pip install --upgrade pip
   .venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
3. Start the local server:
   ```powershell
   .venv\Scripts\python.exe run.py
   ```
4. Open `http://127.0.0.1:5000` in your browser.
5. In source mode, the database is stored at `data\dev_network.db`. (Override with the `NETWORK_SENTINEL_DB_PATH` environment variable if needed.)

## Option 3: Rebuild the PyInstaller Bundle
```powershell
.venv\Scripts\python.exe -m pip install pyinstaller
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean network_sentinel.spec
```
The output bundle is created at `dist\NetworkSentinel\NetworkSentinel.exe`.

## Option 4: Compile the Inno Setup Installer (Optional)
An Inno Setup 6 script is provided at `packaging\network_sentinel.iss`.
Inno Setup 6 was **not** installed on the build machine, so the `.exe` Setup installer has not been compiled yet.

To compile it on any Windows PC with [Inno Setup 6](https://jrsoftware.org/isinfo.php) installed:
1. Build the PyInstaller bundle first (Option 3).
2. Run:
   ```powershell
   "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" packaging\network_sentinel.iss
   ```
3. The installer will be written to `dist\installer\NetworkSentinel-Setup-1.0.0.exe`.
4. The installer installs per-user under `%LOCALAPPDATA%\Programs\NetworkSentinel`, creates a Start Menu shortcut (and optional Desktop shortcut), and leaves `%LOCALAPPDATA%\NetworkSentinel\network_sentinel.db` intact on uninstall.

## Optional: Live Passive Packet Capture (Npcap)
To enable **Start Monitoring** (live passive ARP capture on Windows):
1. Download and install [Npcap](https://npcap.com/).
2. Enable **"Install Npcap in WinPcap API-compatible Mode"** during setup.
3. Restart Network Sentinel and select an active network adapter in the Overview monitor banner.

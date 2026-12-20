; Network Sentinel — Inno Setup 6 Installer Script
; Requires Inno Setup 6 (https://jrsoftware.org/isinfo.php)
; Build PyInstaller bundle first:
;   .venv\Scripts\python.exe -m PyInstaller --noconfirm network_sentinel.spec
; Then compile installer:
;   "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" packaging\network_sentinel.iss

#define MyAppName "Network Sentinel"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "Network Sentinel Project"
#define MyAppExeName "NetworkSentinel.exe"

[Setup]
AppId={{8C9B72E4-5F31-4D8A-9C2E-7A4F2B1D6E90}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\NetworkSentinel
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist\installer
OutputBaseFilename=NetworkSentinel-Setup-{#MyAppVersion}
Compression=lzma
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\dist\NetworkSentinel\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

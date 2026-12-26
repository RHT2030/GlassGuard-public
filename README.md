# GlassGuard

GlassGuard is an open-source network monitor and application firewall for Windows. It helps you see network activity and manage application firewall rules using Windows Defender Firewall. The source is available under the MIT License.

Native Windows 11 Network Monitor & Application Firewall built with **C# (.NET 10)**, **DWM Liquid Glass** (`Acrylic` / `Mica` / `Mica Alt`), **Transparent WebView2 (`V2 · AuraDock`)**, **Kernel ETW / IP Helper**, **Windows Defender Firewall (`HNetCfg.FwPolicy2`)**, and **SQLite WAL**.

## Features
- **Lumina Warm Sand (Default) & 5 Liquid Glass Theme Presets**: Light & Dark adaptive themes (`Lumina Warm Sand`, `Crystal Obsidian`, `Aura Amethyst`, `Emerald Graphite`, `Midnight Sapphire`) with adjustable frost opacity and live Windows 11 Acrylic / Mica / Mica Alt backdrop blending.
- **Live Bandwidth Graph & Event Pins**: Real-time upload/download curves, dynamic `bps / Kbps / Mbps / Gbps` or `B/s` formatting, Pause/Resume, interactive hover tooltips, and `5m / 3h / 24h / 7d / 30d / All` windows.
- **Application Firewall & Profiles**: `Click to Block`, `Ask to Connect` (`Allow` / `Block` banner), `Lockdown All`, named rule profiles (`Default`, `Home`, `Public`, `Work`), custom `.exe` blocking, and **Custom Port / Remote IP Rules** enforced via Windows Defender Firewall.
- **Security & Privacy Watchers**:
  - First-time connection alerts with startup baseline suppression
  - Executable SHA-256 / Authenticode change detection
  - Live Webcam & Microphone consent monitor (`ConsentStore`)
  - Incoming RDP (`:3389`) / VNC (`:5900`) session alerts
  - `hosts` file modification, DNS/Proxy change, Gateway ARP spoof, Wi-Fi Evil Twin, and Idle Traffic detection
- **Usage, Remote Hosts & Data Plan**: Per-app usage, active remote host breakdown, protocol distribution, monthly billing-cycle allowance alerts, and formula-safe CSV / JSON exports.
- **LAN Scanner (`Things`)**: Concurrent ICMP sweep + ARP table + MAC OUI vendor lookup with custom nicknames, categories, and online/offline tracking.
- **Slide-Over App Inspector**: Click any application row to inspect active sockets across all its PIDs, executable path, SHA-256 hash, publisher signature state, and run an optional hash-only **VirusTotal** scan.
- **Floating Mini-Graph & System Tray**: Always-on-top compact telemetry widget + system tray speed readout, quick lockdown toggle, and single-instance activation.

## Download & Install (Windows 10/11 x64)

**Availability:** No prebuilt GitHub release is published yet. Build from source below to try GlassGuard. The installer and portable ZIP instructions apply once release assets are available.

1. Download **`GlassGuard-Setup-1.1.1-win-x64.exe`** (or **`GlassGuard-1.1.1-win-x64-portable.zip`**) from the Releases page and verify against **`SHA256SUMS.txt`**.
2. Run **`GlassGuard-Setup-1.1.1-win-x64.exe`** to install GlassGuard like a standard Windows program (with optional Start Menu / Desktop shortcuts, auto-start minimized, and optional **`GlassGuardService`** for continuous background Kernel ETW + Windows Firewall enforcement).
3. *Prerequisite*: Microsoft Edge WebView2 Runtime (pre-installed on Windows 11 and modern Windows 10 systems). `.NET 10` runtime is already bundled in the standalone distribution.

The optional system service requires an all-users installation in the default Program Files folder. The portable app and per-user installations support local monitoring. Close the running tray app before upgrading.

## Build from Source
Requires Windows 10/11 (x64) and **.NET 10 SDK**.

```powershell
# Build and run all unit tests
dotnet build GlassGuard.sln -c Release
dotnet test tests\GlassGuard.Tests\GlassGuard.Tests.csproj -c Release --no-build

# Run directly in dev or publish unified self-contained installer + portable ZIP
.\scripts\build-installer.ps1
```

If **Inno Setup 6** (`ISCC.exe`) is installed (`winget install JRSoftware.InnoSetup --scope user`), `build-installer.ps1` outputs:
- `dist\installer\1.1.1\GlassGuard-Setup-1.1.1-win-x64.exe`
- `dist\installer\1.1.1\GlassGuard-1.1.1-win-x64-portable.zip`
- `dist\installer\1.1.1\SHA256SUMS.txt`

## Repository Layout
- `src/GlassGuard.Core`: IP Helper & WLAN P/Invoke, DPAPI helper, Authenticode + SHA-256 verifier, Kernel ETW / NIC monitor engine, Windows Firewall manager, security watchers, LAN scanner, SQLite WAL store, ACL-hardened Named Pipe IPC.
- `src/GlassGuard.Service`: Optional privileged Windows Service (`GlassGuardService`).
- `src/GlassGuard.App`: Native WPF DWM-Acrylic host, floating `MiniGraphWindow`, `TrayIconManager`, and offline `wwwroot` (`V2 · AuraDock` UI).
- `installer/GlassGuard.iss`: Inno Setup 6 installer script.
- `scripts/`: PowerShell automation to build the installer, run, install/uninstall the background service.
- `tests/GlassGuard.Tests`: xUnit test suite.

## Creator & License
Created by **Rahmat Rezaei** · Released under the [MIT License](LICENSE).

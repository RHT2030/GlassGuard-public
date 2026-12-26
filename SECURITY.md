# Security & Privacy Policy

## Privacy Guarantees
- **100% Local Telemetry**: All traffic samples, per-application usage totals, firewall rules, security alerts, and LAN discoveries stay strictly on your PC inside a local SQLite WAL database (`%LOCALAPPDATA%\GlassGuard\glassguard.db` or `%ProgramData%\GlassGuard\glassguard.db` when running via `GlassGuardService`).
- **Offline UI**: The WebView2 UI runs strictly on the local virtual host `https://app.glassguard.local/` with Content Security Policy (`script-src 'self'`) and blocks navigation to external origins.
- **No Telemetry Uploads**: GlassGuard never phones home. The optional **VirusTotal hash-only lookup** (`GET https://www.virustotal.com/api/v3/files/{sha256}`) sends only the file's SHA-256 digest — never executables or user traffic logs. Lookups are manual by default. Enabling automatic checks sends hashes of newly detected unsigned applications outside Incognito mode. LAN discovery, DNS and Windows certificate validation may also generate network traffic.

## Security Architecture
- **API Key Encryption**: Your optional VirusTotal API key is encrypted at rest using Windows DPAPI (`CryptProtectData`, `CRYPTPROTECT_UI_FORBIDDEN`) and redacted from WebView2 snapshots.
- **Hardened Service IPC**: The `GlassGuard.Service.v1` Named Pipe applies explicit `PipeSecurity` ACLs (`LocalSystem`, `BUILTIN\Administrators`, `Interactive`; denying `Network` and `Anonymous`), enforces bounded message reads, and verifies caller process identity via `GetNamedPipeClientProcessId` before permitting firewall or settings mutations. The app checks the pipe server PID against the Windows Service Control Manager before sending requests. The UI lock restricts app actions and does not encrypt the history database.
- **Authenticode & Revocation Verification**: Executables are hashed (SHA-256 keyed with timestamp and file size) and verified with `WinVerifyTrust` whole-chain revocation checks. Unreadable non-system or missing executables do not inherit `System` trust.
- **Clean Elevation & Uninstallation**: `GlassGuard.App.exe` runs unprivileged by default and uses UAC or `GlassGuardService` via direct Win32 SCM calls (`CreateServiceW`/`DeleteService`) when managing Windows Defender Firewall rules or Kernel ETW sessions.

## Reporting a Vulnerability
Please open a GitHub Security Advisory (or private issue) on the repository with reproduction details and affected component versions.

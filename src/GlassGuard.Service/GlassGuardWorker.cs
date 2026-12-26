using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using GlassGuard.Core.Engine;
using GlassGuard.Core.Ipc;
using GlassGuard.Core.Models;
using GlassGuard.Core.Storage;
using GlassGuard.Core.Utilities;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace GlassGuard.Service;

public sealed class GlassGuardWorker : BackgroundService
{
    private readonly ILogger<GlassGuardWorker> _logger;
    private readonly PinAttemptThrottle _pinThrottle = new();
    private readonly IpcSessionManager _sessions = new();
    private SqliteHistoryStore? _store;
    private FirewallManager? _firewall;
    private SecurityMonitorService? _security;
    private LanScannerService? _lanScanner;
    private NetworkMonitorEngine? _monitor;
    private NamedPipeIpcServer? _ipc;
    private sealed record SerializedSnapshot(DashboardSnapshot Snapshot, AppSettings Settings, string Json);
    private volatile SerializedSnapshot? _snapshotCache;

    public GlassGuardWorker(ILogger<GlassGuardWorker> logger)
    {
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        string serviceDataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "GlassGuard");
        Directory.CreateDirectory(serviceDataDir);
        HardenServiceDirectoryAcl(serviceDataDir);
        string dbPath = Path.Combine(serviceDataDir, "glassguard.db");

        _store = new SqliteHistoryStore(dbPath);
        HardenServiceDirectoryAcl(serviceDataDir);
        _firewall = new FirewallManager(_store);
        _firewall.ReconcilePersistedRulesIfElevated();
        _security = new SecurityMonitorService(_store);
        _lanScanner = new LanScannerService(_store);
        _monitor = new NetworkMonitorEngine(_store, _firewall, _security, _lanScanner);

        _ipc = new NamedPipeIpcServer(HandleRequestAsync);
        _ipc.Start();
        _monitor.Start();

        _logger.LogInformation("GlassGuard Service started (DB: {DbPath}).", dbPath);

        try
        {
            await Task.Delay(Timeout.Infinite, stoppingToken);
        }
        catch (OperationCanceledException)
        {
            // Expected on service stop.
        }
        finally
        {
            _ipc.Dispose();
            _monitor.FlushPendingWrites();
            _monitor.Dispose();
            _security.Dispose();
            _store.Dispose();
        }
    }

    private async Task<IpcResponse> HandleRequestAsync(IpcRequest req, IpcClientInfo client)
    {
        if (_monitor is null || _firewall is null || _store is null || _lanScanner is null)
            return new IpcResponse(false, null, "Service initializing.");

        if (!client.IsAuthorizedMutator)
        {
            AppLogger.LogInfo($"Rejected unauthorized IPC '{req.Command}' from PID {client.ClientPid} ({client.ClientExePath ?? "unknown"}).");
            return new IpcResponse(false, null, "Unauthorized IPC client.");
        }

        if (req.Command == "snapshot")
        {
            var snap = _monitor.LatestSnapshot;
            if (snap is null) return new IpcResponse(false, null, "No snapshot yet.");
            var current = _store.GetSettings();
            var cached = _snapshotCache;
            if (ReferenceEquals(snap, cached?.Snapshot) && ReferenceEquals(current, cached.Settings))
                return new IpcResponse(true, cached.Json);

            var redacted = snap with
            {
                IsServiceConnected = true,
                HasUiLock = !string.IsNullOrWhiteSpace(current.UiLockHash),
                HasVirusTotalApiKey = !string.IsNullOrWhiteSpace(current.VirusTotalApiKey),
                IsAlertsSnoozed = current.AlertsSnoozedUntilUnixMs > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                Settings = current with { VirusTotalApiKey = "", UiLockHash = "" }
            };
            string json = JsonSerializer.Serialize(redacted);
            _snapshotCache = new(snap, current, json);
            return new IpcResponse(true, json);
        }

        if (req.Command == "tray_status")
        {
            var status = _monitor.GetTrayStatus();
            if (status is null) return new IpcResponse(false, null, "No snapshot yet.");
            return new IpcResponse(true, JsonSerializer.Serialize(status));
        }

        if (!IsPublicOrSelfAuthCommand(req.Command))
        {
            string? lockHash = _store.GetSettings().UiLockHash;
            if (!string.IsNullOrWhiteSpace(lockHash) &&
                !_sessions.Validate(req.AuthToken, client.ClientPid, client.ClientCreationTicks))
            {
                return new IpcResponse(false, null, "Session locked. Enter UI Lock PIN first.");
            }
        }

        switch (req.Command)
        {
            case "set_mode":
            {
                var mode = JsonSerializer.Deserialize<FirewallMode>(req.PayloadJson ?? "0");
                var res = _firewall.SetFirewallMode(mode);
                _monitor.RefreshFirewallState();
                return new IpcResponse(res.Success, JsonSerializer.Serialize(res), res.Message);
            }
            case "switch_profile":
            {
                string prof = req.PayloadJson ?? "Default";
                var res = _firewall.SwitchProfile(prof);
                _monitor.RefreshFirewallState();
                return new IpcResponse(res.Success, JsonSerializer.Serialize(res), res.Message);
            }
            case "set_app_blocked":
            {
                var payload = JsonSerializer.Deserialize<BlockCommandPayload>(req.PayloadJson ?? "{}");
                if (payload is null) return new IpcResponse(false, null, "Invalid payload.");
                var res = _firewall.SetAppBlocked(payload.AppKey, payload.DisplayName, payload.ExecutablePath, payload.Blocked);
                _monitor.RefreshFirewallState();
                return new IpcResponse(res.Success, JsonSerializer.Serialize(res), res.Message);
            }
            case "add_port_rule":
            {
                var payload = JsonSerializer.Deserialize<PortRulePayload>(req.PayloadJson ?? "{}");
                if (payload is null) return new IpcResponse(false, null, "Invalid payload.");
                var res = _firewall.AddCustomPortRule(payload.Name, payload.RemoteIp, payload.RemotePort, payload.Protocol, payload.IsBlocked);
                _monitor.RefreshFirewallState();
                return new IpcResponse(res.Success, JsonSerializer.Serialize(res), res.Message);
            }
            case "remove_port_rule":
            {
                long id = JsonSerializer.Deserialize<long>(req.PayloadJson ?? "0");
                var res = _firewall.RemoveCustomPortRule(id);
                _monitor.RefreshFirewallState();
                return new IpcResponse(res.Success, JsonSerializer.Serialize(res), res.Message);
            }
            case "remove_rule":
            {
                var payload = JsonSerializer.Deserialize<RemoveRulePayload>(req.PayloadJson ?? "{}");
                if (payload is null) return new IpcResponse(false, null, "Invalid payload.");
                var res = _firewall.RemoveRule(payload.AppKey, payload.DisplayName);
                _monitor.RefreshFirewallState();
                return new IpcResponse(res.Success, JsonSerializer.Serialize(res), res.Message);
            }
            case "resolve_ask":
            {
                var payload = JsonSerializer.Deserialize<ResolveAskPayload>(req.PayloadJson ?? "{}");
                if (payload is null) return new IpcResponse(false, null, "Invalid payload.");
                var res = _monitor.ResolveAskToConnect(payload.AppKey, payload.Allow);
                _monitor.RefreshFirewallState();
                return new IpcResponse(res.Success, JsonSerializer.Serialize(res), res.Message);
            }
            case "scan_lan":
            {
                var devices = await _lanScanner.ScanAsync();
                return new IpcResponse(true, JsonSerializer.Serialize(devices));
            }
            case "trust_lan":
            {
                var payload = JsonSerializer.Deserialize<TrustLanPayload>(req.PayloadJson ?? "{}");
                if (payload is null) return new IpcResponse(false, null, "Invalid payload.");
                _store.SetLanDeviceTrust(payload.Mac, payload.Trusted);
                return new IpcResponse(true, JsonSerializer.Serialize(_store.GetLanDevices()));
            }
            case "update_lan_meta":
            {
                var payload = JsonSerializer.Deserialize<LanMetaPayload>(req.PayloadJson ?? "{}");
                if (payload is null) return new IpcResponse(false, null, "Invalid payload.");
                _store.UpdateLanDeviceMeta(payload.Mac, payload.CustomName, payload.DeviceType);
                return new IpcResponse(true, JsonSerializer.Serialize(_store.GetLanDevices()));
            }
            case "alerts_read":
                _store.MarkAllAlertsRead();
                _security?.MarkIncognitoAlertsRead();
                _monitor.RefreshFirewallState();
                return new IpcResponse(true);
            case "alerts_clear":
                _store.ClearAlerts();
                _security?.ClearIncognitoAlerts();
                _monitor.RefreshFirewallState();
                return new IpcResponse(true);
            case "clear_history":
            {
                string scope = req.PayloadJson ?? "1h";
                _monitor.FlushPendingWrites();
                _store.ClearHistory(scope);
                if (string.Equals(scope, "all", StringComparison.OrdinalIgnoreCase))
                    _monitor.ClearInMemoryTotals();
                else
                    _monitor.ReloadTotalsFromStore();
                _monitor.RefreshHistorySnapshot();
                return new IpcResponse(true);
            }
            case "set_timeframe":
                _monitor.SetTimeframe(req.PayloadJson ?? "5m");
                return new IpcResponse(true);
            case "toggle_pause":
                _monitor.ToggleGraphPaused();
                return new IpcResponse(true);
            case "save_settings":
            {
                var updated = JsonSerializer.Deserialize<AppSettings>(req.PayloadJson ?? "{}");
                if (updated is null) return new IpcResponse(false, null, "Invalid settings.");
                var cur = _store.GetSettings();
                _store.SaveSettings(updated with
                {
                    FirewallMode = cur.FirewallMode,
                    ActiveFirewallProfile = cur.ActiveFirewallProfile,
                    VirusTotalApiKey = cur.VirusTotalApiKey,
                    UiLockHash = cur.UiLockHash
                });
                _monitor.UpdateRefreshInterval(updated.RefreshIntervalSeconds);
                return new IpcResponse(true);
            }
            case "snooze_alerts":
            {
                int minutes = 0;
                if (!int.TryParse(req.PayloadJson, out minutes))
                    minutes = 0;
                var cur = _store.GetSettings();
                long until = minutes <= 0 ? 0 : DateTimeOffset.UtcNow.AddMinutes(minutes).ToUnixTimeMilliseconds();
                _store.SaveSettings(cur with { AlertsSnoozedUntilUnixMs = until });
                return new IpcResponse(true);
            }
            case "change_lock_pin":
            {
                var payload = JsonSerializer.Deserialize<ChangePinPayload>(req.PayloadJson ?? "{}");
                if (payload is null) return new IpcResponse(false, null, "Invalid PIN payload.");
                var cur = _store.GetSettings();
                if (!string.IsNullOrWhiteSpace(cur.UiLockHash))
                {
                    var chk = _pinThrottle.VerifyWithThrottle(payload.CurrentPin, cur.UiLockHash);
                    if (!chk.Verified)
                        return new IpcResponse(false, JsonSerializer.Serialize(new { throttled = chk.Throttled, retryAfterSeconds = chk.RetryAfterSeconds }), chk.Message);
                }

                if (string.IsNullOrEmpty(payload.NewPin))
                {
                    _store.SaveSettings(cur with { UiLockHash = "" });
                    _sessions.RevokeAll();
                    _snapshotCache = null;
                    return new IpcResponse(true, JsonSerializer.Serialize(new { sessionToken = "" }), "UI Lock removed.");
                }
                if (payload.NewPin.Length < 4)
                    return new IpcResponse(false, null, "PIN / password must be at least 4 characters.");

                string hash = PinLockHelper.HashPin(payload.NewPin);
                _store.SaveSettings(cur with { UiLockHash = hash });
                _sessions.RevokeAll();
                string token = _sessions.IssueToken(client.ClientPid, client.ClientCreationTicks);
                _snapshotCache = null;
                return new IpcResponse(true, JsonSerializer.Serialize(new { sessionToken = token }), "UI Lock PIN saved & active.");
            }
            case "verify_lock_pin":
            {
                string pin = req.PayloadJson ?? "";
                var chk = _pinThrottle.VerifyWithThrottle(pin, _store.GetSettings().UiLockHash);
                string token = chk.Verified ? _sessions.IssueToken(client.ClientPid, client.ClientCreationTicks) : "";
                return new IpcResponse(
                    chk.Verified,
                    JsonSerializer.Serialize(new { ok = chk.Verified, throttled = chk.Throttled, retryAfterSeconds = chk.RetryAfterSeconds, sessionToken = token }),
                    chk.Message);
            }
            case "lock_session":
                _sessions.Revoke(req.AuthToken, client.ClientPid);
                return new IpcResponse(true);
            case "set_vt_key":
            {
                string key = req.PayloadJson ?? "";
                var cur = _store.GetSettings();
                _store.SaveSettings(cur with { VirusTotalApiKey = key.Trim() });
                return new IpcResponse(true);
            }
            case "vt_scan":
            {
                string sha = req.PayloadJson ?? "";
                var res = await VirusTotalClient.LookupFileHashAsync(sha, _store.GetSettings().VirusTotalApiKey);
                return new IpcResponse(res.Success, JsonSerializer.Serialize(res), res.Summary);
            }
            case "export_usage_csv":
                _monitor.FlushPendingWrites();
                return new IpcResponse(true, _store.ExportUsageCsv());
            case "export_usage_json":
                _monitor.FlushPendingWrites();
                return new IpcResponse(true, _store.ExportUsageJson());
            case "export_settings":
                return new IpcResponse(true, _store.ExportSettingsJson());
            case "import_settings":
            {
                bool ok = _store.ImportSettingsJson(req.PayloadJson ?? "");
                if (ok)
                {
                    _firewall.ReloadFromStore();
                    _firewall.ReconcilePersistedRulesIfElevated();
                }
                return new IpcResponse(ok, null, ok ? "Settings imported." : "Invalid backup file.");
            }
            default:
                return new IpcResponse(false, null, $"Unknown command: {req.Command}");
        }
    }

    private static bool IsPublicOrSelfAuthCommand(string command) => command switch
    {
        "snapshot" or "tray_status" or "verify_lock_pin" or "lock_session" or "change_lock_pin" => true,
        _ => false
    };

    private static void HardenServiceDirectoryAcl(string dirPath)
    {
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        var dirInfo = new DirectoryInfo(dirPath);
        if ((dirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new IOException("The service data folder cannot be a link.");
        var owner = dirInfo.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier));
        if (!systemSid.Equals(owner) && !adminsSid.Equals(owner))
            throw new UnauthorizedAccessException("Service data folder must be owned by SYSTEM or Administrators.");
        var dirSec = new DirectorySecurity();
        dirSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        dirSec.AddAccessRule(new FileSystemAccessRule(
            systemSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        dirSec.AddAccessRule(new FileSystemAccessRule(
            adminsSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        dirInfo.SetAccessControl(dirSec);

        foreach (var file in dirInfo.EnumerateFiles())
        {
            if (file.Name.ToLowerInvariant() is not ("glassguard.db" or "glassguard.db-shm" or "glassguard.db-wal" or "glassguard.db-journal"))
                continue;
            if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Service databases cannot be links.");
            var fileOwner = file.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier));
            if (!systemSid.Equals(fileOwner) && !adminsSid.Equals(fileOwner))
                throw new UnauthorizedAccessException("Untrusted service database owner.");
            var fileSec = new FileSecurity();
            fileSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            fileSec.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            fileSec.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, AccessControlType.Allow));
            file.SetAccessControl(fileSec);
        }
    }

    private sealed record ChangePinPayload(string CurrentPin, string NewPin);
    private sealed record BlockCommandPayload(string AppKey, string DisplayName, string ExecutablePath, bool Blocked);
    private sealed record PortRulePayload(string Name, string RemoteIp, string RemotePort, string Protocol, bool IsBlocked);
    private sealed record RemoveRulePayload(string AppKey, string DisplayName);
    private sealed record ResolveAskPayload(string AppKey, bool Allow);
    private sealed record TrustLanPayload(string Mac, bool Trusted);
    private sealed record LanMetaPayload(string Mac, string CustomName, string DeviceType);
}

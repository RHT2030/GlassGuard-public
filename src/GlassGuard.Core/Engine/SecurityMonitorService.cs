using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using GlassGuard.Core.Models;
using GlassGuard.Core.Native;
using GlassGuard.Core.Storage;
using GlassGuard.Core.Utilities;
using Microsoft.Win32;

namespace GlassGuard.Core.Engine;

public sealed class SecurityMonitorService : IDisposable
{
    private readonly SqliteHistoryStore _store;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _cooldowns = new();
    private readonly ConcurrentDictionary<string, byte> _seenFirstConnections = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _baselineApps = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<SecurityAlertRecord> _incognitoAlerts = new();
    private readonly object _incognitoAlertSync = new();
    private long _nextIncognitoAlertId = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    private FileSystemWatcher? _hostsWatcher;

    private string? _lastDnsSnapshot;
    private string? _lastProxySnapshot;
    private string? _lastGatewayMac;
    private string? _lastWifiSsid;
    private string? _lastWifiBssid;
    private bool? _lastWifiSecured;
    private HashSet<string> _lastCameraApps = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<string> _lastMicApps = new(StringComparer.OrdinalIgnoreCase);
    private DateTimeOffset _trackedCycleStart;
    private double _trackedPlanGb;
    private bool _dataPlanWarned80;
    private bool _dataPlanWarned100;
    private string? _pendingGraphEventLabel;
    private int _checkCounter;

    public SecurityMonitorService(SqliteHistoryStore store)
    {
        _store = store;
        StartHostsWatcher();
        CaptureInitialBaselines();
    }

    public string? ConsumeLatestGraphEventLabel() => Interlocked.Exchange(ref _pendingGraphEventLabel, null);

    public static DateTimeOffset GetBillingCycleStart(int billingCycleDay, DateTimeOffset? nowLocal = null)
    {
        int day = Math.Clamp(billingCycleDay, 1, 28);
        var now = nowLocal ?? DateTimeOffset.Now;
        var thisMonth = new DateTimeOffset(now.Year, now.Month, day, 0, 0, 0, now.Offset);
        if (now >= thisMonth)
            return thisMonth;
        var prev = now.AddMonths(-1);
        return new DateTimeOffset(prev.Year, prev.Month, day, 0, 0, 0, prev.Offset);
    }

    public void EvaluateApplication(
        string appKey,
        string appName,
        string exePath,
        string sha256,
        SignatureState signatureState,
        AppSettings settings,
        bool isBaselinePhase)
    {
        string canonical = SqliteHistoryStore.ComputeCanonicalAppIdentity(exePath);
        if (isBaselinePhase)
        {
            _baselineApps.TryAdd(appKey, 1);
            if (!string.IsNullOrEmpty(canonical))
                _baselineApps.TryAdd(canonical, 1);
        }

        if (signatureState == SignatureState.Pending)
            return;

        bool isSigned = signatureState != SignatureState.Unsigned;
        var (known, prevSha) = _store.CheckKnownApp(appKey);
        if (!known)
        {
            bool knownVariant = _store.IsKnownAppOrVariant(appKey, exePath);
            if (!settings.IncognitoMode)
            {
                _store.UpsertAppUsage(appKey, appName, exePath, 0, 0, sha256, isSigned,
                    signatureState == SignatureState.Signed ? "Verified" : signatureState == SignatureState.ProtectedSystem ? "System / Protected" : "Unsigned");
            }

            bool wasBaseline = isBaselinePhase ||
                               _baselineApps.ContainsKey(appKey) ||
                               (!string.IsNullOrEmpty(canonical) && _baselineApps.ContainsKey(canonical));
            string dedupKey = !string.IsNullOrEmpty(canonical) ? canonical : appKey;

            if (wasBaseline || knownVariant)
            {
                _seenFirstConnections.TryAdd(appKey, 1);
                _seenFirstConnections.TryAdd(dedupKey, 1);
                return;
            }

            if (settings.MonitorFirstConnection && _seenFirstConnections.TryAdd(dedupKey, 1))
            {
                _seenFirstConnections.TryAdd(appKey, 1);
                AlertSeverity sev = signatureState == SignatureState.Unsigned ? AlertSeverity.High : AlertSeverity.Low;
                string desc = signatureState switch
                {
                    SignatureState.Unsigned => $"Unsigned executable accessed the network for the first time ({exePath}).",
                    SignatureState.ProtectedSystem => $"Protected system binary accessed the network ({exePath}).",
                    _ => $"Signed executable accessed the network for the first time ({exePath})."
                };
                EmitAlert(sev, AlertKind.FirstConnection, $"First network activity: {appName}", appName, desc, appKey, exePath);
            }
            return;
        }

        if (settings.MonitorBinaryChanges &&
            !string.IsNullOrWhiteSpace(sha256) &&
            !string.IsNullOrWhiteSpace(prevSha) &&
            !string.Equals(sha256, prevSha, StringComparison.OrdinalIgnoreCase) &&
            ShouldEmit($"hash:{appKey}:{sha256}", TimeSpan.FromHours(24)))
        {
            EmitAlert(
                AlertSeverity.High,
                AlertKind.BinaryChanged,
                $"Executable changed: {appName}",
                appName,
                $"SHA-256 hash changed from {prevSha[..12]}... to {sha256[..12]}... ({exePath}).",
                appKey,
                exePath);
        }
    }

    public DeviceAccessStatus RunPeriodicChecks(
        AppSettings settings,
        IReadOnlyList<ConnectionRecord> connections,
        double currentTotalBps,
        long billingCycleBytes,
        NetworkInterface[]? nics = null,
        WifiConnectionInfo? wifi = null,
        bool runSlowChecks = true,
        double downloadBps = 0,
        double uploadBps = 0)
    {
        _checkCounter++;
        if (_checkCounter % 120 == 0)
            PruneCooldowns();

        if (runSlowChecks)
        {
            var ifaceList = nics ?? NetworkInterface.GetAllNetworkInterfaces();
            if (settings.MonitorDnsAndProxy)
                CheckDnsAndProxyChanges(ifaceList);

            if (settings.MonitorArpAndWifi)
            {
                CheckGatewayArpSpoof(ifaceList);
                CheckWifiChanges(wifi);
            }
        }

        if (settings.MonitorRdpIncoming)
            CheckRdpIncoming(connections);

        var access = DeviceAccessMonitor.ReadCurrentAccess();
        if (settings.MonitorWebcamMic)
            EvaluateDeviceAccessChanges(access);

        if (settings.MonitorIdleTraffic && Environment.UserInteractive)
        {
            var idle = IpHelperNative.GetUserIdleDuration();
            if (idle > TimeSpan.FromMinutes(5) && currentTotalBps > 5_000_000 && ShouldEmit("idle_spike", TimeSpan.FromMinutes(15)))
            {
                EmitAlert(
                    AlertSeverity.Medium,
                    AlertKind.IdleTraffic,
                    "High network activity while idle",
                    "System",
                    $"Sustained {(currentTotalBps / 1_000_000.0):F1} Mbps throughput detected after {idle.TotalMinutes:F0} min of user inactivity.");
            }
        }

        var cycleStart = GetBillingCycleStart(settings.BillingCycleDay);
        if (cycleStart != _trackedCycleStart || settings.MonthlyDataPlanGb > _trackedPlanGb)
        {
            _trackedCycleStart = cycleStart;
            _trackedPlanGb = settings.MonthlyDataPlanGb;
            _dataPlanWarned80 = false;
            _dataPlanWarned100 = false;
        }

        if (settings.EnableDataPlanLimit && settings.MonthlyDataPlanGb > 0)
        {
            double usedGb = billingCycleBytes / (1024.0 * 1024.0 * 1024.0);
            double pct = (usedGb / settings.MonthlyDataPlanGb) * 100.0;
            if (!_dataPlanWarned80 && pct >= settings.DataPlanAlertThresholdPercent)
            {
                _dataPlanWarned80 = true;
                EmitAlert(
                    AlertSeverity.Medium,
                    AlertKind.DataPlanLimit,
                    $"Data plan threshold ({settings.DataPlanAlertThresholdPercent}%) reached",
                    "Data Plan",
                    $"Used {usedGb:F2} GB of your {settings.MonthlyDataPlanGb:F0} GB billing cycle allowance.");
            }
            if (!_dataPlanWarned100 && pct >= 100.0)
            {
                _dataPlanWarned100 = true;
                EmitAlert(
                    AlertSeverity.High,
                    AlertKind.DataPlanLimit,
                    "Monthly data plan cap exceeded",
                    "Data Plan",
                    $"Used {usedGb:F2} GB, exceeding your {settings.MonthlyDataPlanGb:F0} GB billing cycle limit.");
            }
        }

        if (settings.EnableSpeedAlertLimit)
        {
            double dlMbps = downloadBps / 1_000_000.0;
            double ulMbps = uploadBps / 1_000_000.0;
            if (settings.DownloadSpeedAlertMbps > 0 && dlMbps >= settings.DownloadSpeedAlertMbps && ShouldEmit("dl_speed_limit", TimeSpan.FromMinutes(5)))
            {
                EmitAlert(
                    AlertSeverity.Medium,
                    AlertKind.SpeedLimitExceeded,
                    $"Download speed exceeded {settings.DownloadSpeedAlertMbps:F0} Mbps",
                    "Bandwidth Guard",
                    $"Current download rate reached {dlMbps:F1} Mbps (alert limit: {settings.DownloadSpeedAlertMbps:F0} Mbps).");
            }
            if (settings.UploadSpeedAlertMbps > 0 && ulMbps >= settings.UploadSpeedAlertMbps && ShouldEmit("ul_speed_limit", TimeSpan.FromMinutes(5)))
            {
                EmitAlert(
                    AlertSeverity.Medium,
                    AlertKind.SpeedLimitExceeded,
                    $"Upload speed exceeded {settings.UploadSpeedAlertMbps:F0} Mbps",
                    "Bandwidth Guard",
                    $"Current upload rate reached {ulMbps:F1} Mbps (alert limit: {settings.UploadSpeedAlertMbps:F0} Mbps).");
            }
        }

        return access;
    }

    private void EvaluateDeviceAccessChanges(DeviceAccessStatus access)
    {
        foreach (string app in access.ActiveCameraApps)
        {
            if (!_lastCameraApps.Contains(app) && ShouldEmit($"cam:{app}", TimeSpan.FromMinutes(2)))
                EmitAlert(AlertSeverity.Medium, AlertKind.WebcamMicAccess, $"Camera activated: {app}", app, $"{app} started accessing your webcam.");
        }
        foreach (string app in access.ActiveMicApps)
        {
            if (!_lastMicApps.Contains(app) && ShouldEmit($"mic:{app}", TimeSpan.FromMinutes(2)))
                EmitAlert(AlertSeverity.Low, AlertKind.WebcamMicAccess, $"Microphone activated: {app}", app, $"{app} started accessing your microphone.");
        }
        _lastCameraApps = new HashSet<string>(access.ActiveCameraApps, StringComparer.OrdinalIgnoreCase);
        _lastMicApps = new HashSet<string>(access.ActiveMicApps, StringComparer.OrdinalIgnoreCase);
    }

    private void CheckRdpIncoming(IReadOnlyList<ConnectionRecord> connections)
    {
        foreach (var c in connections)
        {
            if (c.State == "Established" && (c.LocalPort == 3389 || c.LocalPort == 5900) &&
                c.RemoteAddress is not ("127.0.0.1" or "::1" or "*"))
            {
                string key = $"rdp:{c.LocalPort}:{c.RemoteAddress}";
                if (ShouldEmit(key, TimeSpan.FromMinutes(10)))
                {
                    string proto = c.LocalPort == 3389 ? "RDP (3389)" : "VNC (5900)";
                    EmitAlert(
                        AlertSeverity.High,
                        AlertKind.RdpIncoming,
                        $"Incoming {proto} remote desktop session",
                        proto,
                        $"Active remote desktop connection established from {c.RemoteAddress}:{c.RemotePort}.");
                }
            }
        }
    }

    public IReadOnlyList<SecurityAlertRecord> GetIncognitoAlerts()
    {
        lock (_incognitoAlertSync)
            return _incognitoAlerts.ToList();
    }

    public void MarkIncognitoAlertsRead()
    {
        lock (_incognitoAlertSync)
        {
            for (int i = 0; i < _incognitoAlerts.Count; i++)
                _incognitoAlerts[i] = _incognitoAlerts[i] with { IsRead = true };
        }
    }

    public void ClearIncognitoAlerts()
    {
        lock (_incognitoAlertSync)
            _incognitoAlerts.Clear();
    }

    private void EmitAlert(AlertSeverity severity, AlertKind kind, string title, string appName, string detail, string appKey = "", string executablePath = "")
    {
        _pendingGraphEventLabel = title;
        if (_store.GetSettings().IncognitoMode)
        {
            var rec = new SecurityAlertRecord
            {
                Id = Interlocked.Increment(ref _nextIncognitoAlertId),
                TimestampUtc = DateTimeOffset.UtcNow,
                Severity = severity,
                Kind = kind,
                Title = title,
                AppName = appName,
                Detail = detail,
                IsRead = false,
                AppKey = appKey,
                ExecutablePath = executablePath
            };
            lock (_incognitoAlertSync)
            {
                _incognitoAlerts.Insert(0, rec);
                if (_incognitoAlerts.Count > 100)
                    _incognitoAlerts.RemoveAt(_incognitoAlerts.Count - 1);
            }
            return;
        }
        _store.AddAlert(severity, kind, title, appName, detail, appKey, executablePath);
    }

    private void StartHostsWatcher()
    {
        try
        {
            string etcDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc");
            if (!Directory.Exists(etcDir)) return;

            _hostsWatcher = new FileSystemWatcher(etcDir, "hosts")
            {
                NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime
            };
            _hostsWatcher.Changed += (_, _) => OnHostsChanged();
            _hostsWatcher.Created += (_, _) => OnHostsChanged();
            _hostsWatcher.EnableRaisingEvents = true;
        }
        catch { }
    }

    private void OnHostsChanged()
    {
        var settings = _store.GetSettings();
        if (!settings.MonitorHostsFile) return;
        if (ShouldEmit("hosts_file", TimeSpan.FromSeconds(10)))
        {
            EmitAlert(
                AlertSeverity.Medium,
                AlertKind.HostsModified,
                "Windows hosts file modified",
                "System",
                @"C:\Windows\System32\drivers\etc\hosts was modified.");
        }
    }

    private void CaptureInitialBaselines()
    {
        var nics = NetworkInterface.GetAllNetworkInterfaces();
        _lastDnsSnapshot = ReadDnsSnapshot(nics);
        _lastProxySnapshot = ReadProxySnapshot();
        _lastGatewayMac = ReadGatewayMac(nics);
        var wifi = WifiMonitorNative.GetActiveWifiConnection();
        if (wifi is not null)
        {
            _lastWifiSsid = wifi.Ssid;
            _lastWifiBssid = wifi.Bssid;
            _lastWifiSecured = wifi.IsSecured;
        }
        var access = DeviceAccessMonitor.ReadCurrentAccess();
        _lastCameraApps = new HashSet<string>(access.ActiveCameraApps, StringComparer.OrdinalIgnoreCase);
        _lastMicApps = new HashSet<string>(access.ActiveMicApps, StringComparer.OrdinalIgnoreCase);
    }

    private void CheckDnsAndProxyChanges(NetworkInterface[] nics)
    {
        string dnsNow = ReadDnsSnapshot(nics);
        if (_lastDnsSnapshot is not null && !string.Equals(_lastDnsSnapshot, dnsNow, StringComparison.Ordinal) && !string.IsNullOrEmpty(dnsNow))
        {
            if (ShouldEmit("dns_change", TimeSpan.FromMinutes(1)))
            {
                EmitAlert(
                    AlertSeverity.Medium,
                    AlertKind.DnsChanged,
                    "DNS server configuration changed",
                    "Network Stack",
                    $"DNS servers changed from [{_lastDnsSnapshot}] to [{dnsNow}].");
            }
        }
        _lastDnsSnapshot = dnsNow;

        string proxyNow = ReadProxySnapshot();
        if (_lastProxySnapshot is not null && !string.Equals(_lastProxySnapshot, proxyNow, StringComparison.Ordinal))
        {
            if (ShouldEmit("proxy_change", TimeSpan.FromMinutes(1)))
            {
                EmitAlert(
                    AlertSeverity.Medium,
                    AlertKind.ProxyChanged,
                    "System proxy configuration changed",
                    "WinINET",
                    $"Windows proxy settings changed to: {proxyNow}.");
            }
        }
        _lastProxySnapshot = proxyNow;
    }

    private void CheckGatewayArpSpoof(NetworkInterface[] nics)
    {
        string? macNow = ReadGatewayMac(nics);
        if (string.IsNullOrWhiteSpace(macNow)) return;

        if (!string.IsNullOrWhiteSpace(_lastGatewayMac) &&
            !string.Equals(_lastGatewayMac, macNow, StringComparison.OrdinalIgnoreCase) &&
            ShouldEmit("arp_spoof", TimeSpan.FromMinutes(2)))
        {
            EmitAlert(
                AlertSeverity.High,
                AlertKind.ArpSpoof,
                "Default gateway MAC address changed (ARP alert)",
                "ARP Monitor",
                $"Default gateway MAC shifted from {_lastGatewayMac} to {macNow}. Verify this is not an ARP spoofing attempt.");
        }
        _lastGatewayMac = macNow;
    }

    private void CheckWifiChanges(WifiConnectionInfo? wifi)
    {
        if (wifi is null) return;

        if (!string.IsNullOrEmpty(_lastWifiSsid) &&
            string.Equals(_lastWifiSsid, wifi.Ssid, StringComparison.Ordinal) &&
            ((_lastWifiSecured == true && !wifi.IsSecured) ||
             (!string.IsNullOrEmpty(_lastWifiBssid) && !string.Equals(_lastWifiBssid, wifi.Bssid, StringComparison.OrdinalIgnoreCase))))
        {
            if (ShouldEmit("wifi_twin", TimeSpan.FromMinutes(5)))
            {
                string reason = _lastWifiSecured == true && !wifi.IsSecured
                    ? $"Security downgraded to OPEN on SSID '{wifi.Ssid}'."
                    : $"BSSID changed from {_lastWifiBssid} to {wifi.Bssid} on SSID '{wifi.Ssid}'.";
                EmitAlert(AlertSeverity.Medium, AlertKind.WifiEvilTwin, "Wi-Fi access point change detected", wifi.Ssid, reason);
            }
        }

        _lastWifiSsid = wifi.Ssid;
        _lastWifiBssid = wifi.Bssid;
        _lastWifiSecured = wifi.IsSecured;
    }

    private static string ReadDnsSnapshot(NetworkInterface[] nics)
    {
        try
        {
            var targets = nics.Where(NetworkInterfaceClassifier.IsPhysicalOrLanInterface).ToList();
            if (targets.Count == 0)
            {
                targets = nics
                    .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                    .ToList();
            }
            var dns = targets
                .SelectMany(n => n.GetIPProperties().DnsAddresses)
                .Select(a => a.ToString())
                .Distinct()
                .OrderBy(a => a);
            return string.Join(", ", dns);
        }
        catch { return ""; }
    }

    private static string ReadProxySnapshot()
    {
        try
        {
            if (Environment.UserInteractive)
                return ReadProxyFromSubKey(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Internet Settings");

            var states = new List<string>();
            foreach (string sid in Registry.Users.GetSubKeyNames().OrderBy(s => s, StringComparer.OrdinalIgnoreCase))
            {
                if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) ||
                    sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                    continue;

                string st = ReadProxyFromSubKey(Registry.Users, $@"{sid}\Software\Microsoft\Windows\CurrentVersion\Internet Settings");
                if (st != "Disabled")
                    states.Add(st);
            }
            return states.Count > 0 ? string.Join("; ", states.Distinct(StringComparer.Ordinal)) : "Disabled";
        }
        catch { return "Disabled"; }
    }

    private static string ReadProxyFromSubKey(RegistryKey root, string subKeyPath)
    {
        try
        {
            using var key = root.OpenSubKey(subKeyPath);
            int enabled = Convert.ToInt32(key?.GetValue("ProxyEnable", 0) ?? 0);
            string server = key?.GetValue("ProxyServer", "")?.ToString() ?? "";
            string pac = key?.GetValue("AutoConfigURL", "")?.ToString() ?? "";
            return enabled == 1 ? $"Enabled ({server})" : !string.IsNullOrEmpty(pac) ? $"PAC ({pac})" : "Disabled";
        }
        catch { return "Disabled"; }
    }

    private static string? ReadGatewayMac(NetworkInterface[] nics)
    {
        try
        {
            var targets = nics.Where(NetworkInterfaceClassifier.IsPhysicalOrLanInterface).ToList();
            if (targets.Count == 0)
            {
                targets = nics
                    .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                    .ToList();
            }
            string? gwIp = targets
                .SelectMany(n => n.GetIPProperties().GatewayAddresses)
                .Select(g => g.Address.ToString())
                .FirstOrDefault(ip => ip.Contains('.'));
            if (string.IsNullOrEmpty(gwIp)) return null;

            return IpHelperNative.GetArpTable()
                .FirstOrDefault(a => a.IpAddress == gwIp)
                .MacAddress;
        }
        catch { return null; }
    }

    private bool ShouldEmit(string key, TimeSpan cooldown)
    {
        var now = DateTimeOffset.UtcNow;
        if (_cooldowns.TryGetValue(key, out var last) && now - last < cooldown)
            return false;
        _cooldowns[key] = now;
        return true;
    }

    private void PruneCooldowns()
    {
        var cutoff = DateTimeOffset.UtcNow.AddHours(-24);
        foreach (var kv in _cooldowns)
        {
            if (kv.Value < cutoff)
                _cooldowns.TryRemove(kv.Key, out _);
        }
    }

    public void Dispose() => _hostsWatcher?.Dispose();
}

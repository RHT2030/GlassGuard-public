namespace GlassGuard.Core.Models;

public enum FirewallMode
{
    ClickToBlock,
    AskToConnect,
    LockdownAll
}

public enum BackdropMaterial
{
    Acrylic,
    Mica,
    MicaAlt
}

public enum ThemePreference
{
    System,
    Light,
    Dark
}

public enum ThemePreset
{
    CrystalObsidian,
    AuraAmethyst,
    EmeraldGraphite,
    LuminaSand,
    MidnightSapphire
}

public enum SignatureState
{
    Pending,
    Signed,
    Unsigned,
    ProtectedSystem
}

public enum SpeedUnit
{
    BitsPerSecond,
    BytesPerSecond
}

public enum AlertSeverity
{
    Low,
    Medium,
    High
}

public enum AlertKind
{
    FirstConnection,
    BinaryChanged,
    HostsModified,
    DnsChanged,
    ProxyChanged,
    ArpSpoof,
    WifiEvilTwin,
    IdleTraffic,
    NewLanDevice,
    DataPlanLimit,
    FirewallAction,
    WebcamMicAccess,
    RdpIncoming,
    VirusTotalThreat,
    SpeedLimitExceeded
}

public sealed record AppTrafficSnapshot
{
    public required string AppKey { get; init; }
    public required string Name { get; init; }
    public required string ExecutablePath { get; init; }
    public required string ProcessName { get; init; }
    public int Pid { get; init; }
    public string PrimaryHost { get; init; } = "Local";
    public string PrimaryProtocol { get; init; } = "TCP";
    public string GeoLabel { get; init; } = "Local";
    public double DownloadMbps { get; init; }
    public double UploadMbps { get; init; }
    public double DownloadBytesPerSec { get; init; }
    public double UploadBytesPerSec { get; init; }
    public long TotalDownloadBytes { get; init; }
    public long TotalUploadBytes { get; init; }
    public int ActiveConnections { get; init; }
    public bool IsSigned { get; init; }
    public SignatureState SignatureState { get; init; } = SignatureState.ProtectedSystem;
    public string Publisher { get; init; } = "System / Protected";
    public string Sha256 { get; init; } = "";
    public bool IsBlocked { get; init; }
    public string RiskLevel { get; init; } = "Low";
    public bool HasIcon { get; init; }
    public IReadOnlyList<int> Pids { get; init; } = [];
    public IReadOnlyList<double> Sparkline { get; init; } = [];
    public DateTimeOffset LastSeenUtc { get; init; }
}

public sealed record ConnectionRecord
{
    public required string Protocol { get; init; }
    public required int Pid { get; init; }
    public string AppKey { get; init; } = "";
    public required string LocalAddress { get; init; }
    public required int LocalPort { get; init; }
    public required string RemoteAddress { get; init; }
    public required int RemotePort { get; init; }
    public required string State { get; init; }
    public string ServiceLabel { get; init; } = "Other";
}

public sealed record TrafficSample
{
    public long TimestampUnixMs { get; init; }
    public double DownloadBps { get; init; }
    public double UploadBps { get; init; }
    public string? EventLabel { get; init; }
    public double DurationSeconds { get; init; } = 1.0;
}

public sealed record HourlyTrafficBucket
{
    public required string Label { get; init; }
    public double TotalMegabytes { get; init; }
    public bool IsPeak { get; init; }
}

public sealed record ProtocolShare
{
    public required string Name { get; init; }
    public double Percentage { get; init; }
    public long Bytes { get; init; }
}

public sealed record RemoteHostSummary
{
    public required string Host { get; init; }
    public required string Scope { get; init; }
    public required string Protocol { get; init; }
    public int SocketCount { get; init; }
    public string Apps { get; init; } = "";
}

public sealed record FirewallRuleRecord
{
    public required string AppKey { get; init; }
    public string ProfileName { get; init; } = "Default";
    public required string DisplayName { get; init; }
    public required string ExecutablePath { get; init; }
    public bool IsBlocked { get; init; }
    public bool IsActiveInWindowsFirewall { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
    public string Notes { get; init; } = "";
}

public sealed record CustomPortRuleRecord
{
    public long Id { get; init; }
    public string ProfileName { get; init; } = "Default";
    public required string Name { get; init; }
    public string RemoteIp { get; init; } = "Any";
    public string RemotePort { get; init; } = "Any";
    public string Protocol { get; init; } = "ANY";
    public bool IsBlocked { get; init; } = true;
    public DateTimeOffset CreatedAtUtc { get; init; }
}

public sealed record AskToConnectRequest
{
    public required string AppKey { get; init; }
    public required string AppName { get; init; }
    public required string ExecutablePath { get; init; }
    public required string RemoteHost { get; init; }
    public required string Protocol { get; init; }
    public bool IsSigned { get; init; }
    public SignatureState SignatureState { get; init; }
    public string Publisher { get; init; } = "Unsigned";
    public DateTimeOffset DetectedAtUtc { get; init; }
}

public sealed record SecurityAlertRecord
{
    public long Id { get; init; }
    public DateTimeOffset TimestampUtc { get; init; }
    public AlertSeverity Severity { get; init; }
    public AlertKind Kind { get; init; }
    public required string Title { get; init; }
    public required string AppName { get; init; }
    public required string Detail { get; init; }
    public bool IsRead { get; init; }
    public string AppKey { get; init; } = "";
    public string ExecutablePath { get; init; } = "";
}

public sealed record LanDeviceRecord
{
    public required string MacAddress { get; init; }
    public required string IpAddress { get; init; }
    public string Hostname { get; init; } = "";
    public string CustomName { get; init; } = "";
    public string ModelName { get; init; } = "";
    public string Vendor { get; init; } = "Unknown Vendor";
    public string DeviceType { get; init; } = "Network Device";
    public bool IsGateway { get; init; }
    public bool IsTrusted { get; init; }
    public bool IsOnline { get; init; }
    public DateTimeOffset FirstSeenUtc { get; init; }
    public DateTimeOffset LastSeenUtc { get; init; }
}

public sealed record DeviceAccessStatus(
    IReadOnlyList<string> ActiveCameraApps,
    IReadOnlyList<string> ActiveMicApps);

public sealed record VirusTotalScanResult(
    bool Success,
    string Sha256,
    int Malicious,
    int Suspicious,
    int Harmless,
    int Undetected,
    string Summary,
    string Permalink);

public sealed record AppSettings
{
    public ThemePreference Theme { get; init; } = ThemePreference.System;
    public ThemePreset ThemePreset { get; init; } = ThemePreset.LuminaSand;
    public BackdropMaterial Backdrop { get; init; } = BackdropMaterial.Acrylic;
    public int FrostOpacityPercent { get; init; } = 52;
    public SpeedUnit SpeedUnit { get; init; } = SpeedUnit.BitsPerSecond;
    public int RefreshIntervalSeconds { get; init; } = 1;
    public bool StartWithWindows { get; init; } = false;
    public bool StartMinimized { get; init; } = true;
    public bool EnableBalloonNotifications { get; init; } = true;
    public string ActiveFirewallProfile { get; init; } = "Default";
    public FirewallMode FirewallMode { get; init; } = FirewallMode.ClickToBlock;
    public bool IncognitoMode { get; init; } = false;
    public int HistoryRetentionDays { get; init; } = 30;
    public int BillingCycleDay { get; init; } = 1;
    public bool EnableDataPlanLimit { get; init; } = false;
    public double MonthlyDataPlanGb { get; init; } = 0.0;
    public int DataPlanAlertThresholdPercent { get; init; } = 80;
    public bool EnableSpeedAlertLimit { get; init; } = false;
    public double DownloadSpeedAlertMbps { get; init; } = 0.0;
    public double UploadSpeedAlertMbps { get; init; } = 0.0;
    public int LanAutoScanMinutes { get; init; } = 0;
    public bool MonitorFirstConnection { get; init; } = true;
    public bool MonitorBinaryChanges { get; init; } = true;
    public bool MonitorHostsFile { get; init; } = true;
    public bool MonitorDnsAndProxy { get; init; } = true;
    public bool MonitorArpAndWifi { get; init; } = true;
    public bool MonitorIdleTraffic { get; init; } = true;
    public bool MonitorWebcamMic { get; init; } = true;
    public bool MonitorRdpIncoming { get; init; } = true;
    public bool MonitorNewLanDevice { get; init; } = true;
    public bool ShowMiniGraph { get; init; } = false;
    public bool MinimizeToTray { get; init; } = true;
    public string VirusTotalApiKey { get; init; } = "";
    public long AlertsSnoozedUntilUnixMs { get; init; } = 0;
    public bool AutoScanUnsignedVirusTotal { get; init; } = false;
    public string UiLockHash { get; init; } = "";
    public double? WindowLeft { get; init; }
    public double? WindowTop { get; init; }
    public double? WindowWidth { get; init; }
    public double? WindowHeight { get; init; }
    public bool WindowMaximized { get; init; } = false;
    public double? MiniGraphLeft { get; init; }
    public double? MiniGraphTop { get; init; }
}

public sealed record FirewallActionResult(bool Success, bool RequiresElevation, string Message);

public sealed record TrayStatusSnapshot(
    double DownloadBytesPerSec,
    double UploadBytesPerSec,
    SpeedUnit SpeedUnit,
    FirewallMode FirewallMode,
    bool IsEtwKernelActive,
    bool IsAlertsSnoozed,
    bool EnableBalloonNotifications,
    int UnreadAlertCount,
    long LatestAlertId,
    int PendingAskCount);

public sealed record DashboardSnapshot
{
    public string AppVersion { get; init; } = GetAssemblyVersion();
    public DateTimeOffset GeneratedAtUtc { get; init; }
    public string ActiveTimeframe { get; init; } = "5m";
    public bool IsElevated { get; init; }
    public bool IsServiceConnected { get; init; }
    public string ServiceStatus { get; init; } = "Not Installed";
    public bool IsEtwKernelActive { get; init; }
    public string TelemetryEngineLabel { get; init; } = "Live Monitor";
    public string EffectiveTheme { get; init; } = "dark";
    public bool IsGraphPaused { get; init; }
    public double DownloadMbps { get; init; }
    public double UploadMbps { get; init; }
    public double DownloadBytesPerSec { get; init; }
    public double UploadBytesPerSec { get; init; }
    public long TotalDownloadBytes { get; init; }
    public long TotalUploadBytes { get; init; }
    public long BillingCycleBytes { get; init; }
    public long WindowDownloadBytes { get; init; }
    public long WindowUploadBytes { get; init; }
    public bool HasVirusTotalApiKey { get; init; }
    public bool HasUiLock { get; init; }
    public bool IsUiLocked { get; init; }
    public bool IsAlertsSnoozed { get; init; }
    public int SecurityScore { get; init; }
    public string SecurityStatusLabel { get; init; } = "Protected";
    public FirewallMode FirewallMode { get; init; }
    public string ActiveFirewallProfile { get; init; } = "Default";
    public string ActiveSubnet { get; init; } = "192.168.1.0/24";
    public string ActiveWifiSsid { get; init; } = "";
    public int UnreadAlertCount { get; init; }
    public IReadOnlyList<string> ActiveCameraApps { get; init; } = [];
    public IReadOnlyList<string> ActiveMicApps { get; init; } = [];
    public IReadOnlyList<TrafficSample> Samples { get; init; } = [];
    public IReadOnlyList<HourlyTrafficBucket> HourlyBuckets { get; init; } = [];
    public IReadOnlyList<ProtocolShare> Protocols { get; init; } = [];
    public IReadOnlyList<RemoteHostSummary> RemoteHosts { get; init; } = [];
    public IReadOnlyList<AppTrafficSnapshot> Apps { get; init; } = [];
    public IReadOnlyList<AppTrafficSnapshot> UsageTopApps { get; init; } = [];
    public IReadOnlyList<ConnectionRecord> Connections { get; init; } = [];
    public IReadOnlyList<FirewallRuleRecord> FirewallRules { get; init; } = [];
    public IReadOnlyList<CustomPortRuleRecord> CustomPortRules { get; init; } = [];
    public IReadOnlyList<SecurityAlertRecord> Alerts { get; init; } = [];
    public IReadOnlyList<LanDeviceRecord> LanDevices { get; init; } = [];
    public IReadOnlyList<AskToConnectRequest> PendingAskQueue { get; init; } = [];
    public AppSettings Settings { get; init; } = new();

    private static string GetAssemblyVersion()
    {
        var v = typeof(DashboardSnapshot).Assembly.GetName().Version;
        return v is null ? "1.1.1" : $"{v.Major}.{v.Minor}.{v.Build}";
    }
}

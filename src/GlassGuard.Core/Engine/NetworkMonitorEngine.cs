using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using GlassGuard.Core.Models;
using GlassGuard.Core.Native;
using GlassGuard.Core.Storage;
using GlassGuard.Core.Utilities;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace GlassGuard.Core.Engine;

public sealed class NetworkMonitorEngine : IDisposable
{
    private const string SystemKernelAppKey = "system-kernel";
    private const string SystemKernelName = "System / Kernel";
    private const string SystemKernelExe = "System";
    public const long MaxPlausibleBytesPerSec = 2_500_000_000L; // 20 Gbps = 2.5 GB/s

    private static readonly BinaryTrustInfo PendingTrust = new(true, SignatureState.Pending, "Verifying...", "");
    private static readonly BinaryTrustInfo SystemTrust = new(true, SignatureState.ProtectedSystem, "System / Protected", "");

    private sealed class LiveAppAccumulator
    {
        private const int SparklineCapacity = 20;
        private readonly double[] _sparklineBuf = new double[SparklineCapacity];
        private int _sparklineHead;
        private int _sparklineCount;

        public required string AppKey { get; init; }
        public required string Name { get; set; }
        public required string ExecutablePath { get; init; }
        public required string ProcessName { get; init; }
        public int Pid { get; set; }
        public volatile BinaryTrustInfo Trust = PendingTrust;
        public long TotalDlBytes { get; set; }
        public long TotalUlBytes { get; set; }
        public double LastDlBpsBytes { get; set; }
        public double LastUlBpsBytes { get; set; }
        public DateTimeOffset LastSeenUtc { get; set; } = DateTimeOffset.UtcNow;

        public void PushSparkline(double mbps)
        {
            _sparklineBuf[_sparklineHead] = mbps;
            _sparklineHead = (_sparklineHead + 1) % SparklineCapacity;
            if (_sparklineCount < SparklineCapacity)
                _sparklineCount++;
        }

        public double[] CopySparkline(double[] sharedZeroSparkline)
        {
            int count = _sparklineCount;
            if (count == 0) return sharedZeroSparkline;

            bool anyNonZero = false;
            for (int i = 0; i < count; i++)
            {
                if (_sparklineBuf[i] > 0)
                {
                    anyNonZero = true;
                    break;
                }
            }
            if (!anyNonZero) return sharedZeroSparkline;

            double[] copy = new double[count];
            int start = count < SparklineCapacity ? 0 : _sparklineHead;
            if (start + count <= SparklineCapacity)
            {
                Array.Copy(_sparklineBuf, start, copy, 0, count);
            }
            else
            {
                int first = SparklineCapacity - start;
                Array.Copy(_sparklineBuf, start, copy, 0, first);
                Array.Copy(_sparklineBuf, 0, copy, first, count - first);
            }
            return copy;
        }
    }

    private static readonly double[] SharedZeroSparkline = new double[20];

    private sealed record CachedPidInfo(string Path, string FriendlyName, string AppKey, long CreationTimeTicks);
    private sealed record DnsCacheEntry(string Host, DateTimeOffset ExpiresUtc);
    private sealed class PidByteCounter
    {
        public long DlBytes;
        public long UlBytes;
    }

    private readonly SqliteHistoryStore _store;
    private readonly FirewallManager _firewall;
    private readonly SecurityMonitorService _security;
    private readonly LanScannerService _lanScanner;

    private readonly ConcurrentDictionary<string, LiveAppAccumulator> _apps = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<int, PidByteCounter> _etwPidCounters = new();
    private readonly ConcurrentDictionary<int, CachedPidInfo> _pidCache = new();
    private readonly ConcurrentDictionary<int, DateTimeOffset> _failedPidCache = new();
    private readonly ConcurrentDictionary<string, (string FriendlyName, string AppKey)> _exeMetaCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<int, (ulong Read, ulong Write)> _prevProcIo = new();
    private readonly ConcurrentDictionary<string, DnsCacheEntry> _dnsCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, AskToConnectRequest> _pendingAsks = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _askPromptedKeys = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _autoVtChecked = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, (SignatureState State, string Sha256)> _evaluatedAppTrust = new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<TrafficSample> _incognitoSamples = new(300);
    private readonly Queue<TrafficSample> _liveSamplesRing = new(300);
    private readonly object _incognitoSync = new();
    private readonly object _liveRingSync = new();
    private readonly object _pendingWriteSync = new();
    private readonly List<TrafficSample> _pendingSamples = new(8);
    private readonly Dictionary<string, AppUsageDelta> _pendingAppDeltas = new(StringComparer.OrdinalIgnoreCase);
    private int _pendingRetentionDays = 30;

    private readonly Dictionary<ulong, (ulong InOctets, ulong OutOctets)> _prevNicByLuid = new();
    private readonly HashSet<ulong> _prevUpLuids = new();
    private readonly List<NicCounterReading> _nicReadingsScratch = new(8);

    private readonly CancellationTokenSource _cts = new();
    private readonly ManualResetEventSlim _tickIdle = new(true);
    private readonly SemaphoreSlim _sigVerifyGate = new(3, 3);
    private readonly SemaphoreSlim _dnsLookupGate = new(4, 4);

    private TraceEventSession? _etwSession;
    private Thread? _etwThread;
    private Timer? _tickTimer;
    private int _disposed;
    private long _lastTickStamp;
    private DateTimeOffset _lastTickUtc;
    private volatile bool _etwActive;
    private bool _graphPaused;
    private int _tickRunning;
    private int _tickCounter;
    private int _refreshSeconds = 1;
    private DateTimeOffset _lastLanAutoScan = DateTimeOffset.UtcNow;
    private TimeSpan _activeTimeframe = TimeSpan.FromMinutes(5);
    private DashboardSnapshot? _latestSnapshot;

    private long _cachedStoredDl;
    private long _cachedStoredUl;
    private long _cachedWindowDl;
    private long _cachedWindowUl;
    private long _cachedBillingCycleBytes;
    private int _cachedBillingDay = -1;
    private TimeSpan _cachedTimeframe = TimeSpan.Zero;
    private long _cachedHistoryVersion = -1;
    private long _cachedAlertsVersion = -1;
    private long _cachedLanVersion = -1;
    private long _cachedFirewallRulesVersion = -1;
    private List<HourlyTrafficBucket> _cachedHourlyBuckets = new();
    private List<AppTrafficSnapshot> _cachedUsageTopApps = new();
    private List<SecurityAlertRecord> _cachedAlerts = new();
    private List<LanDeviceRecord> _cachedLanDevices = new();
    private IReadOnlyList<TrafficSample> _cachedSamples = [];
    private Dictionary<string, FirewallRuleRecord> _cachedRulesByKey = new(StringComparer.OrdinalIgnoreCase);
    private List<FirewallRuleRecord> _cachedSortedRules = new();
    private List<CustomPortRuleRecord> _cachedPortRulesList = new();
    private NetworkInterface[]? _cachedNics;
    private DeviceAccessStatus _cachedDeviceAccess = new([], []);

    private string _cachedServiceStatus = "Unknown";
    private string _cachedSubnet = "192.168.1.0/24";
    private WifiConnectionInfo? _cachedWifi;

    private bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    private bool IsStopping()
    {
        if (IsDisposed) return true;
        try { return _cts.IsCancellationRequested; }
        catch (ObjectDisposedException) { return true; }
    }

    private bool TryGetToken(out CancellationToken token)
    {
        token = CancellationToken.None;
        if (IsDisposed) return false;
        try
        {
            token = _cts.Token;
            return !token.IsCancellationRequested;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
    }

    public static (double ElapsedSeconds, bool IsSleepGap) ComputeTickInterval(
        double wallSeconds,
        double monoSeconds,
        int refreshSeconds)
    {
        int refresh = Math.Clamp(refreshSeconds, 1, 10);
        double spikeThreshold = Math.Max(15.0, refresh * 5.0);
        double effective = Math.Max(wallSeconds, monoSeconds);
        if (wallSeconds < -5.0 || effective > spikeThreshold)
            return (refresh, true);
        return (Math.Clamp(effective, 0.25, spikeThreshold), false);
    }

    public event Action<DashboardSnapshot>? SnapshotUpdated;

    public NetworkMonitorEngine(
        SqliteHistoryStore store,
        FirewallManager firewall,
        SecurityMonitorService security,
        LanScannerService lanScanner)
    {
        _store = store;
        _firewall = firewall;
        _security = security;
        _lanScanner = lanScanner;

        SeedFromStore();
    }

    public DashboardSnapshot? LatestSnapshot => _latestSnapshot;

    public Exception? LastTickError { get; private set; }

    public bool IsGraphPaused => _graphPaused;

    public TimeSpan ActiveTimeframe => _activeTimeframe;

    public void ToggleGraphPaused()
    {
        _graphPaused = !_graphPaused;
        if (_latestSnapshot is not null)
        {
            _latestSnapshot = _latestSnapshot with { IsGraphPaused = _graphPaused };
            SnapshotUpdated?.Invoke(_latestSnapshot);
        }
    }

    public void ClearInMemoryTotals()
    {
        foreach (var acc in _apps.Values)
        {
            acc.TotalDlBytes = 0;
            acc.TotalUlBytes = 0;
        }
        lock (_incognitoSync)
            _incognitoSamples.Clear();
        lock (_liveRingSync)
            _liveSamplesRing.Clear();
        lock (_pendingWriteSync)
        {
            _pendingSamples.Clear();
            _pendingAppDeltas.Clear();
        }
        _security.ClearIncognitoAlerts();
        _lanScanner.ClearIncognitoDevices();
        _evaluatedAppTrust.Clear();
        _cachedStoredDl = 0;
        _cachedStoredUl = 0;
        _cachedWindowDl = 0;
        _cachedWindowUl = 0;
        _cachedBillingCycleBytes = 0;
        _cachedSamples = [];
        _cachedHourlyBuckets = new();
        _cachedUsageTopApps = new();
        _cachedHistoryVersion = -1;
    }

    public void ReloadTotalsFromStore()
    {
        var (_, _, storedApps) = _store.GetStoredTotals();
        var byKey = storedApps.ToDictionary(a => a.AppKey, StringComparer.OrdinalIgnoreCase);
        foreach (var acc in _apps.Values)
        {
            if (byKey.TryGetValue(acc.AppKey, out var stored))
            {
                acc.TotalDlBytes = stored.TotalDownloadBytes;
                acc.TotalUlBytes = stored.TotalUploadBytes;
            }
            else
            {
                acc.TotalDlBytes = 0;
                acc.TotalUlBytes = 0;
            }
        }
        var (hdl, hul) = _store.GetHostTotals();
        _cachedStoredDl = hdl;
        _cachedStoredUl = hul;
        _cachedHistoryVersion = -1;
    }

    public void FlushPendingWrites(bool runRetentionCleanup = false)
    {
        lock (_pendingWriteSync)
        {
            if (_pendingSamples.Count == 0 && _pendingAppDeltas.Count == 0 && !runRetentionCleanup)
                return;

            // Keep the batch intact until the transaction commits. Serializing flushes
            // also prevents concurrent callers from committing the same batch twice.
            AppUsageDelta[] deltasToWrite = _pendingAppDeltas.Count > 0 ? _pendingAppDeltas.Values.ToArray() : [];
            _store.RecordTickSamplesBatch(_pendingSamples, deltasToWrite, _pendingRetentionDays, runRetentionCleanup);
            _pendingSamples.Clear();
            _pendingAppDeltas.Clear();
        }
    }

    public void UpdateRefreshInterval(int seconds)
    {
        int clamped = Math.Clamp(seconds, 1, 10);
        if (clamped == _refreshSeconds) return;
        _refreshSeconds = clamped;
        if (!IsDisposed)
        {
            try { _tickTimer?.Change(TimeSpan.FromSeconds(clamped), TimeSpan.FromSeconds(clamped)); }
            catch (ObjectDisposedException) { }
        }
    }

    public static TimeSpan ParseTimeframe(string? timeframe) => (timeframe ?? "5m").ToLowerInvariant() switch
    {
        "5m" => TimeSpan.FromMinutes(5),
        "3h" => TimeSpan.FromHours(3),
        "24h" => TimeSpan.FromHours(24),
        "7d" => TimeSpan.FromDays(7),
        "30d" => TimeSpan.FromDays(30),
        "all" => TimeSpan.MaxValue,
        _ => TimeSpan.FromMinutes(5)
    };

    public static string FormatTimeframe(TimeSpan timeframe)
    {
        if (timeframe == TimeSpan.MaxValue) return "all";
        if (timeframe >= TimeSpan.FromDays(30)) return "30d";
        if (timeframe >= TimeSpan.FromDays(7)) return "7d";
        if (timeframe >= TimeSpan.FromHours(24)) return "24h";
        if (timeframe >= TimeSpan.FromHours(3)) return "3h";
        return "5m";
    }

    public TrayStatusSnapshot? GetTrayStatus()
    {
        var snap = _latestSnapshot;
        if (snap is null) return null;
        long latestAlertId = snap.Alerts.Count > 0 ? snap.Alerts[0].Id : 0;
        return new TrayStatusSnapshot(
            snap.DownloadBytesPerSec,
            snap.UploadBytesPerSec,
            snap.Settings.SpeedUnit,
            snap.FirewallMode,
            snap.IsEtwKernelActive,
            snap.IsAlertsSnoozed,
            snap.Settings.EnableBalloonNotifications,
            snap.UnreadAlertCount,
            latestAlertId,
            snap.PendingAskQueue.Count);
    }

    public void SetTimeframe(string timeframe)
    {
        _activeTimeframe = ParseTimeframe(timeframe);
        RefreshHistorySnapshot();
    }

    public IReadOnlyList<TrafficSample> GetCurrentSamples(int maxPoints = 55)
    {
        if (_store.GetSettings().IncognitoMode)
            return GetIncognitoSamples(maxPoints);
        if (_activeTimeframe <= TimeSpan.FromMinutes(5))
            return DownsampleSamples(_liveSamplesRing, _liveRingSync, maxPoints);
        return _store.GetSamples(_activeTimeframe, maxPoints);
    }

    public void Start()
    {
        if (IsDisposed || _tickTimer is not null)
            return;
        TryStartKernelEtw();
        _refreshSeconds = Math.Clamp(_store.GetSettings().RefreshIntervalSeconds, 1, 10);
        _tickTimer = new Timer(_ => SafeTick(), null, TimeSpan.Zero, TimeSpan.FromSeconds(_refreshSeconds));
    }

    public void RefreshFirewallState()
    {
        var snap = _latestSnapshot;
        if (snap is null) return;

        var rules = _firewall.GetRules();
        var blockedSet = new HashSet<string>(rules.Where(r => r.IsBlocked).Select(r => r.AppKey), StringComparer.OrdinalIgnoreCase);
        var updatedApps = snap.Apps.Select(a =>
        {
            bool blk = blockedSet.Contains(a.AppKey);
            return blk == a.IsBlocked
                ? a
                : a with
                {
                    IsBlocked = blk,
                    DownloadMbps = blk ? 0 : a.DownloadMbps,
                    UploadMbps = blk ? 0 : a.UploadMbps,
                    DownloadBytesPerSec = blk ? 0 : a.DownloadBytesPerSec,
                    UploadBytesPerSec = blk ? 0 : a.UploadBytesPerSec
                };
        }).ToList();

        var alerts = GetMergedAlerts(120);
        int unreadHigh = alerts.Count(a => !a.IsRead && a.Severity == AlertSeverity.High);
        int unreadMed = alerts.Count(a => !a.IsRead && a.Severity == AlertSeverity.Medium);
        int unsignedActive = updatedApps.Count(a => a.SignatureState == SignatureState.Unsigned && !a.IsBlocked && a.ActiveConnections > 0);
        var (score, scoreLabel) = SecurityScoreCalculator.Compute(
            _firewall.CurrentMode, unsignedActive, unreadHigh, unreadMed, ElevationHelper.IsElevated());

        var next = snap with
        {
            GeneratedAtUtc = DateTimeOffset.UtcNow,
            SecurityScore = score,
            SecurityStatusLabel = scoreLabel,
            FirewallMode = _firewall.CurrentMode,
            ActiveFirewallProfile = _firewall.ActiveProfile,
            Apps = updatedApps,
            FirewallRules = rules.OrderByDescending(r => r.UpdatedAtUtc).ToList(),
            CustomPortRules = _firewall.GetCustomPortRules(),
            PendingAskQueue = _pendingAsks.Values.ToList(),
            Alerts = alerts,
            UnreadAlertCount = alerts.Count(a => !a.IsRead)
        };

        _latestSnapshot = next;
        SnapshotUpdated?.Invoke(next);
    }

    public FirewallActionResult ResolveAskToConnect(string appKey, bool allow)
    {
        if (!_pendingAsks.TryRemove(appKey, out var req))
            return new FirewallActionResult(true, false, "Prompt already resolved.");

        return allow
            ? new FirewallActionResult(true, false, $"Allowed {req.AppName}.")
            : _firewall.SetAppBlocked(req.AppKey, req.AppName, req.ExecutablePath, true);
    }

    private void SeedFromStore()
    {
        var recentSamples = _store.GetSamples(TimeSpan.FromMinutes(5), 300);
        if (recentSamples.Count > 0)
        {
            lock (_liveRingSync)
            {
                foreach (var s in recentSamples)
                {
                    if (_liveSamplesRing.Count >= 300) _liveSamplesRing.Dequeue();
                    _liveSamplesRing.Enqueue(s);
                }
            }
        }
        var (hdl, hul) = _store.GetHostTotals();
        _cachedStoredDl = hdl;
        _cachedStoredUl = hul;

        var (_, _, storedApps) = _store.GetStoredTotals();
        foreach (var a in storedApps)
        {
            bool isSysKernel = string.Equals(a.AppKey, SystemKernelAppKey, StringComparison.OrdinalIgnoreCase);
            bool needsReverify = !isSysKernel &&
                                 (a.Publisher == "Verifying..." ||
                                  (string.IsNullOrEmpty(a.Sha256) && !string.IsNullOrWhiteSpace(a.ExecutablePath) && File.Exists(a.ExecutablePath)));
            var acc = new LiveAppAccumulator
            {
                AppKey = a.AppKey,
                Name = a.Name,
                ExecutablePath = a.ExecutablePath,
                ProcessName = a.ProcessName,
                Trust = isSysKernel
                    ? SystemTrust
                    : needsReverify
                        ? PendingTrust
                        : new BinaryTrustInfo(a.IsSigned, a.SignatureState, a.Publisher, a.Sha256),
                TotalDlBytes = a.TotalDownloadBytes,
                TotalUlBytes = a.TotalUploadBytes,
                LastSeenUtc = a.LastSeenUtc
            };
            _apps[a.AppKey] = acc;

            if (needsReverify && TryGetToken(out var ct))
            {
                string key = a.AppKey;
                string exe = a.ExecutablePath;
                _ = Task.Run(async () =>
                {
                    bool acquired = false;
                    try
                    {
                        await _sigVerifyGate.WaitAsync(ct);
                        acquired = true;
                        if (IsStopping()) return;
                        var trust = SignatureVerifier.InspectBinary(exe);
                        if (IsStopping()) return;
                        acc.Trust = trust;
                        if (!_store.GetSettings().IncognitoMode)
                            _store.UpdateAppTrust(key, trust.Sha256, trust.IsSigned, trust.Publisher);
                    }
                    catch (OperationCanceledException) { }
                    catch (ObjectDisposedException) { }
                    catch (Exception ex)
                    {
                        AppLogger.LogError("NetworkMonitorEngine.SeedTrust", ex);
                    }
                    finally
                    {
                        if (acquired)
                        {
                            try { _sigVerifyGate.Release(); } catch (ObjectDisposedException) { }
                        }
                    }
                }, ct);
            }
        }
    }

    private static bool IsLoopbackEndpoint(IPAddress? addr)
    {
        if (addr is null) return false;
        if (IPAddress.IsLoopback(addr)) return true;
        return addr.IsIPv4MappedToIPv6 && IPAddress.IsLoopback(addr.MapToIPv4());
    }

    private void TryStartKernelEtw()
    {
        if (!ElevationHelper.IsElevated())
            return;

        try
        {
            _etwSession = new TraceEventSession("GlassGuard-KernelNet-ETW");
            _etwSession.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);

            _etwSession.Source.Kernel.TcpIpRecv += data => { if (!IsLoopbackEndpoint(data.daddr)) AddEtwBytes(data.ProcessID, data.size, isRecv: true); };
            _etwSession.Source.Kernel.TcpIpRecvIPV6 += data => { if (!IsLoopbackEndpoint(data.daddr)) AddEtwBytes(data.ProcessID, data.size, isRecv: true); };
            _etwSession.Source.Kernel.UdpIpRecv += data => { if (!IsLoopbackEndpoint(data.daddr)) AddEtwBytes(data.ProcessID, data.size, isRecv: true); };
            _etwSession.Source.Kernel.UdpIpRecvIPV6 += data => { if (!IsLoopbackEndpoint(data.daddr)) AddEtwBytes(data.ProcessID, data.size, isRecv: true); };

            _etwSession.Source.Kernel.TcpIpSend += data => { if (!IsLoopbackEndpoint(data.daddr)) AddEtwBytes(data.ProcessID, data.size, isRecv: false); };
            _etwSession.Source.Kernel.TcpIpSendIPV6 += data => { if (!IsLoopbackEndpoint(data.daddr)) AddEtwBytes(data.ProcessID, data.size, isRecv: false); };
            _etwSession.Source.Kernel.UdpIpSend += data => { if (!IsLoopbackEndpoint(data.daddr)) AddEtwBytes(data.ProcessID, data.size, isRecv: false); };
            _etwSession.Source.Kernel.UdpIpSendIPV6 += data => { if (!IsLoopbackEndpoint(data.daddr)) AddEtwBytes(data.ProcessID, data.size, isRecv: false); };

            _etwThread = new Thread(() =>
            {
                try { _etwSession?.Source.Process(); }
                catch (Exception ex) { AppLogger.LogError("NetworkMonitorEngine.EtwProcess", ex); }
                finally { _etwActive = false; }
            })
            {
                IsBackground = true,
                Name = "GlassGuard-ETW"
            };
            _etwActive = true;
            _etwThread.Start();
        }
        catch (Exception ex)
        {
            AppLogger.LogError("NetworkMonitorEngine.TryStartKernelEtw", ex);
            _etwActive = false;
            _etwSession?.Dispose();
            _etwSession = null;
        }
    }

    private void AddEtwBytes(int pid, int bytes, bool isRecv)
    {
        if (pid < 0 || bytes <= 0 || IsStopping()) return;
        var counter = _etwPidCounters.GetOrAdd(pid, static _ => new PidByteCounter());
        if (isRecv)
            Interlocked.Add(ref counter.DlBytes, bytes);
        else
            Interlocked.Add(ref counter.UlBytes, bytes);
    }

    private IReadOnlyList<SecurityAlertRecord> GetMergedAlerts(int maxCount)
    {
        long alertsVer = _store.AlertsVersion;
        if (alertsVer != _cachedAlertsVersion || _cachedAlertsVersion < 0)
        {
            _cachedAlerts = _store.GetAlerts(120);
            _cachedAlertsVersion = alertsVer;
        }

        var incAlerts = _security.GetIncognitoAlerts();
        if (incAlerts.Count == 0)
            return _cachedAlerts.Count <= maxCount ? _cachedAlerts : _cachedAlerts.Take(maxCount).ToList();

        return incAlerts
            .Concat(_cachedAlerts)
            .OrderByDescending(a => a.TimestampUtc)
            .ThenByDescending(a => a.Id)
            .Take(maxCount)
            .ToList();
    }

    private void SafeTick()
    {
        if (IsStopping() || Interlocked.CompareExchange(ref _tickRunning, 1, 0) != 0)
            return;

        try { _tickIdle.Reset(); }
        catch (ObjectDisposedException)
        {
            Interlocked.Exchange(ref _tickRunning, 0);
            return;
        }

        try
        {
            Tick();
            LastTickError = null;
        }
        catch (Exception ex)
        {
            LastTickError = ex;
            AppLogger.LogError("NetworkMonitorEngine.Tick", ex);
        }
        finally
        {
            Interlocked.Exchange(ref _tickRunning, 0);
            try { _tickIdle.Set(); } catch (ObjectDisposedException) { }
        }
    }

    private void Tick()
    {
        if (IsStopping()) return;

        bool etwActive = _etwActive;

        _tickCounter++;
        bool isBaselinePhase = _tickCounter <= 5;
        bool slowPoll = _tickCounter == 1 || _tickCounter % 10 == 0;
        var settings = _store.GetSettings();
        UpdateRefreshInterval(settings.RefreshIntervalSeconds);

        var nowUtc = DateTimeOffset.UtcNow;
        long nowStamp = Stopwatch.GetTimestamp();
        double elapsedSec;
        bool isSleepGap = false;
        if (_lastTickStamp == 0)
        {
            elapsedSec = _refreshSeconds;
        }
        else
        {
            double wallSec = (nowUtc - _lastTickUtc).TotalSeconds;
            double monoSec = Stopwatch.GetElapsedTime(_lastTickStamp, nowStamp).TotalSeconds;
            (elapsedSec, isSleepGap) = ComputeTickInterval(wallSec, monoSec, _refreshSeconds);
        }
        _lastTickStamp = nowStamp;
        _lastTickUtc = nowUtc;

        var rawConnections = IpHelperNative.GetActiveConnections();
        var (nicDlBytes, nicUlBytes, hasPhysicalNic) = ReadNicDeltaBytes(isSleepGap, elapsedSec);
        if (isSleepGap)
        {
            foreach (var kv in _etwPidCounters)
            {
                Interlocked.Exchange(ref kv.Value.DlBytes, 0);
                Interlocked.Exchange(ref kv.Value.UlBytes, 0);
            }
        }

        if (slowPoll)
        {
            _cachedNics = NetworkInterface.GetAllNetworkInterfaces();
            _cachedWifi = WifiMonitorNative.GetActiveWifiConnection();
            _cachedServiceStatus = StartupHelper.GetWindowsServiceStatus();
            _cachedSubnet = _lanScanner.GetActiveSubnetCidr(_cachedNics);
        }

        // Single pass over active PIDs in connections: zero-alloc creation-time check on cache hits
        var distinctPids = rawConnections.Where(c => c.Pid > 0).Select(c => c.Pid).Distinct().ToList();
        var pidInfoMap = new Dictionary<int, (CachedPidInfo Info, ulong IoRead, ulong IoWrite)>(distinctPids.Count);
        foreach (int pid in distinctPids)
        {
            if (_pidCache.TryGetValue(pid, out var cached))
            {
                if (etwActive)
                {
                    long ct = IpHelperNative.TryGetProcessCreationTime(pid);
                    if (ct == 0 || cached.CreationTimeTicks == 0 || ct == cached.CreationTimeTicks)
                    {
                        pidInfoMap[pid] = (cached, 0, 0);
                        continue;
                    }
                    var (qPath, _, _, qCt) = IpHelperNative.TryQueryProcessInfo(pid, needPath: true, needIo: false);
                    var resolvedReuse = ResolveProcess(pid, qPath, qCt);
                    if (resolvedReuse is not null)
                        pidInfoMap[pid] = (resolvedReuse, 0, 0);
                    continue;
                }
                else
                {
                    var (_, ioRead, ioWrite, creationTicks) = IpHelperNative.TryQueryProcessInfo(pid, needPath: false, needIo: true);
                    if (creationTicks == 0 || cached.CreationTimeTicks == 0 || cached.CreationTimeTicks == creationTicks)
                    {
                        pidInfoMap[pid] = (cached, ioRead, ioWrite);
                        continue;
                    }
                    var (qPath, qIoR, qIoW, qCt) = IpHelperNative.TryQueryProcessInfo(pid, needPath: true, needIo: true);
                    var resolvedReuse = ResolveProcess(pid, qPath, qCt);
                    if (resolvedReuse is not null)
                        pidInfoMap[pid] = (resolvedReuse, qIoR, qIoW);
                    continue;
                }
            }

            var (queriedPath, newIoRead, newIoWrite, newCt) = IpHelperNative.TryQueryProcessInfo(pid, needPath: true, needIo: !etwActive);
            var resolved = ResolveProcess(pid, queriedPath, newCt);
            if (resolved is not null)
                pidInfoMap[pid] = (resolved, newIoRead, newIoWrite);
        }

        if (_tickCounter % 30 == 0)
        {
            var aliveSet = new HashSet<int>(distinctPids);
            foreach (int k in _pidCache.Keys)
            {
                if (!aliveSet.Contains(k)) _pidCache.TryRemove(k, out _);
            }
            foreach (int k in _prevProcIo.Keys)
            {
                if (!aliveSet.Contains(k)) _prevProcIo.TryRemove(k, out _);
            }
            foreach (var kv in _etwPidCounters)
            {
                if (!aliveSet.Contains(kv.Key) &&
                    Volatile.Read(ref kv.Value.DlBytes) == 0 &&
                    Volatile.Read(ref kv.Value.UlBytes) == 0)
                {
                    _etwPidCounters.TryRemove(kv.Key, out _);
                }
            }
            foreach (var kv in _failedPidCache)
            {
                if (kv.Value <= nowUtc)
                    _failedPidCache.TryRemove(kv.Key, out _);
            }
            if (_exeMetaCache.Count > 2048)
            {
                int removed = 0;
                foreach (string k in _exeMetaCache.Keys)
                {
                    if (_exeMetaCache.TryRemove(k, out _) && ++removed >= 512)
                        break;
                }
            }
        }

        var stampedConnections = new List<ConnectionRecord>(rawConnections.Count);
        var connsByAppKey = new Dictionary<string, (HashSet<int> Pids, List<ConnectionRecord> Conns)>(StringComparer.OrdinalIgnoreCase);

        foreach (var c in rawConnections)
        {
            if (c.Pid > 0 && pidInfoMap.TryGetValue(c.Pid, out var pData))
            {
                var info = pData.Info;
                var acc = GetOrCreateAccumulator(c.Pid, info.AppKey, info.FriendlyName, info.Path);
                acc.Pid = c.Pid;
                acc.LastSeenUtc = DateTimeOffset.UtcNow;

                var stamped = c with { AppKey = acc.AppKey };
                stampedConnections.Add(stamped);

                if (!connsByAppKey.TryGetValue(acc.AppKey, out var group))
                {
                    group = (new HashSet<int>(), new List<ConnectionRecord>());
                    connsByAppKey[acc.AppKey] = group;
                }
                group.Pids.Add(c.Pid);
                group.Conns.Add(stamped);
            }
            else
            {
                stampedConnections.Add(c);
            }
        }

        long totalEtwDl = 0;
        long totalEtwUl = 0;
        var etwDeltaByAppKey = new Dictionary<string, (long Dl, long Ul)>(StringComparer.OrdinalIgnoreCase);
        if (etwActive && !isSleepGap)
        {
            foreach (var kv in _etwPidCounters)
            {
                long dl = Interlocked.Exchange(ref kv.Value.DlBytes, 0);
                long ul = Interlocked.Exchange(ref kv.Value.UlBytes, 0);
                if (dl == 0 && ul == 0) continue;

                totalEtwDl += dl;
                totalEtwUl += ul;

                CachedPidInfo? resolved = kv.Key == 0
                    ? null
                    : pidInfoMap.TryGetValue(kv.Key, out var pData)
                        ? pData.Info
                        : ResolveProcess(kv.Key);

                string targetKey = resolved?.AppKey ?? SystemKernelAppKey;
                string targetName = resolved?.FriendlyName ?? SystemKernelName;
                string targetExe = resolved?.Path ?? SystemKernelExe;

                var acc = GetOrCreateAccumulator(kv.Key, targetKey, targetName, targetExe);
                acc.LastSeenUtc = DateTimeOffset.UtcNow;
                if (etwDeltaByAppKey.TryGetValue(acc.AppKey, out var existing))
                    etwDeltaByAppKey[acc.AppKey] = (existing.Dl + dl, existing.Ul + ul);
                else
                    etwDeltaByAppKey[acc.AppKey] = (dl, ul);
            }
        }

        // Compute fallback IO weights per active app (only if ETW is inactive and NIC moved traffic)
        var fallbackWeights = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        double totalWeight = 0;
        if (!etwActive)
        {
            foreach (var (appKey, group) in connsByAppKey)
            {
                int activeSockCount = group.Conns.Count(c => c.State == "Established" || c.Protocol.StartsWith("UDP", StringComparison.OrdinalIgnoreCase));
                ulong ioDelta = 0;
                foreach (int pid in group.Pids)
                {
                    if (!pidInfoMap.TryGetValue(pid, out var pData)) continue;
                    (ulong prevR, ulong prevW) = _prevProcIo.GetOrAdd(pid, (pData.IoRead, pData.IoWrite));
                    _prevProcIo[pid] = (pData.IoRead, pData.IoWrite);
                    if (!isSleepGap && activeSockCount > 0)
                        ioDelta += (pData.IoRead >= prevR ? pData.IoRead - prevR : 0) + (pData.IoWrite >= prevW ? pData.IoWrite - prevW : 0);
                }

                if (!isSleepGap && activeSockCount > 0)
                {
                    double w = ioDelta > 0
                        ? Math.Log2(1.0 + ioDelta) * Math.Max(1, activeSockCount)
                        : activeSockCount;
                    fallbackWeights[appKey] = w;
                    totalWeight += w;
                }
            }
        }

        var (rulesByKey, sortedRules, portRulesList) = GetCachedFirewallSnapshot();
        var batchDeltas = new List<AppUsageDelta>();

        foreach (var (appKey, group) in connsByAppKey)
        {
            if (!_apps.TryGetValue(appKey, out var acc)) continue;
            var pidConns = group.Conns;
            var trust = acc.Trust;

            bool needsSecurityEval = isBaselinePhase ||
                trust.State == SignatureState.Pending ||
                !_evaluatedAppTrust.TryGetValue(acc.AppKey, out var prevEval) ||
                prevEval.State != trust.State ||
                !string.Equals(prevEval.Sha256, trust.Sha256, StringComparison.OrdinalIgnoreCase);

            if (needsSecurityEval)
            {
                _security.EvaluateApplication(acc.AppKey, acc.Name, acc.ExecutablePath, trust.Sha256, trust.State, settings, isBaselinePhase);
                if (!isBaselinePhase && trust.State != SignatureState.Pending)
                    _evaluatedAppTrust[acc.AppKey] = (trust.State, trust.Sha256);
            }

            if (settings.FirewallMode == FirewallMode.AskToConnect &&
                trust.State == SignatureState.Unsigned &&
                (!rulesByKey.TryGetValue(acc.AppKey, out var blockChk) || !blockChk.IsBlocked))
            {
                var remote = pidConns.FirstOrDefault(c => c.RemoteAddress is not ("*" or "0.0.0.0" or "::"));
                if (remote is not null && _askPromptedKeys.TryAdd(acc.AppKey, 1))
                {
                    _pendingAsks[acc.AppKey] = new AskToConnectRequest
                    {
                        AppKey = acc.AppKey,
                        AppName = acc.Name,
                        ExecutablePath = acc.ExecutablePath,
                        RemoteHost = $"{remote.RemoteAddress}:{remote.RemotePort}",
                        Protocol = remote.ServiceLabel,
                        IsSigned = trust.IsSigned,
                        SignatureState = trust.State,
                        Publisher = trust.Publisher,
                        DetectedAtUtc = DateTimeOffset.UtcNow
                    };
                }
            }

            long dlBytes = 0;
            long ulBytes = 0;
            if (etwActive)
            {
                if (etwDeltaByAppKey.TryGetValue(appKey, out var pair))
                {
                    dlBytes = pair.Dl;
                    ulBytes = pair.Ul;
                    etwDeltaByAppKey.Remove(appKey);
                }
            }
            else if (totalWeight > 0 && fallbackWeights.TryGetValue(appKey, out double w))
            {
                double share = w / totalWeight;
                dlBytes = (long)Math.Round(nicDlBytes * share);
                ulBytes = (long)Math.Round(nicUlBytes * share);
            }

            acc.TotalDlBytes += dlBytes;
            acc.TotalUlBytes += ulBytes;
            acc.LastDlBpsBytes = dlBytes / elapsedSec;
            acc.LastUlBpsBytes = ulBytes / elapsedSec;

            acc.PushSparkline(Math.Round((acc.LastDlBpsBytes + acc.LastUlBpsBytes) * 8.0 / 1_000_000.0, 4));

            if (!settings.IncognitoMode && (dlBytes > 0 || ulBytes > 0))
            {
                string persistedPub = trust.State == SignatureState.Pending ? "" : trust.Publisher;
                batchDeltas.Add(new AppUsageDelta(acc.AppKey, acc.Name, acc.ExecutablePath, dlBytes, ulBytes, trust.Sha256, trust.IsSigned, persistedPub));
            }
        }

        HashSet<string>? etwOnlyActiveKeys = null;
        if (etwDeltaByAppKey.Count > 0)
        {
            etwOnlyActiveKeys = new HashSet<string>(etwDeltaByAppKey.Keys, StringComparer.OrdinalIgnoreCase);
            foreach (var (appKey, pair) in etwDeltaByAppKey)
            {
                if (!_apps.TryGetValue(appKey, out var acc)) continue;
                var trust = acc.Trust;
                acc.TotalDlBytes += pair.Dl;
                acc.TotalUlBytes += pair.Ul;
                acc.LastDlBpsBytes = pair.Dl / elapsedSec;
                acc.LastUlBpsBytes = pair.Ul / elapsedSec;

                acc.PushSparkline(Math.Round((acc.LastDlBpsBytes + acc.LastUlBpsBytes) * 8.0 / 1_000_000.0, 4));

                if (!settings.IncognitoMode && (pair.Dl > 0 || pair.Ul > 0))
                {
                    string persistedPub = trust.State == SignatureState.Pending ? "" : trust.Publisher;
                    batchDeltas.Add(new AppUsageDelta(acc.AppKey, acc.Name, acc.ExecutablePath, pair.Dl, pair.Ul, trust.Sha256, trust.IsSigned, persistedPub));
                }
            }
        }

        foreach (var acc in _apps.Values)
        {
            if (!connsByAppKey.ContainsKey(acc.AppKey) && (etwOnlyActiveKeys is null || !etwOnlyActiveKeys.Contains(acc.AppKey)))
            {
                acc.LastDlBpsBytes = 0;
                acc.LastUlBpsBytes = 0;
                acc.PushSparkline(0);
            }
        }

        long hostDlBytes = hasPhysicalNic
            ? nicDlBytes
            : (etwActive ? Math.Max(nicDlBytes, totalEtwDl) : nicDlBytes);
        long hostUlBytes = hasPhysicalNic
            ? nicUlBytes
            : (etwActive ? Math.Max(nicUlBytes, totalEtwUl) : nicUlBytes);
        double hostDlBytesPerSec = hostDlBytes / elapsedSec;
        double hostUlBytesPerSec = hostUlBytes / elapsedSec;
        double hostDlBps = hostDlBytesPerSec * 8.0;
        double hostUlBps = hostUlBytesPerSec * 8.0;

        string currentHourLabel = DateTimeOffset.Now.ToString("htt", System.Globalization.CultureInfo.InvariantCulture).ToLowerInvariant();
        bool needHistoryRefresh = slowPoll ||
            _cachedHistoryVersion != _store.HistoryVersion ||
            _cachedTimeframe != _activeTimeframe ||
            _cachedBillingDay != settings.BillingCycleDay ||
            _cachedHourlyBuckets.Count == 0 ||
            !string.Equals(_cachedHourlyBuckets[^1].Label, currentHourLabel, StringComparison.OrdinalIgnoreCase);

        if (settings.LanAutoScanMinutes > 0 &&
            DateTimeOffset.UtcNow - _lastLanAutoScan >= TimeSpan.FromMinutes(settings.LanAutoScanMinutes) &&
            TryGetToken(out var lanScanCt))
        {
            _lastLanAutoScan = DateTimeOffset.UtcNow;
            _ = _lanScanner.ScanAsync(lanScanCt);
        }

        // Pausing is a display action; host totals and billing must keep accounting.
        BufferTickData(new TrafficSample
        {
            TimestampUnixMs = nowUtc.ToUnixTimeMilliseconds(),
            DownloadBps = hostDlBps,
            UploadBps = hostUlBps,
            EventLabel = _security.ConsumeLatestGraphEventLabel(),
            DurationSeconds = elapsedSec
        }, batchDeltas, settings.HistoryRetentionDays, settings.IncognitoMode);

        bool runCleanup = _tickCounter % 3600 == 1;
        if (settings.IncognitoMode)
        {
            FlushPendingWrites(runRetentionCleanup: false);
        }
        else
        {
            if (needHistoryRefresh || _tickCounter % 5 == 0 || runCleanup)
                FlushPendingWrites(runRetentionCleanup: runCleanup);
        }

        if (_tickCounter % 300 == 0)
            _store.CheckpointWal(truncate: false);

        if (!settings.IncognitoMode)
        {
            _security.ClearIncognitoAlerts();
            _lanScanner.ClearIncognitoDevices();
        }

        if (needHistoryRefresh)
        {
            var (storedDl, storedUl) = _store.GetHostTotals();
            var (winDl, winUl) = _store.GetWindowSplitBytes(_activeTimeframe);
            long cycleStartMs = SecurityMonitorService.GetBillingCycleStart(settings.BillingCycleDay).ToUnixTimeMilliseconds();
            _cachedBillingCycleBytes = _store.GetTrafficTotalBytesSince(cycleStartMs);
            _cachedStoredDl = storedDl;
            _cachedStoredUl = storedUl;
            _cachedWindowDl = winDl;
            _cachedWindowUl = winUl;
            _cachedHourlyBuckets = _store.GetHourlyBuckets(6).ToList();
            if (!settings.IncognitoMode && _activeTimeframe > TimeSpan.FromMinutes(5))
                _cachedSamples = _store.GetSamples(_activeTimeframe, 55);
            _cachedHistoryVersion = _store.HistoryVersion;
            _cachedTimeframe = _activeTimeframe;
            _cachedBillingDay = settings.BillingCycleDay;
        }
        else if (!settings.IncognitoMode)
        {
            _cachedStoredDl += hostDlBytes;
            _cachedStoredUl += hostUlBytes;
            if (_activeTimeframe == TimeSpan.MaxValue)
            {
                _cachedWindowDl = _cachedStoredDl;
                _cachedWindowUl = _cachedStoredUl;
            }
            else
            {
                _cachedWindowDl += hostDlBytes;
                _cachedWindowUl += hostUlBytes;
            }
            _cachedBillingCycleBytes += hostDlBytes + hostUlBytes;
            if (_cachedHourlyBuckets.Count > 0 && (hostDlBytes + hostUlBytes) > 0)
            {
                var updatedBuckets = _cachedHourlyBuckets.ToList();
                int lastIdx = updatedBuckets.Count - 1;
                double addedMb = (hostDlBytes + hostUlBytes) / 1_048_576.0;
                updatedBuckets[lastIdx] = updatedBuckets[lastIdx] with
                {
                    TotalMegabytes = Math.Round(updatedBuckets[lastIdx].TotalMegabytes + addedMb, 2)
                };
                double peakVal = updatedBuckets.Max(b => b.TotalMegabytes);
                for (int i = 0; i < updatedBuckets.Count; i++)
                {
                    bool isPk = peakVal > 0 && Math.Abs(updatedBuckets[i].TotalMegabytes - peakVal) < 0.001;
                    if (updatedBuckets[i].IsPeak != isPk)
                        updatedBuckets[i] = updatedBuckets[i] with { IsPeak = isPk };
                }
                _cachedHourlyBuckets = updatedBuckets;
            }
        }

        if (_tickCounter == 1 || _tickCounter % 2 == 0)
        {
            _cachedDeviceAccess = _security.RunPeriodicChecks(
                settings,
                stampedConnections,
                hostDlBps + hostUlBps,
                _cachedBillingCycleBytes,
                _cachedNics,
                _cachedWifi,
                slowPoll,
                hostDlBps,
                hostUlBps);
        }
        var access = _cachedDeviceAccess;

        long alertsVer = _store.AlertsVersion;
        if (alertsVer != _cachedAlertsVersion || _cachedAlertsVersion < 0)
        {
            _cachedAlerts = _store.GetAlerts(120);
            _cachedAlertsVersion = alertsVer;
        }

        if (settings.IncognitoMode && _lanScanner.GetIncognitoDevices() is { } incDevices)
        {
            _cachedLanDevices = incDevices.ToList();
        }
        else
        {
            long lanVer = _store.LanVersion;
            if (slowPoll || lanVer != _cachedLanVersion)
            {
                _cachedLanDevices = _store.GetLanDevices();
                _cachedLanVersion = lanVer;
            }
        }

        if (needHistoryRefresh || settings.IncognitoMode || (_tickCounter % 3 == 0 && batchDeltas.Count > 0))
            _cachedUsageTopApps = BuildUsageTopApps(settings.IncognitoMode, rulesByKey);

        IReadOnlyList<TrafficSample> snapshotSamples = _graphPaused && _latestSnapshot is { } previousSnapshot
            ? previousSnapshot.Samples
            : settings.IncognitoMode
                ? GetIncognitoSamples(55)
                : _activeTimeframe <= TimeSpan.FromMinutes(5)
                    ? DownsampleSamples(_liveSamplesRing, _liveRingSync, 55)
                    : _cachedSamples;
        var alerts = GetMergedAlerts(120);
        int unread = alerts.Count(a => !a.IsRead);
        int unreadHigh = alerts.Count(a => !a.IsRead && a.Severity == AlertSeverity.High);
        int unreadMed = alerts.Count(a => !a.IsRead && a.Severity == AlertSeverity.Medium);

        if (slowPoll && _apps.Count > 512)
        {
            var staleCutoff = DateTimeOffset.UtcNow.AddMinutes(-30);
            foreach (var kv in _apps)
            {
                if (_apps.Count <= 384) break;
                var a = kv.Value;
                if (connsByAppKey.ContainsKey(kv.Key)) continue;
                if (a.LastDlBpsBytes > 0 || a.LastUlBpsBytes > 0) continue;
                if (a.LastSeenUtc > staleCutoff) continue;
                if (!settings.IncognitoMode || (a.TotalDlBytes == 0 && a.TotalUlBytes == 0) || _apps.Count > 1024)
                    _apps.TryRemove(kv.Key, out _);
            }
        }

        var candidates = new List<(LiveAppAccumulator Acc, List<ConnectionRecord>? Conns, HashSet<int>? Pids, double SortBps, int ActiveConns, bool Blocked)>(_apps.Count);
        foreach (var acc in _apps.Values)
        {
            connsByAppKey.TryGetValue(acc.AppKey, out var group);
            bool blocked = rulesByKey.TryGetValue(acc.AppKey, out var rule) && rule.IsBlocked;
            int activeConns = group.Conns?.Count ?? 0;
            double sortBps = blocked ? 0 : (acc.LastDlBpsBytes + acc.LastUlBpsBytes);
            candidates.Add((acc, group.Conns, group.Pids, sortBps, activeConns, blocked));
        }

        candidates.Sort(static (x, y) =>
        {
            int c = y.SortBps.CompareTo(x.SortBps);
            if (c != 0) return c;
            c = y.ActiveConns.CompareTo(x.ActiveConns);
            if (c != 0) return c;
            return (y.Acc.TotalDlBytes + y.Acc.TotalUlBytes).CompareTo(x.Acc.TotalDlBytes + x.Acc.TotalUlBytes);
        });

        int takeCount = Math.Min(70, candidates.Count);
        var appSnapshots = new List<AppTrafficSnapshot>(takeCount);
        for (int i = 0; i < takeCount; i++)
        {
            var (acc, pidConns, pids, _, activeConns, blocked) = candidates[i];
            var primary = PickPrimaryConnection(pidConns);
            var trust = acc.Trust;

            string hostDisplay = "Idle";
            string geo = "Local";
            if (primary is not null)
            {
                if (primary.RemoteAddress is "*" or "0.0.0.0" or "::")
                {
                    hostDisplay = $"Listening :{primary.LocalPort}";
                    geo = "Local";
                }
                else
                {
                    string resolved = ResolveDnsAsync(primary.RemoteAddress);
                    geo = MacOuiLookup.ClassifyIpScope(primary.RemoteAddress);
                    hostDisplay = string.IsNullOrEmpty(resolved)
                        ? $"{primary.RemoteAddress}:{primary.RemotePort}"
                        : $"{resolved}:{primary.RemotePort}";
                }
            }

            string risk = trust.State == SignatureState.Unsigned ? "High" : "Low";
            appSnapshots.Add(new AppTrafficSnapshot
            {
                AppKey = acc.AppKey,
                Name = acc.Name,
                ExecutablePath = acc.ExecutablePath,
                ProcessName = acc.ProcessName,
                Pid = acc.Pid,
                Pids = pids is null ? [] : pids.ToArray(),
                PrimaryHost = hostDisplay,
                PrimaryProtocol = primary?.ServiceLabel ?? "TCP",
                GeoLabel = geo,
                DownloadMbps = blocked ? 0 : Math.Round(acc.LastDlBpsBytes * 8.0 / 1_000_000.0, 4),
                UploadMbps = blocked ? 0 : Math.Round(acc.LastUlBpsBytes * 8.0 / 1_000_000.0, 4),
                DownloadBytesPerSec = blocked ? 0 : acc.LastDlBpsBytes,
                UploadBytesPerSec = blocked ? 0 : acc.LastUlBpsBytes,
                TotalDownloadBytes = acc.TotalDlBytes,
                TotalUploadBytes = acc.TotalUlBytes,
                ActiveConnections = activeConns,
                IsSigned = trust.IsSigned,
                SignatureState = trust.State,
                Publisher = trust.Publisher,
                Sha256 = trust.Sha256,
                IsBlocked = blocked,
                RiskLevel = risk,
                Sparkline = acc.CopySparkline(SharedZeroSparkline),
                LastSeenUtc = acc.LastSeenUtc
            });
        }

        var remoteHosts = BuildRemoteHostSummaries(stampedConnections);

        int unsignedActive = appSnapshots.Count(a => a.SignatureState == SignatureState.Unsigned && !a.IsBlocked && a.ActiveConnections > 0);
        var (score, scoreLabel) = SecurityScoreCalculator.Compute(
            _firewall.CurrentMode, unsignedActive, unreadHigh, unreadMed, ElevationHelper.IsElevated());

        var snapshot = new DashboardSnapshot
        {
            GeneratedAtUtc = DateTimeOffset.UtcNow,
            ActiveTimeframe = FormatTimeframe(_activeTimeframe),
            IsElevated = ElevationHelper.IsElevated(),
            IsServiceConnected = false,
            ServiceStatus = _cachedServiceStatus,
            IsEtwKernelActive = etwActive,
            TelemetryEngineLabel = etwActive ? "Kernel ETW + WFP" : "Live IPHelper + Firewall",
            IsGraphPaused = _graphPaused,
            DownloadMbps = Math.Round(hostDlBps / 1_000_000.0, 3),
            UploadMbps = Math.Round(hostUlBps / 1_000_000.0, 3),
            DownloadBytesPerSec = hostDlBytesPerSec,
            UploadBytesPerSec = hostUlBytesPerSec,
            TotalDownloadBytes = _cachedStoredDl,
            TotalUploadBytes = _cachedStoredUl,
            BillingCycleBytes = _cachedBillingCycleBytes,
            WindowDownloadBytes = _cachedWindowDl,
            WindowUploadBytes = _cachedWindowUl,
            HasVirusTotalApiKey = !string.IsNullOrWhiteSpace(settings.VirusTotalApiKey),
            HasUiLock = !string.IsNullOrWhiteSpace(settings.UiLockHash),
            IsAlertsSnoozed = settings.AlertsSnoozedUntilUnixMs > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            SecurityScore = score,
            SecurityStatusLabel = scoreLabel,
            FirewallMode = _firewall.CurrentMode,
            ActiveFirewallProfile = _firewall.ActiveProfile,
            ActiveSubnet = _cachedSubnet,
            ActiveWifiSsid = _cachedWifi?.Ssid ?? "",
            UnreadAlertCount = unread,
            ActiveCameraApps = access.ActiveCameraApps,
            ActiveMicApps = access.ActiveMicApps,
            Samples = snapshotSamples,
            HourlyBuckets = _cachedHourlyBuckets,
            Protocols = ProtocolClassifier.ComputeShares(stampedConnections),
            RemoteHosts = remoteHosts,
            Apps = appSnapshots,
            UsageTopApps = _cachedUsageTopApps,
            Connections = stampedConnections.Take(160).ToList(),
            FirewallRules = sortedRules,
            CustomPortRules = portRulesList,
            Alerts = alerts,
            LanDevices = _cachedLanDevices,
            PendingAskQueue = _pendingAsks.Values.ToList(),
            Settings = settings
        };

        _latestSnapshot = snapshot;
        SnapshotUpdated?.Invoke(snapshot);
    }

    private static ConnectionRecord? PickPrimaryConnection(List<ConnectionRecord>? conns)
    {
        if (conns is null || conns.Count == 0) return null;
        ConnectionRecord? best = null;
        int bestScore = -1;
        for (int i = 0; i < conns.Count; i++)
        {
            var c = conns[i];
            int score;
            if (c.RemoteAddress is "*" or "0.0.0.0" or "::")
            {
                score = 0;
            }
            else
            {
                string scope = MacOuiLookup.ClassifyIpScope(c.RemoteAddress);
                score = scope == "Internet" ? 300 : scope == "LAN" ? 200 : 100;
                if (c.State == "Established") score += 50;
            }
            if (score > bestScore)
            {
                bestScore = score;
                best = c;
                if (bestScore == 350) break;
            }
        }
        return best;
    }

    private sealed class RemoteHostAccumulator
    {
        public required ConnectionRecord First;
        public int Count;
        public readonly List<string> AppNames = new(3);
    }

    private IReadOnlyList<RemoteHostSummary> BuildRemoteHostSummaries(List<ConnectionRecord> connections)
    {
        var byIp = new Dictionary<string, RemoteHostAccumulator>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < connections.Count; i++)
        {
            var c = connections[i];
            if (c.RemoteAddress is "*" or "0.0.0.0" or "::") continue;

            if (!byIp.TryGetValue(c.RemoteAddress, out var entry))
            {
                entry = new RemoteHostAccumulator { First = c, Count = 0 };
                byIp[c.RemoteAddress] = entry;
            }
            entry.Count++;

            if (entry.AppNames.Count < 3 && _pidCache.TryGetValue(c.Pid, out var p) && !string.IsNullOrWhiteSpace(p.FriendlyName))
            {
                bool seen = false;
                for (int j = 0; j < entry.AppNames.Count; j++)
                {
                    if (string.Equals(entry.AppNames[j], p.FriendlyName, StringComparison.OrdinalIgnoreCase))
                    {
                        seen = true;
                        break;
                    }
                }
                if (!seen)
                    entry.AppNames.Add(p.FriendlyName);
            }
        }

        if (byIp.Count == 0)
            return [];

        var ranked = new List<KeyValuePair<string, RemoteHostAccumulator>>(byIp);
        ranked.Sort(static (a, b) => b.Value.Count.CompareTo(a.Value.Count));

        int take = Math.Min(25, ranked.Count);
        var summaries = new List<RemoteHostSummary>(take);
        for (int i = 0; i < take; i++)
        {
            var kv = ranked[i];
            string resolved = ResolveDnsAsync(kv.Key);
            summaries.Add(new RemoteHostSummary
            {
                Host = string.IsNullOrEmpty(resolved) ? kv.Key : $"{resolved} ({kv.Key})",
                Scope = MacOuiLookup.ClassifyIpScope(kv.Key),
                Protocol = kv.Value.First.ServiceLabel,
                SocketCount = kv.Value.Count,
                Apps = string.Join(", ", kv.Value.AppNames)
            });
        }
        return summaries;
    }

    private List<AppTrafficSnapshot> BuildUsageTopApps(bool incognitoMode, IReadOnlyDictionary<string, FirewallRuleRecord> rulesByKey)
    {
        if (incognitoMode)
        {
            return _apps.Values
                .Where(a => a.TotalDlBytes > 0 || a.TotalUlBytes > 0)
                .OrderByDescending(a => a.TotalDlBytes + a.TotalUlBytes)
                .Take(40)
                .Select(a =>
                {
                    var trust = a.Trust;
                    bool blk = rulesByKey.TryGetValue(a.AppKey, out var r) && r.IsBlocked;
                    return new AppTrafficSnapshot
                    {
                        AppKey = a.AppKey,
                        Name = a.Name,
                        ExecutablePath = a.ExecutablePath,
                        ProcessName = a.ProcessName,
                        Pid = a.Pid,
                        TotalDownloadBytes = a.TotalDlBytes,
                        TotalUploadBytes = a.TotalUlBytes,
                        IsSigned = trust.IsSigned,
                        SignatureState = trust.State,
                        Publisher = trust.Publisher,
                        Sha256 = trust.Sha256,
                        IsBlocked = blk,
                        LastSeenUtc = a.LastSeenUtc
                    };
                })
                .ToList();
        }

        var top = _store.GetTopAppsForWindow(_activeTimeframe, 40);
        return top.Select(item =>
        {
            bool blk = rulesByKey.TryGetValue(item.AppKey, out var r) && r.IsBlocked;
            if (_apps.TryGetValue(item.AppKey, out var live))
            {
                return item with
                {
                    Pid = live.Pid,
                    DownloadBytesPerSec = blk ? 0 : live.LastDlBpsBytes,
                    UploadBytesPerSec = blk ? 0 : live.LastUlBpsBytes,
                    IsBlocked = blk
                };
            }
            return item with { IsBlocked = blk };
        }).ToList();
    }

    public void RefreshHistorySnapshot()
    {
        if (IsDisposed) return;
        var snap = _latestSnapshot;
        if (snap is null) return;

        var settings = _store.GetSettings();
        var (rulesByKey, _, _) = GetCachedFirewallSnapshot();
        string tfLabel = FormatTimeframe(_activeTimeframe);

        if (settings.IncognitoMode)
        {
            var usageTopInc = BuildUsageTopApps(true, rulesByKey);
            var samplesInc = GetIncognitoSamples(55);
            var refreshedApps = snap.Apps.Select(a =>
                _apps.TryGetValue(a.AppKey, out var acc)
                    ? a with { TotalDownloadBytes = acc.TotalDlBytes, TotalUploadBytes = acc.TotalUlBytes }
                    : a).ToList();

            var incSnap = snap with
            {
                GeneratedAtUtc = DateTimeOffset.UtcNow,
                ActiveTimeframe = tfLabel,
                TotalDownloadBytes = _cachedStoredDl,
                TotalUploadBytes = _cachedStoredUl,
                BillingCycleBytes = _cachedBillingCycleBytes,
                WindowDownloadBytes = _cachedWindowDl,
                WindowUploadBytes = _cachedWindowUl,
                HourlyBuckets = _cachedHourlyBuckets.ToList(),
                Samples = samplesInc,
                Apps = refreshedApps,
                UsageTopApps = usageTopInc
            };
            _latestSnapshot = incSnap;
            SnapshotUpdated?.Invoke(incSnap);
            return;
        }

        FlushPendingWrites();
        var (storedDl, storedUl) = _store.GetHostTotals();
        var (winDl, winUl) = _store.GetWindowSplitBytes(_activeTimeframe);
        long cycleStartMs = SecurityMonitorService.GetBillingCycleStart(settings.BillingCycleDay).ToUnixTimeMilliseconds();
        long cycleBytes = _store.GetTrafficTotalBytesSince(cycleStartMs);
        var hourly = _store.GetHourlyBuckets(6).ToList();
        var usageTop = BuildUsageTopApps(false, rulesByKey);
        var samples = _activeTimeframe <= TimeSpan.FromMinutes(5)
            ? DownsampleSamples(_liveSamplesRing, _liveRingSync, 55)
            : _store.GetSamples(_activeTimeframe, 55);

        _cachedStoredDl = storedDl;
        _cachedStoredUl = storedUl;
        _cachedWindowDl = winDl;
        _cachedWindowUl = winUl;
        _cachedBillingCycleBytes = cycleBytes;
        _cachedHourlyBuckets = hourly;
        _cachedUsageTopApps = usageTop;
        _cachedSamples = samples;
        _cachedHistoryVersion = _store.HistoryVersion;
        _cachedTimeframe = _activeTimeframe;
        _cachedBillingDay = settings.BillingCycleDay;

        var updatedApps = snap.Apps.Select(a =>
            _apps.TryGetValue(a.AppKey, out var acc)
                ? a with { TotalDownloadBytes = acc.TotalDlBytes, TotalUploadBytes = acc.TotalUlBytes }
                : a).ToList();

        var next = snap with
        {
            GeneratedAtUtc = DateTimeOffset.UtcNow,
            ActiveTimeframe = tfLabel,
            TotalDownloadBytes = storedDl,
            TotalUploadBytes = storedUl,
            BillingCycleBytes = cycleBytes,
            WindowDownloadBytes = winDl,
            WindowUploadBytes = winUl,
            Samples = samples,
            HourlyBuckets = hourly.ToList(),
            Apps = updatedApps,
            UsageTopApps = usageTop.ToList()
        };

        _latestSnapshot = next;
        SnapshotUpdated?.Invoke(next);
    }

    private LiveAppAccumulator GetOrCreateAccumulator(int pid, string appKey, string friendlyName, string exePath)
    {
        return _apps.GetOrAdd(appKey, key =>
        {
            bool isSysKernel = string.Equals(key, SystemKernelAppKey, StringComparison.OrdinalIgnoreCase);
            var stored = _store.GetAppTotalsByKey(key);
            bool hasStoredTrust = !isSysKernel &&
                                  stored is { Publisher: not "" and not "Verifying..." } &&
                                  (!string.IsNullOrEmpty(stored.Value.Sha256) || string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath));

            var acc = new LiveAppAccumulator
            {
                AppKey = key,
                Name = friendlyName,
                ExecutablePath = exePath,
                ProcessName = Path.GetFileNameWithoutExtension(exePath),
                Pid = pid,
                TotalDlBytes = stored?.DlBytes ?? 0,
                TotalUlBytes = stored?.UlBytes ?? 0,
                LastSeenUtc = stored?.LastSeenUtc ?? DateTimeOffset.UtcNow,
                Trust = isSysKernel
                    ? SystemTrust
                    : hasStoredTrust && stored is not null
                        ? new BinaryTrustInfo(
                            stored.Value.IsSigned,
                            stored.Value.IsSigned
                                ? (string.IsNullOrEmpty(stored.Value.Sha256) ? SignatureState.ProtectedSystem : SignatureState.Signed)
                                : SignatureState.Unsigned,
                            stored.Value.Publisher,
                            stored.Value.Sha256)
                        : PendingTrust
            };

            if (!isSysKernel && !hasStoredTrust && TryGetToken(out var ct))
            {
                _ = Task.Run(async () =>
                {
                    bool acquired = false;
                    try
                    {
                        await _sigVerifyGate.WaitAsync(ct);
                        acquired = true;
                        if (IsStopping()) return;
                        var trust = SignatureVerifier.InspectBinary(exePath);
                        if (IsStopping()) return;
                        acc.Trust = trust;
                        var currentSettings = _store.GetSettings();
                        if (!currentSettings.IncognitoMode)
                            _store.UpdateAppTrust(key, trust.Sha256, trust.IsSigned, trust.Publisher);

                        if (TryGetToken(out var vtCt))
                            await CheckUnsignedReputationAsync(trust, key, friendlyName, exePath, vtCt, VirusTotalClient.LookupFileHashAsync);
                    }
                    catch (OperationCanceledException) { }
                    catch (ObjectDisposedException) { }
                    catch (Exception ex)
                    {
                        AppLogger.LogError("NetworkMonitorEngine.SigVerify", ex);
                    }
                    finally
                    {
                        if (acquired)
                        {
                            try { _sigVerifyGate.Release(); } catch (ObjectDisposedException) { }
                        }
                    }
                }, ct);
            }
            return acc;
        });
    }

    private async Task CheckUnsignedReputationAsync(
        BinaryTrustInfo trust,
        string appKey,
        string appName,
        string executablePath,
        CancellationToken ct,
        Func<string, string, CancellationToken, Task<VirusTotalScanResult>> lookup)
    {
        var settings = _store.GetSettings();
        if (IsStopping() || ct.IsCancellationRequested || settings.IncognitoMode ||
            trust.State != SignatureState.Unsigned ||
            string.IsNullOrWhiteSpace(trust.Sha256) ||
            !settings.AutoScanUnsignedVirusTotal ||
            string.IsNullOrWhiteSpace(settings.VirusTotalApiKey) ||
            !_autoVtChecked.TryAdd(trust.Sha256, 1))
            return;

        try
        {
            var result = await lookup(trust.Sha256, settings.VirusTotalApiKey, ct);
            // The user may have enabled Incognito while the request was in flight.
            if (IsStopping() || ct.IsCancellationRequested || _store.GetSettings().IncognitoMode ||
                !result.Success || (result.Malicious <= 0 && result.Suspicious <= 0))
                return;

            bool malicious = result.Malicious > 0;
            string verdict = malicious ? $"{result.Malicious} malicious" : $"{result.Suspicious} suspicious";
            _store.AddAlert(
                malicious ? AlertSeverity.High : AlertSeverity.Medium,
                AlertKind.VirusTotalThreat,
                $"VirusTotal flagged {appName} ({verdict})",
                appName,
                $"{result.Summary} ({executablePath})",
                appKey,
                executablePath);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (ObjectDisposedException) when (IsStopping()) { }
        catch (Exception ex)
        {
            AppLogger.LogError("NetworkMonitorEngine.AutoVt", ex);
        }
    }
    private CachedPidInfo? ResolveProcess(int pid, string? preQueriedPath = null, long creationTicks = 0)
    {
        if (_pidCache.TryGetValue(pid, out var cached))
        {
            if (creationTicks == 0 || cached.CreationTimeTicks == 0 || cached.CreationTimeTicks == creationTicks)
                return cached;
            _pidCache.TryRemove(pid, out _);
            _prevProcIo.TryRemove(pid, out _);
        }

        if (string.IsNullOrWhiteSpace(preQueriedPath) &&
            _failedPidCache.TryGetValue(pid, out var retryAfter) &&
            retryAfter > DateTimeOffset.UtcNow)
        {
            return null;
        }

        string? exePath = preQueriedPath;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            try
            {
                var queried = IpHelperNative.TryQueryProcessInfo(pid);
                exePath = queried.Path;
                if (creationTicks == 0) creationTicks = queried.CreationTimeTicks;
                if (string.IsNullOrWhiteSpace(exePath))
                {
                    using var proc = Process.GetProcessById(pid);
                    exePath = proc.MainModule?.FileName ?? proc.ProcessName;
                }
            }
            catch
            {
                try
                {
                    using var proc = Process.GetProcessById(pid);
                    exePath = proc.ProcessName;
                }
                catch
                {
                    _failedPidCache[pid] = DateTimeOffset.UtcNow.AddSeconds(5);
                    return null;
                }
            }
        }

        if (string.IsNullOrWhiteSpace(exePath))
        {
            _failedPidCache[pid] = DateTimeOffset.UtcNow.AddSeconds(5);
            return null;
        }

        var (friendly, key) = _exeMetaCache.GetOrAdd(exePath, static path =>
        {
            string name = Path.GetFileNameWithoutExtension(path);
            try
            {
                if (File.Exists(path))
                {
                    var ver = FileVersionInfo.GetVersionInfo(path);
                    if (!string.IsNullOrWhiteSpace(ver.FileDescription))
                        name = ver.FileDescription.Trim();
                    else if (!string.IsNullOrWhiteSpace(ver.ProductName))
                        name = ver.ProductName.Trim();
                }
            }
            catch { }

            string appKey = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(path.ToLowerInvariant())))[..16];
            return (name, appKey);
        });

        var entry = new CachedPidInfo(exePath, friendly, key, creationTicks);
        _pidCache[pid] = entry;
        return entry;
    }

    private (Dictionary<string, FirewallRuleRecord> RulesByKey, List<FirewallRuleRecord> SortedRules, List<CustomPortRuleRecord> PortRules) GetCachedFirewallSnapshot()
    {
        long ver = _firewall.RulesVersion;
        if (ver != _cachedFirewallRulesVersion || _cachedFirewallRulesVersion < 0)
        {
            var rules = _firewall.GetRules();
            _cachedRulesByKey = rules.ToDictionary(r => r.AppKey, StringComparer.OrdinalIgnoreCase);
            _cachedSortedRules = rules.OrderByDescending(r => r.UpdatedAtUtc).ToList();
            _cachedPortRulesList = _firewall.GetCustomPortRules().ToList();
            _cachedFirewallRulesVersion = ver;
        }
        return (_cachedRulesByKey, _cachedSortedRules, _cachedPortRulesList);
    }

    public static (long DlBytes, long UlBytes) ComputeNicDeltaFromReadings(
        IReadOnlyList<NicCounterReading> currentUp,
        Dictionary<ulong, (ulong InOctets, ulong OutOctets)> prevByLuid,
        HashSet<ulong> prevUpLuids,
        bool isSleepGap,
        double elapsedSec)
    {
        ulong maxDelta = (ulong)Math.Max(MaxPlausibleBytesPerSec, MaxPlausibleBytesPerSec * Math.Max(1.0, elapsedSec));
        long totalDl = 0;
        long totalUl = 0;

        for (int i = 0; i < currentUp.Count; i++)
        {
            var r = currentUp[i];
            if (!isSleepGap &&
                prevUpLuids.Contains(r.InterfaceLuid) &&
                prevByLuid.TryGetValue(r.InterfaceLuid, out var prev))
            {
                ulong dl = r.InOctets >= prev.InOctets ? r.InOctets - prev.InOctets : 0;
                ulong ul = r.OutOctets >= prev.OutOctets ? r.OutOctets - prev.OutOctets : 0;
                if (dl <= maxDelta) totalDl += (long)dl;
                if (ul <= maxDelta) totalUl += (long)ul;
            }
            prevByLuid[r.InterfaceLuid] = (r.InOctets, r.OutOctets);
        }

        prevUpLuids.Clear();
        for (int i = 0; i < currentUp.Count; i++)
            prevUpLuids.Add(currentUp[i].InterfaceLuid);

        if (prevByLuid.Count > 64)
        {
            List<ulong>? toRemove = null;
            foreach (ulong k in prevByLuid.Keys)
            {
                if (!prevUpLuids.Contains(k))
                {
                    toRemove ??= new List<ulong>();
                    toRemove.Add(k);
                }
            }
            if (toRemove is not null)
            {
                foreach (ulong k in toRemove)
                    prevByLuid.Remove(k);
            }
        }

        return (totalDl, totalUl);
    }

    private (long DlBytes, long UlBytes, bool HasPhysicalNic) ReadNicDeltaBytes(bool isSleepGap, double elapsedSec)
    {
        if (!IpHelperNative.ReadActiveNicCounters(_nicReadingsScratch))
            return (0, 0, false);

        bool hasPhysical = false;
        for (int i = 0; i < _nicReadingsScratch.Count; i++)
        {
            if (_nicReadingsScratch[i].IsPhysicalHardware)
            {
                hasPhysical = true;
                break;
            }
        }

        var (dl, ul) = ComputeNicDeltaFromReadings(_nicReadingsScratch, _prevNicByLuid, _prevUpLuids, isSleepGap, elapsedSec);
        return (dl, ul, hasPhysical);
    }

    private string ResolveDnsAsync(string ip)
    {
        var now = DateTimeOffset.UtcNow;
        if (_dnsCache.TryGetValue(ip, out var cached) && cached.ExpiresUtc > now)
            return cached.Host;

        if (_dnsCache.Count >= 2000)
        {
            foreach (var kv in _dnsCache)
            {
                if (kv.Value.ExpiresUtc <= now || _dnsCache.Count >= 2000)
                    _dnsCache.TryRemove(kv.Key, out _);
                if (_dnsCache.Count < 1600) break;
            }
        }

        _dnsCache[ip] = new DnsCacheEntry("", now.AddMinutes(30));
        if (!TryGetToken(out var baseCt))
            return "";
        _ = Task.Run(async () =>
        {
            bool acquired = false;
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(baseCt);
                cts.CancelAfter(2500);
                await _dnsLookupGate.WaitAsync(cts.Token);
                acquired = true;
                var entry = await Dns.GetHostEntryAsync(ip).WaitAsync(cts.Token);
                if (!string.IsNullOrWhiteSpace(entry.HostName))
                    _dnsCache[ip] = new DnsCacheEntry(entry.HostName, DateTimeOffset.UtcNow.AddMinutes(30));
            }
            catch { }
            finally
            {
                if (acquired)
                {
                    try { _dnsLookupGate.Release(); } catch (ObjectDisposedException) { }
                }
            }
        }, baseCt);
        return "";
    }

    private void BufferTickData(
        TrafficSample sample,
        IReadOnlyList<AppUsageDelta> appDeltas,
        int retentionDays,
        bool incognitoMode)
    {
        if (incognitoMode)
        {
            if (!_graphPaused)
            {
                lock (_incognitoSync)
                {
                    while (_incognitoSamples.Count >= 300)
                        _incognitoSamples.Dequeue();
                    _incognitoSamples.Enqueue(sample);
                }
            }
            return;
        }

        lock (_incognitoSync)
            _incognitoSamples.Clear();
        if (!_graphPaused)
        {
            lock (_liveRingSync)
            {
                while (_liveSamplesRing.Count >= 300)
                    _liveSamplesRing.Dequeue();
                _liveSamplesRing.Enqueue(sample);
            }
        }
        lock (_pendingWriteSync)
        {
            _pendingRetentionDays = retentionDays;
            _pendingSamples.Add(sample);
            foreach (var d in appDeltas)
            {
                if (_pendingAppDeltas.TryGetValue(d.AppKey, out var existing))
                {
                    _pendingAppDeltas[d.AppKey] = existing with
                    {
                        Name = d.Name,
                        ExePath = d.ExePath,
                        DlBytes = existing.DlBytes + d.DlBytes,
                        UlBytes = existing.UlBytes + d.UlBytes,
                        Sha256 = !string.IsNullOrEmpty(d.Sha256) ? d.Sha256 : existing.Sha256,
                        IsSigned = d.IsSigned,
                        Publisher = (!string.IsNullOrEmpty(d.Publisher) && d.Publisher != "Verifying...") ? d.Publisher : existing.Publisher
                    };
                }
                else
                {
                    _pendingAppDeltas[d.AppKey] = d;
                }
            }
        }
    }

    private IReadOnlyList<TrafficSample> GetIncognitoSamples(int maxPoints) =>
        DownsampleSamples(_incognitoSamples, _incognitoSync, maxPoints);

    private static IReadOnlyList<TrafficSample> DownsampleSamples(Queue<TrafficSample> ring, object sync, int maxPoints)
    {
        List<TrafficSample> copy;
        lock (sync)
        {
            if (ring.Count == 0) return [];
            copy = ring.ToList();
        }
        if (copy.Count <= maxPoints) return copy;

        var result = new List<TrafficSample>(maxPoints);
        double step = (double)copy.Count / maxPoints;
        for (int i = 0; i < maxPoints; i++)
        {
            int start = (int)Math.Floor(i * step);
            int end = Math.Min(copy.Count, (int)Math.Floor((i + 1) * step));
            if (end <= start) end = Math.Min(copy.Count, start + 1);

            double maxDl = 0, maxUl = 0, durSum = 0;
            string? label = null;
            long ts = copy[end - 1].TimestampUnixMs;
            for (int j = start; j < end; j++)
            {
                var item = copy[j];
                if (item.DownloadBps > maxDl) maxDl = item.DownloadBps;
                if (item.UploadBps > maxUl) maxUl = item.UploadBps;
                if (!string.IsNullOrEmpty(item.EventLabel)) label = item.EventLabel;
                durSum += item.DurationSeconds;
            }
            result.Add(new TrafficSample
            {
                TimestampUnixMs = ts,
                DownloadBps = maxDl,
                UploadBps = maxUl,
                EventLabel = label,
                DurationSeconds = durSum
            });
        }
        return result;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        try { _cts.Cancel(); } catch { }
        try { _tickTimer?.Dispose(); } catch { }
        try { _tickIdle.Wait(2000); } catch { }
        try { FlushPendingWrites(); } catch { }
        try { _etwSession?.Stop(); } catch { }
        try { _etwSession?.Dispose(); } catch { }
        try { _etwThread?.Join(1000); } catch { }
        lock (_incognitoSync)
            _incognitoSamples.Clear();
        lock (_liveRingSync)
            _liveSamplesRing.Clear();
        try { _sigVerifyGate.Dispose(); } catch { }
        try { _dnsLookupGate.Dispose(); } catch { }
        try { _tickIdle.Dispose(); } catch { }
        try { _cts.Dispose(); } catch { }
    }
}

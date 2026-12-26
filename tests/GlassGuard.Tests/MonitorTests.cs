using System.Reflection;
using GlassGuard.Core.Engine;
using GlassGuard.Core.Models;
using GlassGuard.Core.Native;
using GlassGuard.Core.Storage;
using Microsoft.Data.Sqlite;
using Xunit;

namespace GlassGuard.Tests;

public sealed class MonitorTests
{
    [Fact]
    public void PausedGraphContinuesHostAccountingWithoutAdvancingLiveGraph()
    {
        using var fixture = new MonitorFixture();
        var first = Sample(1_000, 500, DateTimeOffset.UtcNow.AddSeconds(-1));
        fixture.Buffer(first);
        fixture.Engine.FlushPendingWrites();
        fixture.Engine.ToggleGraphPaused();

        fixture.Buffer(Sample(4_000, 2_000, DateTimeOffset.UtcNow));
        fixture.Engine.FlushPendingWrites();

        Assert.True(fixture.Engine.IsGraphPaused);
        Assert.Equal(first, Assert.Single(fixture.Engine.GetCurrentSamples()));
        Assert.Equal((5_000L, 2_500L), fixture.Store.GetHostTotals());
        Assert.Equal(2, fixture.Store.GetSamples(TimeSpan.FromMinutes(5)).Count);
        Assert.Equal(7_500L, fixture.Store.GetTrafficTotalBytesSince(first.TimestampUnixMs - 1));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void IncognitoSamplesAndAppUsageRemainInMemoryWhenGraphIsPausedOrRunning(bool paused)
    {
        using var fixture = new MonitorFixture();
        fixture.Store.SaveSettings(new AppSettings { IncognitoMode = true });
        if (paused)
            fixture.Engine.ToggleGraphPaused();

        fixture.Buffer(
            Sample(1_000, 500, DateTimeOffset.UtcNow),
            [Delta(50, 10)],
            incognitoMode: true);
        fixture.Engine.FlushPendingWrites();

        Assert.Equal(paused ? 0 : 1, fixture.Engine.GetCurrentSamples().Count);
        Assert.Empty(fixture.Store.GetSamples(TimeSpan.FromMinutes(5)));
        Assert.Equal((0L, 0L), fixture.Store.GetHostTotals());
        Assert.Null(fixture.Store.GetAppTotalsByKey("monitor-test-app"));
    }

    [Fact]
    public void FailedFlushRetainsSamplesAndMergedAppUsageUntilSuccessfulCommit()
    {
        using var fixture = new MonitorFixture();
        var first = Sample(1_000, 100, DateTimeOffset.UtcNow.AddSeconds(-1));
        fixture.Buffer(first, [Delta(50, 10)]);
        fixture.ExecuteSql("""
            CREATE TRIGGER reject_monitor_sample BEFORE INSERT ON traffic_samples
            BEGIN SELECT RAISE(ABORT, 'simulated history write failure'); END;
            """);

        Assert.Throws<SqliteException>(() => fixture.Engine.FlushPendingWrites());
        Assert.Equal((0L, 0L), fixture.Store.GetHostTotals());
        Assert.Null(fixture.Store.GetAppTotalsByKey("monitor-test-app"));

        fixture.Buffer(Sample(3_000, 500, DateTimeOffset.UtcNow), [Delta(75, 20)]);
        fixture.ExecuteSql("DROP TRIGGER reject_monitor_sample;");
        fixture.Engine.FlushPendingWrites();
        fixture.Engine.FlushPendingWrites();

        Assert.Equal((4_000L, 600L), fixture.Store.GetHostTotals());
        Assert.Equal(2, fixture.Store.GetSamples(TimeSpan.FromMinutes(5)).Count);
        var app = fixture.Store.GetAppTotalsByKey("monitor-test-app");
        Assert.NotNull(app);
        Assert.Equal(125L, app.Value.DlBytes);
        Assert.Equal(30L, app.Value.UlBytes);
    }

    [Fact]
    public async Task IncognitoSkipsAutomaticReputationLookupWithoutConsumingTheHash()
    {
        using var fixture = new MonitorFixture();
        fixture.Store.SaveSettings(new AppSettings
        {
            AutoScanUnsignedVirusTotal = true,
            VirusTotalApiKey = "test-key",
            IncognitoMode = true
        });
        int lookups = 0;
        Task<VirusTotalScanResult> Lookup(string hash, string apiKey, CancellationToken ct)
        {
            lookups++;
            return Task.FromResult(new VirusTotalScanResult(true, hash, 0, 0, 1, 1, "No detections", ""));
        }

        await fixture.CheckReputation(Lookup);
        Assert.Equal(0, lookups);
        fixture.Store.SaveSettings(fixture.Store.GetSettings() with { IncognitoMode = false });
        await fixture.CheckReputation(Lookup);
        Assert.Equal(1, lookups);
    }

    [Fact]
    public async Task IncognitoEnabledDuringAutomaticReputationLookupDiscardsTheAlert()
    {
        using var fixture = new MonitorFixture();
        fixture.Store.SaveSettings(new AppSettings
        {
            AutoScanUnsignedVirusTotal = true,
            VirusTotalApiKey = "test-key"
        });
        var pending = new TaskCompletionSource<VirusTotalScanResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task check = fixture.CheckReputation((_, _, _) => pending.Task);
        Assert.False(check.IsCompleted);
        fixture.Store.SaveSettings(fixture.Store.GetSettings() with { IncognitoMode = true });
        pending.SetResult(new VirusTotalScanResult(true, new string('a', 64), 3, 2, 0, 0, "Flagged", ""));
        await check;

        Assert.Empty(fixture.Store.GetAlerts(10));
    }

    [Theory]
    [InlineData(1, 2, AlertSeverity.High)]
    [InlineData(0, 2, AlertSeverity.Medium)]
    public async Task AutomaticReputationAlertUsesVendorResultSeverity(int malicious, int suspicious, AlertSeverity severity)
    {
        using var fixture = new MonitorFixture();
        fixture.Store.SaveSettings(new AppSettings
        {
            AutoScanUnsignedVirusTotal = true,
            VirusTotalApiKey = "test-key"
        });
        await fixture.CheckReputation((hash, _, _) => Task.FromResult(
            new VirusTotalScanResult(true, hash, malicious, suspicious, 0, 0, "Flagged", "")));

        var alert = Assert.Single(fixture.Store.GetAlerts(10));
        Assert.Equal(severity, alert.Severity);
        Assert.Equal(AlertKind.VirusTotalThreat, alert.Kind);
    }
    private static TrafficSample Sample(long downloadBytes, long uploadBytes, DateTimeOffset timestamp) => new()
    {
        TimestampUnixMs = timestamp.ToUnixTimeMilliseconds(),
        DownloadBps = downloadBytes * 8.0,
        UploadBps = uploadBytes * 8.0,
        DurationSeconds = 1
    };

    private static AppUsageDelta Delta(long downloadBytes, long uploadBytes) => new(
        "monitor-test-app", "Monitor Test App", @"C:\MonitorTests\app.exe",
        downloadBytes, uploadBytes, "", true, "Test Publisher");

    private sealed class MonitorFixture : IDisposable
    {
        // Exercise deterministic buffering without starting ETW, timer polling, or LAN scans.
        private static readonly MethodInfo BufferTick = typeof(NetworkMonitorEngine).GetMethod(
            "BufferTickData", BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("Monitor tick buffering method was not found.");
        private static readonly MethodInfo CheckUnsignedReputation = typeof(NetworkMonitorEngine).GetMethod(
            "CheckUnsignedReputationAsync", BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("Automatic reputation method was not found.");
        private readonly string _directory = Path.Combine(Path.GetTempPath(), $"glassguard-monitor-{Guid.NewGuid():N}");
        private readonly SecurityMonitorService _security;
        private readonly string _dbPath;

        public SqliteHistoryStore Store { get; }
        public NetworkMonitorEngine Engine { get; }

        public MonitorFixture()
        {
            Directory.CreateDirectory(_directory);
            _dbPath = Path.Combine(_directory, "monitor.db");
            Store = new SqliteHistoryStore(_dbPath);
            _security = new SecurityMonitorService(Store);
            Engine = new NetworkMonitorEngine(Store, new FirewallManager(Store), _security, new LanScannerService(Store));
        }

        public void Buffer(TrafficSample sample, IReadOnlyList<AppUsageDelta>? appDeltas = null, bool incognitoMode = false) =>
            BufferTick.Invoke(Engine, [sample, appDeltas ?? Array.Empty<AppUsageDelta>(), 30, incognitoMode]);

        public Task CheckReputation(Func<string, string, CancellationToken, Task<VirusTotalScanResult>> lookup) =>
            (Task)CheckUnsignedReputation.Invoke(Engine,
            [
                new BinaryTrustInfo(false, SignatureState.Unsigned, "Unsigned", new string('a', 64)),
                "monitor-test-app", "Monitor Test App", @"C:\MonitorTests\app.exe", CancellationToken.None, lookup
            ])!;
        public void ExecuteSql(string sql)
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = _dbPath,
                Pooling = false
            }.ToString());
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = sql;
            command.ExecuteNonQuery();
        }

        public void Dispose()
        {
            Engine.Dispose();
            _security.Dispose();
            Store.Dispose();
            SqliteConnection.ClearAllPools();
            try { Directory.Delete(_directory, recursive: true); } catch (IOException) { }
        }
    }
}

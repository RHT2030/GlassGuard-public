using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using GlassGuard.Core.Engine;
using GlassGuard.Core.Ipc;
using GlassGuard.Core.Models;
using GlassGuard.Core.Native;
using GlassGuard.Core.Storage;
using GlassGuard.Core.Utilities;
using Microsoft.Data.Sqlite;
using Xunit;

namespace GlassGuard.Tests;

public class GlassGuardCoreTests
{
    [Fact]
    public void ProtocolClassifier_MapsCommonPorts()
    {
        Assert.Equal("HTTPS", ProtocolClassifier.ClassifyPort("TCP", 443));
        Assert.Equal("QUIC", ProtocolClassifier.ClassifyPort("UDP", 443));
        Assert.Equal("DNS", ProtocolClassifier.ClassifyPort("UDP", 53));
        Assert.Equal("SMB", ProtocolClassifier.ClassifyPort("TCP", 445));
        Assert.Equal("RDP", ProtocolClassifier.ClassifyPort("TCP", 3389));
        Assert.Equal("Other", ProtocolClassifier.ClassifyPort("TCP", 54321));
    }

    [Fact]
    public void MacOuiLookup_IdentifiesVendorsAndScopes()
    {
        Assert.Equal("ASUSTek Computer", MacOuiLookup.LookupVendor("04:D9:F5:11:22:33"));
        Assert.Equal("Private / Randomized MAC", MacOuiLookup.LookupVendor("02:11:22:33:44:55"));
        Assert.Equal("LAN", MacOuiLookup.ClassifyIpScope("192.168.1.42"));
        Assert.Equal("Loopback", MacOuiLookup.ClassifyIpScope("127.0.0.1"));
        Assert.Equal("Internet", MacOuiLookup.ClassifyIpScope("1.1.1.1"));
    }

    [Fact]
    public void SignatureVerifier_TreatsProtectedUnreadableNamesAsProtectedSystem()
    {
        var sys = SignatureVerifier.InspectBinary("System");
        Assert.True(sys.IsSigned);
        Assert.Equal(SignatureState.ProtectedSystem, sys.State);

        var bareService = SignatureVerifier.InspectBinary("GWCtlSrv");
        Assert.True(bareService.IsSigned);
        Assert.Equal(SignatureState.ProtectedSystem, bareService.State);

        var missingUserExe = SignatureVerifier.InspectBinary(@"C:\NonExistentUserAppFolder\evil.exe");
        Assert.False(missingUserExe.IsSigned);
        Assert.Equal(SignatureState.Unsigned, missingUserExe.State);
    }

    [Fact]
    public void DpapiAndInputValidation_WorkAsExpected()
    {
        string protectedVal = DpapiHelper.Protect("vt-api-secret-123");
        Assert.StartsWith("dpapi:", protectedVal);
        Assert.DoesNotContain("vt-api-secret-123", protectedVal);
        Assert.Equal("vt-api-secret-123", DpapiHelper.Unprotect(protectedVal));
        Assert.Equal("legacy-plain", DpapiHelper.Unprotect("legacy-plain"));

        Assert.True(FirewallManager.IsValidIpSpec("1.1.1.1"));
        Assert.True(FirewallManager.IsValidIpSpec("192.168.1.0/24"));
        Assert.False(FirewallManager.IsValidIpSpec("not-an-ip; calc.exe"));

        Assert.True(FirewallManager.IsValidPortSpec("80,443,8000-8080"));
        Assert.False(FirewallManager.IsValidPortSpec("99999"));
        Assert.False(FirewallManager.IsValidPortSpec("80-20"));

        var zeroShares = ProtocolClassifier.ComputeShares([]);
        Assert.All(zeroShares, s => Assert.Equal(0, s.Percentage));

        Assert.Equal("\"'=cmd|' /C calc'!A0\"", SqliteHistoryStore.CsvEscape("=cmd|' /C calc'!A0"));
    }

    [Fact]
    public async Task VirusTotalClient_RejectsMalformedHashesWithoutNetwork()
    {
        var res = await VirusTotalClient.LookupFileHashAsync("not-a-sha256/../etc", "dummy-key");
        Assert.False(res.Success);
        Assert.Contains("Invalid SHA-256", res.Summary);
    }

    [Fact]
    public async Task NamedPipeReadBoundedLine_BuffersAndEnforcesLimit()
    {
        byte[] payload = System.Text.Encoding.UTF8.GetBytes("{\"command\":\"snapshot\"}\r\nsecond\n");
        using var ms = new MemoryStream(payload);
        string? first = await NamedPipeIpcServer.ReadBoundedLineAsync(ms, 1024, CancellationToken.None);
        Assert.Equal("{\"command\":\"snapshot\"}", first);

        byte[] oversized = System.Text.Encoding.UTF8.GetBytes(new string('A', 200) + "\n");
        using var bigMs = new MemoryStream(oversized);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            NamedPipeIpcServer.ReadBoundedLineAsync(bigMs, 64, CancellationToken.None));
    }

    [Fact]
    public async Task NamedPipeIpcServer_HandlesConcurrentClientsWithoutBlocking()
    {
        string testPipe = $"GlassGuard.Test.{Guid.NewGuid():N}";
        using var gate = new SemaphoreSlim(0, 1);

        using var server = new NamedPipeIpcServer(async (req, _) =>
        {
            if (req.Command == "slow")
            {
                await gate.WaitAsync();
                return new IpcResponse(true, "\"slow-done\"");
            }
            return new IpcResponse(true, "\"fast-done\"");
        }, testPipe);

        server.Start();
        await Task.Delay(50);

        var slowTask = NamedPipeIpcClient.SendAsync(new IpcRequest("slow"), 3000, testPipe);
        await Task.Delay(50);
        var fastResp = await NamedPipeIpcClient.SendAsync(new IpcRequest("fast"), 2000, testPipe);
        Assert.NotNull(fastResp);
        Assert.True(fastResp.Ok);
        Assert.Equal("\"fast-done\"", fastResp.PayloadJson);

        gate.Release();
        var slowResp = await slowTask;
        Assert.NotNull(slowResp);
        Assert.True(slowResp.Ok);
        Assert.Equal("\"slow-done\"", slowResp.PayloadJson);
    }

    [Fact]
    public void DeviceAccessMonitor_ParsesActiveConsentAndReadsRegistrySafely()
    {
        Assert.True(DeviceAccessMonitor.IsActiveEntry(133500000000000000, 0));
        Assert.False(DeviceAccessMonitor.IsActiveEntry(133500000000000000, 133500000000000001));
        Assert.Equal("obs64", DeviceAccessMonitor.FormatConsentName("C:#Program Files#obs64.exe", isNonPackaged: true));
        Assert.Equal("Microsoft.WindowsCamera", DeviceAccessMonitor.FormatConsentName("Microsoft.WindowsCamera_8wekyb3d8bbwe", isNonPackaged: false));

        var live = DeviceAccessMonitor.ReadCurrentAccess();
        Assert.NotNull(live.ActiveCameraApps);
        Assert.NotNull(live.ActiveMicApps);
    }

    [Fact]
    public void SecurityScoreCalculator_BoundsAndLabels()
    {
        var (lockScore, lockLabel) = SecurityScoreCalculator.Compute(FirewallMode.LockdownAll, 2, 1, 1, false);
        Assert.Equal("Lockdown", lockLabel);
        Assert.InRange(lockScore, 15, 100);

        var (okScore, okLabel) = SecurityScoreCalculator.Compute(FirewallMode.ClickToBlock, 0, 0, 0, true);
        Assert.Equal("Protected", okLabel);
        Assert.True(okScore >= 85);
    }

    [Fact]
    public void PinLockHelper_HashesAndVerifiesWithConstantTimeComparison()
    {
        string hash = PinLockHelper.HashPin("2468-Secure!");
        Assert.StartsWith("v1$", hash);
        Assert.True(PinLockHelper.VerifyPin("2468-Secure!", hash));
        Assert.False(PinLockHelper.VerifyPin("wrong-pin", hash));
        Assert.False(PinLockHelper.VerifyPin("", hash));
        Assert.False(PinLockHelper.VerifyPin("2468-Secure!", "malformed-hash"));
    }

    [Fact]
    public void SqliteHistoryStore_PersistsProfilesCustomRulesRenameAndBackup()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "test.db");

        try
        {
            using (var store = new SqliteHistoryStore(dbPath))
            {
                long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                store.RecordTickBatch(
                    new TrafficSample { TimestampUnixMs = nowMs, DownloadBps = 25_000_000, UploadBps = 4_000_000, EventLabel = "Test Pin", DurationSeconds = 2.0 },
                    [new AppUsageDelta("app1", "TestBrowser", @"C:\Program Files\Test\browser.exe", 4096, 1024, "abc123", true, "TestCorp")],
                    retentionDays: 30,
                    runRetentionCleanup: false);

                var samples = store.GetSamples(TimeSpan.FromMinutes(5));
                Assert.Single(samples);
                Assert.Equal("Test Pin", samples[0].EventLabel);
                Assert.True(store.GetTrafficTotalBytesSince(nowMs - 1000) > 0);
                var buckets = store.GetHourlyBuckets(6);
                Assert.Contains(buckets, b => b.TotalMegabytes > 0);

                var (dl, ul, apps) = store.GetStoredTotals();
                Assert.Equal(4096, dl);
                Assert.Equal(1024, ul);
                Assert.Single(apps);

                // Verify UpdateAppTrust updates publisher and RecordTickBatch never regresses to 'Verifying...'
                store.UpdateAppTrust("app1", "abc123", true, "Verified Publisher Inc");
                store.RecordTickBatch(null, [new AppUsageDelta("app1", "TestBrowser", @"C:\Program Files\Test\browser.exe", 512, 0, "", true, "Verifying...")], 30, false);
                Assert.Equal("Verified Publisher Inc", store.GetStoredTotals().Apps[0].Publisher);

                store.UpsertFirewallRule(new FirewallRuleRecord
                {
                    AppKey = "app1",
                    ProfileName = "Public",
                    DisplayName = "TestBrowser",
                    ExecutablePath = @"C:\Program Files\Test\browser.exe",
                    IsBlocked = true,
                    IsActiveInWindowsFirewall = true,
                    UpdatedAtUtc = DateTimeOffset.UtcNow
                });
                Assert.Single(store.GetFirewallRules("Public"));
                Assert.Empty(store.GetFirewallRules("Home"));

                var portRule = store.AddCustomPortRule("Public", "Block Telnet", "Any", "23", "TCP", true);
                Assert.True(portRule.Id > 0);
                Assert.Single(store.GetCustomPortRules("Public"));
                store.DeleteCustomPortRule(portRule.Id);
                Assert.Empty(store.GetCustomPortRules("Public"));

                store.UpsertLanDevice(new LanDeviceRecord
                {
                    MacAddress = "04:D9:F5:AA:BB:CC",
                    IpAddress = "192.168.1.1",
                    Hostname = "router.local",
                    Vendor = "ASUSTek Computer",
                    DeviceType = "Gateway",
                    IsGateway = true,
                    IsTrusted = true,
                    IsOnline = true,
                    FirstSeenUtc = DateTimeOffset.UtcNow,
                    LastSeenUtc = DateTimeOffset.UtcNow
                });
                store.UpdateLanDeviceMeta("04:D9:F5:AA:BB:CC", "Office Router", "Gateway / Router");
                Assert.Equal("Office Router", store.GetLanDevices()[0].CustomName);
                store.MarkAbsentLanDevicesOffline([]);
                Assert.False(store.GetLanDevices()[0].IsOnline);

                var settings = new AppSettings
                {
                    Theme = ThemePreference.Light,
                    ThemePreset = ThemePreset.LuminaSand,
                    Backdrop = BackdropMaterial.Mica,
                    SpeedUnit = SpeedUnit.BytesPerSecond,
                    MonthlyDataPlanGb = 500,
                    VirusTotalApiKey = "secret-key",
                    UiLockHash = PinLockHelper.HashPin("9876")
                };
                store.SaveSettings(settings);
                string backup = store.ExportSettingsJson();
                Assert.DoesNotContain("secret-key", backup);
                Assert.DoesNotContain("v1$", backup);
                Assert.True(store.ImportSettingsJson(backup));
                Assert.Equal(ThemePreset.LuminaSand, store.GetSettings().ThemePreset);
                Assert.Equal("secret-key", store.GetSettings().VirusTotalApiKey);
                Assert.True(PinLockHelper.VerifyPin("9876", store.GetSettings().UiLockHash));

                var fw = new FirewallManager(store);
                store.SaveSettings(settings with { FirewallMode = FirewallMode.AskToConnect, ActiveFirewallProfile = "Work" });
                fw.ReloadFromStore();
                Assert.Equal(FirewallMode.AskToConnect, fw.CurrentMode);
                Assert.Equal("Work", fw.ActiveProfile);

                store.ClearHistory("all");
                Assert.Empty(store.GetSamples(TimeSpan.FromDays(1)));
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void AppSettings_DefaultsAreUnlimited()
    {
        var defaults = new AppSettings();
        Assert.False(defaults.EnableDataPlanLimit);
        Assert.Equal(0.0, defaults.MonthlyDataPlanGb);
        Assert.False(defaults.EnableSpeedAlertLimit);
        Assert.Equal(0.0, defaults.DownloadSpeedAlertMbps);
        Assert.Equal(0.0, defaults.UploadSpeedAlertMbps);
        Assert.Equal(ThemePreference.System, defaults.Theme);
    }

    [Fact]
    public void MacOuiLookup_IdentifiesPhonesTvAndDesktopModels()
    {
        var poco = MacOuiLookup.IdentifyDevice("POCO-F7.local", "Xiaomi Communications", "2412DPC0AG", null, null, null, null, false, false);
        Assert.Equal("POCO F7", poco.ModelName);
        Assert.Equal("Phone", poco.DeviceType);

        var s10 = MacOuiLookup.IdentifyDevice("Galaxy-S10", "Samsung Electronics", "SM-G973F", null, null, null, null, false, false);
        Assert.Equal("Samsung Galaxy S10", s10.ModelName);
        Assert.Equal("Phone", s10.DeviceType);

        var tv = MacOuiLookup.IdentifyDevice("LGwebOSTV", "LG Electronics", null, "Living Room TV", "OLED55C3", "LG Electronics", null, false, false);
        Assert.Equal("LG webOS Smart TV", tv.ModelName);
        Assert.Equal("TV / Media", tv.DeviceType);

        var pc = MacOuiLookup.IdentifyDevice("DESKTOP-ABC123", "Unknown Vendor", null, null, null, null, "DESKTOP-ABC123", false, false);
        Assert.Equal("Desktop", pc.DeviceType);

        var randPhone = MacOuiLookup.IdentifyDevice("", MacOuiLookup.LookupVendor("02:11:22:33:44:55"));
        Assert.Equal("Phone", randPhone.DeviceType);
    }

    [Fact]
    public void SqliteHistoryStore_PersistsAlertAppLinksAndDeviceModels()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-meta-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "meta.db");
        try
        {
            using var store = new SqliteHistoryStore(dbPath);
            store.AddAlert(AlertSeverity.Medium, AlertKind.FirstConnection, "First conn", "TestApp", "Details", "appkey123", @"C:\Apps\TestApp.exe");
            var alerts = store.GetAlerts(10);
            Assert.Single(alerts);
            Assert.Equal("appkey123", alerts[0].AppKey);
            Assert.Equal(@"C:\Apps\TestApp.exe", alerts[0].ExecutablePath);

            store.UpsertLanDevice(new LanDeviceRecord
            {
                MacAddress = "34:CE:00:11:22:33",
                IpAddress = "192.168.1.44",
                Hostname = "POCO-F7",
                ModelName = "POCO F7",
                Vendor = "Xiaomi Communications",
                DeviceType = "Phone",
                IsOnline = true,
                FirstSeenUtc = DateTimeOffset.UtcNow,
                LastSeenUtc = DateTimeOffset.UtcNow
            });
            var dev = Assert.Single(store.GetLanDevices());
            Assert.Equal("POCO F7", dev.ModelName);
            Assert.Equal("Phone", dev.DeviceType);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SecurityMonitorService_FirstConnectionFiresAtMostOnceInIncognitoMode()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-fc-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "fc.db");
        try
        {
            using var store = new SqliteHistoryStore(dbPath);
            using var sec = new SecurityMonitorService(store);
            var settings = new AppSettings { IncognitoMode = true, MonitorFirstConnection = true };

            // Baseline app during startup should never fire FirstConnection later
            sec.EvaluateApplication("baseline1", "ExistingApp", @"C:\Apps\Existing.exe", "sha0", SignatureState.Signed, settings, isBaselinePhase: true);
            sec.EvaluateApplication("baseline1", "ExistingApp", @"C:\Apps\Existing.exe", "sha0", SignatureState.Signed, settings, isBaselinePhase: false);

            // Chrome in IncognitoMode should fire FirstConnection exactly once even on repeated checks
            sec.EvaluateApplication("chrome1", "Google Chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe", "sha1", SignatureState.Signed, settings, isBaselinePhase: false);
            sec.EvaluateApplication("chrome1", "Google Chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe", "sha1", SignatureState.Signed, settings, isBaselinePhase: false);
            sec.EvaluateApplication("chrome1", "Google Chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe", "sha1", SignatureState.Signed, settings, isBaselinePhase: false);

            var alerts = store.GetAlerts(20);
            Assert.Single(alerts);
            Assert.Equal(AlertKind.FirstConnection, alerts[0].Kind);
            Assert.Equal("Google Chrome", alerts[0].AppName);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void IpHelperNative_ReadsHostInterfacesAndConnections()
    {
        int ifaceCount = IpHelperNative.GetInterfaceCountViaIfTable2();
        Assert.True(ifaceCount >= 1);

        var connections = IpHelperNative.GetActiveConnections();
        Assert.NotNull(connections);
    }

    [Fact]
    public async Task NetworkMonitorEngine_ProducesSerializableSnapshot()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-eng-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "eng.db");
        try
        {
            {
                using var store = new SqliteHistoryStore(dbPath);
                var fw = new FirewallManager(store);
                using var sec = new SecurityMonitorService(store);
                var lan = new LanScannerService(store);
                using var eng = new NetworkMonitorEngine(store, fw, sec, lan);
                eng.Start();
                for (int i = 0; i < 35 && eng.LatestSnapshot is null; i++)
                    await Task.Delay(200);
                Assert.Null(eng.LastTickError);
                var snap = eng.LatestSnapshot;
                Assert.NotNull(snap);
                Assert.NotEmpty(snap.Apps);
                string json = System.Text.Json.JsonSerializer.Serialize(snap, new System.Text.Json.JsonSerializerOptions
                {
                    PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase,
                    Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
                });
                Assert.Contains("telemetryEngineLabel", json);
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task NetworkMonitorEngine_IncognitoKeepsLiveGraphSamplesWithoutPersistingToSqlite()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-incog-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "incog.db");
        try
        {
            using var store = new SqliteHistoryStore(dbPath);
            store.SaveSettings(new AppSettings { IncognitoMode = true, RefreshIntervalSeconds = 1 });
            var fw = new FirewallManager(store);
            using var sec = new SecurityMonitorService(store);
            var lan = new LanScannerService(store);
            using var eng = new NetworkMonitorEngine(store, fw, sec, lan);
            eng.Start();
            // Wait for the real second sample even on a busy CI host.
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            while ((eng.LatestSnapshot?.Samples.Count ?? 0) < 2 && eng.LastTickError is null)
                await Task.Delay(200, deadline.Token);
            Assert.Null(eng.LastTickError);
            var snap = eng.LatestSnapshot;
            Assert.NotNull(snap);
            Assert.True(snap.Samples.Count >= 2, $"Expected >= 2 live RAM samples in Incognito mode, got {snap.Samples.Count}");
            Assert.Empty(store.GetSamples(TimeSpan.FromHours(1)));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void PinAttemptThrottle_EnforcesExponentialBackoffAfterFiveFailures()
    {
        var clock = DateTimeOffset.UtcNow;
        var throttle = new PinAttemptThrottle(() => clock);
        string hash = PinLockHelper.HashPin("4321");

        for (int i = 0; i < 4; i++)
        {
            var res = throttle.VerifyWithThrottle("0000", hash);
            Assert.False(res.Verified);
            Assert.False(res.Throttled);
        }

        // 5th failure triggers 15s backoff
        var fifth = throttle.VerifyWithThrottle("0000", hash);
        Assert.False(fifth.Verified);
        Assert.True(fifth.Throttled);
        Assert.Equal(15, fifth.RetryAfterSeconds);

        // Even correct PIN is rejected while locked out
        var duringLock = throttle.VerifyWithThrottle("4321", hash);
        Assert.False(duringLock.Verified);
        Assert.True(duringLock.Throttled);

        clock = clock.AddSeconds(16);
        var unlocked = throttle.VerifyWithThrottle("4321", hash);
        Assert.True(unlocked.Verified);
        Assert.False(unlocked.Throttled);
    }

    [Fact]
    public void ImportSettingsJson_RejectsUncPathsAndInvalidPortRules()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-imp-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "imp.db");
        try
        {
            using var store = new SqliteHistoryStore(dbPath);
            string uncBackup = """
            {
              "settings": { "ActiveFirewallProfile": "Default" },
              "firewallRules": [
                { "AppKey": "k1", "ProfileName": "Default", "DisplayName": "Evil", "ExecutablePath": "\\\\attacker\\share\\evil.exe", "IsBlocked": true }
              ]
            }
            """;
            Assert.False(store.ImportSettingsJson(uncBackup));

            string badPortBackup = """
            {
              "settings": { "ActiveFirewallProfile": "Default" },
              "customPortRules": [
                { "ProfileName": "Default", "Name": "BadPort", "RemoteIp": "1.2.3.4", "RemotePort": "99999", "Protocol": "TCP", "IsBlocked": true }
              ]
            }
            """;
            Assert.False(store.ImportSettingsJson(badPortBackup));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task NamedPipeReadBoundedLine_PreservesCarriageReturnAcrossChunkBoundary()
    {
        string prefix = new string('X', 4095);
        byte[] raw = System.Text.Encoding.UTF8.GetBytes(prefix + "\rZ\r\n");
        using var ms = new MemoryStream(raw);
        string? line = await NamedPipeIpcServer.ReadBoundedLineAsync(ms, 8192, CancellationToken.None);
        Assert.Equal(prefix + "\rZ", line);
    }

    [Fact]
    public void LanScannerService_BuildSweepTargets_RespectsCidrSubnetMasks()
    {
        // /23 subnet: 192.168.0.0 - 192.168.1.255 -> 510 usable hosts across both .0.x and .1.x
        var targets23 = LanScannerService.BuildSweepTargets(
            System.Net.IPAddress.Parse("192.168.1.50"),
            System.Net.IPAddress.Parse("255.255.254.0"),
            System.Net.IPAddress.Parse("192.168.0.1"),
            maxHosts: 512);
        Assert.Equal(509, targets23.Count); // 510 usable minus localIp
        Assert.Contains("192.168.0.1", targets23);
        Assert.Contains("192.168.0.255", targets23);
        Assert.DoesNotContain("192.168.1.50", targets23);

        // /28 subnet: 10.0.0.16/28 -> .17 .. .30 (14 usable hosts)
        var targets28 = LanScannerService.BuildSweepTargets(
            System.Net.IPAddress.Parse("10.0.0.20"),
            System.Net.IPAddress.Parse("255.255.255.240"),
            System.Net.IPAddress.Parse("10.0.0.17"));
        Assert.Equal(13, targets28.Count);
        Assert.DoesNotContain("10.0.0.16", targets28);
        Assert.DoesNotContain("10.0.0.31", targets28);
        Assert.DoesNotContain("10.0.0.35", targets28);
    }

    [Fact]
    public void SecurityMonitorService_IncognitoKeepsAlertsInRamWithoutPersistingToSqlite()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-inc-alert-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "incalert.db");
        try
        {
            using var store = new SqliteHistoryStore(dbPath);
            var settings = new AppSettings { IncognitoMode = true, MonitorFirstConnection = true };
            store.SaveSettings(settings);

            using var sec = new SecurityMonitorService(store);
            sec.EvaluateApplication("appX", "SecretApp", @"C:\Apps\SecretApp.exe", "deadbeef", SignatureState.Unsigned, settings, isBaselinePhase: false);

            Assert.Empty(store.GetAlerts(20));
            var ramAlerts = sec.GetIncognitoAlerts();
            Assert.Single(ramAlerts);
            Assert.Equal("SecretApp", ramAlerts[0].AppName);
            Assert.False(ramAlerts[0].IsRead);

            sec.MarkIncognitoAlertsRead();
            Assert.True(sec.GetIncognitoAlerts()[0].IsRead);

            sec.ClearIncognitoAlerts();
            Assert.Empty(sec.GetIncognitoAlerts());
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SqliteHistoryStore_SessionOnlyIncognitoResetsAcrossRestart()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-increset-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "increset.db");
        try
        {
            using (var store = new SqliteHistoryStore(dbPath))
            {
                store.SaveSettings(new AppSettings { IncognitoMode = true, RefreshIntervalSeconds = 2 });
                Assert.True(store.GetSettings().IncognitoMode);
            }

            // Reopening store must start with IncognitoMode OFF while preserving other settings
            using (var reopened = new SqliteHistoryStore(dbPath))
            {
                var s = reopened.GetSettings();
                Assert.False(s.IncognitoMode);
                Assert.Equal(2, s.RefreshIntervalSeconds);
            }

            // Also verify legacy database containing IncognitoMode:true on disk self-heals on load
            using (var rawConn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
            {
                rawConn.Open();
                using var cmd = rawConn.CreateCommand();
                cmd.CommandText = "UPDATE settings SET value = '{\"IncognitoMode\":true,\"RefreshIntervalSeconds\":5}' WHERE key = 'app_settings';";
                cmd.ExecuteNonQuery();
            }

            using (var healed = new SqliteHistoryStore(dbPath))
            {
                var s = healed.GetSettings();
                Assert.False(s.IncognitoMode);
                Assert.Equal(5, s.RefreshIntervalSeconds);
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SqliteHistoryStore_PerAppWindowBucketsAndClearHistoryReconcile()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-buckets-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "buckets.db");
        try
        {
            using var store = new SqliteHistoryStore(dbPath);
            var now = DateTimeOffset.UtcNow;
            long twoHoursAgoMs = now.AddHours(-2).ToUnixTimeMilliseconds();
            long twoMinsAgoMs = now.AddMinutes(-2).ToUnixTimeMilliseconds();

            store.RecordTickBatch(
                new TrafficSample { TimestampUnixMs = twoHoursAgoMs, DownloadBps = 16_000, UploadBps = 8_000, DurationSeconds = 1.0 },
                [new AppUsageDelta("appA", "App A", @"C:\Apps\A.exe", 2000, 1000, "shaA", true, "PubA")],
                retentionDays: 30,
                runRetentionCleanup: false);

            store.RecordTickBatch(
                new TrafficSample { TimestampUnixMs = twoMinsAgoMs, DownloadBps = 40_000, UploadBps = 4_000, DurationSeconds = 1.0 },
                [
                    new AppUsageDelta("appB", "App B", @"C:\Apps\B.exe", 5000, 500, "shaB", true, "PubB"),
                    new AppUsageDelta("appA", "App A", @"C:\Apps\A.exe", 300, 200, "shaA", true, "PubA")
                ],
                retentionDays: 30,
                runRetentionCleanup: false);

            var top5m = store.GetTopAppsForWindow(TimeSpan.FromMinutes(5), 10);
            Assert.Equal(2, top5m.Count);
            Assert.Equal("appB", top5m[0].AppKey);
            Assert.Equal(5000, top5m[0].TotalDownloadBytes);
            Assert.Equal("appA", top5m[1].AppKey);
            Assert.Equal(300, top5m[1].TotalDownloadBytes);

            var top3h = store.GetTopAppsForWindow(TimeSpan.FromHours(3), 10);
            var appA3h = top3h.Single(a => a.AppKey == "appA");
            Assert.Equal(2300, appA3h.TotalDownloadBytes);
            Assert.Equal(1200, appA3h.TotalUploadBytes);

            // Clearing last 1h subtracts 1h bucket deltas from app_totals while preserving 2h-old bytes
            store.ClearHistory("1h");
            Assert.Empty(store.GetTopAppsForWindow(TimeSpan.FromMinutes(5), 10));
            var (dl, ul, allApps) = store.GetStoredTotals();
            Assert.Equal(2000, dl);
            Assert.Equal(1000, ul);
            var appATotal = allApps.Single(a => a.AppKey == "appA");
            Assert.Equal(2000, appATotal.TotalDownloadBytes);
            Assert.Equal(1000, appATotal.TotalUploadBytes);
            var appBTotal = allApps.Single(a => a.AppKey == "appB");
            Assert.Equal(0, appBTotal.TotalDownloadBytes);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SqliteHistoryStore_HourlyBucketsAreDstSafeUtcGrouped()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-hr-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "hr.db");
        try
        {
            using var store = new SqliteHistoryStore(dbPath);
            long currentUtcHourMs = (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 3_600_000L) * 3_600_000L;

            // 1.0 MB in current UTC hour
            store.RecordSample(new TrafficSample
            {
                TimestampUnixMs = currentUtcHourMs + 60_000L,
                DownloadBps = 8_388_608,
                UploadBps = 0,
                DurationSeconds = 1.0
            });
            // 2.0 MB two UTC hours ago
            store.RecordSample(new TrafficSample
            {
                TimestampUnixMs = currentUtcHourMs - (2L * 3_600_000L) + 60_000L,
                DownloadBps = 16_777_216,
                UploadBps = 0,
                DurationSeconds = 1.0
            });

            var buckets = store.GetHourlyBuckets(6);
            Assert.Equal(6, buckets.Count);
            Assert.Equal(1.0, buckets[^1].TotalMegabytes);
            Assert.Equal(2.0, buckets[^3].TotalMegabytes);
            Assert.True(buckets[^3].IsPeak);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SqliteHistoryStore_DisposeCheckpointsWal()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-wal-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "wal.db");
        try
        {
            using (var store = new SqliteHistoryStore(dbPath))
            {
                long ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                for (int i = 0; i < 25; i++)
                {
                    store.RecordSample(new TrafficSample { TimestampUnixMs = ts + i * 1000L, DownloadBps = 1000, UploadBps = 500 });
                }
            }

            SqliteConnection.ClearAllPools();
            string walPath = dbPath + "-wal";
            Assert.True(!File.Exists(walPath) || new FileInfo(walPath).Length == 0);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void StartupHelper_ParseRunValue_HandlesQuotedAndMinimizedArgs()
    {
        Assert.Equal((false, false), StartupHelper.ParseRunValue(null));
        Assert.Equal((false, false), StartupHelper.ParseRunValue("   "));
        Assert.Equal((true, false), StartupHelper.ParseRunValue("\"C:\\Program Files\\GlassGuard\\GlassGuard.App.exe\""));
        Assert.Equal((true, true), StartupHelper.ParseRunValue("\"C:\\Program Files\\GlassGuard\\GlassGuard.App.exe\" --minimized"));
        Assert.Equal((true, true), StartupHelper.ParseRunValue("C:\\GlassGuard\\GlassGuard.App.exe --MINIMIZED"));

        Assert.True(StartupHelper.RunValueTargetsCurrentProcess(
            "\"C:\\Program Files\\GlassGuard\\GlassGuard.App.exe\" --minimized",
            @"C:\Program Files\GlassGuard\GlassGuard.App.exe"));
        Assert.False(StartupHelper.RunValueTargetsCurrentProcess(
            "\"C:\\Program Files\\GlassGuard\\GlassGuard.App.exe\"",
            @"C:\Other\GlassGuard.App.exe"));
    }

    [Fact]
    public async Task NetworkMonitorEngine_DisposeIsIdempotentAndReseedsOver50Apps()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-reseed-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "reseed.db");
        try
        {
            using var store = new SqliteHistoryStore(dbPath);
            var deltas = Enumerable.Range(0, 65)
                .Select(i => new AppUsageDelta(
                    $"app-{i:D2}",
                    $"App {i}",
                    $@"C:\Apps\app{i}.exe",
                    (i + 1) * 1024L,
                    512L,
                    $"sha{i:D2}",
                    true,
                    "Verified Publisher"))
                .ToList();
            store.RecordTickBatch(null, deltas, retentionDays: 30, runRetentionCleanup: false);

            var fw = new FirewallManager(store);
            using var sec = new SecurityMonitorService(store);
            var lan = new LanScannerService(store);
            var eng = new NetworkMonitorEngine(store, fw, sec, lan);
            eng.Start();
            for (int i = 0; i < 35 && eng.LatestSnapshot is null; i++)
                await Task.Delay(200);
            Assert.Null(eng.LastTickError);

            // App outside the old Take(50) cap must retain its persisted totals
            var totalApp60 = store.GetAppTotalsByKey("app-60");
            Assert.NotNull(totalApp60);
            Assert.Equal(61 * 1024L, totalApp60.Value.DlBytes);

            // Idempotent Dispose() must never throw ObjectDisposedException
            eng.Dispose();
            eng.Dispose();
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void NetworkMonitorEngine_ComputeTickInterval_DetectsSleepWakeSpikes()
    {
        var (normalElapsed, normalGap) = NetworkMonitorEngine.ComputeTickInterval(1.02, 1.01, 1);
        Assert.False(normalGap);
        Assert.InRange(normalElapsed, 1.0, 1.05);

        var (clampedMin, smallGap) = NetworkMonitorEngine.ComputeTickInterval(0.05, 0.05, 1);
        Assert.False(smallGap);
        Assert.Equal(0.25, clampedMin);

        var (_, sleepWallGap) = NetworkMonitorEngine.ComputeTickInterval(120.0, 1.0, 1);
        Assert.True(sleepWallGap);

        var (_, sleepMonoGap) = NetworkMonitorEngine.ComputeTickInterval(20.0, 20.0, 1);
        Assert.True(sleepMonoGap);

        var (_, backwardsClockGap) = NetworkMonitorEngine.ComputeTickInterval(-30.0, 1.0, 1);
        Assert.True(backwardsClockGap);
    }

    [Fact]
    public void DashboardSnapshot_ExposesCurrentAssemblyVersion()
    {
        var snap = new DashboardSnapshot();
        Assert.Equal(typeof(DashboardSnapshot).Assembly.GetName().Version!.ToString(3), snap.AppVersion);
    }

    [Fact]
    public void SqliteHistoryStore_ComputeCanonicalAppIdentity_NormalizesVersionedPathsAndBareNames()
    {
        string wa1 = SqliteHistoryStore.ComputeCanonicalAppIdentity(@"C:\Program Files\WindowsApps\5319275A.51895FA4EA97F_2.2647.101.0_x64__cv1g1gvanyjgm\WhatsApp.Root.exe");
        string wa2 = SqliteHistoryStore.ComputeCanonicalAppIdentity(@"C:\Program Files\WindowsApps\5319275A.51895FA4EA97F_2.2648.200.0_x64__cv1g1gvanyjgm\WhatsApp.Root.exe");
        Assert.Equal(wa1, wa2);

        string wv1 = SqliteHistoryStore.ComputeCanonicalAppIdentity(@"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\158.0.4370.45\msedgewebview2.exe");
        string wv2 = SqliteHistoryStore.ComputeCanonicalAppIdentity(@"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0.1.2\msedgewebview2.exe");
        Assert.Equal(wv1, wv2);

        string sq1 = SqliteHistoryStore.ComputeCanonicalAppIdentity(@"C:\Users\alice\AppData\Local\Discord\app-1.0.9165\Discord.exe");
        string sq2 = SqliteHistoryStore.ComputeCanonicalAppIdentity(@"C:\Users\alice\AppData\Local\Discord\app-1.0.9166\Discord.exe");
        Assert.Equal(sq1, sq2);

        string chromeOfficial = SqliteHistoryStore.ComputeCanonicalAppIdentity(@"C:\Program Files\Google\Chrome\Application\chrome.exe");
        string chromeTemp = SqliteHistoryStore.ComputeCanonicalAppIdentity(@"C:\Temp\chrome.exe");
        Assert.NotEqual(chromeOfficial, chromeTemp);

        Assert.True(SqliteHistoryStore.IsBareProcessName("chrome"));
        Assert.False(SqliteHistoryStore.IsBareProcessName(@"C:\Program Files\Google\Chrome\Application\chrome.exe"));
    }

    [Fact]
    public void SecurityMonitorService_SuppressesFirstConnectionOnAppUpdateAndBareFallback()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-fc-dedup-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "fcdedup.db");
        try
        {
            using var store = new SqliteHistoryStore(dbPath);
            var settings = new AppSettings { IncognitoMode = false, MonitorFirstConnection = true };
            store.UpsertAppUsage(
                "wa_v1",
                "WhatsApp",
                @"C:\Program Files\WindowsApps\5319275A.51895FA4EA97F_2.2647.101.0_x64__cv1g1gvanyjgm\WhatsApp.Root.exe",
                1024,
                512,
                "sha_wa_v1",
                true,
                "WhatsApp Inc.");
            store.UpsertAppUsage(
                "chrome_official",
                "Google Chrome",
                @"C:\Program Files\Google\Chrome\Application\chrome.exe",
                2048,
                512,
                "sha_chrome",
                true,
                "Google LLC");

            using var sec = new SecurityMonitorService(store);

            // Version bump of WhatsApp WindowsApps path should NOT emit a FirstConnection alert, yet persists new appKey
            sec.EvaluateApplication(
                "wa_v2",
                "WhatsApp",
                @"C:\Program Files\WindowsApps\5319275A.51895FA4EA97F_2.2648.200.0_x64__cv1g1gvanyjgm\WhatsApp.Root.exe",
                "sha_wa_v2",
                SignatureState.Signed,
                settings,
                isBaselinePhase: false);

            // Transient bare process name fallback ("chrome") matching known Chrome path should NOT alert
            sec.EvaluateApplication(
                "chrome_bare",
                "chrome",
                "chrome",
                "",
                SignatureState.ProtectedSystem,
                settings,
                isBaselinePhase: false);

            Assert.Empty(store.GetAlerts(20));
            Assert.NotNull(store.GetAppTotalsByKey("wa_v2"));

            // Suspicious Chrome binary in an entirely different path MUST still alert
            sec.EvaluateApplication(
                "chrome_temp",
                "chrome",
                @"C:\Temp\chrome.exe",
                "sha_bad",
                SignatureState.Unsigned,
                settings,
                isBaselinePhase: false);

            var alerts = store.GetAlerts(20);
            var al = Assert.Single(alerts);
            Assert.Equal(AlertKind.FirstConnection, al.Kind);
            Assert.Equal("chrome_temp", al.AppKey);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SecurityMonitorService_PendingAppDuringBaselineDoesNotFireFirstConnectionAfterTick5()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-fc-pend-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "fcpend.db");
        try
        {
            using var store = new SqliteHistoryStore(dbPath);
            using var sec = new SecurityMonitorService(store);
            var settings = new AppSettings { IncognitoMode = false, MonitorFirstConnection = true };

            // Seen during startup baseline while signature verification is still Pending
            sec.EvaluateApplication("bootapp1", "BootApp", @"C:\Apps\BootApp.exe", "", SignatureState.Pending, settings, isBaselinePhase: true);
            // Completes verification after tick 5 (isBaselinePhase: false) -> must stay silent
            sec.EvaluateApplication("bootapp1", "BootApp", @"C:\Apps\BootApp.exe", "sha_boot1", SignatureState.Signed, settings, isBaselinePhase: false);

            Assert.Empty(store.GetAlerts(20));
            Assert.NotNull(store.GetAppTotalsByKey("bootapp1"));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void NetworkInterfaceClassifier_FiltersVpnVirtualTunnelAndFilterAdapters()
    {
        Assert.False(NetworkInterfaceClassifier.IsCountablePhysicalAdapter(
            53, false, false, "AmneziaVPN", "WireGuard Tunnel #2"));
        Assert.False(NetworkInterfaceClassifier.IsCountablePhysicalAdapter(
            53, true, false, "Local Area Connection", "TAP-NordLayer Windows Adapter V9"));
        Assert.False(NetworkInterfaceClassifier.IsCountablePhysicalAdapter(
            6, false, false, "Local Area Connection* 8", "WAN Miniport (IP)"));
        Assert.False(NetworkInterfaceClassifier.IsCountablePhysicalAdapter(
            24, false, false, "Loopback Pseudo-Interface 1", "Software Loopback Interface 1"));
        Assert.False(NetworkInterfaceClassifier.IsCountablePhysicalAdapter(
            131, false, false, "Teredo Tunneling Pseudo-Interface", "Microsoft Teredo Tunneling Adapter"));
        Assert.False(NetworkInterfaceClassifier.IsCountablePhysicalAdapter(
            71, false, true, "Wi-Fi-WFP Native MAC Layer LightWeight Filter-0000", "Intel(R) Dual Band Wireless-AC 3160-WFP Native MAC Layer LightWeight Filter-0000"));
        Assert.False(NetworkInterfaceClassifier.IsCountablePhysicalAdapter(
            71, false, false, "Local Area Connection* 1", "Microsoft Wi-Fi Direct Virtual Adapter"));

        Assert.True(NetworkInterfaceClassifier.IsCountablePhysicalAdapter(
            71, true, false, "Wi-Fi", "Intel(R) Dual Band Wireless-AC 3160"));
        Assert.True(NetworkInterfaceClassifier.IsCountablePhysicalAdapter(
            6, true, false, "Ethernet", "Realtek PCIe FE Family Controller"));

        Assert.True(NetworkInterfaceClassifier.IsExcludedVirtualName("Wi-Fi-WFP Native MAC Layer LightWeight Filter-0000", "Intel(R) Dual Band Wireless-AC 3160-WFP Native MAC Layer LightWeight Filter-0000"));
        Assert.True(NetworkInterfaceClassifier.IsExcludedVirtualName("Wi-Fi-Virtual WiFi Filter Driver-0000", "Intel(R) Dual Band Wireless-AC 3160-Virtual WiFi Filter Driver-0000"));
        Assert.True(NetworkInterfaceClassifier.IsExcludedVirtualName("Wi-Fi-Native WiFi Filter Driver-0000", "Intel(R) Dual Band Wireless-AC 3160-Native WiFi Filter Driver-0000"));
        Assert.True(NetworkInterfaceClassifier.IsExcludedVirtualName("Wi-Fi-QoS Packet Scheduler-0000", "Intel(R) Dual Band Wireless-AC 3160-QoS Packet Scheduler-0000"));
        Assert.True(NetworkInterfaceClassifier.IsExcludedVirtualName("Wi-Fi-WFP 802.3 MAC Layer LightWeight Filter-0000", "Intel(R) Dual Band Wireless-AC 3160-WFP 802.3 MAC Layer LightWeight Filter-0000"));
        Assert.False(NetworkInterfaceClassifier.IsExcludedVirtualName("Wi-Fi", "Intel(R) Dual Band Wireless-AC 3160"));
    }

    [Fact]
    public void NetworkMonitorEngine_ComputeNicDelta_PreventsReconnectSpikesAndSleepBursts()
    {
        var prevByLuid = new Dictionary<ulong, (ulong InOctets, ulong OutOctets)>();
        var prevUpLuids = new HashSet<ulong>();
        const ulong wifiLuid = 0x47008000000000UL;
        const ulong ethLuid = 0x06008000000000UL;

        // Initial sighting baselines cleanly (0 bytes)
        var (dl0, ul0) = NetworkMonitorEngine.ComputeNicDeltaFromReadings(
            [new NicCounterReading(wifiLuid, 30_000_000_000UL, 5_000_000_000UL, true)],
            prevByLuid, prevUpLuids, isSleepGap: false, elapsedSec: 1.0);
        Assert.Equal(0, dl0);
        Assert.Equal(0, ul0);

        // Normal increment counts exact delta
        var (dl1, ul1) = NetworkMonitorEngine.ComputeNicDeltaFromReadings(
            [new NicCounterReading(wifiLuid, 30_001_048_576UL, 5_000_524_288UL, true)],
            prevByLuid, prevUpLuids, isSleepGap: false, elapsedSec: 1.0);
        Assert.Equal(1_048_576L, dl1);
        Assert.Equal(524_288L, ul1);

        // Wi-Fi briefly goes Down (only Ethernet Up)
        var (dlDown, ulDown) = NetworkMonitorEngine.ComputeNicDeltaFromReadings(
            [new NicCounterReading(ethLuid, 1000UL, 500UL, true)],
            prevByLuid, prevUpLuids, isSleepGap: false, elapsedSec: 1.0);
        Assert.Equal(0, dlDown);
        Assert.Equal(0, ulDown);

        // Wi-Fi reconnects with 30 GB lifetime counter -> must NOT emit a +30 GB spike
        var (dlReconn, ulReconn) = NetworkMonitorEngine.ComputeNicDeltaFromReadings(
            [new NicCounterReading(wifiLuid, 30_002_000_000UL, 5_001_000_000UL, true)],
            prevByLuid, prevUpLuids, isSleepGap: false, elapsedSec: 1.0);
        Assert.Equal(0, dlReconn);
        Assert.Equal(0, ulReconn);

        // Sleep gap resets baselines with 0 delta
        var (dlSleep, ulSleep) = NetworkMonitorEngine.ComputeNicDeltaFromReadings(
            [new NicCounterReading(wifiLuid, 30_010_000_000UL, 5_005_000_000UL, true)],
            prevByLuid, prevUpLuids, isSleepGap: true, elapsedSec: 1.0);
        Assert.Equal(0, dlSleep);
        Assert.Equal(0, ulSleep);

        // Implausible >20 Gbps single-tick spike is rejected
        var (dlSpike, ulSpike) = NetworkMonitorEngine.ComputeNicDeltaFromReadings(
            [new NicCounterReading(wifiLuid, 45_010_000_000UL, 5_005_000_000UL, true)],
            prevByLuid, prevUpLuids, isSleepGap: false, elapsedSec: 1.0);
        Assert.Equal(0, dlSpike);
        Assert.Equal(0, ulSpike);
    }

    [Fact]
    public void SqliteHistoryStore_MigrationSanitizesSpikesAndSeedsHostTotals()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-mig-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "mig.db");
        try
        {
            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            using (var store = new SqliteHistoryStore(dbPath))
            {
                // Insert normal 10 MB download + 2 MB upload sample
                store.RecordSample(new TrafficSample
                {
                    TimestampUnixMs = nowMs,
                    DownloadBps = 80_000_000.0,
                    UploadBps = 16_000_000.0,
                    DurationSeconds = 1.0
                });
            }

            // Simulate a legacy DB containing a 400 Gbps NIC-reconnect spike row and no migration marker
            using (var raw = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
            {
                raw.Open();
                using var cmd = raw.CreateCommand();
                cmd.CommandText = """
                    INSERT INTO traffic_samples (ts_ms, dl_bps, ul_bps, event_label, duration_sec)
                    VALUES ($ts, 400000000000.0, 100000000000.0, NULL, 1.0);
                    UPDATE host_totals SET dl_bytes = 0, ul_bytes = 0 WHERE id = 1;
                    DELETE FROM settings WHERE key = 'schema_migration_version';
                    """;
                cmd.Parameters.AddWithValue("$ts", nowMs + 1000);
                cmd.ExecuteNonQuery();
            }

            using (var migrated = new SqliteHistoryStore(dbPath))
            {
                var (hostDl, hostUl) = migrated.GetHostTotals();
                Assert.Equal(10_000_000L, hostDl);
                Assert.Equal(2_000_000L, hostUl);

                var (allDl, allUl) = migrated.GetWindowSplitBytes(TimeSpan.MaxValue);
                Assert.Equal(hostDl, allDl);
                Assert.Equal(hostUl, allUl);

                long cycleBytes = migrated.GetTrafficTotalBytesSince(nowMs - 60_000L);
                Assert.Equal(hostDl + hostUl, cycleBytes);
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SqliteHistoryStore_CompactOldSamples_PreservesExactByteTotals()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-compact-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "compact.db");
        try
        {
            using var store = new SqliteHistoryStore(dbPath);
            long baseMinuteMs = ((DateTimeOffset.UtcNow.AddHours(-48).ToUnixTimeMilliseconds()) / 60_000L) * 60_000L;
            var samples = new List<TrafficSample>(120);
            for (int i = 0; i < 120; i++)
            {
                samples.Add(new TrafficSample
                {
                    TimestampUnixMs = baseMinuteMs + i * 1000L,
                    DownloadBps = 8_000_000.0 + (i % 10) * 800_000.0,
                    UploadBps = 1_600_000.0,
                    DurationSeconds = 1.0,
                    EventLabel = i == 15 ? "PeakPin" : null
                });
            }

            store.RecordTickSamplesBatch(samples, [], retentionDays: 30, runRetentionCleanup: false);
            long bytesBefore = store.GetTrafficTotalBytesSince(baseMinuteMs - 60_000L);

            store.CompactOldSamples(keepRawHours: 24);
            long bytesAfter = store.GetTrafficTotalBytesSince(baseMinuteMs - 60_000L);
            Assert.InRange(Math.Abs(bytesBefore - bytesAfter), 0, 2);

            var compacted = store.GetSamples(TimeSpan.FromDays(7), 200);
            Assert.Equal(2, compacted.Count);
            Assert.Contains(compacted, s => s.EventLabel == "PeakPin");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SqliteHistoryStore_BatchedSamplesAndClearHistory_KeepHostTotalsConsistent()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-batch-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "batch.db");
        try
        {
            using var store = new SqliteHistoryStore(dbPath);
            var now = DateTimeOffset.UtcNow;
            long twoHoursAgo = now.AddHours(-2).ToUnixTimeMilliseconds();
            long twoMinsAgo = now.AddMinutes(-2).ToUnixTimeMilliseconds();

            store.RecordTickSamplesBatch(
                [
                    new TrafficSample { TimestampUnixMs = twoHoursAgo, DownloadBps = 16_000_000, UploadBps = 8_000_000, DurationSeconds = 1.0 },
                    new TrafficSample { TimestampUnixMs = twoMinsAgo, DownloadBps = 24_000_000, UploadBps = 4_000_000, DurationSeconds = 1.0 }
                ],
                [new AppUsageDelta("appA", "App A", @"C:\Apps\A.exe", 5_000_000, 1_500_000, "shaA", true, "PubA")],
                retentionDays: 30,
                runRetentionCleanup: false);

            var (hdl1, hul1) = store.GetHostTotals();
            Assert.Equal(5_000_000L, hdl1);
            Assert.Equal(1_500_000L, hul1);

            store.ClearHistory("1h");
            var (hdl2, hul2) = store.GetHostTotals();
            Assert.Equal(2_000_000L, hdl2);
            Assert.Equal(1_000_000L, hul2);

            store.ClearHistory("all");
            var (hdl3, hul3) = store.GetHostTotals();
            Assert.Equal(0L, hdl3);
            Assert.Equal(0L, hul3);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SqliteHistoryStore_MigrationV2HealsLegacyMultipliedTrafficSamples()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"glassguard-mig2-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "mig2.db");
        try
        {
            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            const long appDl = 14_800_000_000L;
            const long appUl = 13_600_000_000L;
            const long inflatedDl = 58_710_000_000L;
            const long inflatedUl = 37_240_000_000L;

            using (var store = new SqliteHistoryStore(dbPath))
            {
                store.UpsertAppUsage("chrome", "Google Chrome", @"C:\Apps\chrome.exe", appDl, appUl, "sha", true, "Google LLC");
            }

            // Simulate a v1 DB with 6x-inflated historical traffic_samples (< 20 Gbps per row) & host_totals
            using (var raw = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
            {
                raw.Open();
                using var tx = raw.BeginTransaction();
                using (var ins = raw.CreateCommand())
                {
                    ins.Transaction = tx;
                    ins.CommandText = """
                        INSERT INTO traffic_samples (ts_ms, dl_bps, ul_bps, event_label, duration_sec)
                        VALUES ($ts, $dlbps, $ulbps, NULL, $dur);
                        """;
                    var pTs = ins.Parameters.Add("$ts", SqliteType.Integer);
                    var pDl = ins.Parameters.Add("$dlbps", SqliteType.Real);
                    var pUl = ins.Parameters.Add("$ulbps", SqliteType.Real);
                    var pDur = ins.Parameters.Add("$dur", SqliteType.Real);

                    // 100 rows each 100s long -> rates ~4.7 Gbps / ~3.0 Gbps (under 20 Gbps cap)
                    for (int i = 0; i < 100; i++)
                    {
                        pTs.Value = nowMs - (100 - i) * 1000L;
                        pDl.Value = (inflatedDl / 100.0) * 8.0 / 100.0;
                        pUl.Value = (inflatedUl / 100.0) * 8.0 / 100.0;
                        pDur.Value = 100.0;
                        ins.ExecuteNonQuery();
                    }
                }
                using (var upd = raw.CreateCommand())
                {
                    upd.Transaction = tx;
                    upd.CommandText = """
                        UPDATE host_totals SET dl_bytes = $hdl, ul_bytes = $hul WHERE id = 1;
                        INSERT INTO settings (key, value) VALUES ('schema_migration_version', '1')
                        ON CONFLICT(key) DO UPDATE SET value = excluded.value;
                        """;
                    upd.Parameters.AddWithValue("$hdl", inflatedDl);
                    upd.Parameters.AddWithValue("$hul", inflatedUl);
                    upd.ExecuteNonQuery();
                }
                tx.Commit();
            }

            long firstHostDl, firstHostUl;
            using (var migrated = new SqliteHistoryStore(dbPath))
            {
                (firstHostDl, firstHostUl) = migrated.GetHostTotals();
                Assert.InRange(firstHostDl, (long)(appDl * 0.99), (long)(appDl * 1.01));
                Assert.InRange(firstHostUl, (long)(appUl * 0.99), (long)(appUl * 1.01));

                var (allDl, allUl) = migrated.GetWindowSplitBytes(TimeSpan.MaxValue);
                Assert.Equal(firstHostDl, allDl);
                Assert.Equal(firstHostUl, allUl);

                long cycleBytes = migrated.GetTrafficTotalBytesSince(nowMs - 300_000L);
                Assert.InRange(cycleBytes, (long)((appDl + appUl) * 0.99), (long)((appDl + appUl) * 1.01));
            }

            // Reopening again must be strictly idempotent
            using (var reopened = new SqliteHistoryStore(dbPath))
            {
                var (secondDl, secondUl) = reopened.GetHostTotals();
                Assert.Equal(firstHostDl, secondDl);
                Assert.Equal(firstHostUl, secondUl);
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void IpHelperNative_ReadActiveNicCounters_AndUnsafeConnections_Succeed()
    {
        var readings = new List<NicCounterReading>();
        Assert.True(IpHelperNative.ReadActiveNicCounters(readings));
        var conns = IpHelperNative.GetActiveConnections();
        Assert.NotNull(conns);
        Assert.NotNull(IpHelperNative.GetArpTable());
    }

    [Fact]
    public void IpcSessionManager_EnforcesPidBoundTokensAndRevocation()
    {
        DateTimeOffset clock = new(2026, 12, 5, 12, 0, 0, TimeSpan.Zero);
        var mgr = new IpcSessionManager(TimeSpan.FromMinutes(10), () => clock);

        Assert.Equal("", mgr.IssueToken(0, 100));
        Assert.False(mgr.Validate("", 100, 1));

        string t1 = mgr.IssueToken(100, 555);
        string t2 = mgr.IssueToken(100, 555);
        Assert.False(string.IsNullOrWhiteSpace(t1));
        Assert.NotEqual(t1, t2);

        Assert.True(mgr.Validate(t1, 100, 555));
        Assert.False(mgr.Validate(t1, 101, 555)); // wrong PID
        Assert.False(mgr.Validate(t1, 100, 556)); // PID reuse / creation mismatch

        // Sliding expiration advances on valid use
        clock = clock.AddMinutes(6);
        Assert.True(mgr.Validate(t1, 100, 555));
        clock = clock.AddMinutes(6);
        Assert.True(mgr.Validate(t1, 100, 555)); // 12m total > 10m TTL, valid via sliding refresh
        Assert.False(mgr.Validate(t2, 100, 555)); // t2 was never refreshed and expired at +10m

        clock = clock.AddMinutes(11);
        Assert.False(mgr.Validate(t1, 100, 555)); // expired

        string a = mgr.IssueToken(200, 999);
        string b = mgr.IssueToken(200, 999);
        mgr.Revoke(a, 200);
        Assert.False(mgr.Validate(a, 200, 999));
        Assert.True(mgr.Validate(b, 200, 999));

        mgr.RevokeAll();
        Assert.False(mgr.Validate(b, 200, 999));
    }

    [Fact]
    public async Task NamedPipeIpcServer_RejectsStalledOrOversizedClientsCleanly()
    {
        string pipeName = "GlassGuard.Test.Sec." + Guid.NewGuid().ToString("N");
        string? observedToken = null;
        int observedPid = 0;

        using var server = new NamedPipeIpcServer((req, info) =>
        {
            observedToken = req.AuthToken;
            observedPid = info.ClientPid;
            return Task.FromResult(new IpcResponse(true, req.Command));
        }, pipeName);
        server.Start();

        // Spam 10 rapid connect+disconnect cycles without sending data (> 8 semaphore slots)
        for (int i = 0; i < 10; i++)
        {
            await using var empty = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            await empty.ConnectAsync(3000);
        }

        // Send an oversized (> 64 KB) line to ensure bounded rejection doesn't crash the listener
        await using (var oversized = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
        {
            await oversized.ConnectAsync(3000);
            byte[] big = new byte[70 * 1024];
            Array.Fill(big, (byte)'A');
            big[^1] = (byte)'\n';
            try { await oversized.WriteAsync(big); } catch { }
        }

        // Normal authenticated request must still succeed promptly
        var resp = await NamedPipeIpcClient.SendAsync(new IpcRequest("ping", null, "secret-token"), 3000, pipeName);
        Assert.NotNull(resp);
        Assert.True(resp!.Ok);
        Assert.Equal("ping", resp.PayloadJson);
        Assert.Equal("secret-token", observedToken);
        Assert.Equal(Environment.ProcessId, observedPid);
    }

    [Fact]
    public async Task LanScannerService_IsSafeUpnpLocation_BlocksSsrfAndBoundedReadCapsMemory()
    {
        Assert.True(LanScannerService.IsSafeUpnpLocation("http://192.168.1.50:2869/upnp.xml", "192.168.1.50", out var validUri));
        Assert.NotNull(validUri);
        Assert.True(LanScannerService.IsSafeUpnpLocation("http://[fe80::1]:1900/root.xml", "fe80::1", out _));
        Assert.True(LanScannerService.IsSafeUpnpLocation("http://192.168.1.50:80/desc.xml", "::ffff:192.168.1.50", out _));

        Assert.False(LanScannerService.IsSafeUpnpLocation("http://127.0.0.1:8080/admin", "192.168.1.50", out _));
        Assert.False(LanScannerService.IsSafeUpnpLocation("http://192.168.1.1/setup.cgi", "192.168.1.50", out _));
        Assert.False(LanScannerService.IsSafeUpnpLocation("http://1.1.1.1/x", "1.1.1.1", out _));
        Assert.False(LanScannerService.IsSafeUpnpLocation("http://100.64.0.1/x", "100.64.0.1", out _));
        Assert.False(LanScannerService.IsSafeUpnpLocation("https://192.168.1.50/x", "192.168.1.50", out _));
        Assert.False(LanScannerService.IsSafeUpnpLocation("file:///C:/Windows/win.ini", "192.168.1.50", out _));
        Assert.False(LanScannerService.IsSafeUpnpLocation("http://router.local/x", "192.168.1.50", out _));
        Assert.False(LanScannerService.IsSafeUpnpLocation("http://admin:pw@192.168.1.50/x", "192.168.1.50", out _));

        byte[] payload = new byte[120 * 1024];
        Array.Fill(payload, (byte)'x');
        using var ms = new MemoryStream(payload);
        string text = await LanScannerService.ReadBoundedUtf8Async(ms, 65536, CancellationToken.None);
        Assert.Equal(65536, text.Length);
    }

    [Fact]
    public void SignatureVerifier_VerifiesCatalogSignedWindowsBinariesAsSigned()
    {
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        Assert.True(File.Exists(cmdPath));
        var cmdTrust = SignatureVerifier.InspectBinary(cmdPath);
        Assert.True(cmdTrust.IsSigned);
        Assert.Equal(SignatureState.Signed, cmdTrust.State);
        Assert.False(string.IsNullOrWhiteSpace(cmdTrust.Publisher));
        Assert.Equal(64, cmdTrust.Sha256.Length);

        string tempDir = Path.Combine(Path.GetTempPath(), "gg-sig-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string fakeExe = Path.Combine(tempDir, "unsigned-dummy.exe");
            File.WriteAllBytes(fakeExe, "MZdummybinarycontent"u8.ToArray());
            var unsignedTrust = SignatureVerifier.InspectBinary(fakeExe);
            Assert.False(unsignedTrust.IsSigned);
            Assert.Equal(SignatureState.Unsigned, unsignedTrust.State);
            Assert.Equal(64, unsignedTrust.Sha256.Length);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void MacOuiLookup_ClassifyIpScope_HandlesIpv4Ipv6MappedCgnatAndMulticast()
    {
        Assert.Equal("Listening", MacOuiLookup.ClassifyIpScope("*"));
        Assert.Equal("Listening", MacOuiLookup.ClassifyIpScope("0.0.0.0"));
        Assert.Equal("Listening", MacOuiLookup.ClassifyIpScope("::"));
        Assert.Equal("Loopback", MacOuiLookup.ClassifyIpScope("127.0.0.1"));
        Assert.Equal("Loopback", MacOuiLookup.ClassifyIpScope("::1"));
        Assert.Equal("Loopback", MacOuiLookup.ClassifyIpScope("::ffff:127.0.0.1"));
        Assert.Equal("LAN", MacOuiLookup.ClassifyIpScope("10.0.0.5"));
        Assert.Equal("LAN", MacOuiLookup.ClassifyIpScope("172.16.0.1"));
        Assert.Equal("LAN", MacOuiLookup.ClassifyIpScope("192.168.50.1"));
        Assert.Equal("LAN", MacOuiLookup.ClassifyIpScope("::ffff:192.168.50.1"));
        Assert.Equal("LAN", MacOuiLookup.ClassifyIpScope("fd12:3456:789a::1"));
        Assert.Equal("CGNAT", MacOuiLookup.ClassifyIpScope("100.64.0.1"));
        Assert.Equal("CGNAT", MacOuiLookup.ClassifyIpScope("100.127.255.254"));
        Assert.Equal("CGNAT", MacOuiLookup.ClassifyIpScope("::ffff:100.64.0.5"));
        Assert.Equal("Link-Local", MacOuiLookup.ClassifyIpScope("169.254.1.1"));
        Assert.Equal("Link-Local", MacOuiLookup.ClassifyIpScope("fe80::1"));
        Assert.Equal("Multicast", MacOuiLookup.ClassifyIpScope("239.255.255.250"));
        Assert.Equal("Multicast", MacOuiLookup.ClassifyIpScope("ff02::fb"));
        Assert.Equal("Broadcast", MacOuiLookup.ClassifyIpScope("255.255.255.255"));
        Assert.Equal("Internet", MacOuiLookup.ClassifyIpScope("8.8.8.8"));
        Assert.Equal("Internet", MacOuiLookup.ClassifyIpScope("2606:4700:4700::1111"));
        Assert.Equal("Internet", MacOuiLookup.ClassifyIpScope("::ffff:8.8.4.4"));
    }

    [Fact]
    public void FirewallManager_SanitizeRuleDisplayName_StripsControlCharsAndCapsLength()
    {
        Assert.Equal("Application", FirewallManager.SanitizeRuleDisplayName(null));
        Assert.Equal("Application", FirewallManager.SanitizeRuleDisplayName("  \r\n\t\0  "));
        Assert.Equal("Bad Name Injected App Name", FirewallManager.SanitizeRuleDisplayName("Bad\r\nName\0[Injected]\t  App   Name"));

        string longName = new string('A', 120);
        string sanitized = FirewallManager.SanitizeRuleDisplayName(longName);
        Assert.Equal(64, sanitized.Length);
    }

    [Fact]
    public void ProtocolClassifier_ComputeShares_ZeroAllocMatchesExpectedRatios()
    {
        static ConnectionRecord MakeConn(string label, string state) => new()
        {
            Protocol = "TCP",
            Pid = 1,
            LocalAddress = "127.0.0.1",
            LocalPort = 50000,
            RemoteAddress = "1.1.1.1",
            RemotePort = 443,
            ServiceLabel = label,
            State = state
        };

        var emptyShares = ProtocolClassifier.ComputeShares([MakeConn("HTTPS", "Listen")]);
        Assert.Equal(4, emptyShares.Count);
        Assert.All(emptyShares, s => Assert.Equal(0, s.Bytes));

        var mixed = ProtocolClassifier.ComputeShares(
        [
            MakeConn("HTTPS", "Established"),
            MakeConn("HTTPS", "Established"),
            MakeConn("QUIC", "Active"),
            MakeConn("WebRTC/Voice", "Active"),
            MakeConn("mDNS", "Active"),
            MakeConn("SSH", "Established"),
            MakeConn("SMB", "Established"),
            MakeConn("HTTP", "Established"),
            MakeConn("HTTPS", "Listen")
        ]);

        Assert.Equal(2, mixed.Single(x => x.Name == "HTTPS").Bytes);
        Assert.Equal(25.0, mixed.Single(x => x.Name == "HTTPS").Percentage);
        Assert.Equal(2, mixed.Single(x => x.Name == "QUIC").Bytes);
        Assert.Equal(1, mixed.Single(x => x.Name == "DNS").Bytes);
        Assert.Equal(12.5, mixed.Single(x => x.Name == "DNS").Percentage);
        Assert.Equal(3, mixed.Single(x => x.Name == "Other").Bytes);
        Assert.Equal(37.5, mixed.Single(x => x.Name == "Other").Percentage);
    }

    [Fact]
    public void PinLockHelper_AndDpapiHelper_HandleEdgeCasesSafely()
    {
        string pin = "G!assGuard#2026_Ω";
        string hash = PinLockHelper.HashPin(pin);
        Assert.True(PinLockHelper.VerifyPin(pin, hash));
        Assert.False(PinLockHelper.VerifyPin("wrong", hash));
        Assert.False(PinLockHelper.VerifyPin(pin, "invalid$hash"));
        Assert.False(PinLockHelper.VerifyPin(pin, null));

        string secret = "vt-api-secret-value-1234";
        string enc = DpapiHelper.Protect(secret);
        Assert.StartsWith("dpapi:", enc, StringComparison.Ordinal);
        Assert.Equal(secret, DpapiHelper.Unprotect(enc));
        Assert.Equal("", DpapiHelper.Unprotect("dpapi:not_valid_base64!!!"));
        Assert.Equal("", DpapiHelper.Unprotect(""));
    }
}

using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows;
using GlassGuard.App.Helpers;
using GlassGuard.Core.Engine;
using GlassGuard.Core.Ipc;
using GlassGuard.Core.Models;
using GlassGuard.Core.Native;
using GlassGuard.Core.Storage;
using GlassGuard.Core.Utilities;
using Microsoft.Web.WebView2.Core;
using Microsoft.Win32;

namespace GlassGuard.App;

public partial class MainWindow : Window
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly SqliteHistoryStore _store;
    private readonly FirewallManager _firewall;
    private readonly SecurityMonitorService _security;
    private readonly LanScannerService _lanScanner;
    private NetworkMonitorEngine? _monitor;
    private readonly TrayIconManager _tray;
    private readonly TrayMenuWindow _trayMenu;
    private readonly AlertToastWindow _alertToast;
    private readonly MiniGraphWindow _miniGraph;

    private System.Threading.Timer? _servicePollTimer;
    private System.Threading.Timer? _serviceReconnectTimer;
    private int _servicePollBusy;
    private int _serviceReconnectBusy;
    private int _telemetryStarted;
    private int _consecutivePollFailures;
    private int _cleanedUp;
    private volatile bool _serviceConnected;
    private volatile bool _isAnyUiVisible = true;
    private long _highestSeenAlertId;
    private DashboardSnapshot? _latestServiceSnapshot;
    private (string Page, string? InspectAppKey)? _pendingNavigation;
    private bool _webReady;
    private volatile bool _isExiting;
    private bool _uiLocked = true;
    private readonly bool _openTrayPreviewOnStart;
    private readonly bool _demoAlertOnStart;
    private readonly bool _previewOnly;
    private bool _demoToastShown;
    private bool _alertBaselineInitialized;
    private readonly HashSet<long> _seenBalloonAlertIds = new();
    private readonly HashSet<string> _balloonedAskKeys = new(StringComparer.OrdinalIgnoreCase);
    private readonly PinAttemptThrottle _localPinThrottle = new();
    private string? _serviceSessionToken;
    private DeviceAccessStatus? _cachedInteractiveAccess;
    private DateTimeOffset _lastInteractiveAccessRead = DateTimeOffset.MinValue;

    public MainWindow(bool startMinimized = false, bool openTrayMenuOnStart = false, bool demoAlertOnStart = false, bool previewOnly = false)
    {
        InitializeComponent();
        _openTrayPreviewOnStart = openTrayMenuOnStart;
        _demoAlertOnStart = demoAlertOnStart;
        _previewOnly = previewOnly;

        string icoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "GlassGuard.ico");
        if (File.Exists(icoPath))
        {
            try { Icon = System.Windows.Media.Imaging.BitmapFrame.Create(new Uri(icoPath, UriKind.Absolute)); }
            catch { }
        }

        _store = new SqliteHistoryStore();
        _firewall = new FirewallManager(_store);
        _security = new SecurityMonitorService(_store);
        _lanScanner = new LanScannerService(_store);

        var initSettings = _store.GetSettings();
        if (!_previewOnly)
            initSettings = ReconcileStartupRegistryOnLaunch(initSettings);
        RestoreMainWindowBounds(initSettings);

        _tray = new TrayIconManager();
        _trayMenu = new TrayMenuWindow();
        _alertToast = new AlertToastWindow();
        _miniGraph = new MiniGraphWindow(_previewOnly);
        _miniGraph.SetSavedBounds(initSettings.MiniGraphLeft, initSettings.MiniGraphTop);
        _miniGraph.ApplyAppearance(initSettings.Backdrop, initSettings.Theme);

        WireEvents();

        SourceInitialized += (_, _) =>
        {
            var settings = _store.GetSettings();
            DwmBackdropHelper.AttachFramelessDwmHost(this, allowResize: true, settings.Backdrop, settings.Theme);
            if (settings.WindowMaximized && !startMinimized)
                WindowState = WindowState.Maximized;
        };

        Loaded += async (_, _) =>
        {
            await StartTelemetryOrConnectServiceAsync();
            if (_store.GetSettings().ShowMiniGraph && !_miniGraph.IsVisible)
                _miniGraph.Show();
            if (_openTrayPreviewOnStart)
            {
                if (CurrentSnapshot is not null)
                    _trayMenu.UpdateSnapshot(PrepareSnapshot(CurrentSnapshot), _miniGraph.IsVisible);
                _trayMenu.ShowPreview();
            }
            await InitializeWebViewAsync();
        };

        if (startMinimized)
        {
            _isAnyUiVisible = false;
            _ = StartTelemetryOrConnectServiceAsync();
            if (initSettings.ShowMiniGraph && !_miniGraph.IsVisible)
            {
                _miniGraph.Show();
                _isAnyUiVisible = true;
            }
        }
    }

    private static readonly object WebEnvLock = new();
    private static Task<CoreWebView2Environment>? _sharedWebEnvTask;

    internal static Task<CoreWebView2Environment> GetSharedWebView2EnvironmentAsync(bool previewOnly)
    {
        lock (WebEnvLock)
        {
            if (_sharedWebEnvTask is { IsFaulted: false, IsCanceled: false })
                return _sharedWebEnvTask;

            string? envUdf = Environment.GetEnvironmentVariable("WEBVIEW2_USER_DATA_FOLDER");
            string userDataDir = !string.IsNullOrWhiteSpace(envUdf)
                ? envUdf
                : previewOnly
                    ? Path.Combine(Path.GetTempPath(), "GlassGuardPreviewUDF")
                    : Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                        "GlassGuard",
                        "WebView2Data");
            Directory.CreateDirectory(userDataDir);
            _sharedWebEnvTask = CoreWebView2Environment.CreateAsync(null, userDataDir);
            return _sharedWebEnvTask;
        }
    }

    private void UpdateAnyUiVisible()
    {
        _isAnyUiVisible = (IsVisible && WindowState != WindowState.Minimized) || _trayMenu.IsVisible || _miniGraph.IsVisible;
    }

    private NetworkMonitorEngine CreateMonitorEngine()
    {
        var eng = new NetworkMonitorEngine(_store, _firewall, _security, _lanScanner);
        eng.SnapshotUpdated += snap =>
        {
            if (!_serviceConnected && !_isExiting)
                Dispatcher.BeginInvoke(() =>
                {
                    if (!_serviceConnected && ReferenceEquals(_monitor, eng)) OnSnapshotUpdated(snap);
                });
        };
        return eng;
    }

    private void RestoreMainWindowBounds(AppSettings s)
    {
        double vLeft = SystemParameters.VirtualScreenLeft;
        double vTop = SystemParameters.VirtualScreenTop;
        double vRight = vLeft + SystemParameters.VirtualScreenWidth;
        double vBottom = vTop + SystemParameters.VirtualScreenHeight;

        if (s.WindowWidth is >= 980 and <= 4096 && s.WindowHeight is >= 640 and <= 2400)
        {
            Width = s.WindowWidth.Value;
            Height = s.WindowHeight.Value;
        }
        if (s.WindowLeft.HasValue && s.WindowTop.HasValue &&
            s.WindowLeft.Value >= vLeft - 40 && s.WindowLeft.Value <= vRight - 140 &&
            s.WindowTop.Value >= vTop - 40 && s.WindowTop.Value <= vBottom - 100)
        {
            WindowStartupLocation = WindowStartupLocation.Manual;
            Left = s.WindowLeft.Value;
            Top = s.WindowTop.Value;
        }
    }

    private AppSettings ReconcileStartupRegistryOnLaunch(AppSettings settings)
    {
        var (regEnabled, regMin, rawVal) = StartupHelper.ReadStartWithWindowsState();
        if (regEnabled == settings.StartWithWindows && (!regEnabled || regMin == settings.StartMinimized))
            return settings;

        bool effectiveMin = regEnabled ? (regMin || settings.StartMinimized) : settings.StartMinimized;
        var updated = settings with
        {
            StartWithWindows = regEnabled,
            StartMinimized = effectiveMin
        };
        _store.SaveSettings(updated);

        if (regEnabled && !regMin && effectiveMin && StartupHelper.RunValueTargetsCurrentProcess(rawVal, Environment.ProcessPath))
            StartupHelper.SetStartWithWindows(true, Environment.ProcessPath, true);

        return updated;
    }

    private void EnsureLocalMonitorStarted()
    {
        if (_isExiting) return;
        if (_monitor is null)
        {
            if (!_previewOnly) _firewall.ReconcilePersistedRulesIfElevated();
            _monitor = CreateMonitorEngine();
        }
        _monitor.Start();
    }

    private async Task StartTelemetryOrConnectServiceAsync()
    {
        if (Interlocked.CompareExchange(ref _telemetryStarted, 1, 0) != 0)
            return;

        if (!_previewOnly)
        {
            IpcResponse? probe = null;
            string svcStatus = StartupHelper.GetWindowsServiceStatus();
            if (svcStatus is "Running" or "StartPending")
            {
                for (int attempt = 0; attempt < 6 && !_isExiting; attempt++)
                {
                    probe = await SendServiceAsync("snapshot", null, 500);
                    if (probe is { Ok: true, PayloadJson: not null })
                        break;
                    await Task.Delay(450);
                }
            }
            else
            {
                probe = await SendServiceAsync("snapshot", null, 300);
            }

            if (probe is { Ok: true, PayloadJson: not null })
            {
                if (_isExiting) return;
                _serviceConnected = true;
                _consecutivePollFailures = 0;
                StartServicePolling();
                ProcessServiceSnapshotJson(probe.PayloadJson);
                return;
            }
        }

        _serviceConnected = false;
        EnsureLocalMonitorStarted();
        if (!_previewOnly)
            StartServiceReconnectWatcher();
    }

    private void StartServicePolling()
    {
        _serviceReconnectTimer?.Dispose();
        _serviceReconnectTimer = null;
        if (_isExiting || _servicePollTimer is not null) return;
        int sec = Math.Clamp(_store.GetSettings().RefreshIntervalSeconds, 1, 10);
        _servicePollTimer = new System.Threading.Timer(_ => _ = PollServiceTickAsync(), null, TimeSpan.FromSeconds(sec), TimeSpan.FromSeconds(sec));
    }

    private void StartServiceReconnectWatcher()
    {
        if (_serviceReconnectTimer is not null || _isExiting) return;
        _serviceReconnectTimer = new System.Threading.Timer(_ => _ = TryReconnectServiceAsync(), null, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(10));
    }

    private async Task TryReconnectServiceAsync()
    {
        if (_isExiting || _serviceConnected || Interlocked.CompareExchange(ref _serviceReconnectBusy, 1, 0) != 0)
            return;
        try
        {
            var probe = await SendServiceAsync("snapshot", null, 400);
            if (probe is { Ok: true, PayloadJson: not null })
            {
                if (_isExiting) return;
                _serviceConnected = true;
                _consecutivePollFailures = 0;
                Interlocked.Exchange(ref _monitor, null)?.Dispose();
                StartServicePolling();
                ProcessServiceSnapshotJson(probe.PayloadJson);
            }
        }
        finally
        {
            Interlocked.Exchange(ref _serviceReconnectBusy, 0);
        }
    }

    private async Task PollServiceTickAsync(bool forceFull = false)
    {
        if (_isExiting || Interlocked.CompareExchange(ref _servicePollBusy, 1, 0) != 0)
            return;
        try
        {
            bool uiNeedsFull = forceFull || _latestServiceSnapshot is null || !_alertBaselineInitialized || _isAnyUiVisible;
            if (!uiNeedsFull)
            {
                var statusResp = await SendServiceAsync("tray_status", null, 1000);
                if (statusResp is { Ok: true, PayloadJson: not null })
                {
                    var status = JsonSerializer.Deserialize<TrayStatusSnapshot>(statusResp.PayloadJson);
                    if (status is not null)
                    {
                        _consecutivePollFailures = 0;
                        _serviceConnected = true;
                        _ = Dispatcher.BeginInvoke(() => _tray.UpdateTelemetry(
                            status.DownloadBytesPerSec,
                            status.UploadBytesPerSec,
                            status.SpeedUnit,
                            status.FirewallMode == FirewallMode.LockdownAll));

                        bool needsAlertToast = status.PendingAskCount > 0 ||
                            (status.EnableBalloonNotifications && !status.IsAlertsSnoozed && status.LatestAlertId > _highestSeenAlertId);
                        if (!needsAlertToast)
                            return;
                    }
                }
            }

            var resp = await SendServiceAsync("snapshot", null, 1500);
            if (_isExiting) return;
            if (resp is { Ok: true, PayloadJson: not null })
            {
                _consecutivePollFailures = 0;
                _serviceConnected = true;
                ProcessServiceSnapshotJson(resp.PayloadJson);
            }
            else if (_serviceConnected)
            {
                if (Interlocked.Increment(ref _consecutivePollFailures) >= 3)
                {
                    _serviceConnected = false;
                    _serviceSessionToken = null;
                    _uiLocked = true;
                    _servicePollTimer?.Dispose();
                    _servicePollTimer = null;
                    EnsureLocalMonitorStarted();
                    StartServiceReconnectWatcher();
                }
            }
        }
        finally
        {
            Interlocked.Exchange(ref _servicePollBusy, 0);
        }
    }

    private void ProcessServiceSnapshotJson(string payloadJson)
    {
        try
        {
            var snap = JsonSerializer.Deserialize<DashboardSnapshot>(payloadJson);
            if (snap is null) return;
            var local = _store.GetSettings();
            snap = snap with { Settings = snap.Settings with
            {
                StartWithWindows = local.StartWithWindows,
                StartMinimized = local.StartMinimized
            }};
            _latestServiceSnapshot = snap;
            MirrorNonSecretServiceSettings(snap.Settings);
            Dispatcher.BeginInvoke(() =>
            {
                if (_serviceConnected && ReferenceEquals(snap, _latestServiceSnapshot))
                    OnSnapshotUpdated(snap);
            });
        }
        catch (Exception ex)
        {
            AppLogger.LogError("MainWindow.ProcessServiceSnapshot", ex);
        }
    }

    private void MirrorNonSecretServiceSettings(AppSettings svc)
    {
        try
        {
            var local = _store.GetSettings();
            if (local.IncognitoMode == svc.IncognitoMode &&
                local.Theme == svc.Theme &&
                local.ThemePreset == svc.ThemePreset &&
                local.Backdrop == svc.Backdrop &&
                local.FrostOpacityPercent == svc.FrostOpacityPercent &&
                local.SpeedUnit == svc.SpeedUnit &&
                local.RefreshIntervalSeconds == svc.RefreshIntervalSeconds &&
                local.MinimizeToTray == svc.MinimizeToTray &&
                local.ShowMiniGraph == svc.ShowMiniGraph &&
                local.EnableBalloonNotifications == svc.EnableBalloonNotifications)
            {
                return;
            }

            if (local.RefreshIntervalSeconds != svc.RefreshIntervalSeconds)
            {
                int sec = Math.Clamp(svc.RefreshIntervalSeconds, 1, 10);
                _servicePollTimer?.Change(TimeSpan.FromSeconds(sec), TimeSpan.FromSeconds(sec));
            }

            _store.SaveSettings(local with
            {
                IncognitoMode = svc.IncognitoMode,
                Theme = svc.Theme,
                ThemePreset = svc.ThemePreset,
                Backdrop = svc.Backdrop,
                FrostOpacityPercent = svc.FrostOpacityPercent,
                SpeedUnit = svc.SpeedUnit,
                RefreshIntervalSeconds = svc.RefreshIntervalSeconds,
                MinimizeToTray = svc.MinimizeToTray,
                ShowMiniGraph = svc.ShowMiniGraph,
                EnableBalloonNotifications = svc.EnableBalloonNotifications
            });
        }
        catch { }
    }

    private DashboardSnapshot? CurrentSnapshot => _serviceConnected ? _latestServiceSnapshot : _monitor?.LatestSnapshot;

    private void WireEvents()
    {
        SystemEvents.UserPreferenceChanged += OnSystemThemeChanged;
        AppIconCache.IconsUpdated += OnAppIconsUpdated;

        IsVisibleChanged += (_, _) => UpdateAnyUiVisible();
        _trayMenu.IsVisibleChanged += (_, _) => UpdateAnyUiVisible();
        _miniGraph.IsVisibleChanged += (_, _) => UpdateAnyUiVisible();

        StateChanged += (_, _) =>
        {
            UpdateAnyUiVisible();
            bool max = WindowState == WindowState.Maximized;
            MainWebView.Margin = max ? new Thickness(0) : new Thickness(5);
            if (_webReady && MainWebView.CoreWebView2 is not null)
                MainWebView.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(new { type = "window.state", maximized = max }, JsonOpts));
            if (WindowState != WindowState.Minimized)
            {
                if (_serviceConnected)
                    _ = PollServiceTickAsync(forceFull: true);
                else
                    PushCurrentSnapshot();
            }
        };

        _tray.OpenRequested += RestoreFromTray;
        _tray.ContextMenuRequested += () => Dispatcher.BeginInvoke(() =>
        {
            if (CurrentSnapshot is not null)
                _trayMenu.UpdateSnapshot(PrepareSnapshot(CurrentSnapshot), _miniGraph.IsVisible);
            _trayMenu.ShowNearCursor();
            UpdateAnyUiVisible();
            if (_serviceConnected)
                _ = PollServiceTickAsync(forceFull: true);
        });

        _trayMenu.NavigateRequested += page =>
        {
            RestoreFromTray();
            PostNavigateToWeb(page);
        };
        _trayMenu.MiniGraphToggleRequested += () =>
        {
            if (EnsureUnlockedOrPrompt())
                ToggleMiniGraph();
        };
        _trayMenu.IncognitoToggleRequested += () =>
        {
            if (EnsureUnlockedOrPrompt())
                _ = RunTrayActionAsync(ToggleIncognitoAsync);
        };
        _trayMenu.SnoozeToggleRequested += () =>
        {
            if (EnsureUnlockedOrPrompt())
                _ = RunTrayActionAsync(ToggleSnoozeQuickAsync);
        };
        _trayMenu.ThemeToggleRequested += () =>
        {
            if (EnsureUnlockedOrPrompt())
                ToggleLightDarkTheme();
        };
        _trayMenu.ProfileSwitchRequested += async prof =>
        {
            if (!EnsureUnlockedOrPrompt()) return;
            var res = await TryServiceOrLocalProfileAsync(prof);
            if (res.Success) await RefreshAfterFirewallMutationAsync();
            if (!res.Success)
            {
                RestoreFromTray();
                NotifyUiToast(res.Message, res.RequiresElevation);
            }
        };
        _trayMenu.LockdownToggleRequested += async () =>
        {
            if (!EnsureUnlockedOrPrompt()) return;
            var modeNow = CurrentSnapshot?.FirewallMode ?? _firewall.CurrentMode;
            var next = modeNow == FirewallMode.LockdownAll ? FirewallMode.ClickToBlock : FirewallMode.LockdownAll;
            var res = await TryServiceOrLocalModeAsync(next);
            if (res.Success) await RefreshAfterFirewallMutationAsync();
            if (!res.Success)
            {
                RestoreFromTray();
                NotifyUiToast(res.Message, res.RequiresElevation);
            }
        };
        _trayMenu.LockUiRequested += () =>
        {
            if (HasAnyUiLock())
            {
                _uiLocked = true;
                string? tok = _serviceSessionToken;
                _serviceSessionToken = null;
                if (_serviceConnected)
                    _ = NamedPipeIpcClient.SendAsync(new IpcRequest("lock_session", null, tok));
                PushCurrentSnapshot();
            }
        };
        _trayMenu.ElevateRequested += () =>
        {
            if (EnsureUnlockedOrPrompt())
                RequestElevatedRestart();
        };
        _trayMenu.ExitRequested += () =>
        {
            if (EnsureUnlockedOrPrompt())
                ExitApplication();
        };

        _alertToast.BlockAppRequested += async (appKey, name, exe) =>
        {
            if (!EnsureUnlockedOrPrompt()) return;
            var res = await TryServiceOrLocalBlockAsync(appKey, name, exe, true);
            await RefreshAfterFirewallMutationAsync();
            if (!res.Success && res.RequiresElevation)
                RestoreFromTray();
            NotifyUiToast(res.Message, res.RequiresElevation);
        };
        _alertToast.ResolveAskRequested += async (appKey, allow) =>
        {
            if (!EnsureUnlockedOrPrompt()) return;
            var res = await TryServiceOrLocalResolveAskAsync(appKey, allow);
            await RefreshAfterFirewallMutationAsync();
            if (!res.Success && res.RequiresElevation)
                RestoreFromTray();
            NotifyUiToast(res.Message, res.RequiresElevation);
        };
        _alertToast.CheckAlertRequested += (page, inspectAppKey) =>
        {
            RestoreFromTray();
            PostNavigateToWeb(page, inspectAppKey);
        };
        _alertToast.SnoozeRequested += async minutes =>
        {
            if (!EnsureUnlockedOrPrompt()) return;
            await RunTrayActionAsync(() => SetAlertSnoozeAsync(minutes));
        };

        _miniGraph.OpenMainRequested += RestoreFromTray;
        _miniGraph.BoundsChanged += (left, top) =>
        {
            var cur = _store.GetSettings();
            _store.SaveSettings(cur with { MiniGraphLeft = left, MiniGraphTop = top });
        };
        _miniGraph.ToggleLockdownRequested += async () =>
        {
            if (!EnsureUnlockedOrPrompt()) return;
            var modeNow = CurrentSnapshot?.FirewallMode ?? _firewall.CurrentMode;
            var next = modeNow == FirewallMode.LockdownAll ? FirewallMode.ClickToBlock : FirewallMode.LockdownAll;
            var res = await TryServiceOrLocalModeAsync(next);
            if (res.Success) await RefreshAfterFirewallMutationAsync();
            if (!res.Success)
            {
                RestoreFromTray();
                NotifyUiToast(res.Message, res.RequiresElevation);
            }
        };
        _miniGraph.HideRequested += () =>
        {
            if (!EnsureUnlockedOrPrompt()) return;
            var s = CurrentSnapshot?.Settings ?? _store.GetSettings();
            _ = RunTrayActionAsync(() => SaveAndApplySettingsAsync(s with { ShowMiniGraph = false }));
        };
    }

    private bool HasAnyUiLock() => _serviceConnected && _latestServiceSnapshot is { } service
        ? service.HasUiLock
        : !string.IsNullOrWhiteSpace(_store.GetSettings().UiLockHash);

    private bool IsCurrentlyLocked() => HasAnyUiLock() && _uiLocked;

    private async Task<IpcResponse?> SendServiceAsync(string command, string? payloadJson = null, int timeoutMs = 600)
    {
        var resp = await NamedPipeIpcClient.SendAsync(new IpcRequest(command, payloadJson, _serviceSessionToken), timeoutMs);
        if (resp is { Ok: false } &&
            resp.Error is { } err &&
            err.StartsWith("Session locked", StringComparison.Ordinal) &&
            HasAnyUiLock())
        {
            _uiLocked = true;
            _serviceSessionToken = null;
            _ = Dispatcher.BeginInvoke(PushCurrentSnapshot);
        }
        return resp;
    }

    private async Task<string?> RequireServiceAsync(string command, string? payload = null, int timeoutMs = 1500)
    {
        var reply = await SendServiceAsync(command, payload, timeoutMs);
        if (reply is not { Ok: true })
            throw new InvalidOperationException(reply?.Error ?? "GlassGuard Service did not confirm the action. Check its status and try again.");
        return reply.PayloadJson;
    }

    private static string? TryExtractSessionToken(string? payloadJson)
    {
        if (string.IsNullOrWhiteSpace(payloadJson)) return null;
        try
        {
            using var doc = JsonDocument.Parse(payloadJson);
            if (doc.RootElement.TryGetProperty("sessionToken", out var tokEl))
                return tokEl.GetString();
        }
        catch { }
        return null;
    }

    private bool EnsureUnlockedOrPrompt()
    {
        if (!IsCurrentlyLocked()) return true;
        RestoreFromTray();
        NotifyUiToast("GlassGuard is locked — enter your PIN to make changes.", false);
        return false;
    }

    private void ToggleLightDarkTheme()
    {
        var s = CurrentSnapshot?.Settings ?? _store.GetSettings();
        var next = DwmBackdropHelper.ResolveIsDark(s.Theme) ? ThemePreference.Light : ThemePreference.Dark;
        _ = RunTrayActionAsync(() => SaveAndApplySettingsAsync(s with { Theme = next }));
    }

    private async Task RunTrayActionAsync(Func<Task> action)
    {
        try { await action(); }
        catch (Exception ex)
        {
            RestoreFromTray();
            NotifyUiToast(ex.Message, false);
        }
    }

    private async Task ToggleIncognitoAsync()
    {
        var s = CurrentSnapshot?.Settings ?? _store.GetSettings();
        await SaveAndApplySettingsAsync(s with { IncognitoMode = !s.IncognitoMode });
        NotifyUiToast(!s.IncognitoMode ? "Incognito Mode ON — history recording paused." : "Incognito Mode OFF.", false);
    }

    private async Task ToggleSnoozeQuickAsync()
    {
        bool snoozedNow = CurrentSnapshot?.IsAlertsSnoozed ?? false;
        await SetAlertSnoozeAsync(snoozedNow ? 0 : 60);
    }

    private void PostNavigateToWeb(string page, string? inspectAppKey = null)
    {
        if (!_webReady || MainWebView.CoreWebView2 is null)
        {
            _pendingNavigation = (page, inspectAppKey);
            return;
        }
        try
        {
            MainWebView.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(new { type = "ui.navigate", page, inspectAppKey }, JsonOpts));
        }
        catch { }
    }

    private void PushCurrentSnapshot()
    {
        if (CurrentSnapshot is not null)
            OnSnapshotUpdated(CurrentSnapshot);
    }

    private void OnAppIconsUpdated() => Dispatcher.BeginInvoke(PushCurrentSnapshot);

    private void OnSystemThemeChanged(object sender, UserPreferenceChangedEventArgs e)
    {
        if (e.Category != UserPreferenceCategory.General) return;
        Dispatcher.BeginInvoke(() =>
        {
            var s = _store.GetSettings();
            DwmBackdropHelper.ApplyBackdrop(this, s.Backdrop, s.Theme);
            _miniGraph.ApplyAppearance(s.Backdrop, s.Theme);
            if (CurrentSnapshot is not null)
                OnSnapshotUpdated(CurrentSnapshot);
        });
    }

    private async Task InitializeWebViewAsync()
    {
        try
        {
            var env = await GetSharedWebView2EnvironmentAsync(_previewOnly);
            await MainWebView.EnsureCoreWebView2Async(env);

            var core = MainWebView.CoreWebView2;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.AreDevToolsEnabled = false;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.IsZoomControlEnabled = false;
            core.Settings.IsBuiltInErrorPageEnabled = false;

            const string pageUrl = "https://app.glassguard.local/index.html";
            core.Settings.AreHostObjectsAllowed = false;
            core.NavigationStarting += (_, args) =>
            {
                if (!string.Equals(args.Uri, pageUrl, StringComparison.Ordinal))
                    args.Cancel = true;
            };
            core.NewWindowRequested += (_, args) => args.Handled = true;

            string wwwroot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
            core.SetVirtualHostNameToFolderMapping("app.glassguard.local", wwwroot, CoreWebView2HostResourceAccessKind.Deny);

            Directory.CreateDirectory(AppIconCache.CacheDir);
            core.SetVirtualHostNameToFolderMapping("icons.glassguard.local", AppIconCache.CacheDir, CoreWebView2HostResourceAccessKind.DenyCors);

            core.WebMessageReceived += async (_, args) =>
            {
                if (string.Equals(args.Source, pageUrl, StringComparison.Ordinal))
                    await HandleWebMessageAsync(args.WebMessageAsJson);
            };
            core.NavigationCompleted += (_, args) =>
            {
                _webReady = args.IsSuccess && core.Source == pageUrl;
                if (!_webReady) return;
                if (CurrentSnapshot is not null)
                    OnSnapshotUpdated(CurrentSnapshot);
                if (_pendingNavigation is { } pending)
                {
                    _pendingNavigation = null;
                    PostNavigateToWeb(pending.Page, pending.InspectAppKey);
                }
            };

            core.Navigate(pageUrl);
        }
        catch (WebView2RuntimeNotFoundException ex)
        {
            AppLogger.LogError("MainWindow.WebView2Missing", ex);
            var choice = System.Windows.MessageBox.Show(
                "GlassGuard requires the Microsoft Edge WebView2 Runtime.\n\nOpen the official WebView2 download page now?",
                "GlassGuard — WebView2 Runtime Required",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (choice == MessageBoxResult.Yes)
            {
                try
                {
                    Process.Start(new ProcessStartInfo("https://developer.microsoft.com/en-us/microsoft-edge/webview2/") { UseShellExecute = true });
                }
                catch { }
            }
        }
        catch (Exception ex)
        {
            AppLogger.LogError("MainWindow.InitializeWebViewAsync", ex);
        }
    }

    private DashboardSnapshot PrepareSnapshot(DashboardSnapshot rawSnap)
    {
        var activeSettings = _serviceConnected ? rawSnap.Settings : _store.GetSettings();
        string effectiveTheme = DwmBackdropHelper.ResolveIsDark(activeSettings.Theme) ? "dark" : "light";
        bool hasVt = _serviceConnected ? rawSnap.HasVirusTotalApiKey : !string.IsNullOrWhiteSpace(activeSettings.VirusTotalApiKey);
        bool hasLock = _serviceConnected ? rawSnap.HasUiLock : !string.IsNullOrWhiteSpace(activeSettings.UiLockHash);
        bool isSnoozed = _serviceConnected
            ? rawSnap.IsAlertsSnoozed
            : activeSettings.AlertsSnoozedUntilUnixMs > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        IReadOnlyList<string> camApps = rawSnap.ActiveCameraApps;
        IReadOnlyList<string> micApps = rawSnap.ActiveMicApps;
        if (_serviceConnected && camApps.Count == 0 && micApps.Count == 0)
        {
            var nowUtc = DateTimeOffset.UtcNow;
            if (_cachedInteractiveAccess is null || nowUtc - _lastInteractiveAccessRead >= TimeSpan.FromSeconds(2))
            {
                _cachedInteractiveAccess = DeviceAccessMonitor.ReadCurrentAccess();
                _lastInteractiveAccessRead = nowUtc;
            }
            camApps = _cachedInteractiveAccess.ActiveCameraApps;
            micApps = _cachedInteractiveAccess.ActiveMicApps;
        }

        var prepared = rawSnap with
        {
            EffectiveTheme = effectiveTheme,
            HasVirusTotalApiKey = hasVt,
            HasUiLock = hasLock,
            IsUiLocked = hasLock && _uiLocked,
            IsAlertsSnoozed = isSnoozed,
            ActiveCameraApps = camApps,
            ActiveMicApps = micApps,
            Settings = activeSettings with { VirusTotalApiKey = "", UiLockHash = "" }
        };

        // Tray, alerts and mini-graph use raw app records. Do not build dashboard
        // icon lists or create new persistent per-app files while in private mode.
        if (!_webReady || !IsVisible || WindowState == WindowState.Minimized || activeSettings.IncognitoMode)
            return prepared;

        AppIconCache.EnsureCachedBatch(rawSnap.Apps);
        if (rawSnap.UsageTopApps.Count > 0)
            AppIconCache.EnsureCachedBatch(rawSnap.UsageTopApps);
        var appsWithIcons = rawSnap.Apps.Select(a =>
        {
            bool hasIcon = AppIconCache.HasIcon(a.AppKey);
            return hasIcon == a.HasIcon ? a : a with { HasIcon = hasIcon };
        }).ToList();
        var usageAppsWithIcons = rawSnap.UsageTopApps.Select(a =>
        {
            bool hasIcon = AppIconCache.HasIcon(a.AppKey);
            return hasIcon == a.HasIcon ? a : a with { HasIcon = hasIcon };
        }).ToList();

        return prepared with { Apps = appsWithIcons, UsageTopApps = usageAppsWithIcons };
    }

    private void OnSnapshotUpdated(DashboardSnapshot rawSnap)
    {
        if (_isExiting) return;
        var snap = PrepareSnapshot(rawSnap);
        var activeSettings = snap.Settings;

        _tray.UpdateTelemetry(
            snap.DownloadBytesPerSec,
            snap.UploadBytesPerSec,
            activeSettings.SpeedUnit,
            snap.FirewallMode == FirewallMode.LockdownAll);

        if (_trayMenu.IsVisible)
            _trayMenu.UpdateSnapshot(snap, _miniGraph.IsVisible);

        if (_alertToast.IsVisible)
            _alertToast.ApplyAppearance(snap);

        foreach (var a in snap.Alerts)
        {
            if (a.Id > _highestSeenAlertId)
                _highestSeenAlertId = a.Id;
        }

        if (_balloonedAskKeys.Count > 0)
            _balloonedAskKeys.RemoveWhere(key => !snap.PendingAskQueue.Any(
                ask => string.Equals(ask.AppKey, key, StringComparison.OrdinalIgnoreCase)));

        if (!_alertBaselineInitialized)
        {
            foreach (var a in snap.Alerts)
                _seenBalloonAlertIds.Add(a.Id);
            _alertBaselineInitialized = true;
        }
        else if (activeSettings.EnableBalloonNotifications && !snap.IsAlertsSnoozed)
        {
            bool shownAsk = false;
            if (snap.PendingAskQueue.Count > 0)
            {
                var ask = snap.PendingAskQueue[0];
                if (_balloonedAskKeys.Add(ask.AppKey))
                {
                    _alertToast.ShowAskToConnect(ask, snap);
                    shownAsk = true;
                }
            }

            if (!shownAsk && !_alertToast.IsActiveAskPrompt)
            {
                var latestAlert = snap.Alerts.FirstOrDefault(a =>
                    !a.IsRead &&
                    !_seenBalloonAlertIds.Contains(a.Id) &&
                    a.Kind != AlertKind.FirewallAction &&
                    (a.Severity is AlertSeverity.High or AlertSeverity.Medium || a.Kind == AlertKind.FirstConnection));

                if (_seenBalloonAlertIds.Count > 500)
                {
                    var activeIds = new HashSet<long>(snap.Alerts.Count);
                    foreach (var a in snap.Alerts) activeIds.Add(a.Id);
                    _seenBalloonAlertIds.IntersectWith(activeIds);
                }
                foreach (var a in snap.Alerts)
                    _seenBalloonAlertIds.Add(a.Id);

                if (latestAlert is not null)
                    _alertToast.ShowAlert(latestAlert, snap);
            }
        }

        if (_demoAlertOnStart && !_demoToastShown)
        {
            _demoToastShown = true;
            _alertToast.ShowDemoToast(snap);
        }

        if (_miniGraph.IsVisible)
            _miniGraph.PushSnapshot(snap);

        if (!_webReady || MainWebView.CoreWebView2 is null || !IsVisible || WindowState == WindowState.Minimized)
            return;
        try
        {
            string payload = JsonSerializer.Serialize(new { type = "snapshot", data = snap }, JsonOpts);
            MainWebView.CoreWebView2.PostWebMessageAsJson(payload);
        }
        catch (Exception ex)
        {
            AppLogger.LogError("MainWindow.OnSnapshotUpdated", ex);
        }
    }

    private async Task HandleWebMessageAsync(string json)
    {
        string type = "";
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            type = root.GetProperty("type").GetString() ?? "";

            if (IsCurrentlyLocked() && type is not ("window.drag" or "window.minimize" or "window.toggleMaximize" or "window.close" or "ui.unlock" or "ui.lock"))
            {
                NotifyUiToast("GlassGuard is locked — enter your PIN first.", false);
                return;
            }

            switch (type)
            {
                case "window.drag":
                    DwmBackdropHelper.DragWindow(this);
                    break;
                case "window.minimize":
                    WindowState = WindowState.Minimized;
                    break;
                case "window.toggleMaximize":
                    WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
                    break;
                case "window.close":
                    Close();
                    break;
                case "ui.lock":
                    if (HasAnyUiLock())
                    {
                        _uiLocked = true;
                        string? tok = _serviceSessionToken;
                        _serviceSessionToken = null;
                        if (_serviceConnected)
                            _ = NamedPipeIpcClient.SendAsync(new IpcRequest("lock_session", null, tok));
                        PushCurrentSnapshot();
                    }
                    break;
                case "ui.unlock":
                {
                    string pin = root.TryGetProperty("pin", out var pEl) ? pEl.GetString() ?? "" : "";
                    bool ok;
                    string errMsg;
                    if (_serviceConnected)
                    {
                        var resp = await NamedPipeIpcClient.SendAsync(new IpcRequest("verify_lock_pin", pin));
                        ok = resp?.Ok ?? false;
                        errMsg = resp?.Error ?? "Incorrect PIN or password.";
                        if (ok)
                            _serviceSessionToken = TryExtractSessionToken(resp?.PayloadJson);
                    }
                    else
                    {
                        var chk = _localPinThrottle.VerifyWithThrottle(pin, _store.GetSettings().UiLockHash);
                        ok = chk.Verified;
                        errMsg = chk.Message;
                    }
                    if (!ok)
                    {
                        await Task.Delay(250);
                        if (_webReady && MainWebView.CoreWebView2 is not null)
                            MainWebView.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(new { type = "ui.unlockResult", ok = false, message = errMsg }, JsonOpts));
                        break;
                    }
                    _uiLocked = false;
                    if (_webReady && MainWebView.CoreWebView2 is not null)
                        MainWebView.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(new { type = "ui.unlockResult", ok = true }, JsonOpts));
                    PushCurrentSnapshot();
                    break;
                }
                case "ui.setLockPin":
                {
                    string currentPin = root.TryGetProperty("currentPin", out var cEl) ? cEl.GetString() ?? "" : "";
                    string pin = root.TryGetProperty("pin", out var pEl) ? pEl.GetString() ?? "" : "";
                    if (pin.Length < 4)
                    {
                        NotifyUiToast("PIN / password must be at least 4 characters.", false);
                        break;
                    }
                    if (_serviceConnected)
                    {
                        var resp = await NamedPipeIpcClient.SendAsync(new IpcRequest("change_lock_pin", JsonSerializer.Serialize(new { CurrentPin = currentPin, NewPin = pin })));
                        if (resp is not { Ok: true })
                        {
                            NotifyUiToast(resp?.Error ?? "Unable to update UI Lock PIN.", false);
                            break;
                        }
                        _serviceSessionToken = TryExtractSessionToken(resp.PayloadJson);
                        var curSvcLocal = _store.GetSettings();
                        _store.SaveSettings(curSvcLocal with { UiLockHash = PinLockHelper.HashPin(pin) });
                        await PollServiceTickAsync();
                    }
                    else
                    {
                        var cur = _store.GetSettings();
                        if (!string.IsNullOrWhiteSpace(cur.UiLockHash))
                        {
                            var chk = _localPinThrottle.VerifyWithThrottle(currentPin, cur.UiLockHash);
                            if (!chk.Verified)
                            {
                                NotifyUiToast(chk.Message, false);
                                break;
                            }
                        }
                        string hash = PinLockHelper.HashPin(pin);
                        _store.SaveSettings(cur with { UiLockHash = hash });
                    }
                    _uiLocked = false;
                    if (CurrentSnapshot is not null)
                        OnSnapshotUpdated(CurrentSnapshot with { HasUiLock = true });
                    NotifyUiToast("UI Lock PIN saved & active.", false);
                    break;
                }
                case "ui.clearLockPin":
                {
                    string currentPin = root.TryGetProperty("currentPin", out var cEl) ? cEl.GetString() ?? "" : "";
                    if (_serviceConnected)
                    {
                        var resp = await NamedPipeIpcClient.SendAsync(new IpcRequest("change_lock_pin", JsonSerializer.Serialize(new { CurrentPin = currentPin, NewPin = "" })));
                        if (resp is not { Ok: true })
                        {
                            NotifyUiToast(resp?.Error ?? "Incorrect current PIN.", false);
                            break;
                        }
                        _serviceSessionToken = null;
                        var curSvcLocal = _store.GetSettings();
                        _store.SaveSettings(curSvcLocal with { UiLockHash = "" });
                        await PollServiceTickAsync();
                    }
                    else
                    {
                        var cur = _store.GetSettings();
                        if (!string.IsNullOrWhiteSpace(cur.UiLockHash))
                        {
                            var chk = _localPinThrottle.VerifyWithThrottle(currentPin, cur.UiLockHash);
                            if (!chk.Verified)
                            {
                                NotifyUiToast(chk.Message, false);
                                break;
                            }
                        }
                        _store.SaveSettings(cur with { UiLockHash = "" });
                    }
                    _uiLocked = false;
                    if (CurrentSnapshot is not null)
                        OnSnapshotUpdated(CurrentSnapshot with { HasUiLock = false, IsUiLocked = false });
                    NotifyUiToast("UI Lock removed.", false);
                    break;
                }
                case "alerts.snooze":
                {
                    int minutes = root.TryGetProperty("minutes", out var mEl) ? mEl.GetInt32() : 0;
                    await SetAlertSnoozeAsync(minutes);
                    break;
                }
                case "app.openDataFolder":
                {
                    bool openServiceDir = _serviceConnected && ElevationHelper.IsElevated();
                    string dir = openServiceDir
                        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "GlassGuard")
                        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "GlassGuard");
                    Directory.CreateDirectory(dir);
                    Process.Start(new ProcessStartInfo("explorer.exe", dir) { UseShellExecute = true });
                    if (_serviceConnected && !openServiceDir)
                        NotifyUiToast("Opened user logs folder (service DB in ProgramData requires Administrator).", false);
                    break;
                }
                case "app.copyText":
                {
                    string txt = root.TryGetProperty("text", out var tEl) ? tEl.GetString() ?? "" : "";
                    if (!string.IsNullOrEmpty(txt))
                    {
                        try { System.Windows.Clipboard.SetText(txt); } catch { }
                    }
                    break;
                }
                case "app.elevate":
                    RequestElevatedRestart();
                    break;
                case "app.exit":
                    ExitApplication();
                    break;
                case "miniGraph.toggle":
                    ToggleMiniGraph();
                    break;
                case "graph.togglePause":
                    if (_serviceConnected)
                        await RequireServiceAsync("toggle_pause");
                    else
                        _monitor?.ToggleGraphPaused();
                    break;
                case "incognito.toggle":
                {
                    var s = CurrentSnapshot?.Settings ?? _store.GetSettings();
                    await SaveAndApplySettingsAsync(s with { IncognitoMode = !s.IncognitoMode });
                    NotifyUiToast(!s.IncognitoMode ? "Incognito Mode ON — history recording paused." : "Incognito Mode OFF.", false);
                    break;
                }
                case "theme.set":
                {
                    if (Enum.TryParse<ThemePreference>(root.GetProperty("value").GetString(), true, out var pref))
                        await SaveAndApplySettingsAsync((CurrentSnapshot?.Settings ?? _store.GetSettings()) with { Theme = pref });
                    break;
                }
                case "theme.preset":
                {
                    if (Enum.TryParse<ThemePreset>(root.GetProperty("value").GetString(), true, out var preset))
                        await SaveAndApplySettingsAsync((CurrentSnapshot?.Settings ?? _store.GetSettings()) with { ThemePreset = preset });
                    break;
                }
                case "backdrop.set":
                {
                    if (Enum.TryParse<BackdropMaterial>(root.GetProperty("value").GetString(), true, out var mat))
                        await SaveAndApplySettingsAsync((CurrentSnapshot?.Settings ?? _store.GetSettings()) with { Backdrop = mat });
                    break;
                }
                case "settings.save":
                {
                    var updated = JsonSerializer.Deserialize<AppSettings>(root.GetProperty("settings").GetRawText(), JsonOpts);
                    if (updated is not null)
                        await SaveAndApplySettingsAsync(updated);
                    break;
                }
                case "settings.setVirusTotalKey":
                {
                    string key = root.GetProperty("key").GetString() ?? "";
                    if (_serviceConnected)
                        await RequireServiceAsync("set_vt_key", key);
                    else
                    {
                        var cur = _store.GetSettings();
                        _store.SaveSettings(cur with { VirusTotalApiKey = key.Trim() });
                    }
                    if (CurrentSnapshot is not null)
                        OnSnapshotUpdated(CurrentSnapshot with { HasVirusTotalApiKey = !string.IsNullOrWhiteSpace(key) });
                    NotifyUiToast(string.IsNullOrWhiteSpace(key) ? "VirusTotal API key cleared." : "VirusTotal API key saved & encrypted.", false);
                    break;
                }
                case "usage.timeframe":
                {
                    string tf = root.GetProperty("value").GetString() ?? "5m";
                    if (_serviceConnected)
                    {
                        await RequireServiceAsync("set_timeframe", tf);
                        await PollServiceTickAsync();
                    }
                    else
                    {
                        _monitor?.SetTimeframe(tf);
                    }
                    break;
                }
                case "history.clear":
                {
                    string scope = root.GetProperty("scope").GetString() ?? "1h";
                    if (_serviceConnected)
                    {
                        await RequireServiceAsync("clear_history", scope);
                        await PollServiceTickAsync();
                    }
                    else
                    {
                        _monitor?.FlushPendingWrites();
                        _store.ClearHistory(scope);
                        if (string.Equals(scope, "all", StringComparison.OrdinalIgnoreCase))
                            _monitor?.ClearInMemoryTotals();
                        else
                            _monitor?.ReloadTotalsFromStore();
                        _monitor?.RefreshHistorySnapshot();
                    }
                    NotifyUiToast($"Cleared traffic history ({scope}).", false);
                    break;
                }
                case "app.openLocation":
                {
                    string path = root.GetProperty("path").GetString() ?? "";
                    if (Path.IsPathFullyQualified(path) && !path.StartsWith(@"\\", StringComparison.Ordinal) && File.Exists(path))
                    {
                        var psi = new ProcessStartInfo("explorer.exe");
                        psi.ArgumentList.Add("/select," + Path.GetFullPath(path));
                        Process.Start(psi);
                    }
                    else
                    {
                        NotifyUiToast("Local executable file path could not be opened.", false);
                    }
                    break;
                }
                case "app.scanVirusTotal":
                {
                    string sha = root.GetProperty("sha256").GetString() ?? "";
                    VirusTotalScanResult vtRes;
                    if (_serviceConnected)
                    {
                        var resp = await SendServiceAsync("vt_scan", sha, 15000);
                        vtRes = resp?.PayloadJson is not null
                            ? JsonSerializer.Deserialize<VirusTotalScanResult>(resp.PayloadJson) ?? new VirusTotalScanResult(false, sha, 0, 0, 0, 0, "Service scan failed.", "")
                            : new VirusTotalScanResult(false, sha, 0, 0, 0, 0, resp?.Error ?? "Service scan failed.", "");
                    }
                    else
                    {
                        vtRes = await VirusTotalClient.LookupFileHashAsync(sha, _store.GetSettings().VirusTotalApiKey);
                    }

                    if (_webReady && MainWebView.CoreWebView2 is not null)
                        MainWebView.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(new { type = "vt.result", sha256 = sha, data = vtRes }, JsonOpts));
                    break;
                }
                case "firewall.setMode":
                {
                    if (Enum.TryParse<FirewallMode>(root.GetProperty("mode").GetString(), true, out var mode))
                    {
                        var res = await TryServiceOrLocalModeAsync(mode);
                        if (res.Success) await RefreshAfterFirewallMutationAsync();
                        NotifyUiToast(res.Message, res.RequiresElevation);
                    }
                    break;
                }
                case "firewall.switchProfile":
                {
                    string prof = root.GetProperty("profile").GetString() ?? "Default";
                    var res = await TryServiceOrLocalProfileAsync(prof);
                    if (res.Success) await RefreshAfterFirewallMutationAsync();
                    NotifyUiToast(res.Message, res.RequiresElevation);
                    break;
                }
                case "firewall.toggleApp":
                {
                    string appKey = root.GetProperty("appKey").GetString() ?? "";
                    string name = root.GetProperty("name").GetString() ?? "App";
                    string exe = root.GetProperty("exe").GetString() ?? "";
                    bool blocked = root.GetProperty("blocked").GetBoolean();
                    var res = await TryServiceOrLocalBlockAsync(appKey, name, exe, blocked);
                    await RefreshAfterFirewallMutationAsync();
                    if (_webReady && MainWebView.CoreWebView2 is not null)
                        MainWebView.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(new { type = "firewall.actionDone", appKey, blocked, success = res.Success }, JsonOpts));
                    NotifyUiToast(res.Message, res.RequiresElevation);
                    break;
                }
                case "firewall.blockCustomExe":
                {
                    var dlg = new Microsoft.Win32.OpenFileDialog
                    {
                        Title = "Select Application Executable to Block",
                        Filter = "Applications (*.exe)|*.exe|All Files (*.*)|*.*"
                    };
                    if (dlg.ShowDialog(this) == true)
                    {
                        string path = dlg.FileName;
                        string name = Path.GetFileNameWithoutExtension(path);
                        string key = Convert.ToHexStringLower(
                            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(path.ToLowerInvariant())))[..16];
                        var res = await TryServiceOrLocalBlockAsync(key, name, path, true);
                        await RefreshAfterFirewallMutationAsync();
                        NotifyUiToast(res.Message, res.RequiresElevation);
                    }
                    break;
                }
                case "firewall.addPortRule":
                {
                    string name = root.GetProperty("name").GetString() ?? "Custom Rule";
                    string ip = root.GetProperty("remoteIp").GetString() ?? "Any";
                    string port = root.GetProperty("remotePort").GetString() ?? "Any";
                    string proto = root.GetProperty("protocol").GetString() ?? "ANY";
                    var res = await TryServiceOrLocalAddPortRuleAsync(name, ip, port, proto);
                    await RefreshAfterFirewallMutationAsync();
                    NotifyUiToast(res.Message, res.RequiresElevation);
                    break;
                }
                case "firewall.removePortRule":
                {
                    long id = root.GetProperty("id").GetInt64();
                    var res = await TryServiceOrLocalRemovePortRuleAsync(id);
                    await RefreshAfterFirewallMutationAsync();
                    NotifyUiToast(res.Message, res.RequiresElevation);
                    break;
                }
                case "firewall.removeRule":
                {
                    string appKey = root.GetProperty("appKey").GetString() ?? "";
                    string name = root.GetProperty("name").GetString() ?? "";
                    var res = await TryServiceOrLocalRemoveRuleAsync(appKey, name);
                    await RefreshAfterFirewallMutationAsync();
                    NotifyUiToast(res.Message, res.RequiresElevation);
                    break;
                }
                case "firewall.resolveAsk":
                {
                    string appKey = root.GetProperty("appKey").GetString() ?? "";
                    bool allow = root.GetProperty("allow").GetBoolean();
                    var res = await TryServiceOrLocalResolveAskAsync(appKey, allow);
                    await RefreshAfterFirewallMutationAsync();
                    NotifyUiToast(res.Message, res.RequiresElevation);
                    break;
                }
                case "alerts.markAllRead":
                    if (_serviceConnected)
                    {
                        await RequireServiceAsync("alerts_read");
                        await PollServiceTickAsync();
                    }
                    else
                    {
                        _store.MarkAllAlertsRead();
                        _security.MarkIncognitoAlertsRead();
                        if (_monitor?.LatestSnapshot is { } localSnap)
                        {
                            var merged = _security.GetIncognitoAlerts()
                                .Concat(_store.GetAlerts(120))
                                .OrderByDescending(a => a.TimestampUtc)
                                .ThenByDescending(a => a.Id)
                                .Take(120)
                                .ToList();
                            OnSnapshotUpdated(localSnap with { Alerts = merged, UnreadAlertCount = 0 });
                        }
                    }
                    break;
                case "alerts.clear":
                    if (_serviceConnected)
                    {
                        await RequireServiceAsync("alerts_clear");
                        await PollServiceTickAsync();
                    }
                    else
                    {
                        _store.ClearAlerts();
                        _security.ClearIncognitoAlerts();
                        if (_monitor?.LatestSnapshot is { } localSnap)
                            OnSnapshotUpdated(localSnap with { Alerts = [], UnreadAlertCount = 0 });
                    }
                    break;
                case "things.scan":
                {
                    IReadOnlyList<LanDeviceRecord> devices;
                    if (_serviceConnected)
                    {
                        var data = await RequireServiceAsync("scan_lan", null, 12000);
                        devices = JsonSerializer.Deserialize<List<LanDeviceRecord>>(data ?? "") ?? [];
                    }
                    else
                    {
                        devices = await _lanScanner.ScanAsync();
                    }
                    if (CurrentSnapshot is not null)
                        OnSnapshotUpdated(CurrentSnapshot with { LanDevices = devices });
                    NotifyUiToast($"LAN scan complete: {devices.Count} devices found.", false);
                    break;
                }
                case "things.toggleTrust":
                {
                    string mac = root.GetProperty("mac").GetString() ?? "";
                    bool trusted = root.GetProperty("trusted").GetBoolean();
                    if (_serviceConnected)
                    {
                        var data = await RequireServiceAsync("trust_lan", JsonSerializer.Serialize(new { Mac = mac, Trusted = trusted }));
                        var devs = JsonSerializer.Deserialize<List<LanDeviceRecord>>(data ?? "");
                        if (devs is not null && CurrentSnapshot is not null) OnSnapshotUpdated(CurrentSnapshot with { LanDevices = devs });
                    }
                    else
                    {
                        _store.SetLanDeviceTrust(mac, trusted);
                        if (_monitor?.LatestSnapshot is { } localSnap)
                            OnSnapshotUpdated(localSnap with { LanDevices = _store.GetLanDevices() });
                    }
                    break;
                }
                case "things.updateDevice":
                {
                    string mac = root.GetProperty("mac").GetString() ?? "";
                    string customName = root.GetProperty("customName").GetString() ?? "";
                    string deviceType = root.GetProperty("deviceType").GetString() ?? "Host";
                    if (_serviceConnected)
                    {
                        var data = await RequireServiceAsync("update_lan_meta", JsonSerializer.Serialize(new { Mac = mac, CustomName = customName, DeviceType = deviceType }));
                        var devs = JsonSerializer.Deserialize<List<LanDeviceRecord>>(data ?? "");
                        if (devs is not null && CurrentSnapshot is not null) OnSnapshotUpdated(CurrentSnapshot with { LanDevices = devs });
                    }
                    else
                    {
                        _store.UpdateLanDeviceMeta(mac, customName, deviceType);
                        if (_monitor?.LatestSnapshot is { } localSnap)
                            OnSnapshotUpdated(localSnap with { LanDevices = _store.GetLanDevices() });
                    }
                    NotifyUiToast("Device updated.", false);
                    break;
                }
                case "usage.exportCsv":
                {
                    if (!_serviceConnected) _monitor?.FlushPendingWrites();
                    string content = _serviceConnected
                        ? await RequireServiceAsync("export_usage_csv", timeoutMs: 10000) ?? throw new InvalidOperationException("Service returned no export data.")
                        : _store.ExportUsageCsv();
                    ExportFile("Export GlassGuard Usage (CSV)", "CSV Files (*.csv)|*.csv", $"glassguard-usage-{DateTime.Now:yyyyMMdd-HHmm}.csv", content);
                    break;
                }
                case "usage.exportJson":
                {
                    if (!_serviceConnected) _monitor?.FlushPendingWrites();
                    string content = _serviceConnected
                        ? await RequireServiceAsync("export_usage_json", timeoutMs: 10000) ?? throw new InvalidOperationException("Service returned no export data.")
                        : _store.ExportUsageJson();
                    ExportFile("Export GlassGuard Report (JSON)", "JSON Files (*.json)|*.json", $"glassguard-report-{DateTime.Now:yyyyMMdd-HHmm}.json", content);
                    break;
                }
                case "settings.exportBackup":
                {
                    string content = _serviceConnected
                        ? await RequireServiceAsync("export_settings", timeoutMs: 10000) ?? throw new InvalidOperationException("Service returned no export data.")
                        : _store.ExportSettingsJson();
                    ExportFile("Export GlassGuard Settings Backup", "JSON Files (*.json)|*.json", $"glassguard-settings-{DateTime.Now:yyyyMMdd}.json", content);
                    break;
                }
                case "settings.importBackup":
                {
                    var dlg = new Microsoft.Win32.OpenFileDialog { Title = "Import GlassGuard Settings", Filter = "JSON Files (*.json)|*.json" };
                    if (dlg.ShowDialog(this) == true)
                    {
                        var fi = new FileInfo(dlg.FileName);
                        if (!fi.Exists || fi.Length > 512 * 1024)
                        {
                            NotifyUiToast("Settings backup file is too large (max 512 KB).", false);
                            break;
                        }
                        string raw = File.ReadAllText(dlg.FileName);
                        bool ok = true;
                        if (_serviceConnected)
                            await RequireServiceAsync("import_settings", raw, 10000);
                        else
                            ok = _store.ImportSettingsJson(raw);
                        if (ok)
                        {
                            if (_serviceConnected)
                            {
                                await PollServiceTickAsync();
                                var refreshed = CurrentSnapshot?.Settings ?? _store.GetSettings();
                                DwmBackdropHelper.ApplyBackdrop(this, refreshed.Backdrop, refreshed.Theme);
                                _miniGraph.ApplyAppearance(refreshed.Backdrop, refreshed.Theme);
                            }
                            else
                            {
                                _firewall.ReloadFromStore();
                                _firewall.ReconcilePersistedRulesIfElevated();
                                await SaveAndApplySettingsAsync(_store.GetSettings());
                            }
                        }
                        NotifyUiToast(ok ? "Settings & firewall rules imported." : "Invalid settings backup file.", false);
                    }
                    break;
                }
                case "service.install":
                    if (!ElevationHelper.TryRestartElevated(arguments: "--install-service"))
                        NotifyUiToast("Service installation cancelled by UAC.", false);
                    break;
                case "service.uninstall":
                    if (!ElevationHelper.TryRestartElevated(arguments: "--uninstall-service"))
                        NotifyUiToast("Service removal cancelled by UAC.", false);
                    break;
            }
        }
        catch (Exception ex)
        {
            AppLogger.LogError("MainWindow.HandleWebMessage", ex);
            NotifyUiToast($"Action failed: {ex.Message}", false);
        }
        finally
        {
            if (!_isExiting && _webReady && type == "things.scan")
                MainWebView.CoreWebView2?.PostWebMessageAsJson("""{"type":"lan.finished"}""");
        }
    }

    private async Task SetAlertSnoozeAsync(int minutes)
    {
        long until = minutes <= 0 ? 0 : DateTimeOffset.UtcNow.AddMinutes(minutes).ToUnixTimeMilliseconds();
        if (_serviceConnected)
        {
            await RequireServiceAsync("snooze_alerts", minutes.ToString());
        }
        var existing = _store.GetSettings();
        var updated = existing with { AlertsSnoozedUntilUnixMs = until };
        _store.SaveSettings(updated);
        if (CurrentSnapshot is not null)
        {
            OnSnapshotUpdated(CurrentSnapshot with
            {
                IsAlertsSnoozed = minutes > 0,
                Settings = (CurrentSnapshot.Settings with { AlertsSnoozedUntilUnixMs = until })
            });
        }
        NotifyUiToast(minutes > 0 ? $"Alert notifications snoozed for {(minutes >= 1440 ? "24h" : $"{minutes}m")}." : "Alert notifications active.", false);
    }

    private async Task SaveAndApplySettingsAsync(AppSettings incoming)
    {
        var local = _store.GetSettings();
        var baseSettings = _serviceConnected && CurrentSnapshot is not null ? CurrentSnapshot.Settings : local;
        var updated = incoming with
        {
            FirewallMode = local.FirewallMode,
            ActiveFirewallProfile = local.ActiveFirewallProfile,
            VirusTotalApiKey = local.VirusTotalApiKey,
            UiLockHash = local.UiLockHash,
            AlertsSnoozedUntilUnixMs = incoming.AlertsSnoozedUntilUnixMs > 0
                ? incoming.AlertsSnoozedUntilUnixMs
                : baseSettings.AlertsSnoozedUntilUnixMs,
            WindowLeft = local.WindowLeft,
            WindowTop = local.WindowTop,
            WindowWidth = local.WindowWidth,
            WindowHeight = local.WindowHeight,
            WindowMaximized = local.WindowMaximized,
            MiniGraphLeft = local.MiniGraphLeft,
            MiniGraphTop = local.MiniGraphTop
        };
        if (_serviceConnected)
        {
            await RequireServiceAsync("save_settings", JsonSerializer.Serialize(updated with { VirusTotalApiKey = "", UiLockHash = "" }));
            int sec = Math.Clamp(updated.RefreshIntervalSeconds, 1, 10);
            _servicePollTimer?.Change(TimeSpan.FromSeconds(sec), TimeSpan.FromSeconds(sec));
        }
        else
        {
            _monitor?.UpdateRefreshInterval(updated.RefreshIntervalSeconds);
        }

        // Other UI actions (including PIN changes) may have completed while awaiting the service.
        var latest = _store.GetSettings();
        updated = updated with
        {
            VirusTotalApiKey = latest.VirusTotalApiKey, UiLockHash = latest.UiLockHash,
            FirewallMode = latest.FirewallMode, ActiveFirewallProfile = latest.ActiveFirewallProfile
        };
        _store.SaveSettings(updated);
        if (updated.StartWithWindows != latest.StartWithWindows || updated.StartMinimized != latest.StartMinimized)
            StartupHelper.SetStartWithWindows(updated.StartWithWindows, Environment.ProcessPath, updated.StartMinimized);
        DwmBackdropHelper.ApplyBackdrop(this, updated.Backdrop, updated.Theme);
        _miniGraph.ApplyAppearance(updated.Backdrop, updated.Theme);
        if (updated.ShowMiniGraph != _miniGraph.IsVisible)
        {
            if (updated.ShowMiniGraph) _miniGraph.Show();
            else _miniGraph.Hide();
        }

        if (CurrentSnapshot is not null)
        {
            var refreshed = CurrentSnapshot with { Settings = updated };
            if (_serviceConnected)
            {
                refreshed = refreshed with { Settings = updated with
                {
                    FirewallMode = refreshed.FirewallMode, ActiveFirewallProfile = refreshed.ActiveFirewallProfile,
                    VirusTotalApiKey = "", UiLockHash = ""
                }};
                _latestServiceSnapshot = refreshed;
            }
            OnSnapshotUpdated(refreshed);
        }
    }

    private void ToggleMiniGraph()
    {
        var s = CurrentSnapshot?.Settings ?? _store.GetSettings();
        bool next = !_miniGraph.IsVisible;
        _ = RunTrayActionAsync(() => SaveAndApplySettingsAsync(s with { ShowMiniGraph = next }));
    }

    private async Task RefreshAfterFirewallMutationAsync()
    {
        if (_serviceConnected)
            await PollServiceTickAsync();
        else
            _monitor?.RefreshFirewallState();
    }

    private async Task<FirewallActionResult> TryServiceOrLocalModeAsync(FirewallMode mode)
    {
        if (_serviceConnected)
        {
            var ipcResp = await SendServiceAsync("set_mode", JsonSerializer.Serialize(mode));
            return ServiceReplies.FirewallAction(ipcResp);
        }
        return await Task.Run(() => _firewall.SetFirewallMode(mode));
    }

    private async Task<FirewallActionResult> TryServiceOrLocalProfileAsync(string profile)
    {
        if (_serviceConnected)
        {
            var ipcResp = await SendServiceAsync("switch_profile", profile);
            return ServiceReplies.FirewallAction(ipcResp);
        }
        return await Task.Run(() => _firewall.SwitchProfile(profile));
    }

    private async Task<FirewallActionResult> TryServiceOrLocalBlockAsync(string appKey, string name, string exe, bool blocked)
    {
        if (_serviceConnected)
        {
            var payload = JsonSerializer.Serialize(new { AppKey = appKey, DisplayName = name, ExecutablePath = exe, Blocked = blocked });
            var ipcResp = await SendServiceAsync("set_app_blocked", payload);
            return ServiceReplies.FirewallAction(ipcResp);
        }
        return await Task.Run(() => _firewall.SetAppBlocked(appKey, name, exe, blocked));
    }

    private async Task<FirewallActionResult> TryServiceOrLocalAddPortRuleAsync(string name, string ip, string port, string proto)
    {
        if (_serviceConnected)
        {
            var payload = JsonSerializer.Serialize(new { Name = name, RemoteIp = ip, RemotePort = port, Protocol = proto, IsBlocked = true });
            var ipcResp = await SendServiceAsync("add_port_rule", payload);
            return ServiceReplies.FirewallAction(ipcResp);
        }
        return await Task.Run(() => _firewall.AddCustomPortRule(name, ip, port, proto, isBlocked: true));
    }

    private async Task<FirewallActionResult> TryServiceOrLocalRemovePortRuleAsync(long id)
    {
        if (_serviceConnected)
        {
            var ipcResp = await SendServiceAsync("remove_port_rule", JsonSerializer.Serialize(id));
            return ServiceReplies.FirewallAction(ipcResp);
        }
        return await Task.Run(() => _firewall.RemoveCustomPortRule(id));
    }

    private async Task<FirewallActionResult> TryServiceOrLocalRemoveRuleAsync(string appKey, string name)
    {
        if (_serviceConnected)
        {
            var payload = JsonSerializer.Serialize(new { AppKey = appKey, DisplayName = name });
            var ipcResp = await SendServiceAsync("remove_rule", payload);
            return ServiceReplies.FirewallAction(ipcResp);
        }
        return await Task.Run(() => _firewall.RemoveRule(appKey, name));
    }

    private async Task<FirewallActionResult> TryServiceOrLocalResolveAskAsync(string appKey, bool allow)
    {
        if (_serviceConnected)
        {
            var resp = await SendServiceAsync("resolve_ask", JsonSerializer.Serialize(new { AppKey = appKey, Allow = allow }));
            return ServiceReplies.FirewallAction(resp);
        }
        return _monitor is not null
            ? await Task.Run(() => _monitor.ResolveAskToConnect(appKey, allow))
            : new FirewallActionResult(false, false, "Monitor not active.");
    }

    private void ExportFile(string title, string filter, string defaultName, string contents)
    {
        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = title,
            Filter = filter,
            FileName = defaultName
        };
        if (dlg.ShowDialog(this) == true)
        {
            File.WriteAllText(dlg.FileName, contents);
            NotifyUiToast($"Saved export to {Path.GetFileName(dlg.FileName)}.", false);
        }
    }

    private void NotifyUiToast(string message, bool needsElevation)
    {
        if (!_webReady || MainWebView.CoreWebView2 is null) return;
        try
        {
            string payload = JsonSerializer.Serialize(new { type = "toast", message, needsElevation }, JsonOpts);
            MainWebView.CoreWebView2.PostWebMessageAsJson(payload);
        }
        catch (Exception ex)
        {
            AppLogger.LogError("MainWindow.NotifyUiToast", ex);
        }
    }

    public void RestoreFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized)
            WindowState = WindowState.Normal;
        Activate();
        UpdateAnyUiVisible();
        if (_serviceConnected)
            _ = PollServiceTickAsync(forceFull: true);
        else
            PushCurrentSnapshot();
    }

    private void RequestElevatedRestart()
    {
        var app = System.Windows.Application.Current as App;
        app?.ReleaseSingleInstanceForRestart();
        if (ElevationHelper.TryRestartElevated(arguments: "--wait-mutex"))
        {
            ExitApplication();
            return;
        }
        app?.ReacquireSingleInstance();
        NotifyUiToast("Elevation was cancelled by UAC.", false);
    }

    private void ExitApplication()
    {
        _isExiting = true;
        Close();
    }

    private void PersistCurrentWindowBounds()
    {
        try
        {
            var bounds = WindowState == WindowState.Maximized ? RestoreBounds : new Rect(Left, Top, Width, Height);
            if (bounds.Width >= MinWidth && bounds.Height >= MinHeight)
            {
                var cur = _store.GetSettings();
                _store.SaveSettings(cur with
                {
                    WindowLeft = bounds.Left,
                    WindowTop = bounds.Top,
                    WindowWidth = bounds.Width,
                    WindowHeight = bounds.Height,
                    WindowMaximized = WindowState == WindowState.Maximized
                });
            }
        }
        catch { }
    }

    public void PrepareForSystemShutdown()
    {
        _isExiting = true;
        PersistCurrentWindowBounds();
        CleanupOnExit();
    }

    private void CleanupOnExit()
    {
        if (Interlocked.Exchange(ref _cleanedUp, 1) != 0)
            return;

        try { _servicePollTimer?.Dispose(); } catch { }
        try { _serviceReconnectTimer?.Dispose(); } catch { }
        try { SystemEvents.UserPreferenceChanged -= OnSystemThemeChanged; } catch { }
        try { AppIconCache.IconsUpdated -= OnAppIconsUpdated; } catch { }
        try { _trayMenu.ForceClose(); } catch { }
        try { _alertToast.ForceClose(); } catch { }
        try { _miniGraph.ForceClose(); } catch { }
        try { _tray.Dispose(); } catch { }
        try { Interlocked.Exchange(ref _monitor, null)?.Dispose(); } catch { }
        try { _security.Dispose(); } catch { }
        try { _store.Dispose(); } catch { }
    }

    private void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        PersistCurrentWindowBounds();

        if (!_isExiting && _store.GetSettings().MinimizeToTray)
        {
            e.Cancel = true;
            Hide();
            UpdateAnyUiVisible();
            return;
        }

        _isExiting = true;
        CleanupOnExit();
    }
}

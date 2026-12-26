using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using GlassGuard.App.Helpers;
using GlassGuard.Core.Models;
using MediaColor = System.Windows.Media.Color;
using MediaBrush = System.Windows.Media.Brush;
using SolidBrush = System.Windows.Media.SolidColorBrush;

namespace GlassGuard.App;

public partial class TrayMenuWindow : Window
{
    private BackdropMaterial _backdrop = BackdropMaterial.Acrylic;
    private ThemePreference _theme = ThemePreference.System;
    private bool _allowRealClose;
    private bool _previewMode;
    private string _activeProfile = "Default";
    private IReadOnlyList<TrafficSample> _lastSamples = Array.Empty<TrafficSample>();
    private (BackdropMaterial Backdrop, ThemePreference Theme, ThemePreset Preset, bool IsDark, int Frost)? _lastAppearance;

    public event Action<string>? NavigateRequested;
    public event Action? MiniGraphToggleRequested;
    public event Action? IncognitoToggleRequested;
    public event Action? SnoozeToggleRequested;
    public event Action? ThemeToggleRequested;
    public event Action<string>? ProfileSwitchRequested;
    public event Action? LockdownToggleRequested;
    public event Action? LockUiRequested;
    public event Action? ElevateRequested;
    public event Action? ExitRequested;

    public TrayMenuWindow()
    {
        InitializeComponent();
        ApplyPresetPalette(ThemePreset.LuminaSand, true, 52);
        SparkCanvas.SizeChanged += (_, _) => RenderSparkline(_lastSamples);

        SourceInitialized += (_, _) =>
        {
            DwmBackdropHelper.AttachFramelessDwmHost(this, allowResize: false, _backdrop, _theme);
        };

        Deactivated += (_, _) =>
        {
            if (!_previewMode && IsVisible)
                Hide();
        };

        KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape)
            {
                _previewMode = false;
                Hide();
            }
        };

        Closing += OnWindowClosing;
    }

    public void UpdateSnapshot(DashboardSnapshot snap, bool miniGraphVisible)
    {
        _backdrop = snap.Settings.Backdrop;
        _theme = snap.Settings.Theme;
        bool isDark = string.Equals(snap.EffectiveTheme, "dark", StringComparison.OrdinalIgnoreCase);

        var nextApp = (_backdrop, _theme, snap.Settings.ThemePreset, isDark, snap.Settings.FrostOpacityPercent);
        if (_lastAppearance != nextApp)
        {
            _lastAppearance = nextApp;
            if (IsLoaded)
                DwmBackdropHelper.ApplyBackdrop(this, _backdrop, _theme);
            ApplyPresetPalette(snap.Settings.ThemePreset, isDark, snap.Settings.FrostOpacityPercent);
        }

        string sourceLabel = snap.IsEtwKernelActive ? "ETW" : snap.IsServiceConnected ? "Service" : "Monitor";
        SubtitleText.Text = $"{sourceLabel} · {snap.FirewallMode} · {snap.SecurityScore}%";

        ScoreText.Text = snap.SecurityStatusLabel;
        var scoreColor = snap.FirewallMode == FirewallMode.LockdownAll || snap.SecurityScore < 55
            ? MediaColor.FromRgb(251, 113, 133)
            : snap.SecurityScore < 80
                ? MediaColor.FromRgb(251, 191, 36)
                : MediaColor.FromRgb(52, 211, 153);
        ScorePill.Background = new SolidBrush(MediaColor.FromArgb(isDark ? (byte)46 : (byte)36, scoreColor.R, scoreColor.G, scoreColor.B));
        ScorePill.BorderBrush = new SolidBrush(MediaColor.FromArgb(110, scoreColor.R, scoreColor.G, scoreColor.B));
        ScoreText.Foreground = isDark
            ? new SolidBrush(scoreColor)
            : new SolidBrush(MediaColor.FromRgb((byte)(scoreColor.R * 0.55), (byte)(scoreColor.G * 0.55), (byte)(scoreColor.B * 0.55)));

        var unit = snap.Settings.SpeedUnit;
        DownloadText.Text = $"↓ {TrayIconManager.FormatRate(snap.DownloadBytesPerSec, unit)}";
        UploadText.Text = $"↑ {TrayIconManager.FormatRate(snap.UploadBytesPerSec, unit)}";

        var topApp = snap.Apps.FirstOrDefault(a => !a.IsBlocked && a.ActiveConnections > 0)?.Name ?? "Network Idle";
        TopAppText.Text = topApp;

        MiniGraphStateText.Text = miniGraphVisible ? "Visible" : "Hidden";
        UpdateTileHighlight(BtnMiniGraph, MiniGraphStateText, miniGraphVisible);

        bool incognito = snap.Settings.IncognitoMode;
        IncognitoStateText.Text = incognito ? "Paused (ON)" : "Off";
        UpdateTileHighlight(BtnIncognito, IncognitoStateText, incognito);

        bool snoozed = snap.IsAlertsSnoozed;
        if (snoozed)
        {
            long remMin = Math.Max(1, (snap.Settings.AlertsSnoozedUntilUnixMs - DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()) / 60000);
            SnoozeStateText.Text = $"Snoozed ({remMin}m)";
        }
        else
        {
            SnoozeStateText.Text = "Click for 1h";
        }
        UpdateTileHighlight(BtnSnooze, SnoozeStateText, snoozed);

        ThemeStateText.Text = snap.Settings.Theme == ThemePreference.System
            ? $"System ({(isDark ? "Dark" : "Light")})"
            : isDark ? "Dark Glass" : "Light Glass";

        _activeProfile = snap.ActiveFirewallProfile;
        StyleProfilePill(ProfDefault, string.Equals(_activeProfile, "Default", StringComparison.OrdinalIgnoreCase));
        StyleProfilePill(ProfHome, string.Equals(_activeProfile, "Home", StringComparison.OrdinalIgnoreCase));
        StyleProfilePill(ProfPublic, string.Equals(_activeProfile, "Public", StringComparison.OrdinalIgnoreCase));
        StyleProfilePill(ProfWork, string.Equals(_activeProfile, "Work", StringComparison.OrdinalIgnoreCase));

        int blockedCount = snap.FirewallRules.Count(r => r.IsBlocked && string.Equals(r.ProfileName, snap.ActiveFirewallProfile, StringComparison.OrdinalIgnoreCase));
        NavBlockedCount.Text = $"{blockedCount} blocked";

        NavAlertCount.Text = snap.UnreadAlertCount.ToString();
        NavAlertChip.Visibility = snap.UnreadAlertCount > 0 ? Visibility.Visible : Visibility.Collapsed;

        int onlineLan = snap.LanDevices.Count(d => d.IsOnline);
        NavLanCount.Text = onlineLan == 1 ? "1 online" : $"{onlineLan} online";
        NavAboutVersion.Text = $"v{snap.AppVersion}";
        FooterCreditText.Text = $"GlassGuard v{snap.AppVersion} · Created by Rahmat Rezaei";

        _lastSamples = snap.Samples ?? Array.Empty<TrafficSample>();
        RenderSparkline(_lastSamples);

        bool lockdown = snap.FirewallMode == FirewallMode.LockdownAll;
        LockdownBtnText.Text = lockdown ? "Exit Lockdown" : "Lockdown All";
        if (lockdown)
        {
            BtnLockdown.Background = new SolidBrush(MediaColor.FromArgb(88, 225, 29, 72));
            BtnLockdown.BorderBrush = new SolidBrush(MediaColor.FromArgb(180, 244, 63, 94));
        }
        else
        {
            BtnLockdown.ClearValue(BackgroundProperty);
            BtnLockdown.ClearValue(BorderBrushProperty);
        }

        BtnLockUi.Visibility = snap.HasUiLock ? Visibility.Visible : Visibility.Collapsed;
        BtnElevate.Visibility = snap.IsElevated || snap.IsServiceConnected ? Visibility.Collapsed : Visibility.Visible;
    }

    public void ShowNearCursor()
    {
        _previewMode = false;
        PrepareForPositioning();

        var mousePx = System.Windows.Forms.Control.MousePosition;
        var screen = System.Windows.Forms.Screen.FromPoint(mousePx);
        var workPx = screen.WorkingArea;

        var fromDevice = PresentationSource.FromVisual(this)?.CompositionTarget?.TransformFromDevice ?? Matrix.Identity;
        var cursorDip = fromDevice.Transform(new System.Windows.Point(mousePx.X, mousePx.Y));
        var workTopLeft = fromDevice.Transform(new System.Windows.Point(workPx.Left, workPx.Top));
        var workBottomRight = fromDevice.Transform(new System.Windows.Point(workPx.Right, workPx.Bottom));

        double w = ActualWidth > 0 ? ActualWidth : Width;
        double h = ActualHeight > 0 ? ActualHeight : 430;

        double targetLeft = cursorDip.X - w * 0.5;
        double targetTop = cursorDip.Y - h - 10;

        Left = Math.Clamp(targetLeft, workTopLeft.X + 8, workBottomRight.X - w - 8);
        Top = Math.Clamp(targetTop, workTopLeft.Y + 8, workBottomRight.Y - h - 8);

        Opacity = 1;
        Activate();
    }

    public void ShowPreview()
    {
        _previewMode = true;
        PrepareForPositioning();

        var work = SystemParameters.WorkArea;
        double w = ActualWidth > 0 ? ActualWidth : Width;
        double h = ActualHeight > 0 ? ActualHeight : 430;
        Left = Math.Max(work.Left + 12, work.Right - w - 24);
        Top = Math.Max(work.Top + 12, work.Bottom - h - 24);

        Opacity = 1;
        Activate();
    }

    public void ForceClose()
    {
        _allowRealClose = true;
        Close();
    }

    private void PrepareForPositioning()
    {
        if (!IsVisible)
        {
            Opacity = 0;
            Show();
        }
        UpdateLayout();
    }

    private void UpdateTileHighlight(System.Windows.Controls.Button btn, TextBlock subLabel, bool active)
    {
        if (active)
        {
            btn.Background = Resources["AccentSoftBg"] as MediaBrush;
            btn.BorderBrush = Resources["AccentBrush"] as MediaBrush;
            subLabel.Foreground = Resources["AccentBrush"] as MediaBrush;
        }
        else
        {
            btn.ClearValue(BackgroundProperty);
            btn.ClearValue(BorderBrushProperty);
            subLabel.Foreground = Resources["TextMuted"] as MediaBrush;
        }
    }

    private void StyleProfilePill(System.Windows.Controls.Button pill, bool active)
    {
        if (active)
        {
            pill.Background = Resources["AccentSoftBg"] as MediaBrush;
            pill.BorderBrush = Resources["AccentBrush"] as MediaBrush;
            pill.Foreground = Resources["AccentBrush"] as MediaBrush;
        }
        else
        {
            pill.ClearValue(BackgroundProperty);
            pill.ClearValue(BorderBrushProperty);
            pill.Foreground = Resources["TextMuted"] as MediaBrush;
        }
    }

    private static SolidBrush FrozenBrush(MediaColor c)
    {
        var b = new SolidBrush(c);
        b.Freeze();
        return b;
    }

    private static LinearGradientBrush FrozenGradient(MediaColor c1, MediaColor c2, System.Windows.Point p1, System.Windows.Point p2)
    {
        var g = new LinearGradientBrush(c1, c2, p1, p2);
        g.Freeze();
        return g;
    }

    private static LinearGradientBrush FrozenGradient(MediaColor c1, MediaColor c2, double angle)
    {
        var g = new LinearGradientBrush(c1, c2, angle);
        g.Freeze();
        return g;
    }

    private void ApplyPresetPalette(ThemePreset preset, bool isDark, int frostPercent)
    {
        var (accent, accent2, shellTop, shellBot) = preset switch
        {
            ThemePreset.CrystalObsidian => isDark
                ? (MediaColor.FromRgb(56, 189, 248), MediaColor.FromRgb(129, 140, 248), MediaColor.FromRgb(16, 22, 36), MediaColor.FromRgb(22, 32, 52))
                : (MediaColor.FromRgb(2, 132, 199), MediaColor.FromRgb(79, 70, 229), MediaColor.FromRgb(242, 248, 255), MediaColor.FromRgb(229, 241, 255)),
            ThemePreset.AuraAmethyst => isDark
                ? (MediaColor.FromRgb(192, 132, 252), MediaColor.FromRgb(244, 114, 182), MediaColor.FromRgb(24, 16, 39), MediaColor.FromRgb(38, 22, 62))
                : (MediaColor.FromRgb(147, 51, 234), MediaColor.FromRgb(219, 39, 119), MediaColor.FromRgb(249, 245, 255), MediaColor.FromRgb(241, 233, 254)),
            ThemePreset.EmeraldGraphite => isDark
                ? (MediaColor.FromRgb(45, 212, 191), MediaColor.FromRgb(52, 211, 153), MediaColor.FromRgb(14, 24, 24), MediaColor.FromRgb(19, 36, 34))
                : (MediaColor.FromRgb(13, 148, 136), MediaColor.FromRgb(5, 150, 105), MediaColor.FromRgb(240, 253, 250), MediaColor.FromRgb(224, 247, 242)),
            ThemePreset.MidnightSapphire => isDark
                ? (MediaColor.FromRgb(96, 165, 250), MediaColor.FromRgb(129, 140, 248), MediaColor.FromRgb(15, 23, 42), MediaColor.FromRgb(24, 36, 66))
                : (MediaColor.FromRgb(37, 99, 235), MediaColor.FromRgb(79, 70, 229), MediaColor.FromRgb(241, 246, 255), MediaColor.FromRgb(228, 237, 255)),
            _ => isDark // LuminaSand
                ? (MediaColor.FromRgb(251, 146, 60), MediaColor.FromRgb(250, 204, 21), MediaColor.FromRgb(30, 22, 18), MediaColor.FromRgb(42, 29, 22))
                : (MediaColor.FromRgb(234, 88, 12), MediaColor.FromRgb(217, 119, 6), MediaColor.FromRgb(253, 248, 243), MediaColor.FromRgb(248, 236, 224))
        };

        byte shellAlpha = isDark
            ? (byte)Math.Clamp(188 + frostPercent * 0.52, 190, 244)
            : (byte)Math.Clamp(214 + frostPercent * 0.36, 214, 248);

        RootShell.Background = FrozenGradient(
            MediaColor.FromArgb(shellAlpha, shellTop.R, shellTop.G, shellTop.B),
            MediaColor.FromArgb(shellAlpha, shellBot.R, shellBot.G, shellBot.B),
            new System.Windows.Point(0, 0),
            new System.Windows.Point(1, 1));

        RootShell.BorderBrush = FrozenBrush(isDark
            ? MediaColor.FromArgb(72, accent.R, accent.G, accent.B)
            : MediaColor.FromArgb(60, accent.R, accent.G, accent.B));

        BrandBadge.Background = FrozenGradient(accent, accent2, 45);

        Resources["AccentBrush"] = FrozenBrush(accent);
        Resources["AccentSoftBg"] = FrozenBrush(MediaColor.FromArgb(isDark ? (byte)46 : (byte)32, accent.R, accent.G, accent.B));
        Resources["TextMain"] = FrozenBrush(isDark ? MediaColor.FromRgb(248, 250, 252) : MediaColor.FromRgb(15, 23, 42));
        Resources["TextMuted"] = FrozenBrush(isDark ? MediaColor.FromArgb(196, 216, 226, 238) : MediaColor.FromRgb(71, 85, 105));
        Resources["TileBg"] = FrozenBrush(isDark ? MediaColor.FromArgb(26, 255, 255, 255) : MediaColor.FromArgb(150, 255, 255, 255));
        Resources["TileHoverBg"] = FrozenBrush(isDark ? MediaColor.FromArgb(46, 255, 255, 255) : MediaColor.FromArgb(215, 255, 255, 255));
        Resources["TelemetryBg"] = FrozenBrush(isDark ? MediaColor.FromArgb(48, 0, 0, 0) : MediaColor.FromArgb(135, 255, 255, 255));
        Resources["RimBorder"] = FrozenBrush(isDark ? MediaColor.FromArgb(46, 255, 255, 255) : MediaColor.FromArgb(52, 15, 23, 42));
        Resources["EmeraldBrush"] = FrozenBrush(isDark ? MediaColor.FromRgb(52, 211, 153) : MediaColor.FromRgb(5, 150, 105));
        Resources["AmberBrush"] = FrozenBrush(isDark ? MediaColor.FromRgb(251, 191, 36) : MediaColor.FromRgb(180, 83, 9));
        Resources["RoseBrush"] = FrozenBrush(isDark ? MediaColor.FromRgb(251, 113, 133) : MediaColor.FromRgb(225, 29, 72));

        var sky = isDark ? MediaColor.FromRgb(56, 189, 248) : MediaColor.FromRgb(2, 132, 199);
        Resources["SkyBrush"] = FrozenBrush(sky);
        Resources["DlFillBrush"] = FrozenGradient(
            MediaColor.FromArgb(isDark ? (byte)64 : (byte)48, sky.R, sky.G, sky.B),
            MediaColor.FromArgb(0, sky.R, sky.G, sky.B),
            new System.Windows.Point(0, 0),
            new System.Windows.Point(0, 1));
        Resources["RoseSoftBg"] = FrozenBrush(MediaColor.FromArgb(isDark ? (byte)42 : (byte)28, 244, 63, 94));
        Resources["RoseBorderBrush"] = FrozenBrush(MediaColor.FromArgb(isDark ? (byte)110 : (byte)96, 244, 63, 94));
    }

    private void RenderSparkline(IReadOnlyList<TrafficSample> samples)
    {
        double w = SparkCanvas.ActualWidth > 4 ? SparkCanvas.ActualWidth : 264.0;
        double h = 28.0;

        var pts = samples is { Count: > 0 }
            ? samples.TakeLast(24).ToList()
            : new List<TrafficSample>();

        if (pts.Count == 0)
        {
            pts.Add(new TrafficSample());
            pts.Add(new TrafficSample());
        }
        else if (pts.Count == 1)
        {
            pts.Insert(0, new TrafficSample());
        }

        double peakMbps = pts.Max(s => Math.Max(s.DownloadBps, s.UploadBps) / 1_000_000.0);
        double maxMbps = Math.Max(peakMbps * 1.15, 0.1);

        var dlPoints = new PointCollection(pts.Count);
        var ulPoints = new PointCollection(pts.Count);
        var fillPoints = new PointCollection(pts.Count + 2) { new System.Windows.Point(0, h) };

        for (int i = 0; i < pts.Count; i++)
        {
            double x = i * w / Math.Max(1, pts.Count - 1);
            double dlMbps = pts[i].DownloadBps / 1_000_000.0;
            double ulMbps = pts[i].UploadBps / 1_000_000.0;

            double dlY = Math.Clamp(h - (dlMbps / maxMbps) * (h - 3.0), 2.0, h - 1.0);
            double ulY = Math.Clamp(h - (ulMbps / maxMbps) * (h - 3.0), 2.0, h - 1.0);

            var dlPt = new System.Windows.Point(x, dlY);
            dlPoints.Add(dlPt);
            fillPoints.Add(dlPt);
            ulPoints.Add(new System.Windows.Point(x, ulY));
        }

        fillPoints.Add(new System.Windows.Point(w, h));

        DlSparkLine.Points = dlPoints;
        DlFillPolygon.Points = fillPoints;
        UlSparkLine.Points = ulPoints;
    }

    private void OnMiniGraphClick(object sender, RoutedEventArgs e)
    {
        MiniGraphToggleRequested?.Invoke();
        DismissAfterAction();
    }

    private void OnIncognitoClick(object sender, RoutedEventArgs e)
    {
        IncognitoToggleRequested?.Invoke();
        DismissAfterAction();
    }

    private void OnSnoozeClick(object sender, RoutedEventArgs e)
    {
        SnoozeToggleRequested?.Invoke();
        DismissAfterAction();
    }

    private void OnThemeClick(object sender, RoutedEventArgs e)
    {
        ThemeToggleRequested?.Invoke();
    }

    private void OnProfileClick(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.Button { Tag: string prof })
            ProfileSwitchRequested?.Invoke(prof);
    }

    private void OnNavigateClick(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.Button { Tag: string page })
        {
            DismissAfterAction();
            NavigateRequested?.Invoke(page);
        }
    }

    private void OnLockdownClick(object sender, RoutedEventArgs e)
    {
        LockdownToggleRequested?.Invoke();
        DismissAfterAction();
    }

    private void OnLockUiClick(object sender, RoutedEventArgs e)
    {
        DismissAfterAction();
        LockUiRequested?.Invoke();
    }

    private void OnElevateClick(object sender, RoutedEventArgs e)
    {
        DismissAfterAction();
        ElevateRequested?.Invoke();
    }

    private void OnExitClick(object sender, RoutedEventArgs e)
    {
        DismissAfterAction();
        ExitRequested?.Invoke();
    }

    private void DismissAfterAction()
    {
        _previewMode = false;
        Hide();
    }

    private void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        if (!_allowRealClose)
        {
            e.Cancel = true;
            Hide();
        }
    }
}

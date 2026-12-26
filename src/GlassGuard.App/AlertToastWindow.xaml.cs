using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using GlassGuard.App.Helpers;
using GlassGuard.Core.Models;
using MediaColor = System.Windows.Media.Color;
using SolidBrush = System.Windows.Media.SolidColorBrush;

namespace GlassGuard.App;

public partial class AlertToastWindow : Window
{
    private readonly DispatcherTimer _countdownTimer;
    private BackdropMaterial _backdrop = BackdropMaterial.Acrylic;
    private ThemePreference _theme = ThemePreference.System;
    private bool _allowRealClose;
    private bool _stickyPreview;
    private bool _ringHovered;
    private string _baseTimeText = "";
    private double _remainingMs = 5000;
    private DateTimeOffset _lastTickUtc;
    private TimeSpan _totalDuration = TimeSpan.FromSeconds(5);

    private string _appKey = "";
    private string _appName = "";
    private string _exePath = "";
    private bool _isAskPrompt;
    private string _targetPage = "alerts";
    private string? _inspectAppKey;
    private (BackdropMaterial Backdrop, ThemePreference Theme, ThemePreset Preset, bool IsDark, int Frost)? _lastAppearance;
    private double _lastRenderedFraction = -1;
    private int _lastRenderedSec = -1;
    private bool _lastRenderedHover;

    public event Action<string, string, string>? BlockAppRequested;
    public event Action<string, bool>? ResolveAskRequested;
    public event Action<string, string?>? CheckAlertRequested;
    public event Action<int>? SnoozeRequested;

    public bool IsActiveAskPrompt => IsVisible && _isAskPrompt;

    public AlertToastWindow()
    {
        InitializeComponent();
        ApplyThemePalette(ThemePreset.LuminaSand, true, 52);

        SourceInitialized += (_, _) =>
        {
            DwmBackdropHelper.AttachFramelessDwmHost(this, allowResize: false, _backdrop, _theme);
        };

        Closing += (_, e) =>
        {
            if (!_allowRealClose)
            {
                e.Cancel = true;
                Hide();
            }
        };

        _countdownTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(80) };
        _countdownTimer.Tick += OnCountdownTick;
    }

    public void ForceClose()
    {
        _countdownTimer.Stop();
        _allowRealClose = true;
        Close();
    }

    public void ApplyAppearance(DashboardSnapshot snap)
    {
        _backdrop = snap.Settings.Backdrop;
        _theme = snap.Settings.Theme;
        bool isDark = string.Equals(snap.EffectiveTheme, "dark", StringComparison.OrdinalIgnoreCase);
        var nextApp = (_backdrop, _theme, snap.Settings.ThemePreset, isDark, snap.Settings.FrostOpacityPercent);
        if (_lastAppearance == nextApp)
            return;

        _lastAppearance = nextApp;
        if (IsLoaded)
            DwmBackdropHelper.ApplyBackdrop(this, _backdrop, _theme);
        ApplyThemePalette(snap.Settings.ThemePreset, isDark, snap.Settings.FrostOpacityPercent);
    }

    public void ShowAlert(SecurityAlertRecord alert, DashboardSnapshot snap)
    {
        ApplyAppearance(snap);

        _stickyPreview = false;
        _isAskPrompt = false;
        _appKey = alert.AppKey ?? "";
        _appName = alert.AppName ?? "App";
        _exePath = alert.ExecutablePath ?? "";

        bool canBlock = !string.IsNullOrWhiteSpace(_appKey) &&
                        !string.IsNullOrWhiteSpace(_exePath) &&
                        !string.Equals(_exePath, "System", StringComparison.OrdinalIgnoreCase) &&
                        File.Exists(_exePath);

        _targetPage = alert.Kind switch
        {
            AlertKind.NewLanDevice => "things",
            AlertKind.DataPlanLimit or AlertKind.SpeedLimitExceeded => "usage",
            _ when canBlock => "dashboard",
            _ => "alerts"
        };
        _inspectAppKey = canBlock ? _appKey : null;

        SeverityText.Text = alert.Kind switch
        {
            AlertKind.FirstConnection => "FIRST CONNECTION",
            AlertKind.BinaryChanged => "BINARY CHANGED",
            AlertKind.VirusTotalThreat => "THREAT INTEL",
            AlertKind.NewLanDevice => "NEW LAN DEVICE",
            AlertKind.SpeedLimitExceeded => "SPEED LIMIT",
            AlertKind.DataPlanLimit => "DATA PLAN",
            AlertKind.ArpSpoof => "ARP SPOOF ALERT",
            AlertKind.WifiEvilTwin => "WI-FI EVIL TWIN",
            AlertKind.RdpIncoming => "INCOMING RDP/VNC",
            AlertKind.WebcamMicAccess => "CAM / MIC ACCESS",
            _ => alert.Severity.ToString().ToUpperInvariant()
        };

        StyleSeverityPill(alert.Severity);
        TitleText.Text = alert.Title;
        DetailText.Text = alert.Detail;
        _baseTimeText = $"{alert.TimestampUtc.ToLocalTime():HH:mm} · 5s";
        TimeText.Text = _baseTimeText;

        BtnAllow.Visibility = Visibility.Collapsed;
        BtnBlock.Visibility = canBlock ? Visibility.Visible : Visibility.Collapsed;
        CheckBtnText.Text = canBlock ? "Check" : "Open Details";

        LoadAppOrBrandIcon(_appKey);
        PresentToast(TimeSpan.FromSeconds(5));
    }

    public void ShowAskToConnect(AskToConnectRequest ask, DashboardSnapshot snap)
    {
        ApplyAppearance(snap);

        _stickyPreview = false;
        _isAskPrompt = true;
        _appKey = ask.AppKey;
        _appName = ask.AppName;
        _exePath = ask.ExecutablePath;
        _targetPage = "dashboard";
        _inspectAppKey = ask.AppKey;

        SeverityText.Text = "ASK TO CONNECT";
        StyleSeverityPill(AlertSeverity.Medium);
        TitleText.Text = $"{ask.AppName} ({ask.SignatureState}) wants network access";
        DetailText.Text = $"Destination: {ask.RemoteHost} · Protocol: {ask.Protocol}\n{ask.ExecutablePath}";
        _baseTimeText = "Action needed · 10s";
        TimeText.Text = _baseTimeText;

        BtnAllow.Visibility = Visibility.Visible;
        BtnBlock.Visibility = Visibility.Visible;
        CheckBtnText.Text = "Check";

        LoadAppOrBrandIcon(_appKey);
        PresentToast(TimeSpan.FromSeconds(10));
    }

    public void ShowDemoToast(DashboardSnapshot snap)
    {
        var sampleApp = snap.Apps.FirstOrDefault(a =>
            !a.IsBlocked &&
            !string.IsNullOrWhiteSpace(a.ExecutablePath) &&
            !string.Equals(a.ExecutablePath, "System", StringComparison.OrdinalIgnoreCase));

        var demoAlert = new SecurityAlertRecord
        {
            Id = 0,
            TimestampUtc = DateTimeOffset.UtcNow,
            Severity = AlertSeverity.Medium,
            Kind = AlertKind.FirstConnection,
            Title = sampleApp is not null
                ? $"First network activity: {sampleApp.Name}"
                : "First network activity: Example Application",
            AppName = sampleApp?.Name ?? "Example Application",
            Detail = sampleApp is not null
                ? $"Connecting to {sampleApp.PrimaryHost} via {sampleApp.PrimaryProtocol} ({sampleApp.ExecutablePath})."
                : "Outbound HTTPS connection detected for review.",
            AppKey = sampleApp?.AppKey ?? "",
            ExecutablePath = sampleApp?.ExecutablePath ?? ""
        };

        ShowAlert(demoAlert, snap);
        _stickyPreview = true;
    }

    private void PresentToast(TimeSpan duration)
    {
        _totalDuration = duration;
        _remainingMs = duration.TotalMilliseconds;
        _lastTickUtc = DateTimeOffset.UtcNow;

        if (!IsVisible)
        {
            Opacity = 0;
            Show();
        }
        UpdateLayout();

        var work = SystemParameters.WorkArea;
        double w = ActualWidth > 0 ? ActualWidth : Width;
        double h = ActualHeight > 0 ? ActualHeight : 165;
        Left = Math.Max(work.Left + 12, work.Right - w - 16);
        Top = Math.Max(work.Top + 12, work.Bottom - h - 16);

        int totalSeconds = (int)Math.Ceiling(duration.TotalSeconds);
        UpdateCountdownRing(1.0, totalSeconds, _ringHovered);
        Opacity = 1;
        _countdownTimer.Start();
    }

    private void OnCountdownTick(object? sender, EventArgs e)
    {
        var now = DateTimeOffset.UtcNow;
        double totalMs = Math.Max(1.0, _totalDuration.TotalMilliseconds);
        double fraction = Math.Clamp(_remainingMs / totalMs, 0.0, 1.0);
        int secondsLeft = (int)Math.Ceiling(_remainingMs / 1000.0);

        if (_stickyPreview)
        {
            _lastTickUtc = now;
            TimeText.Text = _baseTimeText;
            UpdateCountdownRing(fraction, secondsLeft, _ringHovered);
            return;
        }

        if (IsMouseOver)
        {
            _lastTickUtc = now;
            TimeText.Text = string.IsNullOrEmpty(_baseTimeText) ? "Paused" : $"{_baseTimeText} · Paused";
            UpdateCountdownRing(fraction, secondsLeft, _ringHovered);
            return;
        }

        TimeText.Text = _baseTimeText;
        double elapsed = Math.Max(0, (now - _lastTickUtc).TotalMilliseconds);
        _lastTickUtc = now;
        _remainingMs -= elapsed;

        if (_remainingMs <= 0)
        {
            UpdateCountdownRing(0, 0, _ringHovered);
            _countdownTimer.Stop();
            Hide();
            return;
        }

        fraction = Math.Clamp(_remainingMs / totalMs, 0.0, 1.0);
        secondsLeft = (int)Math.Ceiling(_remainingMs / 1000.0);
        UpdateCountdownRing(fraction, secondsLeft, _ringHovered);
    }

    private void OnDismissRingMouseEnter(object sender, System.Windows.Input.MouseEventArgs e)
    {
        _ringHovered = true;
        CountdownSecText.Text = "✕";
    }

    private void OnDismissRingMouseLeave(object sender, System.Windows.Input.MouseEventArgs e)
    {
        _ringHovered = false;
        int secondsLeft = Math.Max(0, (int)Math.Ceiling(_remainingMs / 1000.0));
        CountdownSecText.Text = secondsLeft.ToString();
    }

    private void UpdateCountdownRing(double fraction, int secondsLeft, bool showDismissGlyph)
    {
        int clampedSec = Math.Max(0, secondsLeft);
        if (Math.Abs(fraction - _lastRenderedFraction) < 0.002 &&
            clampedSec == _lastRenderedSec &&
            showDismissGlyph == _lastRenderedHover)
        {
            return;
        }
        _lastRenderedFraction = fraction;
        _lastRenderedSec = clampedSec;
        _lastRenderedHover = showDismissGlyph;

        CountdownSecText.Text = showDismissGlyph ? "✕" : clampedSec.ToString();

        if (fraction <= 0.01)
        {
            CountdownRingPath.Data = Geometry.Empty;
            return;
        }

        const double center = 14.0;
        const double radius = 11.0;
        double angleDeg = Math.Clamp(fraction, 0.0, 1.0) * 359.5;
        double rad = (angleDeg - 90.0) * Math.PI / 180.0;
        double endX = center + radius * Math.Cos(rad);
        double endY = center + radius * Math.Sin(rad);

        var arc = new ArcSegment(
            new System.Windows.Point(endX, endY),
            new System.Windows.Size(radius, radius),
            0,
            angleDeg > 180.0,
            SweepDirection.Clockwise,
            true);

        var figure = new PathFigure(
            new System.Windows.Point(center, center - radius),
            new PathSegment[] { arc },
            false);

        var geometry = new PathGeometry(new[] { figure });
        geometry.Freeze();
        CountdownRingPath.Data = geometry;
    }

    private void LoadAppOrBrandIcon(string? appKey)
    {
        string? iconPath = AppIconCache.GetIconPath(appKey);
        if (!string.IsNullOrEmpty(iconPath) && File.Exists(iconPath))
        {
            try
            {
                var bmp = new BitmapImage();
                bmp.BeginInit();
                bmp.CacheOption = BitmapCacheOption.OnLoad;
                bmp.UriSource = new Uri(iconPath, UriKind.Absolute);
                bmp.EndInit();
                bmp.Freeze();
                AppIconImage.Source = bmp;
                AppIconImage.Visibility = Visibility.Visible;
                FallbackBadge.Visibility = Visibility.Collapsed;
                return;
            }
            catch { }
        }

        AppIconImage.Visibility = Visibility.Collapsed;
        FallbackBadge.Visibility = Visibility.Visible;
    }

    private void StyleSeverityPill(AlertSeverity sev)
    {
        bool isDark = string.Equals(DwmBackdropHelper.ResolveIsDark(_theme) ? "dark" : "light", "dark", StringComparison.Ordinal);
        var c = sev switch
        {
            AlertSeverity.High => MediaColor.FromRgb(244, 63, 94),
            AlertSeverity.Medium => MediaColor.FromRgb(245, 158, 11),
            _ => MediaColor.FromRgb(56, 189, 248)
        };
        SeverityPill.Background = new SolidBrush(MediaColor.FromArgb(isDark ? (byte)46 : (byte)34, c.R, c.G, c.B));
        SeverityPill.BorderBrush = new SolidBrush(MediaColor.FromArgb(125, c.R, c.G, c.B));
        SeverityText.Foreground = isDark
            ? new SolidBrush(c)
            : new SolidBrush(MediaColor.FromRgb((byte)(c.R * 0.55), (byte)(c.G * 0.55), (byte)(c.B * 0.55)));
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

    private void ApplyThemePalette(ThemePreset preset, bool isDark, int frostPercent)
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
            _ => isDark
                ? (MediaColor.FromRgb(251, 146, 60), MediaColor.FromRgb(250, 204, 21), MediaColor.FromRgb(30, 22, 18), MediaColor.FromRgb(42, 29, 22))
                : (MediaColor.FromRgb(234, 88, 12), MediaColor.FromRgb(217, 119, 6), MediaColor.FromRgb(253, 248, 243), MediaColor.FromRgb(248, 236, 224))
        };

        byte shellAlpha = isDark
            ? (byte)Math.Clamp(196 + frostPercent * 0.45, 196, 246)
            : (byte)Math.Clamp(220 + frostPercent * 0.30, 220, 248);

        RootShell.Background = FrozenGradient(
            MediaColor.FromArgb(shellAlpha, shellTop.R, shellTop.G, shellTop.B),
            MediaColor.FromArgb(shellAlpha, shellBot.R, shellBot.G, shellBot.B),
            new System.Windows.Point(0, 0),
            new System.Windows.Point(1, 1));

        RootShell.BorderBrush = FrozenBrush(isDark
            ? MediaColor.FromArgb(80, accent.R, accent.G, accent.B)
            : MediaColor.FromArgb(65, accent.R, accent.G, accent.B));

        FallbackBadge.Background = FrozenGradient(accent, accent2, 45);

        Resources["AccentBrush"] = FrozenBrush(accent);
        Resources["TextMain"] = FrozenBrush(isDark ? MediaColor.FromRgb(248, 250, 252) : MediaColor.FromRgb(15, 23, 42));
        Resources["TextMuted"] = FrozenBrush(isDark ? MediaColor.FromArgb(196, 216, 226, 238) : MediaColor.FromRgb(71, 85, 105));
        Resources["TileBg"] = FrozenBrush(isDark ? MediaColor.FromArgb(30, 255, 255, 255) : MediaColor.FromArgb(165, 255, 255, 255));
        Resources["TileHoverBg"] = FrozenBrush(isDark ? MediaColor.FromArgb(52, 255, 255, 255) : MediaColor.FromArgb(225, 255, 255, 255));
        Resources["TelemetryBg"] = FrozenBrush(isDark ? MediaColor.FromArgb(50, 0, 0, 0) : MediaColor.FromArgb(120, 15, 23, 42));
        Resources["RimBorder"] = FrozenBrush(isDark ? MediaColor.FromArgb(52, 255, 255, 255) : MediaColor.FromArgb(52, 15, 23, 42));
        Resources["EmeraldBrush"] = FrozenBrush(isDark ? MediaColor.FromRgb(52, 211, 153) : MediaColor.FromRgb(5, 150, 105));
        Resources["EmeraldSoftBg"] = FrozenBrush(MediaColor.FromArgb(isDark ? (byte)36 : (byte)28, 52, 211, 153));
        Resources["EmeraldBorderBrush"] = FrozenBrush(MediaColor.FromArgb(isDark ? (byte)102 : (byte)96, 52, 211, 153));
        Resources["RoseBrush"] = FrozenBrush(isDark ? MediaColor.FromRgb(251, 113, 133) : MediaColor.FromRgb(225, 29, 72));
        Resources["RoseSoftBg"] = FrozenBrush(MediaColor.FromArgb(isDark ? (byte)42 : (byte)28, 244, 63, 94));
        Resources["RoseBorderBrush"] = FrozenBrush(MediaColor.FromArgb(isDark ? (byte)110 : (byte)96, 244, 63, 94));
        Resources["AccentSoftBg"] = FrozenBrush(MediaColor.FromArgb(isDark ? (byte)44 : (byte)30, accent.R, accent.G, accent.B));
    }

    private void OnToastMouseEnter(object sender, System.Windows.Input.MouseEventArgs e) => _lastTickUtc = DateTimeOffset.UtcNow;
    private void OnToastMouseLeave(object sender, System.Windows.Input.MouseEventArgs e) => _lastTickUtc = DateTimeOffset.UtcNow;

    private void OnAllowClick(object sender, RoutedEventArgs e)
    {
        Dismiss();
        if (!string.IsNullOrWhiteSpace(_appKey))
            ResolveAskRequested?.Invoke(_appKey, true);
    }

    private void OnBlockClick(object sender, RoutedEventArgs e)
    {
        Dismiss();
        if (_isAskPrompt && !string.IsNullOrWhiteSpace(_appKey))
            ResolveAskRequested?.Invoke(_appKey, false);
        else if (!string.IsNullOrWhiteSpace(_appKey) && !string.IsNullOrWhiteSpace(_exePath))
            BlockAppRequested?.Invoke(_appKey, _appName, _exePath);
    }

    private void OnCheckClick(object sender, RoutedEventArgs e)
    {
        Dismiss();
        CheckAlertRequested?.Invoke(_targetPage, _inspectAppKey);
    }

    private void OnSnoozeClick(object sender, RoutedEventArgs e)
    {
        Dismiss();
        SnoozeRequested?.Invoke(60);
    }

    private void OnDismissClick(object sender, RoutedEventArgs e) => Dismiss();

    private void Dismiss()
    {
        _stickyPreview = false;
        _countdownTimer.Stop();
        Hide();
    }
}

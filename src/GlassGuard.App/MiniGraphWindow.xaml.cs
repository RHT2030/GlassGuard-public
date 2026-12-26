using System.ComponentModel;
using System.IO;
using System.Text.Json;
using System.Windows;
using GlassGuard.App.Helpers;
using GlassGuard.Core.Models;
using GlassGuard.Core.Utilities;
using Microsoft.Web.WebView2.Core;

namespace GlassGuard.App;

public partial class MiniGraphWindow : Window
{
    private BackdropMaterial _backdrop = BackdropMaterial.Acrylic;
    private ThemePreference _theme = ThemePreference.System;
    private bool _ready;
    private bool _allowRealClose;
    private readonly bool _previewOnly;
    private double? _savedLeft;
    private double? _savedTop;

    public event Action? OpenMainRequested;
    public event Action? ToggleLockdownRequested;
    public event Action? HideRequested;
    public event Action<double, double>? BoundsChanged;

    public MiniGraphWindow(bool previewOnly = false)
    {
        _previewOnly = previewOnly;
        InitializeComponent();
        SourceInitialized += (_, _) =>
        {
            double vLeft = SystemParameters.VirtualScreenLeft;
            double vTop = SystemParameters.VirtualScreenTop;
            double vRight = vLeft + SystemParameters.VirtualScreenWidth;
            double vBottom = vTop + SystemParameters.VirtualScreenHeight;

            if (_savedLeft.HasValue && _savedTop.HasValue &&
                _savedLeft.Value >= vLeft - 20 && _savedLeft.Value <= vRight - 80 &&
                _savedTop.Value >= vTop - 20 && _savedTop.Value <= vBottom - 60)
            {
                Left = _savedLeft.Value;
                Top = _savedTop.Value;
            }
            else
            {
                double left = SystemParameters.WorkArea.Right - Width - 20;
                double top = SystemParameters.WorkArea.Bottom - Height - 20;
                Left = Math.Max(20, left);
                Top = Math.Max(20, top);
            }
            DwmBackdropHelper.AttachFramelessDwmHost(this, allowResize: false, _backdrop, _theme);
        };
        Loaded += async (_, _) => await InitializeAsync();
    }

    public void SetSavedBounds(double? left, double? top)
    {
        _savedLeft = left;
        _savedTop = top;
    }

    public void ApplyAppearance(BackdropMaterial material, ThemePreference theme)
    {
        _backdrop = material;
        _theme = theme;
        DwmBackdropHelper.ApplyBackdrop(this, material, theme);
    }

    public void ForceClose()
    {
        _allowRealClose = true;
        Close();
    }

    private async Task InitializeAsync()
    {
        try
        {
            var env = await MainWindow.GetSharedWebView2EnvironmentAsync(_previewOnly);
            await MiniWebView.EnsureCoreWebView2Async(env);

            var core = MiniWebView.CoreWebView2;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.AreDevToolsEnabled = false;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.IsZoomControlEnabled = false;

            const string pageUrl = "https://app.glassguard.local/minigraph.html";
            core.Settings.AreHostObjectsAllowed = false;
            core.NavigationStarting += (_, args) =>
            {
                if (!string.Equals(args.Uri, pageUrl, StringComparison.Ordinal))
                    args.Cancel = true;
            };
            core.NewWindowRequested += (_, args) => args.Handled = true;

            string wwwroot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
            core.SetVirtualHostNameToFolderMapping("app.glassguard.local", wwwroot, CoreWebView2HostResourceAccessKind.Deny);
            core.WebMessageReceived += (sender, args) =>
            {
                if (string.Equals(args.Source, pageUrl, StringComparison.Ordinal))
                    OnWebMessageReceived(sender, args);
            };
            core.NavigationCompleted += (_, args) => _ready = args.IsSuccess && core.Source == pageUrl;
            core.Navigate(pageUrl);
        }
        catch (Exception ex)
        {
            AppLogger.LogError("MiniGraphWindow.InitializeAsync", ex);
        }
    }

    private void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        try
        {
            using var doc = JsonDocument.Parse(e.WebMessageAsJson);
            string type = doc.RootElement.GetProperty("type").GetString() ?? "";
            switch (type)
            {
                case "window.drag":
                    DwmBackdropHelper.DragWindow(this);
                    BoundsChanged?.Invoke(Left, Top);
                    break;
                case "mini.openMain":
                    OpenMainRequested?.Invoke();
                    break;
                case "mini.toggleLockdown":
                    ToggleLockdownRequested?.Invoke();
                    break;
                case "mini.hide":
                    HideRequested?.Invoke();
                    break;
            }
        }
        catch (Exception ex)
        {
            AppLogger.LogError("MiniGraphWindow.WebMessage", ex);
        }
    }

    public void PushSnapshot(DashboardSnapshot snapshot)
    {
        if (!_ready || MiniWebView.CoreWebView2 is null) return;
        try
        {
            var topApp = snapshot.Apps.FirstOrDefault(a => !a.IsBlocked && a.ActiveConnections > 0)?.Name ?? "Network Idle";
            string json = JsonSerializer.Serialize(new
            {
                type = "mini.snapshot",
                theme = snapshot.EffectiveTheme,
                preset = snapshot.Settings.ThemePreset.ToString(),
                frost = snapshot.Settings.FrostOpacityPercent,
                speedUnit = snapshot.Settings.SpeedUnit.ToString(),
                dlBytesPerSec = snapshot.DownloadBytesPerSec,
                ulBytesPerSec = snapshot.UploadBytesPerSec,
                lockdown = snapshot.FirewallMode == FirewallMode.LockdownAll,
                topApp,
                samples = snapshot.Samples.TakeLast(28).Select(s => new { dl = s.DownloadBps / 1_000_000.0, ul = s.UploadBps / 1_000_000.0 })
            });
            MiniWebView.CoreWebView2.PostWebMessageAsJson(json);
        }
        catch (Exception ex)
        {
            AppLogger.LogError("MiniGraphWindow.PushSnapshot", ex);
        }
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (!_allowRealClose)
        {
            e.Cancel = true;
            Hide();
        }
    }
}

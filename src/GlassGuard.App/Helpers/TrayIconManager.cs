using System.Drawing;
using System.IO;
using System.Windows.Forms;
using GlassGuard.Core.Models;

namespace GlassGuard.App.Helpers;

public sealed class TrayIconManager : IDisposable
{
    private readonly Icon _icon;
    private readonly bool _ownsIcon;
    private readonly NotifyIcon _notifyIcon;
    private string _lastTooltip = "";

    public event Action? OpenRequested;
    public event Action? ContextMenuRequested;

    public TrayIconManager()
    {
        string icoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "GlassGuard.ico");
        _ownsIcon = File.Exists(icoPath);
        _icon = _ownsIcon ? new Icon(icoPath, SystemInformation.SmallIconSize) : SystemIcons.Shield;

        _notifyIcon = new NotifyIcon
        {
            Icon = _icon,
            Text = "GlassGuard — Network Monitor & Firewall",
            Visible = true
        };

        _notifyIcon.MouseUp += (_, e) =>
        {
            if (e.Button == MouseButtons.Right)
                ContextMenuRequested?.Invoke();
            else if (e.Button == MouseButtons.Left)
                OpenRequested?.Invoke();
        };
    }

    public void UpdateTelemetry(double dlBytesPerSec, double ulBytesPerSec, SpeedUnit unit, bool lockdown)
    {
        string text = $"GlassGuard: ↓ {FormatRate(dlBytesPerSec, unit)} · ↑ {FormatRate(ulBytesPerSec, unit)}{(lockdown ? " [LOCKDOWN]" : "")}";
        if (text.Length > 63) text = text[..63];
        if (!string.Equals(text, _lastTooltip, StringComparison.Ordinal))
        {
            _lastTooltip = text;
            _notifyIcon.Text = text;
        }
    }

    public static string FormatRate(double bytesPerSec, SpeedUnit unit)
    {
        if (unit == SpeedUnit.BytesPerSecond)
        {
            if (bytesPerSec < 1024) return $"{bytesPerSec:F0} B/s";
            if (bytesPerSec < 1024 * 1024) return $"{bytesPerSec / 1024.0:F1} KB/s";
            return $"{bytesPerSec / (1024.0 * 1024.0):F2} MB/s";
        }
        double bits = bytesPerSec * 8.0;
        if (bits < 1000) return $"{bits:F0} bps";
        if (bits < 1_000_000) return $"{bits / 1000.0:F1} Kbps";
        return $"{bits / 1_000_000.0:F2} Mbps";
    }

    public void Dispose()
    {
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        if (_ownsIcon) _icon.Dispose();
    }
}

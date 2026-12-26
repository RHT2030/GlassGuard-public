using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using GlassGuard.Core.Models;
using Microsoft.Win32;

namespace GlassGuard.App.Helpers;

public static class DwmBackdropHelper
{
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaSystemBackdropType = 38;

    private const int DwmwcpRound = 2;
    private const int DwmsbtMainWindow = 2;      // Mica
    private const int DwmsbtTransientWindow = 3; // Desktop Acrylic
    private const int DwmsbtTabbedWindow = 4;    // Mica Alt

    private const int WmGetMinMaxInfo = 0x0024;
    private const int WmNcCalcSize = 0x0083;
    private const int WmNcHitTest = 0x0084;
    private const int WmNclButtonDown = 0xA1;
    private const int HtCaption = 0x2;

    private const int HtLeft = 10;
    private const int HtRight = 11;
    private const int HtTop = 12;
    private const int HtTopLeft = 13;
    private const int HtTopRight = 14;
    private const int HtBottom = 15;
    private const int HtBottomLeft = 16;
    private const int HtBottomRight = 17;

    private const uint MonitorDefaultToNearest = 2;

    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoZOrder = 0x0004;
    private const uint SwpFrameChanged = 0x0020;

    [StructLayout(LayoutKind.Sequential)]
    private struct Margins
    {
        public int LeftWidth;
        public int RightWidth;
        public int TopHeight;
        public int BottomHeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PointNative
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MinMaxInfo
    {
        public PointNative ptReserved;
        public PointNative ptMaxSize;
        public PointNative ptMaxPosition;
        public PointNative ptMinTrackSize;
        public PointNative ptMaxTrackSize;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct MonitorInfo
    {
        public int cbSize;
        public Rect rcMonitor;
        public Rect rcWork;
        public uint dwFlags;
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmExtendFrameIntoClientArea(IntPtr hwnd, ref Margins pMarInset);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool IsZoomed(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hWnd, out Rect lpRect);

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint dwFlags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool GetMonitorInfoW(IntPtr hMonitor, ref MonitorInfo lpmi);

    private const int GwlStyle = -16;
    private const long WsMaximizeBox = 0x00010000L;
    private const long WsMinimizeBox = 0x00020000L;
    private const long WsThickFrame = 0x00040000L;

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW", SetLastError = true)]
    private static extern IntPtr GetWindowLongPtr(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW", SetLastError = true)]
    private static extern IntPtr SetWindowLongPtr(IntPtr hWnd, int nIndex, IntPtr dwNewLong);

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int x, int y, int cx, int cy, uint uFlags);

    public static bool IsSystemLightTheme()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            object? val = key?.GetValue("AppsUseLightTheme");
            return val is int i && i == 1;
        }
        catch
        {
            return false;
        }
    }

    public static bool ResolveIsDark(ThemePreference pref) => pref switch
    {
        ThemePreference.Dark => true,
        ThemePreference.Light => false,
        _ => !IsSystemLightTheme()
    };

    public static void AttachFramelessDwmHost(Window window, bool allowResize, BackdropMaterial material, ThemePreference theme)
    {
        IntPtr hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd == IntPtr.Zero) return;

        if (allowResize)
        {
            long style = GetWindowLongPtr(hwnd, GwlStyle).ToInt64();
            style |= WsThickFrame | WsMaximizeBox | WsMinimizeBox;
            SetWindowLongPtr(hwnd, GwlStyle, new IntPtr(style));
        }

        var source = HwndSource.FromHwnd(hwnd);
        if (source is not null)
        {
            if (source.CompositionTarget is not null)
                source.CompositionTarget.BackgroundColor = Colors.Transparent;

            source.AddHook((IntPtr h, int msg, IntPtr wParam, IntPtr lParam, ref bool handled) =>
            {
                if (msg == WmGetMinMaxInfo && lParam != IntPtr.Zero)
                {
                    IntPtr monitor = MonitorFromWindow(h, MonitorDefaultToNearest);
                    if (monitor != IntPtr.Zero)
                    {
                        var mi = new MonitorInfo { cbSize = Marshal.SizeOf<MonitorInfo>() };
                        if (GetMonitorInfoW(monitor, ref mi))
                        {
                            var mmi = Marshal.PtrToStructure<MinMaxInfo>(lParam);
                            mmi.ptMaxPosition.X = Math.Abs(mi.rcWork.Left - mi.rcMonitor.Left);
                            mmi.ptMaxPosition.Y = Math.Abs(mi.rcWork.Top - mi.rcMonitor.Top);
                            mmi.ptMaxSize.X = Math.Abs(mi.rcWork.Right - mi.rcWork.Left);
                            mmi.ptMaxSize.Y = Math.Abs(mi.rcWork.Bottom - mi.rcWork.Top);
                            var dpi = VisualTreeHelper.GetDpi(window);
                            if (window.MinWidth > 0)
                                mmi.ptMinTrackSize.X = (int)Math.Ceiling(window.MinWidth * dpi.DpiScaleX);
                            if (window.MinHeight > 0)
                                mmi.ptMinTrackSize.Y = (int)Math.Ceiling(window.MinHeight * dpi.DpiScaleY);
                            Marshal.StructureToPtr(mmi, lParam, false);
                            handled = true;
                            return IntPtr.Zero;
                        }
                    }
                }

                if (msg == WmNcCalcSize && wParam != IntPtr.Zero)
                {
                    handled = true;
                    return IntPtr.Zero;
                }

                if (msg == WmNcHitTest && allowResize && !IsZoomed(h))
                {
                    int x = (short)(lParam.ToInt64() & 0xFFFF);
                    int y = (short)((lParam.ToInt64() >> 16) & 0xFFFF);
                    if (GetWindowRect(h, out var wr))
                    {
                        const int grip = 6;
                        bool left = x >= wr.Left && x < wr.Left + grip;
                        bool right = x <= wr.Right && x > wr.Right - grip;
                        bool top = y >= wr.Top && y < wr.Top + grip;
                        bool bottom = y <= wr.Bottom && y > wr.Bottom - grip;

                        int hit = (top, bottom, left, right) switch
                        {
                            (true, _, true, _) => HtTopLeft,
                            (true, _, _, true) => HtTopRight,
                            (_, true, true, _) => HtBottomLeft,
                            (_, true, _, true) => HtBottomRight,
                            (true, _, _, _) => HtTop,
                            (_, true, _, _) => HtBottom,
                            (_, _, true, _) => HtLeft,
                            (_, _, _, true) => HtRight,
                            _ => 0
                        };

                        if (hit != 0)
                        {
                            handled = true;
                            return new IntPtr(hit);
                        }
                    }
                }

                return IntPtr.Zero;
            });
        }

        ApplyBackdrop(window, material, theme);
        SetWindowPos(hwnd, IntPtr.Zero, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoZOrder | SwpFrameChanged);
    }

    public static void ApplyBackdrop(Window window, BackdropMaterial material, ThemePreference theme)
    {
        IntPtr hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd == IntPtr.Zero) return;

        var source = HwndSource.FromHwnd(hwnd);
        if (source?.CompositionTarget is not null)
            source.CompositionTarget.BackgroundColor = Colors.Transparent;

        var margins = new Margins { LeftWidth = -1, RightWidth = -1, TopHeight = -1, BottomHeight = -1 };
        _ = DwmExtendFrameIntoClientArea(hwnd, ref margins);

        int dark = ResolveIsDark(theme) ? 1 : 0;
        _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref dark, sizeof(int));

        int corner = DwmwcpRound;
        _ = DwmSetWindowAttribute(hwnd, DwmwaWindowCornerPreference, ref corner, sizeof(int));

        int backdrop = material switch
        {
            BackdropMaterial.Mica => DwmsbtMainWindow,
            BackdropMaterial.MicaAlt => DwmsbtTabbedWindow,
            _ => DwmsbtTransientWindow
        };
        _ = DwmSetWindowAttribute(hwnd, DwmwaSystemBackdropType, ref backdrop, sizeof(int));
    }

    public static void DragWindow(Window window)
    {
        IntPtr hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd == IntPtr.Zero) return;
        ReleaseCapture();
        SendMessage(hwnd, WmNclButtonDown, (IntPtr)HtCaption, IntPtr.Zero);
    }
}

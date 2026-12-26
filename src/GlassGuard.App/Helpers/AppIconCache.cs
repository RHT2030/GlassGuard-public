using System.Collections.Concurrent;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using GlassGuard.Core.Models;

namespace GlassGuard.App.Helpers;

public static class AppIconCache
{
    public static string CacheDir { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "GlassGuard",
        "IconCache");

    private static readonly ConcurrentDictionary<string, bool> HasIconMap = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, byte> QueuedKeys = new(StringComparer.OrdinalIgnoreCase);

    public static event Action? IconsUpdated;

    static AppIconCache()
    {
        try { Directory.CreateDirectory(CacheDir); } catch { }
    }

    public static string SanitizeKey(string? appKey)
    {
        if (string.IsNullOrWhiteSpace(appKey)) return "";
        Span<char> buf = stackalloc char[Math.Min(48, appKey.Length)];
        int n = 0;
        foreach (char c in appKey)
        {
            if (n >= buf.Length) break;
            if (char.IsLetterOrDigit(c) || c is '-' or '_')
                buf[n++] = c;
        }
        return n > 0 ? new string(buf[..n]) : "";
    }

    public static string? GetIconPath(string? appKey)
    {
        string safe = SanitizeKey(appKey);
        if (string.IsNullOrEmpty(safe)) return null;
        string path = Path.Combine(CacheDir, safe + ".png");
        if (File.Exists(path))
        {
            HasIconMap[safe] = true;
            return path;
        }
        return null;
    }

    public static bool HasIcon(string? appKey)
    {
        string safe = SanitizeKey(appKey);
        if (string.IsNullOrEmpty(safe)) return false;
        if (HasIconMap.TryGetValue(safe, out bool cached)) return cached;
        string path = Path.Combine(CacheDir, safe + ".png");
        bool exists = File.Exists(path);
        HasIconMap[safe] = exists;
        return exists;
    }

    public static void EnsureCachedBatch(IEnumerable<AppTrafficSnapshot> apps)
    {
        var pending = new List<(string SafeKey, string ExePath)>();
        foreach (var app in apps)
        {
            string safe = SanitizeKey(app.AppKey);
            if (string.IsNullOrEmpty(safe) || HasIcon(safe)) continue;
            if (string.IsNullOrWhiteSpace(app.ExecutablePath) ||
                string.Equals(app.ExecutablePath, "System", StringComparison.OrdinalIgnoreCase) ||
                app.ExecutablePath.StartsWith(@"\\", StringComparison.Ordinal) ||
                !Path.IsPathFullyQualified(app.ExecutablePath))
            {
                HasIconMap[safe] = false;
                continue;
            }
            if (QueuedKeys.TryAdd(safe, 1))
                pending.Add((safe, app.ExecutablePath));
        }

        if (pending.Count == 0) return;

        _ = Task.Run(() =>
        {
            try { Directory.CreateDirectory(CacheDir); } catch { return; }
            bool anyWritten = false;
            foreach (var (safe, exePath) in pending)
            {
                try
                {
                    if (!File.Exists(exePath))
                    {
                        HasIconMap[safe] = false;
                        continue;
                    }

                    using Icon? icon = Icon.ExtractAssociatedIcon(exePath);
                    if (icon is null)
                    {
                        HasIconMap[safe] = false;
                        continue;
                    }

                    using Bitmap src = icon.ToBitmap();
                    using Bitmap scaled = new(32, 32, PixelFormat.Format32bppArgb);
                    using (Graphics g = Graphics.FromImage(scaled))
                    {
                        g.SmoothingMode = SmoothingMode.AntiAlias;
                        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                        g.Clear(Color.Transparent);
                        g.DrawImage(src, 0, 0, 32, 32);
                    }

                    string target = Path.Combine(CacheDir, safe + ".png");
                    string tmp = Path.Combine(CacheDir, safe + ".tmp");
                    scaled.Save(tmp, ImageFormat.Png);
                    File.Move(tmp, target, overwrite: true);
                    HasIconMap[safe] = true;
                    anyWritten = true;
                }
                catch
                {
                    HasIconMap[safe] = false;
                }
            }

            if (anyWritten)
                IconsUpdated?.Invoke();
        });
    }
}

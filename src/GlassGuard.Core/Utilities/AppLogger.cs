using System.Security.Principal;

namespace GlassGuard.Core.Utilities;

public static class AppLogger
{
    private static readonly object Sync = new();
    private const long MaxLogBytes = 512 * 1024;
    private static readonly Lazy<string> LogFilePath = new(ResolveLogPath);

    public static string CurrentLogPath => LogFilePath.Value;

    public static void LogInfo(string message) => WriteLine("INFO", message);

    public static void LogError(string context, Exception? ex)
    {
        string detail = ex is null ? "" : $" | {ex.GetType().Name}: {ex.Message}";
        WriteLine("ERROR", $"{context}{detail}");
    }

    private static void WriteLine(string level, string text)
    {
        try
        {
            string path = LogFilePath.Value;
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);

            string line = $"[{DateTimeOffset.Now:O}] [{level}] {text}{Environment.NewLine}";
            lock (Sync)
            {
                if (File.Exists(path) && new FileInfo(path).Length > MaxLogBytes)
                {
                    string prev = path + ".1";
                    if (File.Exists(prev)) File.Delete(prev);
                    File.Move(path, prev);
                }
                File.AppendAllText(path, line);
            }
        }
        catch
        {
            // Never throw out of logging paths.
        }
    }

    private static string ResolveLogPath()
    {
        bool isSystem = false;
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            isSystem = id.IsSystem;
        }
        catch { }

        string root = isSystem
            ? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
            : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(root))
            root = AppContext.BaseDirectory;

        return Path.Combine(root, "GlassGuard", "glassguard.log");
    }
}

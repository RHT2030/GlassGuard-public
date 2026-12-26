using System.Diagnostics;
using System.Security.Principal;

namespace GlassGuard.Core.Native;

public static class ElevationHelper
{
    private static readonly Lazy<bool> CachedElevated = new(ComputeIsElevated);

    public static bool IsElevated() => CachedElevated.Value;

    private static bool ComputeIsElevated()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static bool TryRestartElevated(string? exePath = null, string arguments = "")
    {
        try
        {
            string? target = exePath ?? Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(target))
                return false;

            var psi = new ProcessStartInfo
            {
                FileName = target,
                Arguments = arguments,
                UseShellExecute = true,
                Verb = "runas"
            };
            Process.Start(psi);
            return true;
        }
        catch
        {
            return false;
        }
    }
}

using GlassGuard.Core.Models;
using Microsoft.Win32;

namespace GlassGuard.Core.Engine;

public static class DeviceAccessMonitor
{
    private const string ConsentRoot = @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

    public static DeviceAccessStatus ReadCurrentAccess()
    {
        var cam = ReadCapability("webcam");
        var mic = ReadCapability("microphone");
        return new DeviceAccessStatus(cam, mic);
    }

    public static bool IsActiveEntry(long startTime, long stopTime) => startTime > 0 && stopTime == 0;

    private static IReadOnlyList<string> ReadCapability(string capability)
    {
        var active = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            if (Environment.UserInteractive)
            {
                using var baseKey = Registry.CurrentUser.OpenSubKey($@"{ConsentRoot}\{capability}");
                if (baseKey is not null)
                    ScanCapabilityKey(baseKey, active);
            }
            else
            {
                foreach (string sid in Registry.Users.GetSubKeyNames())
                {
                    if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) ||
                        sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                        continue;

                    using var baseKey = Registry.Users.OpenSubKey($@"{sid}\{ConsentRoot}\{capability}");
                    if (baseKey is not null)
                        ScanCapabilityKey(baseKey, active);
                }
            }
        }
        catch { }

        return active.OrderBy(n => n).ToList();
    }

    private static void ScanCapabilityKey(RegistryKey baseKey, HashSet<string> active)
    {
        ScanSubKeys(baseKey, active, isNonPackaged: false);
        using var nonPkg = baseKey.OpenSubKey("NonPackaged");
        if (nonPkg is not null)
            ScanSubKeys(nonPkg, active, isNonPackaged: true);
    }

    private static void ScanSubKeys(RegistryKey parent, HashSet<string> active, bool isNonPackaged)
    {
        foreach (string subName in parent.GetSubKeyNames())
        {
            if (!isNonPackaged && subName.Equals("NonPackaged", StringComparison.OrdinalIgnoreCase))
                continue;

            try
            {
                using var sub = parent.OpenSubKey(subName);
                if (sub is null) continue;

                long start = Convert.ToInt64(sub.GetValue("LastUsedTimeStart") ?? 0L);
                long stop = Convert.ToInt64(sub.GetValue("LastUsedTimeStop") ?? 0L);
                if (!IsActiveEntry(start, stop)) continue;

                string friendly = FormatConsentName(subName, isNonPackaged);
                if (!string.IsNullOrWhiteSpace(friendly))
                    active.Add(friendly);
            }
            catch { }
        }
    }

    public static string FormatConsentName(string keyName, bool isNonPackaged)
    {
        if (isNonPackaged)
        {
            string normalized = keyName.Replace('#', '\\');
            string file = Path.GetFileNameWithoutExtension(normalized);
            return string.IsNullOrWhiteSpace(file) ? keyName : file;
        }
        int underscore = keyName.IndexOf('_');
        return underscore > 0 ? keyName[..underscore] : keyName;
    }
}

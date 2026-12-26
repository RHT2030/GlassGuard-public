using System.Diagnostics;
using System.Runtime.InteropServices;
using GlassGuard.Core.Engine;
using GlassGuard.Core.Utilities;
using Microsoft.Win32;

namespace GlassGuard.Core.Native;

public static class StartupHelper
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string AppValueName = "GlassGuard";
    public const string ServiceName = "GlassGuardService";

    private const uint ScManagerConnect = 0x0001;
    private const uint ScManagerCreateService = 0x0002;
    private const uint ScManagerAllAccess = 0xF003F;
    private const uint ServiceQueryStatus = 0x0004;
    private const uint ServiceStartFlag = 0x0010;
    private const uint ServiceStopFlag = 0x0020;
    private const uint ServiceAllAccess = 0xF01FF;
    private const uint ServiceWin32OwnProcess = 0x00000010;
    private const uint ServiceAutoStart = 0x00000002;
    private const uint ServiceErrorNormal = 0x00000001;
    private const uint ServiceControlStop = 0x00000001;
    private const uint ServiceConfigDescription = 1;
    private const uint ServiceConfigFailureActions = 2;
    private const int ScActionRestart = 1;

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateServiceW(
        IntPtr hSCManager,
        string lpServiceName,
        string lpDisplayName,
        uint dwDesiredAccess,
        uint dwServiceType,
        uint dwStartType,
        uint dwErrorControl,
        string lpBinaryPathName,
        string? lpLoadOrderGroup,
        IntPtr lpdwTagId,
        string? lpDependencies,
        string? lpServiceStartName,
        string? lpPassword);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceW(IntPtr hService, uint dwNumServiceArgs, IntPtr lpServiceArgVectors);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ControlService(IntPtr hService, uint dwControl, out ServiceStatus lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteService(IntPtr hService);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(IntPtr hService, out ServiceStatus lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfig2W(IntPtr hService, uint dwInfoLevel, IntPtr lpInfo);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceDescriptionInfo
    {
        public string lpDescription;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ScAction
    {
        public int Type;
        public uint Delay;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceFailureActionsInfo
    {
        public uint dwResetPeriod;
        public string? lpRebootMsg;
        public string? lpCommand;
        public int cActions;
        public IntPtr lpsaActions;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    public static (bool Enabled, bool StartMinimized) ParseRunValue(string? rawValue)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
            return (false, false);

        return (true, rawValue.Contains("--minimized", StringComparison.OrdinalIgnoreCase));
    }

    public static (bool Enabled, bool StartMinimized, string? RawValue) ReadStartWithWindowsState()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            string? raw = key?.GetValue(AppValueName) as string;
            var (enabled, min) = ParseRunValue(raw);
            return (enabled, min, raw);
        }
        catch (Exception ex)
        {
            AppLogger.LogError("StartupHelper.ReadStartWithWindowsState", ex);
            return (false, false, null);
        }
    }

    public static bool RunValueTargetsCurrentProcess(string? rawValue, string? currentExePath)
    {
        if (string.IsNullOrWhiteSpace(rawValue) || string.IsNullOrWhiteSpace(currentExePath))
            return false;

        string trimmed = rawValue.Trim();
        string parsedExe;
        if (trimmed.StartsWith('"'))
        {
            int endQuote = trimmed.IndexOf('"', 1);
            if (endQuote <= 1) return false;
            parsedExe = trimmed[1..endQuote];
        }
        else
        {
            int exeEnd = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            parsedExe = exeEnd >= 0 ? trimmed[..(exeEnd + 4)] : trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries)[0];
        }

        try
        {
            return string.Equals(
                Path.GetFullPath(parsedExe),
                Path.GetFullPath(currentExePath),
                StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    public static void SetStartWithWindows(bool enabled, string? executablePath = null, bool startMinimized = false)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true);
            if (key is null) return;

            if (enabled)
            {
                string? exe = executablePath ?? Environment.ProcessPath;
                if (string.IsNullOrWhiteSpace(exe)) return;
                string cmd = startMinimized ? $"\"{exe}\" --minimized" : $"\"{exe}\"";
                key.SetValue(AppValueName, cmd, RegistryValueKind.String);
            }
            else
            {
                key.DeleteValue(AppValueName, throwOnMissingValue: false);
            }
        }
        catch (Exception ex)
        {
            AppLogger.LogError("StartupHelper.SetStartWithWindows", ex);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public ServiceStatus Status;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(IntPtr service, int infoLevel,
        out ServiceStatusProcess status, int bufferSize, out int bytesNeeded);

    // Only the SCM can establish which process is running the registered service.
    internal static bool IsRunningServiceProcess(uint pid)
    {
        if (pid == 0) return false;
        IntPtr scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm == IntPtr.Zero) return false;
        IntPtr svc = IntPtr.Zero;
        try
        {
            svc = OpenServiceW(scm, ServiceName, ServiceQueryStatus);
            return svc != IntPtr.Zero &&
                QueryServiceStatusEx(svc, 0, out var info, Marshal.SizeOf<ServiceStatusProcess>(), out _) &&
                info.Status.dwCurrentState is 2 or 4 && info.ProcessId == pid;
        }
        finally
        {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
    }

    public static string GetWindowsServiceStatus()
    {
        IntPtr scm = IntPtr.Zero;
        IntPtr svc = IntPtr.Zero;
        try
        {
            scm = OpenSCManagerW(null, null, ScManagerConnect);
            if (scm == IntPtr.Zero) return "Unknown";
            svc = OpenServiceW(scm, ServiceName, ServiceQueryStatus);
            if (svc == IntPtr.Zero) return "Not Installed";
            if (!QueryServiceStatus(svc, out var st)) return "Unknown";
            return st.dwCurrentState switch
            {
                1 => "Stopped",
                2 => "StartPending",
                3 => "StopPending",
                4 => "Running",
                5 => "ContinuePending",
                6 => "PausePending",
                7 => "Paused",
                _ => "Unknown"
            };
        }
        catch
        {
            return "Unknown";
        }
        finally
        {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            if (scm != IntPtr.Zero) CloseServiceHandle(scm);
        }
    }

    internal static bool IsMachineServicePath(string path)
    {
        string appDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "GlassGuard");
        string expected = Path.Combine(appDir, "GlassGuard.Service.exe");
        if (!string.Equals(Path.GetFullPath(path), expected, StringComparison.OrdinalIgnoreCase))
            return false;
        return Directory.Exists(appDir) && File.Exists(expected) &&
            (File.GetAttributes(appDir) & FileAttributes.ReparsePoint) == 0 &&
            (File.GetAttributes(expected) & FileAttributes.ReparsePoint) == 0;
    }

    public static (bool Ok, string Message) InstallAndStartService(string serviceExePath)
    {
        if (!ElevationHelper.IsElevated())
            return (false, "Administrator privileges are required to install GlassGuardService.");

        if (string.IsNullOrWhiteSpace(serviceExePath) || !File.Exists(serviceExePath))
            return (false, $"GlassGuard.Service.exe not found at {serviceExePath}.");

        string fullPath = Path.GetFullPath(serviceExePath);
        if (!IsMachineServicePath(fullPath))
            return (false, "Install GlassGuard in the default Program Files folder before enabling its system service.");
        IntPtr scm = IntPtr.Zero;
        IntPtr svc = IntPtr.Zero;
        try
        {
            scm = OpenSCManagerW(null, null, ScManagerAllAccess | ScManagerCreateService);
            if (scm == IntPtr.Zero)
                return (false, $"OpenSCManager failed (Win32={Marshal.GetLastWin32Error()}).");

            svc = OpenServiceW(scm, ServiceName, ServiceAllAccess);
            if (svc != IntPtr.Zero)
            {
                _ = ControlService(svc, ServiceControlStop, out _);
                WaitForServiceStopped(svc, 10000);
                _ = DeleteService(svc);
                CloseServiceHandle(svc);
                svc = IntPtr.Zero;
                Thread.Sleep(350);
            }

            int createErr = 0;
            for (int attempt = 0; attempt < 5; attempt++)
            {
                svc = CreateServiceW(
                    scm,
                    ServiceName,
                    "GlassGuard Network Monitor & Firewall Service",
                    ServiceAllAccess,
                    ServiceWin32OwnProcess,
                    ServiceAutoStart,
                    ServiceErrorNormal,
                    $"\"{fullPath}\"",
                    null,
                    IntPtr.Zero,
                    null,
                    null,
                    null);

                if (svc != IntPtr.Zero)
                    break;

                createErr = Marshal.GetLastWin32Error();
                if (createErr != 1072) // ERROR_SERVICE_MARKED_FOR_DELETE
                    break;
                Thread.Sleep(300);
            }

            if (svc == IntPtr.Zero)
                return (false, $"CreateService failed (Win32={createErr}).");

            ConfigureServiceDescriptionAndRecovery(svc);

            if (!StartServiceW(svc, 0, IntPtr.Zero))
            {
                int err = Marshal.GetLastWin32Error();
                if (err != 1056) // ERROR_SERVICE_ALREADY_RUNNING
                    return (false, $"StartService failed (Win32={err}).");
            }

            return (true, "GlassGuardService installed and started.");
        }
        catch (Exception ex)
        {
            AppLogger.LogError("StartupHelper.InstallAndStartService", ex);
            return (false, ex.Message);
        }
        finally
        {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            if (scm != IntPtr.Zero) CloseServiceHandle(scm);
        }
    }

    public static (bool Ok, string Message) StopAndUninstallService()
    {
        if (!ElevationHelper.IsElevated())
            return (false, "Administrator privileges are required to uninstall GlassGuardService.");

        IntPtr scm = IntPtr.Zero;
        IntPtr svc = IntPtr.Zero;
        try
        {
            scm = OpenSCManagerW(null, null, ScManagerAllAccess);
            if (scm == IntPtr.Zero)
                return (false, $"OpenSCManager failed (Win32={Marshal.GetLastWin32Error()}).");

            svc = OpenServiceW(scm, ServiceName, ServiceAllAccess | ServiceStopFlag | ServiceStartFlag);
            if (svc != IntPtr.Zero)
            {
                _ = ControlService(svc, ServiceControlStop, out _);
                WaitForServiceStopped(svc, 10000);
                if (!DeleteService(svc))
                    return (false, $"DeleteService failed (Win32={Marshal.GetLastWin32Error()}).");
            }

            FirewallManager.RemoveAllGlassGuardOsRules();
            return (true, "GlassGuardService removed and GlassGuard Windows Firewall rules cleaned up.");
        }
        catch (Exception ex)
        {
            AppLogger.LogError("StartupHelper.StopAndUninstallService", ex);
            return (false, ex.Message);
        }
        finally
        {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            if (scm != IntPtr.Zero) CloseServiceHandle(scm);
        }
    }

    private static void WaitForServiceStopped(IntPtr svc, int timeoutMs = 10000)
    {
        long startTick = Environment.TickCount64;
        while (Environment.TickCount64 - startTick < timeoutMs)
        {
            if (QueryServiceStatus(svc, out var st) && st.dwCurrentState == 1) // SERVICE_STOPPED
                break;
            Thread.Sleep(150);
        }

        try
        {
            var procs = Process.GetProcessesByName("GlassGuard.Service");
            foreach (var p in procs)
            {
                using (p)
                {
                    if (!p.HasExited)
                        _ = p.WaitForExit(2000);
                }
            }
        }
        catch { }
    }

    private static void ConfigureServiceDescriptionAndRecovery(IntPtr svc)
    {
        IntPtr descPtr = IntPtr.Zero;
        bool descCopied = false;
        try
        {
            var desc = new ServiceDescriptionInfo
            {
                lpDescription = "Monitors live per-process network connections, bandwidth usage, and manages GlassGuard Windows Defender Firewall rules."
            };
            descPtr = Marshal.AllocHGlobal(Marshal.SizeOf<ServiceDescriptionInfo>());
            Marshal.StructureToPtr(desc, descPtr, false);
            descCopied = true;
            _ = ChangeServiceConfig2W(svc, ServiceConfigDescription, descPtr);
        }
        catch { }
        finally
        {
            if (descCopied)
                Marshal.DestroyStructure<ServiceDescriptionInfo>(descPtr);
            if (descPtr != IntPtr.Zero)
                Marshal.FreeHGlobal(descPtr);
        }

        IntPtr actionsBuf = IntPtr.Zero;
        IntPtr failPtr = IntPtr.Zero;
        bool failCopied = false;
        try
        {
            ScAction[] actions =
            [
                new ScAction { Type = ScActionRestart, Delay = 3000 },
                new ScAction { Type = ScActionRestart, Delay = 5000 },
                new ScAction { Type = ScActionRestart, Delay = 10000 }
            ];
            int actionSize = Marshal.SizeOf<ScAction>();
            actionsBuf = Marshal.AllocHGlobal(actionSize * actions.Length);
            for (int i = 0; i < actions.Length; i++)
                Marshal.StructureToPtr(actions[i], actionsBuf + (i * actionSize), false);

            var fail = new ServiceFailureActionsInfo
            {
                dwResetPeriod = 86400,
                lpRebootMsg = null,
                lpCommand = null,
                cActions = actions.Length,
                lpsaActions = actionsBuf
            };
            failPtr = Marshal.AllocHGlobal(Marshal.SizeOf<ServiceFailureActionsInfo>());
            Marshal.StructureToPtr(fail, failPtr, false);
            failCopied = true;
            _ = ChangeServiceConfig2W(svc, ServiceConfigFailureActions, failPtr);
        }
        catch { }
        finally
        {
            if (failCopied)
                Marshal.DestroyStructure<ServiceFailureActionsInfo>(failPtr);
            if (failPtr != IntPtr.Zero)
                Marshal.FreeHGlobal(failPtr);
            if (actionsBuf != IntPtr.Zero)
                Marshal.FreeHGlobal(actionsBuf);
        }
    }
}

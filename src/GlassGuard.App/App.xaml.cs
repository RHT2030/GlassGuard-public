using System.IO;
using System.Windows;
using GlassGuard.Core.Native;
using GlassGuard.Core.Utilities;

namespace GlassGuard.App;

public partial class App : System.Windows.Application
{
    private const string MutexName = @"Local\GlassGuard.SingleInstance";
    private const string ActivateEventName = @"Local\GlassGuard.ActivateEvent";

    private Mutex? _instanceMutex;
    private EventWaitHandle? _activateEvent;
    private CancellationTokenSource? _activateCts;
    private MainWindow? _mainWindow;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += (_, args) =>
        {
            args.Handled = true;
            AppLogger.LogError("App.DispatcherUnhandledException", args.Exception);
            System.Windows.MessageBox.Show(
                $"GlassGuard encountered an unexpected error:\n{args.Exception.Message}",
                "GlassGuard",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        };

        SessionEnding += (_, _) => _mainWindow?.PrepareForSystemShutdown();

        bool silent = e.Args.Any(a => string.Equals(a, "--silent", StringComparison.OrdinalIgnoreCase));

        if (e.Args.Any(a => string.Equals(a, "--install-service", StringComparison.OrdinalIgnoreCase)))
        {
            string svcExe = ResolveServiceExecutablePath();
            var (ok, msg) = StartupHelper.InstallAndStartService(svcExe);
            AppLogger.LogInfo($"Service install ({svcExe}): {ok} - {msg}");
            if (!silent)
                System.Windows.MessageBox.Show(msg, "GlassGuard Service", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
            Shutdown(ok ? 0 : 1);
            return;
        }

        if (e.Args.Any(a => string.Equals(a, "--uninstall-service", StringComparison.OrdinalIgnoreCase)))
        {
            var (ok, msg) = StartupHelper.StopAndUninstallService();
            AppLogger.LogInfo($"Service uninstall: {ok} - {msg}");
            if (!silent)
                System.Windows.MessageBox.Show(msg, "GlassGuard Service", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
            Shutdown(ok ? 0 : 1);
            return;
        }

        bool previewOnly = e.Args.Any(a => string.Equals(a, "--preview-only", StringComparison.OrdinalIgnoreCase));
        bool waitMutex = e.Args.Any(a => string.Equals(a, "--wait-mutex", StringComparison.OrdinalIgnoreCase));
        if (!previewOnly)
        {
            _instanceMutex = new Mutex(true, MutexName, out bool createdNew);
            _activateEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ActivateEventName);
            if (!createdNew)
            {
                bool acquired = false;
                if (waitMutex)
                {
                    try { acquired = _instanceMutex.WaitOne(6000); }
                    catch (AbandonedMutexException) { acquired = true; }
                }

                if (!acquired)
                {
                    _activateEvent.Set();
                    Shutdown(0);
                    return;
                }
            }

            _activateCts = new CancellationTokenSource();
            StartActivateListener(_activateCts.Token);
        }

        bool startMinimized = e.Args.Any(a => string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase));
        bool openTrayMenu = e.Args.Any(a => string.Equals(a, "--open-tray-menu", StringComparison.OrdinalIgnoreCase));
        bool demoAlert = e.Args.Any(a => string.Equals(a, "--demo-alert", StringComparison.OrdinalIgnoreCase));
        _mainWindow = new MainWindow(startMinimized, openTrayMenu, demoAlert, previewOnly);
        MainWindow = _mainWindow;
        if (!startMinimized)
            _mainWindow.Show();
    }

    public void ReleaseSingleInstanceForRestart()
    {
        if (_instanceMutex is null) return;
        try { _instanceMutex.ReleaseMutex(); } catch { }
        _instanceMutex.Dispose();
        _instanceMutex = null;
    }

    public void ReacquireSingleInstance()
    {
        if (_instanceMutex is not null) return;
        try { _instanceMutex = new Mutex(true, MutexName, out _); } catch { }
    }

    private void StartActivateListener(CancellationToken ct)
    {
        _ = Task.Run(() =>
        {
            WaitHandle[] handles = [_activateEvent!, ct.WaitHandle];
            while (!ct.IsCancellationRequested)
            {
                int idx = WaitHandle.WaitAny(handles);
                if (idx != 0) break;
                Dispatcher.BeginInvoke(() => _mainWindow?.RestoreFromTray());
            }
        }, ct);
    }

    private static string ResolveServiceExecutablePath()
    {
        string[] candidates =
        [
            Path.Combine(AppContext.BaseDirectory, "GlassGuard.Service.exe"),
            Path.Combine(AppContext.BaseDirectory, "Service", "GlassGuard.Service.exe"),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "GlassGuardService", "GlassGuard.Service.exe"))
        ];
        return candidates.FirstOrDefault(File.Exists) ?? candidates[0];
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _activateCts?.Cancel();
        _activateCts?.Dispose();
        _activateEvent?.Dispose();
        if (_instanceMutex is not null)
        {
            try { _instanceMutex.ReleaseMutex(); } catch { }
            _instanceMutex.Dispose();
        }
        base.OnExit(e);
    }
}

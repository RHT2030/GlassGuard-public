using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using GlassGuard.Core.Native;
using GlassGuard.Core.Utilities;

namespace GlassGuard.Core.Ipc;

public sealed record IpcRequest(string Command, string? PayloadJson = null, string? AuthToken = null);

public sealed record IpcResponse(bool Ok, string? PayloadJson = null, string? Error = null);

public sealed record IpcClientInfo(int ClientPid, string? ClientExePath, bool IsAuthorizedMutator, long ClientCreationTicks = 0);

public sealed class NamedPipeIpcServer : IDisposable
{
    public const string PipeName = "GlassGuard.Service.v1";
    // A 512 KiB JSON backup can expand up to sixfold inside the outer JSON string.
    private const int MaxRequestBytes = 6 * 512 * 1024 + 4096;
    private const int PipeBufferBytes = 64 * 1024;
    internal static bool IsWithinCommandLimit(IpcRequest request, string line) =>
        request.Command == "import_settings"
            ? request.PayloadJson is not null && Encoding.UTF8.GetByteCount(request.PayloadJson) <= 512 * 1024
            : Encoding.UTF8.GetByteCount(line) <= PipeBufferBytes;
    // Write one UTF-8 frame instead of splitting large backups and dashboards
    // into hundreds of small StreamWriter operations.
    internal static async Task WriteMessageAsync<T>(Stream stream, T message, CancellationToken ct)
    {
        using var buffer = new MemoryStream();
        JsonSerializer.Serialize(buffer, message);
        buffer.WriteByte((byte)'\n');
        await stream.WriteAsync(buffer.GetBuffer().AsMemory(0, checked((int)buffer.Length)), ct).ConfigureAwait(false);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle Pipe, out uint ClientProcessId);

    private readonly Func<IpcRequest, IpcClientInfo, Task<IpcResponse>> _handler;
    private readonly string _pipeName;
    private readonly SemaphoreSlim _concurrencyGate = new(8, 8);
    private readonly CancellationTokenSource _cts = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<int, (long CreationTicks, string? Path, bool Authorized)> _authCache = new();
    private Task? _loopTask;
    private int _disposed;

    public NamedPipeIpcServer(Func<IpcRequest, IpcClientInfo, Task<IpcResponse>> handler, string pipeName = PipeName)
    {
        _handler = handler;
        _pipeName = pipeName;
    }

    public void Start() => _loopTask = ListenLoopAsync();

    public static bool IsAuthorizedClientPath(string? clientPath)
    {
        if (string.IsNullOrWhiteSpace(clientPath)) return false;
        try
        {
            string full = Path.GetFullPath(clientPath);
            if (!File.Exists(full)) return false;
            string name = Path.GetFileName(full);
            if (!string.Equals(name, "GlassGuard.App.exe", StringComparison.OrdinalIgnoreCase))
                return false;

            string expectedSameDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "GlassGuard.App.exe"));
            string expectedParentDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "GlassGuard.App.exe"));
            string expectedSiblingDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "GlassGuard", "GlassGuard.App.exe"));
            return string.Equals(full, expectedSameDir, StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(full, expectedParentDir, StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(full, expectedSiblingDir, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static PipeSecurity BuildPipeSecurity()
    {
        var ps = new PipeSecurity();
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            if (id.User is not null)
                ps.AddAccessRule(new PipeAccessRule(id.User, PipeAccessRights.FullControl, AccessControlType.Allow));
        }
        catch { }
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AnonymousSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        return ps;
    }

    private async Task ListenLoopAsync()
    {
        var security = BuildPipeSecurity();
        while (!_cts.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            bool gateAcquired = false;
            try
            {
                await _concurrencyGate.WaitAsync(_cts.Token);
                gateAcquired = true;
                server = NamedPipeServerStreamAcl.Create(
                    _pipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: PipeBufferBytes,
                    outBufferSize: PipeBufferBytes,
                    security);

                await server.WaitForConnectionAsync(_cts.Token);
                var accepted = server;
                server = null;
                gateAcquired = false;
                _ = Task.Run(() => HandleClientAsync(accepted));
            }
            catch (OperationCanceledException)
            {
                if (server is not null) await server.DisposeAsync();
                if (gateAcquired) _concurrencyGate.Release();
                break;
            }
            catch (Exception ex)
            {
                if (server is not null) await server.DisposeAsync();
                if (gateAcquired) _concurrencyGate.Release();
                AppLogger.LogError("NamedPipeIpcServer.Loop", ex);
                await Task.Delay(200, _cts.Token).ConfigureAwait(false);
            }
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream server)
    {
        try
        {
            await using (server)
            {
                int clientPid = 0;
                string? clientPath = null;
                long clientCreationTicks = 0;
                bool authorized = false;
                if (GetNamedPipeClientProcessId(server.SafePipeHandle, out uint rawPid))
                {
                    clientPid = (int)rawPid;
                    clientCreationTicks = IpHelperNative.TryGetProcessCreationTime(clientPid);
                    if (clientPid == Environment.ProcessId)
                    {
                        authorized = true;
                    }
                    else
                    {
                        if (clientCreationTicks != 0 && _authCache.TryGetValue(clientPid, out var cached) && cached.CreationTicks == clientCreationTicks)
                        {
                            clientPath = cached.Path;
                            authorized = cached.Authorized;
                        }
                        else
                        {
                            clientPath = IpHelperNative.TryQueryProcessInfo(clientPid, needPath: true, needIo: false).Path;
                            authorized = IsAuthorizedClientPath(clientPath);
                            if (clientCreationTicks != 0)
                            {
                                if (_authCache.Count > 64)
                                    _authCache.Clear();
                                _authCache[clientPid] = (clientCreationTicks, clientPath, authorized);
                            }
                        }
                    }
                }
                if (!authorized)
                {
                    AppLogger.LogInfo($"Rejected unauthorized IPC connection from PID {clientPid} ({clientPath ?? "unknown"}).");
                    return;
                }

                var clientInfo = new IpcClientInfo(clientPid, clientPath, authorized, clientCreationTicks);

                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                // This deadline includes an entire escaped backup, after client verification.
                readCts.CancelAfter(TimeSpan.FromSeconds(10));
                string? line = await ReadBoundedLineAsync(server, MaxRequestBytes, readCts.Token);
                if (string.IsNullOrWhiteSpace(line)) return;

                IpcResponse resp;
                try
                {
                    var req = JsonSerializer.Deserialize<IpcRequest>(line);
                    resp = req is null || !IsWithinCommandLimit(req, line)
                        ? new IpcResponse(false, null, "Malformed or oversized IPC request.")
                        : await _handler(req, clientInfo);
                }
                catch (Exception ex)
                {
                    AppLogger.LogError("NamedPipeIpcServer.Handle", ex);
                    resp = new IpcResponse(false, null, ex.Message);
                }

                using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                writeCts.CancelAfter(TimeSpan.FromSeconds(5));
                await WriteMessageAsync(server, resp, writeCts.Token);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            AppLogger.LogError("NamedPipeIpcServer.Client", ex);
        }
        finally
        {
            _concurrencyGate.Release();
        }
    }

    public static async Task<string?> ReadBoundedLineAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        byte[] buf = System.Buffers.ArrayPool<byte>.Shared.Rent(Math.Min(PipeBufferBytes, Math.Max(1, maxBytes)));
        try
        {
            while (true)
            {
                int n = await stream.ReadAsync(buf.AsMemory(0, buf.Length), ct).ConfigureAwait(false);
                if (n == 0) break;

                int nlIdx = Array.IndexOf(buf, (byte)'\n', 0, n);
                int copyCount = nlIdx >= 0 ? nlIdx : n;

                if (ms.Length + copyCount > maxBytes)
                    throw new InvalidOperationException("IPC message exceeded maximum allowed size.");

                if (copyCount > 0)
                    ms.Write(buf, 0, copyCount);

                if (nlIdx >= 0) break;
            }
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buf, clearArray: true);
        }

        if (ms.Length == 0) return null;
        byte[] raw = ms.GetBuffer();
        int len = checked((int)ms.Length);
        if (len > 0 && raw[len - 1] == (byte)'\r') len--;
        return len == 0 ? null : Encoding.UTF8.GetString(raw, 0, len);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _cts.Cancel();
        try { _loopTask?.Wait(500); } catch { }
        // Accepted clients can still release their permits after the listener exits.
        // Neither object lazily allocates an OS wait handle on this async path.
        // Let the last handler release its reference before collection.
    }
}

public static class NamedPipeIpcClient
{
    private const int MaxResponseBytes = 4 * 1024 * 1024;

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(
        Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint processId);

    public static async Task<IpcResponse?> SendAsync(IpcRequest request, int timeoutMs = 600, string pipeName = NamedPipeIpcServer.PipeName)
    {
        try
        {
            await using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            await client.ConnectAsync(timeoutMs).ConfigureAwait(false);
            // Never send a PIN, API key or session token to an unverified pipe owner.
            if (pipeName.Equals(NamedPipeIpcServer.PipeName, StringComparison.OrdinalIgnoreCase) &&
                (!GetNamedPipeServerProcessId(client.SafePipeHandle, out uint pid) ||
                 !StartupHelper.IsRunningServiceProcess(pid)))
                return null;
            using var cts = new CancellationTokenSource(Math.Max(timeoutMs, 2500));
            await NamedPipeIpcServer.WriteMessageAsync(client, request, cts.Token).ConfigureAwait(false);
            string? line = await NamedPipeIpcServer.ReadBoundedLineAsync(client, MaxResponseBytes, cts.Token).ConfigureAwait(false);
            return string.IsNullOrWhiteSpace(line) ? null : JsonSerializer.Deserialize<IpcResponse>(line);
        }
        catch
        {
            return null;
        }
    }
}

using System.Text;
using System.Text.Json;
using GlassGuard.Core.Engine;
using GlassGuard.Core.Ipc;
using GlassGuard.Core.Models;
using GlassGuard.Core.Native;
using Xunit;

namespace GlassGuard.Tests;

public class ServiceSafetyTests
{
    [Fact]
    public void FirewallFailuresNeverBecomeSuccessfulLocalActions()
    {
        var good = new FirewallActionResult(true, false, "Updated");
        string json = JsonSerializer.Serialize(good);
        Assert.Equal(good, ServiceReplies.FirewallAction(new(true, json)));
        Assert.False(ServiceReplies.FirewallAction(null).Success);
        Assert.False(ServiceReplies.FirewallAction(new(true, "{")).Success);
        var denied = ServiceReplies.FirewallAction(new(false, json, "Session locked."));
        Assert.False(denied.Success);
        Assert.False(denied.RequiresElevation);
        Assert.Equal("Session locked.", denied.Message);
    }

    [Fact]
    public void OnlyBackupsMayExceedTheNormalRequestLimit()
    {
        var backup = new IpcRequest("import_settings", new string('"', 512 * 1024));
        string encoded = JsonSerializer.Serialize(backup);
        Assert.True(NamedPipeIpcServer.IsWithinCommandLimit(backup, encoded));
        Assert.False(NamedPipeIpcServer.IsWithinCommandLimit(backup with { Command = "save_settings" }, encoded));
        Assert.False(NamedPipeIpcServer.IsWithinCommandLimit(backup with { PayloadJson = backup.PayloadJson + "x" }, encoded));
    }

    [Fact]
    public async Task ServiceCanReceiveLargeEscapedBackupAndRejectOversizeCommands()
    {
        string name = $"GlassGuard.Tests.{Guid.NewGuid():N}";
        using var server = new NamedPipeIpcServer((request, _) =>
            Task.FromResult(new IpcResponse(true, request.PayloadJson?.Length.ToString())), name);
        server.Start();
        string payload = new('"', 80 * 1024);
        var backup = await NamedPipeIpcClient.SendAsync(new("import_settings", payload), 10000, name);
        Assert.Equal(payload.Length.ToString(), backup?.PayloadJson);
        var other = await NamedPipeIpcClient.SendAsync(new("save_settings", payload), 10000, name);
        Assert.False(other?.Ok);
    }

    [Fact]
    public void ServiceIdentityRejectsNonServiceProcess()
    {
        Assert.False(StartupHelper.IsRunningServiceProcess(0));
        Assert.False(StartupHelper.IsRunningServiceProcess((uint)Environment.ProcessId));
    }

    [Fact]
    public void SuspiciousAndMissingVirusTotalVerdictsDoNotReportClean()
    {
        Assert.Contains("suspicious 2", VirusTotalClient.DescribeAnalysis(0, 2, 0, 40));
        Assert.Contains("No vendor verdicts", VirusTotalClient.DescribeAnalysis(0, 0, 0, 0));
        Assert.Contains("No detections", VirusTotalClient.DescribeAnalysis(0, 0, 5, 40));
    }

    [Fact]
    public async Task VirusTotalStreamRejectsExtraBytesWithoutContentLength()
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes("12345"));
        Assert.Equal("12345", await VirusTotalClient.ReadBoundedUtf8Async(stream, 5, default));
        stream.Position = 0;
        await Assert.ThrowsAsync<InvalidDataException>(() => VirusTotalClient.ReadBoundedUtf8Async(stream, 4, default));
    }
}

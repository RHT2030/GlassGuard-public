using System.Text.Json;
using GlassGuard.Core.Models;

namespace GlassGuard.Core.Ipc;

public static class ServiceReplies
{
    // Once sent to the service, an action must never be replayed against the local store.
    public static FirewallActionResult FirewallAction(IpcResponse? reply)
    {
        if (reply?.PayloadJson is not null)
        {
            try
            {
                var result = JsonSerializer.Deserialize<FirewallActionResult>(reply.PayloadJson);
                if (result is not null && result.Success == reply.Ok && !string.IsNullOrWhiteSpace(result.Message))
                    return result;
            }
            catch (JsonException) { }
        }
        return new(false, false, reply?.Error ?? "Service did not confirm the firewall change. Check the active rules before retrying.");
    }
}

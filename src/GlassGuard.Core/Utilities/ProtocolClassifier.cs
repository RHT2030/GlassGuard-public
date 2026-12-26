using GlassGuard.Core.Models;

namespace GlassGuard.Core.Utilities;

public static class ProtocolClassifier
{
    public static string ClassifyPort(string transport, int port) => port switch
    {
        443 => transport.StartsWith("UDP", StringComparison.OrdinalIgnoreCase) ? "QUIC" : "HTTPS",
        80 or 8080 => "HTTP",
        53 or 853 => "DNS",
        22 => "SSH",
        3389 => "RDP",
        445 => "SMB",
        25 or 465 or 587 or 993 or 995 => "Mail/TLS",
        123 => "NTP",
        5353 => "mDNS",
        1900 => "SSDP",
        >= 3478 and <= 3497 => "WebRTC/Voice",
        _ => "Other"
    };

    public static IReadOnlyList<ProtocolShare> ComputeShares(IEnumerable<ConnectionRecord> connections)
    {
        int https = 0, quic = 0, dns = 0, other = 0, total = 0;

        foreach (var c in connections)
        {
            if (c.State == "Listen")
                continue;

            switch (c.ServiceLabel)
            {
                case "HTTPS":
                    https++;
                    break;
                case "QUIC":
                case "WebRTC/Voice":
                    quic++;
                    break;
                case "DNS":
                case "mDNS":
                    dns++;
                    break;
                default:
                    other++;
                    break;
            }
            total++;
        }

        if (total == 0)
        {
            return
            [
                new ProtocolShare { Name = "HTTPS", Percentage = 0, Bytes = 0 },
                new ProtocolShare { Name = "QUIC", Percentage = 0, Bytes = 0 },
                new ProtocolShare { Name = "DNS", Percentage = 0, Bytes = 0 },
                new ProtocolShare { Name = "Other", Percentage = 0, Bytes = 0 }
            ];
        }

        double inv = 100.0 / total;
        return
        [
            new ProtocolShare { Name = "HTTPS", Percentage = Math.Round(https * inv, 1), Bytes = https },
            new ProtocolShare { Name = "QUIC", Percentage = Math.Round(quic * inv, 1), Bytes = quic },
            new ProtocolShare { Name = "DNS", Percentage = Math.Round(dns * inv, 1), Bytes = dns },
            new ProtocolShare { Name = "Other", Percentage = Math.Round(other * inv, 1), Bytes = other }
        ];
    }
}

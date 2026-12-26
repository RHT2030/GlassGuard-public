using System.Net;
using System.Text.RegularExpressions;

namespace GlassGuard.Core.Utilities;

public static partial class MacOuiLookup
{
    private static readonly Dictionary<string, string> Vendors = new(StringComparer.OrdinalIgnoreCase)
    {
        ["00:0C:29"] = "VMware Inc.",
        ["00:50:56"] = "VMware Inc.",
        ["00:15:5D"] = "Microsoft Hyper-V",
        ["00:1A:11"] = "Google LLC",
        ["3C:5A:B4"] = "Google LLC",
        ["54:60:09"] = "Google LLC",
        ["94:EB:2C"] = "Google LLC",
        ["F4:F5:D8"] = "Google LLC",
        ["F4:F5:E8"] = "Google LLC",
        ["00:1B:63"] = "Apple Inc.",
        ["00:03:93"] = "Apple Inc.",
        ["00:25:00"] = "Apple Inc.",
        ["18:AF:61"] = "Apple Inc.",
        ["28:CF:DA"] = "Apple Inc.",
        ["38:F9:D3"] = "Apple Inc.",
        ["40:B3:95"] = "Apple Inc.",
        ["5C:E9:1E"] = "Apple Inc.",
        ["70:56:81"] = "Apple Inc.",
        ["8C:85:90"] = "Apple Inc.",
        ["A4:83:E7"] = "Apple Inc.",
        ["AC:BC:32"] = "Apple Inc.",
        ["D0:81:7A"] = "Apple Inc.",
        ["F0:18:98"] = "Apple Inc.",
        ["00:07:AB"] = "Samsung Electronics",
        ["00:12:FB"] = "Samsung Electronics",
        ["00:16:32"] = "Samsung Electronics",
        ["00:1D:25"] = "Samsung Electronics",
        ["00:21:19"] = "Samsung Electronics",
        ["00:26:37"] = "Samsung Electronics",
        ["10:1D:C0"] = "Samsung Electronics",
        ["20:64:32"] = "Samsung Electronics",
        ["28:27:BF"] = "Samsung Electronics",
        ["30:CD:A7"] = "Samsung Electronics",
        ["38:01:97"] = "Samsung Electronics",
        ["50:01:BB"] = "Samsung Electronics",
        ["5C:0A:5B"] = "Samsung Electronics",
        ["78:47:1D"] = "Samsung Electronics",
        ["84:25:DB"] = "Samsung Electronics",
        ["94:35:0A"] = "Samsung Electronics",
        ["A8:06:00"] = "Samsung Electronics",
        ["BC:14:EF"] = "Samsung Electronics",
        ["CC:07:AB"] = "Samsung Electronics",
        ["D0:22:BE"] = "Samsung Electronics",
        ["E4:7C:F9"] = "Samsung Electronics",
        ["F4:42:8F"] = "Samsung Electronics",
        ["00:9E:C8"] = "Xiaomi Communications",
        ["04:CF:8C"] = "Xiaomi Communications",
        ["14:F6:5A"] = "Xiaomi Communications",
        ["18:59:36"] = "Xiaomi Communications",
        ["20:34:FB"] = "Xiaomi Communications",
        ["28:6C:07"] = "Xiaomi Communications",
        ["34:CE:00"] = "Xiaomi Communications",
        ["38:A4:ED"] = "Xiaomi Communications",
        ["48:2C:A0"] = "Xiaomi Communications",
        ["50:64:2B"] = "Xiaomi Communications",
        ["58:44:98"] = "Xiaomi Communications",
        ["64:09:80"] = "Xiaomi Communications",
        ["64:B4:73"] = "Xiaomi Communications",
        ["74:51:BA"] = "Xiaomi Communications",
        ["78:11:DC"] = "Xiaomi Communications",
        ["7C:1D:D9"] = "Xiaomi Communications",
        ["8C:BE:BE"] = "Xiaomi Communications",
        ["98:FA:E3"] = "Xiaomi Communications",
        ["AC:C1:EE"] = "Xiaomi Communications",
        ["B0:E2:35"] = "Xiaomi Communications",
        ["C4:0B:CB"] = "Xiaomi Communications",
        ["F0:B4:29"] = "Xiaomi Communications",
        ["F8:A4:5F"] = "Xiaomi Communications",
        ["A0:91:A2"] = "OnePlus / OPPO",
        ["C0:EE:FB"] = "OnePlus Technology",
        ["94:65:2D"] = "OnePlus Technology",
        ["1C:77:F6"] = "OPPO Electronics",
        ["A4:3B:FA"] = "OPPO Electronics",
        ["00:1E:75"] = "LG Electronics",
        ["00:E0:91"] = "LG Electronics",
        ["10:68:3F"] = "LG Electronics",
        ["20:3D:BD"] = "LG Electronics",
        ["38:8C:50"] = "LG Electronics",
        ["58:A2:B5"] = "LG Electronics",
        ["64:BC:0C"] = "LG Electronics",
        ["78:5D:C8"] = "LG Electronics",
        ["A8:16:B2"] = "LG Electronics",
        ["C4:36:6C"] = "LG Electronics",
        ["00:04:1F"] = "Sony Corporation",
        ["00:13:A9"] = "Sony Corporation",
        ["00:1D:BA"] = "Sony Interactive / PS",
        ["28:0D:FC"] = "Sony Interactive / PS",
        ["70:9E:29"] = "Sony Interactive / PS",
        ["AC:9B:0A"] = "Sony Corporation",
        ["F8:46:1C"] = "Sony Interactive / PS",
        ["00:0D:3A"] = "Microsoft / Xbox",
        ["28:18:78"] = "Microsoft / Xbox",
        ["50:1A:C5"] = "Microsoft Corporation",
        ["60:45:BD"] = "Microsoft Corporation",
        ["7C:ED:8D"] = "Microsoft / Xbox",
        ["98:5F:D3"] = "Microsoft Corporation",
        ["B4:AE:2B"] = "Microsoft Corporation",
        ["C8:3F:26"] = "Microsoft / Xbox",
        ["00:09:BF"] = "Nintendo Co.",
        ["00:1F:C5"] = "Nintendo Co.",
        ["34:AF:2C"] = "Nintendo Co.",
        ["58:BD:A3"] = "Nintendo Co.",
        ["7C:BB:8A"] = "Nintendo Co.",
        ["98:B6:E9"] = "Nintendo Co.",
        ["00:0D:4B"] = "Roku Inc.",
        ["84:EA:ED"] = "Roku Inc.",
        ["B0:A7:37"] = "Roku Inc.",
        ["C8:3A:6B"] = "Roku Inc.",
        ["D8:31:34"] = "Roku Inc.",
        ["04:D9:F5"] = "ASUSTek Computer",
        ["08:00:27"] = "Oracle VirtualBox",
        ["0C:80:63"] = "TP-Link Systems",
        ["10:7B:44"] = "ASUSTek Computer",
        ["14:CC:20"] = "TP-Link Systems",
        ["18:D6:C7"] = "TP-Link Systems",
        ["1C:69:7A"] = "EliteGroup / MiniPC",
        ["20:4E:7F"] = "Netgear Inc.",
        ["24:0A:C4"] = "Espressif IoT",
        ["28:CD:C1"] = "Raspberry Pi Foundation",
        ["2C:F0:5D"] = "Micro-Star (MSI)",
        ["30:B5:C2"] = "TP-Link Systems",
        ["3C:7C:3F"] = "ASUSTek Computer",
        ["40:B0:76"] = "ASUSTek Computer",
        ["44:65:0D"] = "Amazon Technologies",
        ["4C:ED:FB"] = "ASUSTek Computer",
        ["50:EB:F6"] = "ASUSTek Computer",
        ["54:E1:AD"] = "LCFC / Lenovo",
        ["58:EF:68"] = "Belkin / Linksys",
        ["60:45:CB"] = "ASUSTek Computer",
        ["64:66:B3"] = "TP-Link Systems",
        ["68:FF:7B"] = "TP-Link Systems",
        ["6C:4B:90"] = "LiteOn / Dell",
        ["70:4D:7B"] = "ASUSTek Computer",
        ["74:DA:38"] = "Edimax Technology",
        ["78:8A:20"] = "Ubiquiti Inc.",
        ["7C:2B:E1"] = "Intel Corporate",
        ["80:2A:A8"] = "Ubiquiti Inc.",
        ["84:CC:A8"] = "Espressif IoT",
        ["88:D7:F6"] = "ASUSTek Computer",
        ["8C:EC:4B"] = "Dell Inc.",
        ["90:9F:33"] = "D-Link International",
        ["94:83:C4"] = "GL.iNet",
        ["98:FA:9B"] = "LCFC / Lenovo",
        ["9C:B6:D0"] = "Rivet Networks / Killer",
        ["A0:36:BC"] = "ASUSTek Computer",
        ["A8:5E:45"] = "ASUSTek Computer",
        ["AC:22:0B"] = "ASUSTek Computer",
        ["B0:6E:BF"] = "ASUSTek Computer",
        ["B4:2E:99"] = "Giga-Byte Technology",
        ["B8:27:EB"] = "Raspberry Pi Foundation",
        ["BC:5F:F4"] = "ASRock Incorporation",
        ["C0:25:E9"] = "TP-Link Systems",
        ["C4:6E:1F"] = "TP-Link Systems",
        ["C8:7F:54"] = "ASUSTek Computer",
        ["CC:2D:E0"] = "Routerboard / MikroTik",
        ["D0:50:99"] = "ASRock Incorporation",
        ["D4:3D:7E"] = "Micro-Star (MSI)",
        ["D8:BB:C1"] = "Micro-Star / Realtek",
        ["DC:A6:32"] = "Raspberry Pi Foundation",
        ["E0:D5:5E"] = "Giga-Byte Technology",
        ["E4:5F:01"] = "Raspberry Pi Foundation",
        ["E8:9F:80"] = "Ubiquiti Inc.",
        ["EC:08:6B"] = "TP-Link Systems",
        ["F0:2F:74"] = "ASUSTek Computer",
        ["F4:6D:04"] = "ASUSTek Computer",
        ["F8:32:E4"] = "ASUSTek Computer",
        ["FC:EC:DA"] = "Ubiquiti Inc.",
        ["00:E0:4C"] = "Realtek Semiconductor",
        ["00:1B:21"] = "Intel Corporate",
        ["3C:97:0E"] = "Intel Corporate",
        ["A4:BB:6D"] = "Dell Inc.",
        ["34:97:F6"] = "ASUSTek Computer",
        ["00:11:32"] = "Synology Inc.",
        ["00:08:9B"] = "QNAP Systems",
        ["24:5E:BE"] = "QNAP Systems",
        ["70:85:C2"] = "ASRock Incorporation",
        ["18:31:BF"] = "ASUSTek Computer",
        ["2C:FD:A1"] = "ASUSTek Computer",
        ["00:17:88"] = "Philips Hue / Signify",
        ["00:0E:58"] = "Sonos Inc.",
        ["34:7E:5C"] = "Sonos Inc.",
        ["B8:E9:37"] = "Sonos Inc.",
        ["3C:2A:F4"] = "Brother Industries",
        ["00:1B:A9"] = "Brother Industries",
        ["00:26:AB"] = "Seiko Epson",
        ["F4:30:B9"] = "Hewlett Packard",
        ["3C:D9:2B"] = "Hewlett Packard",
        ["00:1E:8F"] = "Canon Inc."
    };

    private static readonly (Regex Pattern, string FriendlyModel, string DeviceType, string? InferredVendor)[] ModelSignatures =
    [
        (new Regex(@"\b(2412DPC0AG|2412DPC0AI|POCO[-_\s]?F7)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "POCO F7", "Phone", "Xiaomi / POCO"),
        (new Regex(@"\b(23113RKC6G|POCO[-_\s]?F6[-_\s]?Pro)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "POCO F6 Pro", "Phone", "Xiaomi / POCO"),
        (new Regex(@"\b(24069PC21G|POCO[-_\s]?F6)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "POCO F6", "Phone", "Xiaomi / POCO"),
        (new Regex(@"\bPOCO[-_\s]?([A-Z0-9]+)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "POCO $1", "Phone", "Xiaomi / POCO"),
        (new Regex(@"\bSM-G973[A-Z0-9]*\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Samsung Galaxy S10", "Phone", "Samsung Electronics"),
        (new Regex(@"\bSM-G975[A-Z0-9]*\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Samsung Galaxy S10+", "Phone", "Samsung Electronics"),
        (new Regex(@"\bSM-G970[A-Z0-9]*\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Samsung Galaxy S10e", "Phone", "Samsung Electronics"),
        (new Regex(@"\bSM-G98[0-9][A-Z0-9]*\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Samsung Galaxy S20", "Phone", "Samsung Electronics"),
        (new Regex(@"\bSM-G99[0-9][A-Z0-9]*\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Samsung Galaxy S21", "Phone", "Samsung Electronics"),
        (new Regex(@"\bSM-S90[0-9][A-Z0-9]*\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Samsung Galaxy S22", "Phone", "Samsung Electronics"),
        (new Regex(@"\bSM-S918[A-Z0-9]*\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Samsung Galaxy S23 Ultra", "Phone", "Samsung Electronics"),
        (new Regex(@"\bSM-S91[0-9][A-Z0-9]*\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Samsung Galaxy S23", "Phone", "Samsung Electronics"),
        (new Regex(@"\bSM-S928[A-Z0-9]*\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Samsung Galaxy S24 Ultra", "Phone", "Samsung Electronics"),
        (new Regex(@"\bSM-S92[0-9][A-Z0-9]*\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Samsung Galaxy S24", "Phone", "Samsung Electronics"),
        (new Regex(@"\bSM-S93[0-9][A-Z0-9]*\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Samsung Galaxy S25", "Phone", "Samsung Electronics"),
        (new Regex(@"\b(Galaxy[-_\s]?Tab[-_\s]?[A-Z0-9]+|SM-X[0-9]+|SM-T[0-9]+)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Samsung Galaxy Tab", "Tablet", "Samsung Electronics"),
        (new Regex(@"\b(Galaxy[-_\s]?[A-Z0-9\-]+)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Samsung $1", "Phone", "Samsung Electronics"),
        (new Regex(@"\bRedmi[-_\s]?([A-Z0-9\-]+)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Redmi $1", "Phone", "Xiaomi Communications"),
        (new Regex(@"\b(Xiaomi[-_\s]?[0-9]{1,2}[A-Z0-9\s]*)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "$1", "Phone", "Xiaomi Communications"),
        (new Regex(@"\bPixel[-_\s]?([0-9]+[a-zA-Z]*)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Google Pixel $1", "Phone", "Google LLC"),
        (new Regex(@"\b(OnePlus[-_\s]?[A-Z0-9]+|CPH[0-9]{4})\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "OnePlus / OPPO Phone", "Phone", "OnePlus / OPPO"),
        (new Regex(@"\b(iPhone[A-Za-z0-9\-,]*)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Apple iPhone", "Phone", "Apple Inc."),
        (new Regex(@"\b(iPad[A-Za-z0-9\-,]*)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Apple iPad", "Tablet", "Apple Inc."),
        (new Regex(@"\b(MacBook(?:Air|Pro)?[A-Za-z0-9\-,]*)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Apple MacBook", "Laptop", "Apple Inc."),
        (new Regex(@"\b(iMac|MacMini|MacStudio|MacPro)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Apple Mac Desktop", "Desktop", "Apple Inc."),
        (new Regex(@"\b(AppleTV|Apple-TV)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Apple TV", "TV / Media", "Apple Inc."),
        (new Regex(@"(LG[-_\s]?webOS|LG[-_\s]?OLED[A-Z0-9]*|webOS[-_\s]?TV|OLED[0-9]{2}[A-Z0-9]*)", RegexOptions.IgnoreCase | RegexOptions.Compiled), "LG webOS Smart TV", "TV / Media", "LG Electronics"),
        (new Regex(@"\b(BRAVIA[A-Z0-9\-]*)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Sony BRAVIA TV", "TV / Media", "Sony Corporation"),
        (new Regex(@"\b(Chromecast|Google[-_\s]?TV|Nest[-_\s]?Hub)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Google Cast / TV", "TV / Media", "Google LLC"),
        (new Regex(@"\b(Roku[-_\s]?[A-Z0-9]*)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Roku Streaming Device", "TV / Media", "Roku Inc."),
        (new Regex(@"\b(FireTV|AFT[A-Z0-9]+|Echo[-_\s]?Dot|Echo[-_\s]?Show)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Amazon Fire / Echo", "TV / Media", "Amazon Technologies"),
        (new Regex(@"\b(PlayStation[-_\s]?5|PS5|PS4|PlayStation)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Sony PlayStation", "Console", "Sony Interactive"),
        (new Regex(@"\b(Xbox[A-Za-z0-9\s\-]*)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Microsoft Xbox", "Console", "Microsoft Corporation"),
        (new Regex(@"\b(Nintendo[-_\s]?Switch|Switch)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Nintendo Switch", "Console", "Nintendo Co."),
        (new Regex(@"\b(Synology|DiskStation|DS[0-9]{3,4})\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Synology NAS", "Server", "Synology Inc."),
        (new Regex(@"\b(QNAP|TS-[0-9]{3,4})\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "QNAP NAS", "Server", "QNAP Systems"),
        (new Regex(@"\b(RaspberryPi|raspberrypi)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Raspberry Pi", "Server", "Raspberry Pi Foundation"),
        (new Regex(@"\b(HP[-_\s]?LaserJet|OfficeJet|ENVY|Brother[-_\s]?[A-Z0-9]+|Epson[-_\s]?[A-Z0-9]+|Canon[-_\s]?[A-Z0-9]+)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Network Printer", "Printer", null),
        (new Regex(@"\b(LAPTOP-[A-Z0-9]+|ThinkPad[A-Z0-9\-]*|Surface[-_\s]?Laptop|XPS[-_\s]?[0-9]+)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Windows Laptop", "Laptop", null),
        (new Regex(@"\b(DESKTOP-[A-Z0-9]+)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Windows Desktop PC", "Desktop", null)
    ];

    public static string LookupVendor(string macAddress)
    {
        if (string.IsNullOrWhiteSpace(macAddress) || macAddress.Length < 8)
            return "Unknown Vendor";

        string prefix = macAddress.Replace('-', ':').ToUpperInvariant()[..8];
        if (Vendors.TryGetValue(prefix, out string? vendor))
            return vendor;

        if (byte.TryParse(prefix[..2], System.Globalization.NumberStyles.HexNumber, null, out byte firstByte) && (firstByte & 0x02) != 0)
            return "Private / Randomized MAC";

        return "Unknown Vendor";
    }

    public static (string ModelName, string DeviceType, string Vendor) IdentifyDevice(
        string? hostname,
        string? vendor,
        string? mdnsInfo = null,
        string? upnpFriendly = null,
        string? upnpModel = null,
        string? upnpManufacturer = null,
        string? netbiosName = null,
        bool isGateway = false,
        bool isLocalPc = false)
    {
        string finalVendor = string.IsNullOrWhiteSpace(vendor) ? "Unknown Vendor" : vendor;
        if (!string.IsNullOrWhiteSpace(upnpManufacturer) &&
            (finalVendor == "Unknown Vendor" || finalVendor == "Private / Randomized MAC"))
        {
            finalVendor = upnpManufacturer.Trim();
        }

        string combined = string.Join(" | ", new[]
        {
            upnpModel,
            upnpFriendly,
            mdnsInfo,
            hostname,
            netbiosName,
            finalVendor
        }.Where(s => !string.IsNullOrWhiteSpace(s)));

        string matchedModel = "";
        string matchedType = "";

        foreach (var sig in ModelSignatures)
        {
            var m = sig.Pattern.Match(combined);
            if (m.Success)
            {
                matchedModel = sig.FriendlyModel.Contains("$1", StringComparison.Ordinal) && m.Groups.Count > 1
                    ? sig.FriendlyModel.Replace("$1", m.Groups[1].Value.Replace('-', ' ').Replace('_', ' ').Trim(), StringComparison.Ordinal)
                    : sig.FriendlyModel;
                matchedType = sig.DeviceType;
                if (!string.IsNullOrEmpty(sig.InferredVendor) &&
                    (finalVendor == "Unknown Vendor" || finalVendor == "Private / Randomized MAC"))
                {
                    finalVendor = sig.InferredVendor;
                }
                break;
            }
        }

        if (string.IsNullOrWhiteSpace(matchedModel))
        {
            if (!string.IsNullOrWhiteSpace(upnpModel))
                matchedModel = upnpModel.Trim();
            else if (!string.IsNullOrWhiteSpace(upnpFriendly))
                matchedModel = upnpFriendly.Trim();
        }

        if (isGateway)
            return (string.IsNullOrEmpty(matchedModel) ? "Network Router" : matchedModel, "Gateway / Router", finalVendor);

        if (isLocalPc)
            return (string.IsNullOrEmpty(matchedModel) ? Environment.MachineName : matchedModel, "This PC", finalVendor);

        if (!string.IsNullOrEmpty(matchedType))
            return (matchedModel, matchedType, finalVendor);

        // Fallback vendor/service classification
        if (combined.Contains("_airplay", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("_googlecast", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("SmartTV", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("Roku", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("Sonos", StringComparison.OrdinalIgnoreCase))
            return (matchedModel, "TV / Media", finalVendor);

        if (finalVendor.Contains("Xiaomi", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("OnePlus", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("OPPO", StringComparison.OrdinalIgnoreCase))
            return (matchedModel, "Phone", finalVendor);

        if (finalVendor.Contains("Samsung", StringComparison.OrdinalIgnoreCase))
            return (matchedModel, "Phone", finalVendor);

        if (finalVendor.Contains("Apple", StringComparison.OrdinalIgnoreCase))
            return (matchedModel, "Apple Device", finalVendor);

        if (finalVendor.Contains("Espressif", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("Philips", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("Amazon", StringComparison.OrdinalIgnoreCase))
            return (matchedModel, "IoT", finalVendor);

        if (finalVendor.Contains("Synology", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("QNAP", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("Raspberry Pi", StringComparison.OrdinalIgnoreCase))
            return (matchedModel, "Server", finalVendor);

        if (finalVendor.Contains("Brother", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("Epson", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("Canon", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("Hewlett", StringComparison.OrdinalIgnoreCase))
            return (matchedModel, "Printer", finalVendor);

        if (finalVendor.Contains("Nintendo", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("PlayStation", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("Xbox", StringComparison.OrdinalIgnoreCase))
            return (matchedModel, "Console", finalVendor);

        if (finalVendor.Contains("Dell", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("Lenovo", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("MSI", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("ASUSTek", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("Giga-Byte", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("ASRock", StringComparison.OrdinalIgnoreCase) ||
            finalVendor.Contains("Intel", StringComparison.OrdinalIgnoreCase))
            return (matchedModel, "Desktop", finalVendor);

        if (finalVendor == "Private / Randomized MAC")
            return (matchedModel, "Phone", finalVendor);

        return (matchedModel, "Host", finalVendor);
    }

    public static string ClassifyIpScope(string ipAddress)
    {
        if (string.IsNullOrWhiteSpace(ipAddress) || ipAddress == "*")
            return "Listening";

        if (!IPAddress.TryParse(ipAddress, out var ip))
            return "External";

        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();

        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            return "Listening";

        if (IPAddress.IsLoopback(ip))
            return "Loopback";

        Span<byte> buf = stackalloc byte[16];
        if (!ip.TryWriteBytes(buf, out int written))
            return "External";

        if (written == 4)
        {
            byte b0 = buf[0], b1 = buf[1];
            if (b0 == 10 || (b0 == 192 && b1 == 168) || (b0 == 172 && b1 >= 16 && b1 <= 31))
                return "LAN";
            if (b0 == 100 && b1 >= 64 && b1 <= 127)
                return "CGNAT";
            if (b0 == 169 && b1 == 254)
                return "Link-Local";
            if (b0 >= 224 && b0 <= 239)
                return "Multicast";
            if (b0 == 255 && buf[1] == 255 && buf[2] == 255 && buf[3] == 255)
                return "Broadcast";
            return "Internet";
        }

        if (written == 16)
        {
            byte b0 = buf[0], b1 = buf[1];
            if ((b0 & 0xFE) == 0xFC)
                return "LAN";
            if (b0 == 0xFE && (b1 & 0xC0) == 0x80)
                return "Link-Local";
            if (b0 == 0xFF)
                return "Multicast";
        }

        return "Internet";
    }
}

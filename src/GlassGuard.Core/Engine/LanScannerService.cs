using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using GlassGuard.Core.Models;
using GlassGuard.Core.Native;
using GlassGuard.Core.Storage;
using GlassGuard.Core.Utilities;

namespace GlassGuard.Core.Engine;

public sealed class LanScannerService
{
    private const int MaxMdnsSenders = 128;
    private const int MaxMdnsHintChars = 2048;
    private const int MaxUpnpXmlBytes = 65536;
    private static readonly Regex SsdpLocationRegex = new(
        @"^LOCATION:\s*(.+)$",
        RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(150));

    private static readonly HttpClient UpnpHttp = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        ConnectTimeout = TimeSpan.FromMilliseconds(700)
    })
    {
        Timeout = TimeSpan.FromMilliseconds(900)
    };

    private static readonly string[] MdnsProbeNames =
    [
        "_services._dns-sd._udp.local",
        "_airplay._tcp.local",
        "_googlecast._tcp.local",
        "_companion-link._tcp.local",
        "_device-info._tcp.local",
        "_ipp._tcp.local"
    ];

    private sealed record UpnpInfo(string FriendlyName, string Manufacturer, string ModelName);

    private readonly SqliteHistoryStore _store;
    private volatile IReadOnlyList<LanDeviceRecord>? _incognitoDevices;
    private int _scanning;

    public LanScannerService(SqliteHistoryStore store)
    {
        _store = store;
    }

    public IReadOnlyList<LanDeviceRecord>? GetIncognitoDevices() => _incognitoDevices;

    public void ClearIncognitoDevices() => _incognitoDevices = null;

    public string GetActiveSubnetCidr(NetworkInterface[]? nics = null)
    {
        var (localIp, mask, _) = GetPrimaryIpv4AndMaskAndGateway(nics);
        if (localIp is null) return "192.168.1.0/24";

        byte[] ipBytes = localIp.GetAddressBytes();
        int prefixLen = 24;
        if (mask is not null)
        {
            byte[] maskBytes = mask.GetAddressBytes();
            prefixLen = maskBytes.Sum(b => System.Numerics.BitOperations.PopCount(b));
            for (int i = 0; i < 4; i++)
                ipBytes[i] = (byte)(ipBytes[i] & maskBytes[i]);
        }
        else
        {
            ipBytes[3] = 0;
        }
        return $"{ipBytes[0]}.{ipBytes[1]}.{ipBytes[2]}.{ipBytes[3]}/{prefixLen}";
    }

    public async Task<IReadOnlyList<LanDeviceRecord>> ScanAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.CompareExchange(ref _scanning, 1, 0) != 0)
            return _store.GetLanDevices();

        try
        {
            var nics = NetworkInterface.GetAllNetworkInterfaces();
            var (localIp, mask, gatewayIp) = GetPrimaryIpv4AndMaskAndGateway(nics);
            bool incognito = _store.GetSettings().IncognitoMode;

            // Launch passive/active multicast probes concurrently with ping sweep
            var mdnsTask = ProbeMdnsAsync(localIp, cancellationToken);
            var ssdpTask = ProbeSsdpAsync(localIp, cancellationToken);

            if (localIp is not null)
            {
                var targets = BuildSweepTargets(localIp, mask, gatewayIp);
                using var gate = new SemaphoreSlim(48);
                var tasks = new List<Task>(targets.Count);
                foreach (string target in targets)
                {
                    tasks.Add(Task.Run(async () =>
                    {
                        await gate.WaitAsync(cancellationToken);
                        try
                        {
                            using var ping = new Ping();
                            await ping.SendPingAsync(target, 160);
                        }
                        catch { }
                        finally
                        {
                            gate.Release();
                        }
                    }, cancellationToken));
                }
                await Task.WhenAll(tasks);
            }

            var arpEntries = IpHelperNative.GetArpTable();
            var now = DateTimeOffset.UtcNow;
            var seenMacs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var transientDevices = incognito ? new List<LanDeviceRecord>() : null;

            var localNic = nics.FirstOrDefault(n =>
                    NetworkInterfaceClassifier.IsPhysicalOrLanInterface(n) &&
                    n.GetIPProperties().UnicastAddresses.Any(u => u.Address.Equals(localIp)))
                ?? nics.FirstOrDefault(n =>
                    n.OperationalStatus == OperationalStatus.Up &&
                    n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                    n.NetworkInterfaceType != NetworkInterfaceType.Tunnel &&
                    n.GetIPProperties().UnicastAddresses.Any(u => u.Address.Equals(localIp)));

            if (localNic is not null && localIp is not null)
            {
                string rawMac = string.Join(":", localNic.GetPhysicalAddress().GetAddressBytes().Select(b => b.ToString("X2")));
                if (!string.IsNullOrEmpty(rawMac))
                {
                    seenMacs.Add(rawMac);
                    string vendor = MacOuiLookup.LookupVendor(rawMac);
                    var (model, _, finalVendor) = MacOuiLookup.IdentifyDevice(
                        Environment.MachineName, vendor, null, null, null, null, Environment.MachineName, false, true);
                    var localDev = new LanDeviceRecord
                    {
                        MacAddress = rawMac,
                        IpAddress = localIp.ToString(),
                        Hostname = Environment.MachineName,
                        ModelName = model,
                        Vendor = finalVendor,
                        DeviceType = "This PC",
                        IsGateway = false,
                        IsTrusted = true,
                        IsOnline = true,
                        FirstSeenUtc = now,
                        LastSeenUtc = now
                    };
                    if (transientDevices is not null)
                        transientDevices.Add(localDev);
                    else
                        _store.UpsertLanDevice(localDev);
                }
            }

            // Concurrent reverse DNS + NetBIOS Node Status queries
            var distinctIps = arpEntries.Select(e => e.IpAddress).Distinct().ToList();
            var dnsResults = new ConcurrentDictionary<string, string>();
            var netbiosResults = new ConcurrentDictionary<string, string>();

            var dnsAndNbTasks = new List<Task>(distinctIps.Count * 2);
            using var dnsGate = new SemaphoreSlim(16);
            using var nbGate = new SemaphoreSlim(16);

            foreach (string ip in distinctIps)
            {
                dnsAndNbTasks.Add(Task.Run(async () =>
                {
                    await dnsGate.WaitAsync(cancellationToken);
                    try
                    {
                        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                        cts.CancelAfter(250);
                        var entry = await Dns.GetHostEntryAsync(ip).WaitAsync(cts.Token);
                        if (!string.IsNullOrWhiteSpace(entry.HostName))
                            dnsResults[ip] = entry.HostName;
                    }
                    catch { }
                    finally { dnsGate.Release(); }
                }, cancellationToken));

                dnsAndNbTasks.Add(Task.Run(async () =>
                {
                    await nbGate.WaitAsync(cancellationToken);
                    try
                    {
                        string? nbName = await QueryNetBiosNameAsync(ip, cancellationToken);
                        if (!string.IsNullOrWhiteSpace(nbName))
                            netbiosResults[ip] = nbName;
                    }
                    catch { }
                    finally { nbGate.Release(); }
                }, cancellationToken));
            }

            await Task.WhenAll(dnsAndNbTasks);
            var mdnsHints = await mdnsTask;
            var ssdpHints = await ssdpTask;

            string cidr = GetActiveSubnetCidr(nics);
            bool alertNew = !incognito && _store.GetSettings().MonitorNewLanDevice;

            foreach (var (ip, mac, _) in arpEntries)
            {
                seenMacs.Add(mac);
                dnsResults.TryGetValue(ip, out string? hostname);
                netbiosResults.TryGetValue(ip, out string? nbName);
                mdnsHints.TryGetValue(ip, out string? mdnsInfo);
                ssdpHints.TryGetValue(ip, out UpnpInfo? upnp);

                bool isGw = gatewayIp is not null && ip == gatewayIp.ToString();
                string rawVendor = MacOuiLookup.LookupVendor(mac);

                var (modelName, devType, resolvedVendor) = MacOuiLookup.IdentifyDevice(
                    hostname: hostname,
                    vendor: rawVendor,
                    mdnsInfo: mdnsInfo,
                    upnpFriendly: upnp?.FriendlyName,
                    upnpModel: upnp?.ModelName,
                    upnpManufacturer: upnp?.Manufacturer,
                    netbiosName: nbName,
                    isGateway: isGw,
                    isLocalPc: false);

                string bestHost = !string.IsNullOrWhiteSpace(hostname)
                    ? hostname
                    : !string.IsNullOrWhiteSpace(nbName)
                        ? nbName
                        : !string.IsNullOrWhiteSpace(upnp?.FriendlyName)
                            ? upnp.FriendlyName
                            : "";

                var dev = new LanDeviceRecord
                {
                    MacAddress = mac,
                    IpAddress = ip,
                    Hostname = bestHost,
                    ModelName = modelName,
                    Vendor = resolvedVendor,
                    DeviceType = devType,
                    IsGateway = isGw,
                    IsTrusted = isGw,
                    IsOnline = true,
                    FirstSeenUtc = now,
                    LastSeenUtc = now
                };

                if (transientDevices is not null)
                {
                    transientDevices.Add(dev);
                    continue;
                }

                bool isNew = _store.UpsertLanDevice(dev);

                if (isNew && !isGw && alertNew)
                {
                    string display = !string.IsNullOrEmpty(modelName) ? modelName : resolvedVendor;
                    _store.AddAlert(
                        AlertSeverity.Low,
                        AlertKind.NewLanDevice,
                        $"New {devType} joined LAN: {ip}",
                        display,
                        $"Discovered {ip} ({mac}, {display}) on {cidr}.");
                }
            }

            if (transientDevices is not null)
            {
                var ordered = transientDevices
                    .OrderByDescending(d => d.IsGateway)
                    .ThenByDescending(d => d.IsOnline)
                    .ThenByDescending(d => d.LastSeenUtc)
                    .ToList();
                _incognitoDevices = ordered;
                return ordered;
            }

            _incognitoDevices = null;
            _store.MarkAbsentLanDevicesOffline(seenMacs);
            return _store.GetLanDevices();
        }
        finally
        {
            Interlocked.Exchange(ref _scanning, 0);
        }
    }

    public static List<string> BuildSweepTargets(IPAddress localIp, IPAddress? mask, IPAddress? gatewayIp, int maxHosts = 512)
    {
        if (localIp.AddressFamily != AddressFamily.InterNetwork)
            return [];

        static uint ToUInt32(IPAddress addr)
        {
            byte[] b = addr.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        static string FromUInt32(uint v) =>
            $"{(v >> 24) & 0xFF}.{(v >> 16) & 0xFF}.{(v >> 8) & 0xFF}.{v & 0xFF}";

        uint ipU = ToUInt32(localIp);
        uint maskU = mask is { AddressFamily: AddressFamily.InterNetwork } ? ToUInt32(mask) : 0xFFFFFF00u;
        uint network = ipU & maskU;
        uint broadcast = network | ~maskU;
        if (broadcast <= network + 1)
            return [];

        uint firstHost = network + 1;
        uint lastHost = broadcast - 1;
        ulong usable = (ulong)lastHost - firstHost + 1;

        uint rangeStart = firstHost;
        uint rangeEnd = lastHost;
        if (usable > (ulong)maxHosts)
        {
            uint half = (uint)(maxHosts / 2);
            rangeStart = ipU > firstHost + half ? ipU - half : firstHost;
            ulong candidateEnd = (ulong)rangeStart + (uint)maxHosts - 1;
            if (candidateEnd > lastHost)
            {
                rangeEnd = lastHost;
                rangeStart = lastHost >= (uint)maxHosts - 1 ? lastHost - (uint)maxHosts + 1 : firstHost;
            }
            else
            {
                rangeEnd = (uint)candidateEnd;
            }
        }

        var targets = new List<string>((int)Math.Min(usable, (ulong)maxHosts) + 1);
        var added = new HashSet<uint>();
        if (gatewayIp is { AddressFamily: AddressFamily.InterNetwork })
        {
            uint gwU = ToUInt32(gatewayIp);
            if (gwU >= firstHost && gwU <= lastHost && gwU != ipU && added.Add(gwU))
                targets.Add(FromUInt32(gwU));
        }

        for (uint h = rangeStart; h <= rangeEnd; h++)
        {
            if (h != ipU && added.Add(h))
                targets.Add(FromUInt32(h));
            if (h == uint.MaxValue) break;
        }
        return targets;
    }

    private static async Task<string?> QueryNetBiosNameAsync(string ip, CancellationToken ct)
    {
        // RFC 1002 NBSTAT wildcard query for * (0x2A followed by 15 zeroes)
        byte[] query =
        [
            0xA2, 0x48, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x20, 0x43, 0x4B,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x00, 0x00, 0x21, 0x00, 0x01
        ];

        using var udp = new UdpClient();
        udp.Client.SendTimeout = 200;
        udp.Client.ReceiveTimeout = 260;
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(280);

        await udp.SendAsync(query, new IPEndPoint(IPAddress.Parse(ip), 137), timeoutCts.Token);
        var res = await udp.ReceiveAsync(timeoutCts.Token);
        byte[] buf = res.Buffer;
        if (buf.Length < 58) return null;

        int numNames = buf[56];
        int offset = 57;
        for (int i = 0; i < numNames && offset + 18 <= buf.Length; i++)
        {
            string rawName = Encoding.ASCII.GetString(buf, offset, 15).Trim();
            byte suffix = buf[offset + 15];
            ushort flags = (ushort)((buf[offset + 16] << 8) | buf[offset + 17]);
            bool isGroup = (flags & 0x8000) != 0;
            if (!isGroup && (suffix == 0x00 || suffix == 0x20) && !string.IsNullOrWhiteSpace(rawName))
                return rawName;
            offset += 18;
        }
        return null;
    }

    private static async Task<Dictionary<string, string>> ProbeMdnsAsync(IPAddress? localIp, CancellationToken ct)
    {
        var hints = new ConcurrentDictionary<string, StringBuilder>();
        if (localIp is null) return new Dictionary<string, string>();

        try
        {
            using var udp = new UdpClient();
            udp.ExclusiveAddressUse = false;
            udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            udp.Client.Bind(new IPEndPoint(localIp, 0));

            var mdnsEndPoint = new IPEndPoint(IPAddress.Parse("224.0.0.251"), 5353);
            foreach (string svc in MdnsProbeNames)
            {
                byte[] pkt = BuildDnsPtrQuery(svc);
                await udp.SendAsync(pkt, mdnsEndPoint, ct);
            }

            var deadline = DateTimeOffset.UtcNow.AddMilliseconds(800);
            while (DateTimeOffset.UtcNow < deadline && !ct.IsCancellationRequested)
            {
                int remMs = Math.Max(50, (int)(deadline - DateTimeOffset.UtcNow).TotalMilliseconds);
                using var rCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                rCts.CancelAfter(remMs);
                try
                {
                    var res = await udp.ReceiveAsync(rCts.Token);
                    string senderIp = res.RemoteEndPoint.Address.ToString();
                    string extracted = ExtractReadableDnsTokens(res.Buffer);
                    if (!string.IsNullOrWhiteSpace(extracted) && (hints.Count < MaxMdnsSenders || hints.ContainsKey(senderIp)))
                    {
                        var sb = hints.GetOrAdd(senderIp, _ => new StringBuilder());
                        if (sb.Length < MaxMdnsHintChars)
                        {
                            int allowed = Math.Min(extracted.Length, MaxMdnsHintChars - sb.Length);
                            if (allowed > 0)
                            {
                                if (sb.Length > 0) sb.Append(' ');
                                sb.Append(extracted, 0, allowed);
                            }
                        }
                    }
                }
                catch (OperationCanceledException) { break; }
                catch { break; }
            }
        }
        catch { }

        return hints.ToDictionary(kv => kv.Key, kv => kv.Value.ToString().Trim());
    }

    private static async Task<Dictionary<string, UpnpInfo>> ProbeSsdpAsync(IPAddress? localIp, CancellationToken ct)
    {
        var locations = new ConcurrentDictionary<string, string>();
        if (localIp is null) return new Dictionary<string, UpnpInfo>();

        try
        {
            using var udp = new UdpClient();
            udp.ExclusiveAddressUse = false;
            udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            udp.Client.Bind(new IPEndPoint(localIp, 0));

            byte[] req = Encoding.ASCII.GetBytes(
                "M-SEARCH * HTTP/1.1\r\n" +
                "HOST: 239.255.255.250:1900\r\n" +
                "MAN: \"ssdp:discover\"\r\n" +
                "MX: 1\r\n" +
                "ST: upnp:rootdevice\r\n\r\n");

            await udp.SendAsync(req, new IPEndPoint(IPAddress.Parse("239.255.255.250"), 1900), ct);

            var deadline = DateTimeOffset.UtcNow.AddMilliseconds(800);
            while (DateTimeOffset.UtcNow < deadline && !ct.IsCancellationRequested)
            {
                int remMs = Math.Max(50, (int)(deadline - DateTimeOffset.UtcNow).TotalMilliseconds);
                using var rCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                rCts.CancelAfter(remMs);
                try
                {
                    var res = await udp.ReceiveAsync(rCts.Token);
                    string senderIp = res.RemoteEndPoint.Address.ToString();
                    string msg = Encoding.UTF8.GetString(res.Buffer);
                    var m = SsdpLocationRegex.Match(msg);
                    if (m.Success)
                        locations.TryAdd(senderIp, m.Groups[1].Value.Trim());
                }
                catch (OperationCanceledException) { break; }
                catch { break; }
            }
        }
        catch { }

        var results = new ConcurrentDictionary<string, UpnpInfo>();
        using var gate = new SemaphoreSlim(8);
        var fetches = locations.Take(20).Select(async kv =>
        {
            await gate.WaitAsync(ct);
            try
            {
                if (!IsSafeUpnpLocation(kv.Value, kv.Key, out var uri) || uri is null) return;

                using var resp = await UpnpHttp.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct);
                if (!resp.IsSuccessStatusCode) return;
                if (resp.Content.Headers.ContentLength > MaxUpnpXmlBytes) return;

                await using var stream = await resp.Content.ReadAsStreamAsync(ct);
                string xml = await ReadBoundedUtf8Async(stream, MaxUpnpXmlBytes, ct);

                string fn = ReadXmlTag(xml, "friendlyName");
                string mfg = ReadXmlTag(xml, "manufacturer");
                string model = ReadXmlTag(xml, "modelName");
                if (!string.IsNullOrEmpty(fn) || !string.IsNullOrEmpty(mfg) || !string.IsNullOrEmpty(model))
                    results[kv.Key] = new UpnpInfo(fn, mfg, model);
            }
            catch { }
            finally { gate.Release(); }
        });

        await Task.WhenAll(fetches);
        return results.ToDictionary(k => k.Key, v => v.Value);
    }

    public static bool IsSafeUpnpLocation(string? locationUrl, string? senderIp, out Uri? validatedUri)
    {
        validatedUri = null;
        if (string.IsNullOrWhiteSpace(locationUrl) || string.IsNullOrWhiteSpace(senderIp))
            return false;

        if (!Uri.TryCreate(locationUrl.Trim(), UriKind.Absolute, out var uri))
            return false;

        if (!string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase))
            return false;

        if (!string.IsNullOrEmpty(uri.UserInfo))
            return false;

        if (!IPAddress.TryParse(senderIp, out var senderAddr) || !IPAddress.TryParse(uri.Host, out var targetAddr))
            return false;

        if (senderAddr.IsIPv4MappedToIPv6) senderAddr = senderAddr.MapToIPv4();
        if (targetAddr.IsIPv4MappedToIPv6) targetAddr = targetAddr.MapToIPv4();

        if (!senderAddr.Equals(targetAddr))
            return false;

        if (MacOuiLookup.ClassifyIpScope(targetAddr.ToString()) is not ("LAN" or "Link-Local"))
            return false;

        validatedUri = uri;
        return true;
    }

    public static async Task<string> ReadBoundedUtf8Async(Stream stream, int maxBytes, CancellationToken ct)
    {
        if (maxBytes <= 0) return "";
        byte[] chunk = new byte[4096];
        using var ms = new MemoryStream(Math.Min(maxBytes, 8192));
        int remaining = maxBytes;
        while (remaining > 0)
        {
            int n = await stream.ReadAsync(chunk.AsMemory(0, Math.Min(chunk.Length, remaining)), ct);
            if (n <= 0) break;
            ms.Write(chunk, 0, n);
            remaining -= n;
        }
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    private static string ReadXmlTag(string xml, string tag)
    {
        if (string.IsNullOrEmpty(xml) || string.IsNullOrEmpty(tag)) return "";
        string openPrefix = $"<{tag}";
        int searchPos = 0;
        while (searchPos < xml.Length)
        {
            int start = xml.IndexOf(openPrefix, searchPos, StringComparison.OrdinalIgnoreCase);
            if (start < 0) return "";
            int afterName = start + openPrefix.Length;
            if (afterName >= xml.Length) return "";
            char next = xml[afterName];
            if (next != '>' && !char.IsWhiteSpace(next))
            {
                searchPos = afterName;
                continue;
            }
            int openEnd = xml.IndexOf('>', afterName);
            if (openEnd < 0) return "";
            int closeStart = xml.IndexOf($"</{tag}>", openEnd + 1, StringComparison.OrdinalIgnoreCase);
            if (closeStart < 0) return "";
            string inner = xml[(openEnd + 1)..closeStart].Trim();
            return WebUtility.HtmlDecode(inner);
        }
        return "";
    }

    private static byte[] BuildDnsPtrQuery(string name)
    {
        var ms = new MemoryStream();
        ms.Write([0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        foreach (string part in name.Split('.'))
        {
            byte[] label = Encoding.ASCII.GetBytes(part);
            ms.WriteByte((byte)label.Length);
            ms.Write(label, 0, label.Length);
        }
        ms.Write([0x00, 0x00, 0x0C, 0x00, 0x01]);
        return ms.ToArray();
    }

    private static string ExtractReadableDnsTokens(byte[] buf)
    {
        // Pull printable ASCII runs (hostnames & TXT model/fn strings like model=SM-G973F, md=Chromecast, 2412DPC0AG)
        var sb = new StringBuilder();
        var run = new StringBuilder();
        foreach (byte b in buf)
        {
            if (b >= 32 && b <= 126)
            {
                run.Append((char)b);
            }
            else
            {
                if (run.Length >= 3)
                {
                    if (sb.Length > 0) sb.Append(' ');
                    sb.Append(run);
                }
                run.Clear();
            }
        }
        if (run.Length >= 3)
        {
            if (sb.Length > 0) sb.Append(' ');
            sb.Append(run);
        }
        return sb.ToString();
    }

    private static (IPAddress? LocalIp, IPAddress? Mask, IPAddress? GatewayIp) GetPrimaryIpv4AndMaskAndGateway(NetworkInterface[]? nics = null)
    {
        var raw = nics ?? NetworkInterface.GetAllNetworkInterfaces();
        var physical = raw
            .Where(NetworkInterfaceClassifier.IsPhysicalOrLanInterface)
            .OrderByDescending(n => n.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork));

        foreach (var nic in physical)
        {
            var props = nic.GetIPProperties();
            var gw = props.GatewayAddresses.FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork)?.Address;
            var unicast = props.UnicastAddresses.FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork);
            if (unicast?.Address is not null)
                return (unicast.Address, unicast.IPv4Mask, gw);
        }

        var fallback = raw
            .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
            .OrderByDescending(n => n.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork));

        foreach (var nic in fallback)
        {
            var props = nic.GetIPProperties();
            var gw = props.GatewayAddresses.FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork)?.Address;
            var unicast = props.UnicastAddresses.FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork);
            if (unicast?.Address is not null)
                return (unicast.Address, unicast.IPv4Mask, gw);
        }
        return (null, null, null);
    }
}

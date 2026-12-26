using System.Net.NetworkInformation;

namespace GlassGuard.Core.Utilities;

/// <summary>
/// Classifies network adapters so VPN tunnels, loopback, filter drivers, and virtual NICs
/// do not double-count physical wire traffic or hijack LAN/gateway discovery.
/// </summary>
public static class NetworkInterfaceClassifier
{
    public const uint IfTypeOther = 1;
    public const uint IfTypeLoopback = 24;
    public const uint IfTypePropVirtual = 53;
    public const uint IfTypeTunnel = 131;

    private static readonly string[] ExcludedVirtualKeywords =
    [
        "wireguard",
        "wintun",
        "amnezia",
        "tap-windows",
        "tap-nord",
        "openvpn",
        "tailscale",
        "zerotier",
        "hamachi",
        "hyper-v virtual",
        "vethernet",
        "vmware",
        "virtualbox",
        "loopback",
        "npcap",
        "kernel debug",
        "wi-fi direct virtual",
        "wan miniport",
        "teredo",
        "6to4",
        "ip-https",
        "anyconnect",
        "fortinet",
        "globalprotect",
        "mullvad",
        "protonvpn",
        "nordlynx",
        "bluetooth",
        "lightweight filter",
        "filter driver",
        "qos packet scheduler",
        "packet scheduler",
        "wfp native",
        "wfp 802.3"
    ];

    public static bool IsExcludedVirtualName(ReadOnlySpan<char> alias, ReadOnlySpan<char> description)
    {
        foreach (string kw in ExcludedVirtualKeywords)
        {
            if (alias.Contains(kw.AsSpan(), StringComparison.OrdinalIgnoreCase) ||
                description.Contains(kw.AsSpan(), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    public static bool IsCountablePhysicalAdapter(
        uint ifType,
        bool isHardwareInterface,
        bool isFilterInterface,
        ReadOnlySpan<char> alias,
        ReadOnlySpan<char> description)
    {
        if (isFilterInterface || !isHardwareInterface)
            return false;
        if (ifType is IfTypeOther or IfTypeLoopback or IfTypePropVirtual or IfTypeTunnel)
            return false;
        return !IsExcludedVirtualName(alias, description);
    }

    public static bool IsFallbackNonLoopbackAdapter(
        uint ifType,
        bool isFilterInterface,
        ReadOnlySpan<char> alias,
        ReadOnlySpan<char> description)
    {
        if (isFilterInterface)
            return false;
        if (ifType is IfTypeOther or IfTypeLoopback or IfTypePropVirtual or IfTypeTunnel)
            return false;
        return !IsExcludedVirtualName(alias, description);
    }

    public static bool IsPhysicalOrLanInterface(NetworkInterface nic)
    {
        if (nic.OperationalStatus != OperationalStatus.Up)
            return false;
        if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback
            or NetworkInterfaceType.Tunnel
            or NetworkInterfaceType.Unknown
            or (NetworkInterfaceType)IfTypePropVirtual)
        {
            return false;
        }
        return !IsExcludedVirtualName(nic.Name.AsSpan(), nic.Description.AsSpan());
    }
}

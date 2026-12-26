using System.Runtime.InteropServices;

namespace GlassGuard.Core.Native;

public sealed record WifiConnectionInfo(string Ssid, string Bssid, bool IsSecured);

public static class WifiMonitorNative
{
    private const int WlanIntfOpcodeCurrentConnection = 7;

    [DllImport("wlanapi.dll")]
    private static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanQueryInterface(
        IntPtr hClientHandle,
        ref Guid pInterfaceGuid,
        int opCode,
        IntPtr pReserved,
        out uint pdwDataSize,
        out IntPtr ppData,
        out int pWlanOpcodeValueType);

    [DllImport("wlanapi.dll")]
    private static extern void WlanFreeMemory(IntPtr pMemory);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanInterfaceInfo
    {
        public Guid InterfaceGuid;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strInterfaceDescription;
        public int isState;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Dot11Ssid
    {
        public uint uSSIDLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] ucSSID;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanAssociationAttributes
    {
        public Dot11Ssid dot11Ssid;
        public int dot11BssType;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
        public byte[] dot11Bssid;
        public int dot11PhyType;
        public uint uDot11PhyIndex;
        public uint wlanSignalQuality;
        public uint ulRxRate;
        public uint ulTxRate;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WlanSecurityAttributes
    {
        [MarshalAs(UnmanagedType.Bool)]
        public bool bSecurityEnabled;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bOneXEnabled;
        public int dot11AuthAlgorithm;
        public int dot11CipherAlgorithm;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanConnectionAttributes
    {
        public int isState;
        public int wlanConnectionMode;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strProfileName;
        public WlanAssociationAttributes wlanAssociationAttributes;
        public WlanSecurityAttributes wlanSecurityAttributes;
    }

    public static WifiConnectionInfo? GetActiveWifiConnection()
    {
        IntPtr handle = IntPtr.Zero;
        IntPtr listPtr = IntPtr.Zero;
        try
        {
            if (WlanOpenHandle(2, IntPtr.Zero, out _, out handle) != 0 || handle == IntPtr.Zero)
                return null;
            if (WlanEnumInterfaces(handle, IntPtr.Zero, out listPtr) != 0 || listPtr == IntPtr.Zero)
                return null;

            int count = Marshal.ReadInt32(listPtr);
            IntPtr itemPtr = IntPtr.Add(listPtr, 8);
            int itemSize = Marshal.SizeOf<WlanInterfaceInfo>();

            for (int i = 0; i < count; i++)
            {
                var iface = Marshal.PtrToStructure<WlanInterfaceInfo>(itemPtr);
                itemPtr = IntPtr.Add(itemPtr, itemSize);
                if (iface.isState != 1) // wlan_interface_state_connected
                    continue;

                IntPtr connPtr = IntPtr.Zero;
                try
                {
                    Guid guid = iface.InterfaceGuid;
                    if (WlanQueryInterface(handle, ref guid, WlanIntfOpcodeCurrentConnection, IntPtr.Zero, out _, out connPtr, out _) != 0 || connPtr == IntPtr.Zero)
                        continue;

                    var attrs = Marshal.PtrToStructure<WlanConnectionAttributes>(connPtr);
                    int ssidLen = (int)Math.Min(32, attrs.wlanAssociationAttributes.dot11Ssid.uSSIDLength);
                    string ssid = ssidLen > 0
                        ? System.Text.Encoding.UTF8.GetString(attrs.wlanAssociationAttributes.dot11Ssid.ucSSID, 0, ssidLen)
                        : attrs.strProfileName;
                    string bssid = string.Join(":", attrs.wlanAssociationAttributes.dot11Bssid.Select(b => b.ToString("X2")));
                    return new WifiConnectionInfo(ssid, bssid, attrs.wlanSecurityAttributes.bSecurityEnabled);
                }
                finally
                {
                    if (connPtr != IntPtr.Zero)
                        WlanFreeMemory(connPtr);
                }
            }
            return null;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (listPtr != IntPtr.Zero) WlanFreeMemory(listPtr);
            if (handle != IntPtr.Zero) WlanCloseHandle(handle, IntPtr.Zero);
        }
    }
}

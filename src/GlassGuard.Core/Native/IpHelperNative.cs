using System.Buffers;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using GlassGuard.Core.Models;
using GlassGuard.Core.Utilities;

namespace GlassGuard.Core.Native;

public readonly record struct NicCounterReading(ulong InterfaceLuid, ulong InOctets, ulong OutOctets, bool IsPhysicalHardware);

public static class IpHelperNative
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;
    private const int UdpTableOwnerPid = 1;
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint ErrorInsufficientBuffer = 122;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(
        IntPtr pUdpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetIfTable2(out IntPtr table);

    [DllImport("iphlpapi.dll")]
    private static extern void FreeMibTable(IntPtr memory);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetIpNetTable(IntPtr pIpNetTable, ref int pdwSize, [MarshalAs(UnmanagedType.Bool)] bool bOrder);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetLastInputInfo(ref LastInputInfo plii);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern unsafe bool QueryFullProcessImageNameW(IntPtr hProcess, int dwFlags, char* lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessIoCounters(IntPtr hProcess, out IoCounters lpIoCounters);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(
        IntPtr hProcess,
        out long lpCreationTime,
        out long lpExitTime,
        out long lpKernelTime,
        out long lpUserTime);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct LastInputInfo
    {
        public uint cbSize;
        public uint dwTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public int dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct MibTcp6RowOwnerPid
    {
        public fixed byte ucLocalAddr[16];
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        public fixed byte ucRemoteAddr[16];
        public uint dwRemoteScopeId;
        public uint dwRemotePort;
        public uint dwState;
        public int dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibUdpRowOwnerPid
    {
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public int dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct MibUdp6RowOwnerPid
    {
        public fixed byte ucLocalAddr[16];
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        public int dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct MibIpNetRow
    {
        public uint dwIndex;
        public uint dwPhysAddrLen;
        public fixed byte bPhysAddr[8];
        public uint dwAddr;
        public uint dwType;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private unsafe struct MibIfRow2Raw
    {
        public ulong InterfaceLuid;
        public uint InterfaceIndex;
        public Guid InterfaceGuid;
        public fixed char Alias[257];
        public fixed char Description[257];
        public uint PhysicalAddressLength;
        public fixed byte PhysicalAddress[32];
        public fixed byte PermanentPhysicalAddress[32];
        public uint Mtu;
        public uint Type;
        public uint TunnelType;
        public uint MediaType;
        public uint PhysicalMediumType;
        public uint AccessType;
        public uint DirectionType;
        public byte InterfaceAndOperStatusFlags;
        public uint OperStatus;
        public uint AdminStatus;
        public uint MediaConnectState;
        public Guid NetworkGuid;
        public uint ConnectionType;
        public ulong TransmitLinkSpeed;
        public ulong ReceiveLinkSpeed;
        public ulong InOctets;
        public ulong InUcastPkts;
        public ulong InNUcastPkts;
        public ulong InDiscards;
        public ulong InErrors;
        public ulong InUnknownProtos;
        public ulong InUcastOctets;
        public ulong InMulticastOctets;
        public ulong InBroadcastOctets;
        public ulong OutOctets;
        public ulong OutUcastPkts;
        public ulong OutNUcastPkts;
        public ulong OutDiscards;
        public ulong OutErrors;
        public ulong OutUcastOctets;
        public ulong OutMulticastOctets;
        public ulong OutBroadcastOctets;
        public ulong OutQLen;
    }

    public static int GetInterfaceCountViaIfTable2()
    {
        IntPtr tablePtr = IntPtr.Zero;
        try
        {
            uint status = GetIfTable2(out tablePtr);
            if (status != 0 || tablePtr == IntPtr.Zero)
                return 0;
            return Marshal.ReadInt32(tablePtr);
        }
        finally
        {
            if (tablePtr != IntPtr.Zero)
                FreeMibTable(tablePtr);
        }
    }

    public static unsafe bool ReadActiveNicCounters(List<NicCounterReading> output)
    {
        output.Clear();
        IntPtr tablePtr = IntPtr.Zero;
        try
        {
            uint status = GetIfTable2(out tablePtr);
            if (status != 0 || tablePtr == IntPtr.Zero)
                return false;

            int count = Marshal.ReadInt32(tablePtr);
            if (count <= 0)
                return true;

            byte* baseRows = (byte*)tablePtr + 8;
            int rowSize = sizeof(MibIfRow2Raw);

            for (int i = 0; i < count; i++)
            {
                MibIfRow2Raw* row = (MibIfRow2Raw*)(baseRows + (long)i * rowSize);
                if (row->OperStatus != 1) // IfOperStatusUp
                    continue;
                if ((row->InterfaceAndOperStatusFlags & 2) != 0) // FilterInterface
                    continue;

                bool isHw = (row->InterfaceAndOperStatusFlags & 1) != 0;
                ReadOnlySpan<char> alias = TrimNullTerminated(row->Alias, 257);
                ReadOnlySpan<char> desc = TrimNullTerminated(row->Description, 257);

                if (NetworkInterfaceClassifier.IsCountablePhysicalAdapter(row->Type, isHw, false, alias, desc))
                    output.Add(new NicCounterReading(row->InterfaceLuid, row->InOctets, row->OutOctets, true));
            }

            if (output.Count == 0)
            {
                for (int i = 0; i < count; i++)
                {
                    MibIfRow2Raw* row = (MibIfRow2Raw*)(baseRows + (long)i * rowSize);
                    if (row->OperStatus != 1 || (row->InterfaceAndOperStatusFlags & 2) != 0)
                        continue;

                    ReadOnlySpan<char> alias = TrimNullTerminated(row->Alias, 257);
                    ReadOnlySpan<char> desc = TrimNullTerminated(row->Description, 257);

                    if (NetworkInterfaceClassifier.IsFallbackNonLoopbackAdapter(row->Type, false, alias, desc))
                        output.Add(new NicCounterReading(row->InterfaceLuid, row->InOctets, row->OutOctets, false));
                }
            }

            return true;
        }
        finally
        {
            if (tablePtr != IntPtr.Zero)
                FreeMibTable(tablePtr);
        }
    }

    private static unsafe ReadOnlySpan<char> TrimNullTerminated(char* ptr, int maxLen)
    {
        var span = new ReadOnlySpan<char>(ptr, maxLen);
        int nul = span.IndexOf('\0');
        return nul >= 0 ? span[..nul] : span;
    }

    public static TimeSpan GetUserIdleDuration()
    {
        var info = new LastInputInfo { cbSize = (uint)Marshal.SizeOf<LastInputInfo>() };
        if (!GetLastInputInfo(ref info))
            return TimeSpan.Zero;
        uint elapsedMs = unchecked((uint)Environment.TickCount - info.dwTime);
        return TimeSpan.FromMilliseconds(elapsedMs);
    }

    public static long TryGetProcessCreationTime(int pid)
    {
        if (pid <= 4)
            return 0;

        IntPtr handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
            return 0;

        try
        {
            return GetProcessTimes(handle, out long ct, out _, out _, out _) ? ct : 0;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    public static (string? Path, ulong ReadBytes, ulong WriteBytes, long CreationTimeTicks) TryQueryProcessInfo(int pid) =>
        TryQueryProcessInfo(pid, needPath: true, needIo: true);

    public static unsafe (string? Path, ulong ReadBytes, ulong WriteBytes, long CreationTimeTicks) TryQueryProcessInfo(
        int pid,
        bool needPath,
        bool needIo)
    {
        if (pid <= 4)
            return (pid == 4 ? "System" : null, 0, 0, 0);

        IntPtr handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
            return (null, 0, 0, 0);

        try
        {
            string? path = null;
            if (needPath)
            {
                char* stackBuf = stackalloc char[512];
                int size = 512;
                if (QueryFullProcessImageNameW(handle, 0, stackBuf, ref size) && size > 0)
                {
                    path = new string(stackBuf, 0, size);
                }
                else if (Marshal.GetLastWin32Error() == ErrorInsufficientBuffer)
                {
                    char[] rented = ArrayPool<char>.Shared.Rent(1024);
                    try
                    {
                        int bigSize = rented.Length;
                        fixed (char* pBig = rented)
                        {
                            if (QueryFullProcessImageNameW(handle, 0, pBig, ref bigSize) && bigSize > 0)
                                path = new string(pBig, 0, bigSize);
                        }
                    }
                    finally
                    {
                        ArrayPool<char>.Shared.Return(rented);
                    }
                }
            }

            ulong readBytes = 0;
            ulong writeBytes = 0;
            if (needIo && GetProcessIoCounters(handle, out var counters))
            {
                readBytes = counters.ReadTransferCount;
                writeBytes = counters.WriteTransferCount;
            }

            long creationTicks = 0;
            if (GetProcessTimes(handle, out long ct, out _, out _, out _))
                creationTicks = ct;

            return (path, readBytes, writeBytes, creationTicks);
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    public static List<ConnectionRecord> GetActiveConnections()
    {
        var list = new List<ConnectionRecord>(128);
        ReadTcp4(list);
        ReadTcp6(list);
        ReadUdp4(list);
        ReadUdp6(list);
        return list;
    }

    private static unsafe bool TryFetchTcpTable(int af, out byte[]? rentedBuffer)
    {
        rentedBuffer = null;
        int size = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TcpTableOwnerPidAll, 0);
        if (size <= 0) return false;

        for (int attempt = 0; attempt < 3; attempt++)
        {
            int allocSize = size + 4096;
            byte[] buf = ArrayPool<byte>.Shared.Rent(allocSize);
            int curSize = allocSize;
            uint err;
            fixed (byte* p = buf)
                err = GetExtendedTcpTable((IntPtr)p, ref curSize, false, af, TcpTableOwnerPidAll, 0);

            if (err == 0)
            {
                rentedBuffer = buf;
                return true;
            }
            ArrayPool<byte>.Shared.Return(buf);
            if (err != ErrorInsufficientBuffer)
                return false;
            size = Math.Max(curSize, allocSize);
        }
        return false;
    }

    private static unsafe bool TryFetchUdpTable(int af, out byte[]? rentedBuffer)
    {
        rentedBuffer = null;
        int size = 0;
        _ = GetExtendedUdpTable(IntPtr.Zero, ref size, false, af, UdpTableOwnerPid, 0);
        if (size <= 0) return false;

        for (int attempt = 0; attempt < 3; attempt++)
        {
            int allocSize = size + 4096;
            byte[] buf = ArrayPool<byte>.Shared.Rent(allocSize);
            int curSize = allocSize;
            uint err;
            fixed (byte* p = buf)
                err = GetExtendedUdpTable((IntPtr)p, ref curSize, false, af, UdpTableOwnerPid, 0);

            if (err == 0)
            {
                rentedBuffer = buf;
                return true;
            }
            ArrayPool<byte>.Shared.Return(buf);
            if (err != ErrorInsufficientBuffer)
                return false;
            size = Math.Max(curSize, allocSize);
        }
        return false;
    }

    private static unsafe void ReadTcp4(List<ConnectionRecord> output)
    {
        if (!TryFetchTcpTable(AfInet, out byte[]? rented) || rented is null) return;
        try
        {
            fixed (byte* p = rented)
            {
                int count = *(int*)p;
                MibTcpRowOwnerPid* rows = (MibTcpRowOwnerPid*)(p + 4);
                for (int i = 0; i < count; i++)
                {
                    MibTcpRowOwnerPid* row = rows + i;
                    int lPort = NetworkPort(row->dwLocalPort);
                    int rPort = NetworkPort(row->dwRemotePort);
                    string state = TcpStateName(row->dwState);
                    int servicePort = state == "Listen" || rPort == 0 ? lPort : rPort;
                    output.Add(new ConnectionRecord
                    {
                        Protocol = "TCP",
                        Pid = row->dwOwningPid,
                        LocalAddress = FormatIpv4(row->dwLocalAddr),
                        LocalPort = lPort,
                        RemoteAddress = FormatIpv4(row->dwRemoteAddr),
                        RemotePort = rPort,
                        State = state,
                        ServiceLabel = ProtocolClassifier.ClassifyPort("TCP", servicePort)
                    });
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static unsafe void ReadTcp6(List<ConnectionRecord> output)
    {
        if (!TryFetchTcpTable(AfInet6, out byte[]? rented) || rented is null) return;
        try
        {
            fixed (byte* p = rented)
            {
                int count = *(int*)p;
                MibTcp6RowOwnerPid* rows = (MibTcp6RowOwnerPid*)(p + 4);
                for (int i = 0; i < count; i++)
                {
                    MibTcp6RowOwnerPid* row = rows + i;
                    int lPort = NetworkPort(row->dwLocalPort);
                    int rPort = NetworkPort(row->dwRemotePort);
                    string state = TcpStateName(row->dwState);
                    int servicePort = state == "Listen" || rPort == 0 ? lPort : rPort;
                    output.Add(new ConnectionRecord
                    {
                        Protocol = "TCPv6",
                        Pid = row->dwOwningPid,
                        LocalAddress = FormatIpv6(row->ucLocalAddr, row->dwLocalScopeId),
                        LocalPort = lPort,
                        RemoteAddress = FormatIpv6(row->ucRemoteAddr, row->dwRemoteScopeId),
                        RemotePort = rPort,
                        State = state,
                        ServiceLabel = ProtocolClassifier.ClassifyPort("TCP", servicePort)
                    });
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static unsafe void ReadUdp4(List<ConnectionRecord> output)
    {
        if (!TryFetchUdpTable(AfInet, out byte[]? rented) || rented is null) return;
        try
        {
            fixed (byte* p = rented)
            {
                int count = *(int*)p;
                MibUdpRowOwnerPid* rows = (MibUdpRowOwnerPid*)(p + 4);
                for (int i = 0; i < count; i++)
                {
                    MibUdpRowOwnerPid* row = rows + i;
                    int lPort = NetworkPort(row->dwLocalPort);
                    output.Add(new ConnectionRecord
                    {
                        Protocol = "UDP",
                        Pid = row->dwOwningPid,
                        LocalAddress = FormatIpv4(row->dwLocalAddr),
                        LocalPort = lPort,
                        RemoteAddress = "*",
                        RemotePort = 0,
                        State = "Bound",
                        ServiceLabel = ProtocolClassifier.ClassifyPort("UDP", lPort)
                    });
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static unsafe void ReadUdp6(List<ConnectionRecord> output)
    {
        if (!TryFetchUdpTable(AfInet6, out byte[]? rented) || rented is null) return;
        try
        {
            fixed (byte* p = rented)
            {
                int count = *(int*)p;
                MibUdp6RowOwnerPid* rows = (MibUdp6RowOwnerPid*)(p + 4);
                for (int i = 0; i < count; i++)
                {
                    MibUdp6RowOwnerPid* row = rows + i;
                    int lPort = NetworkPort(row->dwLocalPort);
                    output.Add(new ConnectionRecord
                    {
                        Protocol = "UDPv6",
                        Pid = row->dwOwningPid,
                        LocalAddress = FormatIpv6(row->ucLocalAddr, row->dwLocalScopeId),
                        LocalPort = lPort,
                        RemoteAddress = "*",
                        RemotePort = 0,
                        State = "Bound",
                        ServiceLabel = ProtocolClassifier.ClassifyPort("UDP", lPort)
                    });
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    public static unsafe List<(string IpAddress, string MacAddress, string EntryType)> GetArpTable()
    {
        var results = new List<(string, string, string)>();
        int size = 0;
        _ = GetIpNetTable(IntPtr.Zero, ref size, true);
        if (size <= 0) return results;

        byte[]? rented = null;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            int allocSize = size + 2048;
            byte[] buf = ArrayPool<byte>.Shared.Rent(allocSize);
            int curSize = allocSize;
            int err;
            fixed (byte* p = buf)
                err = GetIpNetTable((IntPtr)p, ref curSize, true);

            if (err == 0)
            {
                rented = buf;
                break;
            }
            ArrayPool<byte>.Shared.Return(buf);
            if (err != (int)ErrorInsufficientBuffer)
                return results;
            size = Math.Max(curSize, allocSize);
        }
        if (rented is null) return results;

        try
        {
            fixed (byte* p = rented)
            {
                int count = *(int*)p;
                MibIpNetRow* rows = (MibIpNetRow*)(p + 4);
                Span<char> macChars = stackalloc char[17];
                for (int i = 0; i < count; i++)
                {
                    MibIpNetRow* row = rows + i;
                    if (row->dwPhysAddrLen != 6 || row->dwType == 2)
                        continue;

                    uint addr = row->dwAddr;
                    byte firstOctet = (byte)(addr & 0xFF);
                    if (firstOctet is 224 or 239 || addr == 0xFFFFFFFFu)
                        continue;

                    if (IsZeroOrBroadcastMac(row->bPhysAddr))
                        continue;

                    string ip = FormatIpv4(addr);
                    string mac = FormatMac(row->bPhysAddr, macChars);
                    string type = row->dwType switch
                    {
                        3 => "Dynamic",
                        4 => "Static",
                        _ => "Other"
                    };
                    results.Add((ip, mac, type));
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
        return results;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static string FormatIpv4(uint rawAddr)
    {
        if (rawAddr == 0) return "0.0.0.0";
        if (rawAddr == 0x0100007Fu) return "127.0.0.1";

        Span<char> dst = stackalloc char[15];
        int pos = 0;
        ((byte)(rawAddr & 0xFF)).TryFormat(dst, out int w0); pos += w0; dst[pos++] = '.';
        ((byte)((rawAddr >> 8) & 0xFF)).TryFormat(dst[pos..], out int w1); pos += w1; dst[pos++] = '.';
        ((byte)((rawAddr >> 16) & 0xFF)).TryFormat(dst[pos..], out int w2); pos += w2; dst[pos++] = '.';
        ((byte)((rawAddr >> 24) & 0xFF)).TryFormat(dst[pos..], out int w3); pos += w3;
        return new string(dst[..pos]);
    }

    private static unsafe string FormatIpv6(byte* addrPtr, uint scopeId)
    {
        var span = new ReadOnlySpan<byte>(addrPtr, 16);
        ulong lo = Unsafe.ReadUnaligned<ulong>(addrPtr);
        ulong hi = Unsafe.ReadUnaligned<ulong>(addrPtr + 8);
        if (lo == 0 && hi == 0 && scopeId == 0)
            return "::";
        if (lo == 0 && hi == 0x0100000000000000UL && scopeId == 0)
            return "::1";

        var ip = new IPAddress(span, scopeId);
        Span<char> buf = stackalloc char[64];
        return ip.TryFormat(buf, out int written) ? new string(buf[..written]) : ip.ToString();
    }

    private static unsafe bool IsZeroOrBroadcastMac(byte* b)
    {
        return (b[0] | b[1] | b[2] | b[3] | b[4] | b[5]) == 0 ||
               (b[0] & b[1] & b[2] & b[3] & b[4] & b[5]) == 0xFF;
    }

    private static unsafe string FormatMac(byte* b, Span<char> buf)
    {
        const string hex = "0123456789ABCDEF";
        int pos = 0;
        for (int i = 0; i < 6; i++)
        {
            if (i > 0) buf[pos++] = ':';
            byte v = b[i];
            buf[pos++] = hex[v >> 4];
            buf[pos++] = hex[v & 0x0F];
        }
        return new string(buf[..17]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int NetworkPort(uint rawPort) =>
        ((int)(rawPort & 0xFF) << 8) | (int)((rawPort >> 8) & 0xFF);

    private static string TcpStateName(uint state) => state switch
    {
        1 => "Closed",
        2 => "Listen",
        3 => "SynSent",
        4 => "SynReceived",
        5 => "Established",
        6 => "FinWait1",
        7 => "FinWait2",
        8 => "CloseWait",
        9 => "Closing",
        10 => "LastAck",
        11 => "TimeWait",
        12 => "DeleteTcb",
        _ => "Unknown"
    };
}

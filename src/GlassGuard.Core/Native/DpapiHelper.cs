using System.Runtime.InteropServices;
using System.Text;

namespace GlassGuard.Core.Native;

public static class DpapiHelper
{
    private const uint CryptProtectUiForbidden = 0x1;
    private const string Prefix = "dpapi:";

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public static string Protect(string? plaintext)
    {
        if (string.IsNullOrEmpty(plaintext))
            return "";

        byte[] raw = Encoding.UTF8.GetBytes(plaintext);
        GCHandle pin = GCHandle.Alloc(raw, GCHandleType.Pinned);
        DataBlob outBlob = default;
        try
        {
            var inBlob = new DataBlob { cbData = raw.Length, pbData = pin.AddrOfPinnedObject() };
            if (!CryptProtectData(ref inBlob, "GlassGuardSecret", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out outBlob))
                throw new InvalidOperationException($"CryptProtectData failed (Win32={Marshal.GetLastWin32Error()}).");

            byte[] encrypted = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, encrypted, 0, outBlob.cbData);
            return Prefix + Convert.ToBase64String(encrypted);
        }
        finally
        {
            pin.Free();
            Array.Clear(raw);
            if (outBlob.pbData != IntPtr.Zero)
                LocalFree(outBlob.pbData);
        }
    }

    public static string Unprotect(string? stored)
    {
        if (string.IsNullOrEmpty(stored))
            return "";

        if (!stored.StartsWith(Prefix, StringComparison.Ordinal))
            return stored;

        byte[] encrypted;
        try
        {
            encrypted = Convert.FromBase64String(stored[Prefix.Length..]);
        }
        catch
        {
            return "";
        }

        if (encrypted.Length == 0)
            return "";

        GCHandle pin = GCHandle.Alloc(encrypted, GCHandleType.Pinned);
        DataBlob outBlob = default;
        byte[]? decrypted = null;
        try
        {
            var inBlob = new DataBlob { cbData = encrypted.Length, pbData = pin.AddrOfPinnedObject() };
            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out outBlob))
                return "";

            decrypted = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, decrypted, 0, outBlob.cbData);
            return Encoding.UTF8.GetString(decrypted);
        }
        catch
        {
            return "";
        }
        finally
        {
            if (decrypted is not null)
                Array.Clear(decrypted);
            pin.Free();
            if (outBlob.pbData != IntPtr.Zero)
                LocalFree(outBlob.pbData);
        }
    }
}

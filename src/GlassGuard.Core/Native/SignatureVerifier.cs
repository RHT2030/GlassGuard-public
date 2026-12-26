using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using GlassGuard.Core.Models;

namespace GlassGuard.Core.Native;

public sealed record BinaryTrustInfo(bool IsSigned, SignatureState State, string Publisher, string Sha256);

public static class SignatureVerifier
{
    private const int MaxCacheEntries = 1024;
    private static readonly ConcurrentDictionary<string, BinaryTrustInfo> Cache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Guid ActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private static readonly Guid DriverActionVerify = new("F750E6C3-38EE-11D1-85E5-00C04FC295EE");

    private const uint WtdUiNone = 2;
    private const uint WtdRevocationWholeChain = 1;
    private const uint WtdChoiceFile = 1;
    private const uint WtdChoiceCatalog = 2;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdCacheOnlyUrlRetrieval = 0x1000;

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WinTrustData pWVTData);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(
        out IntPtr phCatAdmin,
        [MarshalAs(UnmanagedType.LPStruct)] Guid pgSubsystem,
        string? pwszHashAlgorithm,
        IntPtr pStrongHashPolicy,
        uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        IntPtr hCatAdmin,
        IntPtr hFile,
        ref uint pcbHash,
        byte[]? pbHash,
        uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
        IntPtr hCatAdmin,
        byte[] pbHash,
        uint cbHash,
        uint dwFlags,
        ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CatalogInfo psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustCatalogInfo
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public string pcwszCatalogFilePath;
        public string? pcwszMemberTag;
        public string? pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFileOrCatalog;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    public static BinaryTrustInfo InspectBinary(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || string.Equals(executablePath, "System", StringComparison.OrdinalIgnoreCase))
            return new BinaryTrustInfo(true, SignatureState.ProtectedSystem, "Microsoft Windows", "");

        if (!executablePath.Contains('\\') && !executablePath.Contains('/'))
            return new BinaryTrustInfo(true, SignatureState.ProtectedSystem, "System / Protected", "");

        if (!File.Exists(executablePath))
        {
            return IsKnownProtectedOsPath(executablePath)
                ? new BinaryTrustInfo(true, SignatureState.ProtectedSystem, "System / Protected", "")
                : new BinaryTrustInfo(false, SignatureState.Unsigned, "Deleted / Missing Binary", "");
        }

        string cacheKey = BuildCacheKey(executablePath);
        if (!Cache.ContainsKey(cacheKey) && Cache.Count >= MaxCacheEntries)
        {
            int removed = 0;
            foreach (string k in Cache.Keys)
            {
                if (Cache.TryRemove(k, out _) && ++removed >= 256)
                    break;
            }
        }
        return Cache.GetOrAdd(cacheKey, _ => ComputeTrustInfo(executablePath));
    }

    public static void Invalidate(string executablePath)
    {
        string prefix = executablePath + "|";
        foreach (string k in Cache.Keys)
        {
            if (k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || string.Equals(k, executablePath, StringComparison.OrdinalIgnoreCase))
                Cache.TryRemove(k, out _);
        }
    }

    private static string BuildCacheKey(string path)
    {
        try
        {
            var fi = new FileInfo(path);
            return $"{path}|{fi.LastWriteTimeUtc.Ticks}|{fi.Length}";
        }
        catch
        {
            return path;
        }
    }

    private static bool IsKnownProtectedOsPath(string path)
    {
        try
        {
            string full = Path.GetFullPath(path);
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string windowsApps = Path.Combine(progFiles, "WindowsApps");
            return (!string.IsNullOrEmpty(winDir) && full.StartsWith(winDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) ||
                   full.StartsWith(windowsApps + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static BinaryTrustInfo ComputeTrustInfo(string path)
    {
        var (hash, accessDenied) = ComputeSha256(path);
        if (VerifyAuthenticode(path))
        {
            string publisher = ReadPublisher(path);
            return new BinaryTrustInfo(true, SignatureState.Signed, publisher, hash);
        }

        if (TryVerifyCatalogSignature(path, out string catPublisher))
        {
            return new BinaryTrustInfo(true, SignatureState.Signed, catPublisher, hash);
        }

        if (string.IsNullOrEmpty(hash))
        {
            return accessDenied && IsKnownProtectedOsPath(path)
                ? new BinaryTrustInfo(true, SignatureState.ProtectedSystem, "Protected Binary", "")
                : new BinaryTrustInfo(false, SignatureState.Unsigned, "Unreadable / Locked Binary", "");
        }

        return new BinaryTrustInfo(false, SignatureState.Unsigned, "Unsigned", hash);
    }

    private static (string Hash, bool AccessDenied) ComputeSha256(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            byte[] digest = SHA256.HashData(stream);
            return (Convert.ToHexStringLower(digest), false);
        }
        catch (UnauthorizedAccessException)
        {
            return ("", true);
        }
        catch
        {
            return ("", false);
        }
    }

    private static bool VerifyAuthenticode(string filePath)
    {
        var fileInfo = new WinTrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            pcwszFilePath = filePath,
            hFile = IntPtr.Zero,
            pgKnownSubject = IntPtr.Zero
        };

        IntPtr fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        bool copied = false;
        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
            copied = true;
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = WtdUiNone,
                fdwRevocationChecks = WtdRevocationWholeChain,
                dwUnionChoice = WtdChoiceFile,
                pFileOrCatalog = fileInfoPtr,
                dwStateAction = WtdStateActionVerify,
                dwProvFlags = WtdCacheOnlyUrlRetrieval
            };

            int result = WinVerifyTrust(IntPtr.Zero, ActionGenericVerifyV2, ref data);
            data.dwStateAction = WtdStateActionClose;
            WinVerifyTrust(IntPtr.Zero, ActionGenericVerifyV2, ref data);
            return result == 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (copied)
                Marshal.DestroyStructure<WinTrustFileInfo>(fileInfoPtr);
            Marshal.FreeHGlobal(fileInfoPtr);
        }
    }

    private static bool TryVerifyCatalogSignature(string filePath, out string publisher)
    {
        publisher = "Microsoft Windows";
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            IntPtr hFile = fs.SafeFileHandle.DangerousGetHandle();
            foreach (string? algo in new string?[] { "SHA256", null })
            {
                if (!CryptCATAdminAcquireContext2(out IntPtr hCatAdmin, DriverActionVerify, algo, IntPtr.Zero, 0))
                    continue;
                try
                {
                    uint hashLen = 0;
                    _ = CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, null, 0);
                    if (hashLen == 0)
                        continue;

                    byte[] hash = new byte[hashLen];
                    if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, hash, 0))
                        continue;

                    string memberTag = Convert.ToHexString(hash);
                    GCHandle hashPin = GCHandle.Alloc(hash, GCHandleType.Pinned);
                    IntPtr hCatInfo = IntPtr.Zero;
                    try
                    {
                        while (true)
                        {
                            IntPtr next = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, hashLen, 0, ref hCatInfo);
                            if (next == IntPtr.Zero)
                                break;
                            hCatInfo = next;

                            var catInfo = new CatalogInfo
                            {
                                cbStruct = (uint)Marshal.SizeOf<CatalogInfo>(),
                                wszCatalogFile = ""
                            };
                            if (!CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0) || string.IsNullOrWhiteSpace(catInfo.wszCatalogFile))
                                continue;

                            var wtCat = new WinTrustCatalogInfo
                            {
                                cbStruct = (uint)Marshal.SizeOf<WinTrustCatalogInfo>(),
                                dwCatalogVersion = 0,
                                pcwszCatalogFilePath = catInfo.wszCatalogFile,
                                pcwszMemberTag = memberTag,
                                pcwszMemberFilePath = filePath,
                                hMemberFile = hFile,
                                pbCalculatedFileHash = hashPin.AddrOfPinnedObject(),
                                cbCalculatedFileHash = hashLen,
                                pcCatalogContext = IntPtr.Zero,
                                hCatAdmin = hCatAdmin
                            };

                            IntPtr catPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustCatalogInfo>());
                            bool catCopied = false;
                            try
                            {
                                Marshal.StructureToPtr(wtCat, catPtr, false);
                                catCopied = true;
                                var data = new WinTrustData
                                {
                                    cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                                    dwUIChoice = WtdUiNone,
                                    fdwRevocationChecks = WtdRevocationWholeChain,
                                    dwUnionChoice = WtdChoiceCatalog,
                                    pFileOrCatalog = catPtr,
                                    dwStateAction = WtdStateActionVerify,
                                    dwProvFlags = WtdCacheOnlyUrlRetrieval
                                };

                                int res = WinVerifyTrust(IntPtr.Zero, ActionGenericVerifyV2, ref data);
                                data.dwStateAction = WtdStateActionClose;
                                WinVerifyTrust(IntPtr.Zero, ActionGenericVerifyV2, ref data);

                                if (res == 0)
                                {
                                    CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                                    hCatInfo = IntPtr.Zero;
                                    publisher = ReadPublisher(catInfo.wszCatalogFile);
                                    return true;
                                }
                            }
                            finally
                            {
                                if (catCopied)
                                    Marshal.DestroyStructure<WinTrustCatalogInfo>(catPtr);
                                Marshal.FreeHGlobal(catPtr);
                            }
                        }
                    }
                    finally
                    {
                        if (hCatInfo != IntPtr.Zero)
                            CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                        hashPin.Free();
                    }
                }
                finally
                {
                    CryptCATAdminReleaseContext(hCatAdmin, 0);
                }
            }
        }
        catch
        {
            // Catalog check failed or unreadable file.
        }
        return false;
    }

    private static string ReadPublisher(string filePath)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using var rawCert = X509Certificate.CreateFromSignedFile(filePath);
#pragma warning restore SYSLIB0057
            using var cert = new X509Certificate2(rawCert);
            string simpleName = cert.GetNameInfo(X509NameType.SimpleName, false);
            if (!string.IsNullOrWhiteSpace(simpleName))
                return simpleName;

            string subject = cert.Subject;
            return string.IsNullOrWhiteSpace(subject) ? "Verified Publisher" : subject;
        }
        catch
        {
            return "Verified Publisher";
        }
    }
}

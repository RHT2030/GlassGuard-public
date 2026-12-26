using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using GlassGuard.Core.Models;

namespace GlassGuard.Core.Engine;

public static class VirusTotalClient
{
    private const int MaxResponseBytes = 512 * 1024;
    private static readonly HttpClient Http = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        ConnectTimeout = TimeSpan.FromSeconds(5)
    })
    {
        Timeout = TimeSpan.FromSeconds(12)
    };

    public static async Task<VirusTotalScanResult> LookupFileHashAsync(string sha256, string apiKey, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(apiKey))
        {
            return new VirusTotalScanResult(false, sha256, 0, 0, 0, 0, "Configure a VirusTotal API key in Settings -> Threat Intel first.", "");
        }
        string trimmedKey = apiKey.Trim();
        if (trimmedKey.IndexOfAny(['\r', '\n', '\0']) >= 0)
        {
            return new VirusTotalScanResult(false, "", 0, 0, 0, 0, "Invalid VirusTotal API key characters.", "");
        }
        if (string.IsNullOrWhiteSpace(sha256))
        {
            return new VirusTotalScanResult(false, "", 0, 0, 0, 0, "Executable SHA-256 hash is unavailable for this process.", "");
        }

        sha256 = sha256.Trim().ToLowerInvariant();
        if (sha256.Length != 64 || !sha256.All(Uri.IsHexDigit))
        {
            return new VirusTotalScanResult(false, "", 0, 0, 0, 0, "Invalid SHA-256 hash format.", "");
        }

        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(12));
            ct = deadline.Token;
            using var req = new HttpRequestMessage(HttpMethod.Get, $"https://www.virustotal.com/api/v3/files/{sha256}");
            req.Headers.Add("x-apikey", trimmedKey);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var resp = await Http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            if (resp.StatusCode == System.Net.HttpStatusCode.NotFound)
            {
                return new VirusTotalScanResult(true, sha256, 0, 0, 0, 0, "Hash not yet seen in VirusTotal database.", $"https://www.virustotal.com/gui/file/{sha256}");
            }
            if (!resp.IsSuccessStatusCode)
            {
                return new VirusTotalScanResult(false, sha256, 0, 0, 0, 0, $"VirusTotal returned HTTP {(int)resp.StatusCode}.", "");
            }
            if (resp.Content.Headers.ContentLength > MaxResponseBytes)
            {
                return new VirusTotalScanResult(false, sha256, 0, 0, 0, 0, "VirusTotal response exceeded size limit.", "");
            }

            await using var stream = await resp.Content.ReadAsStreamAsync(ct);
            string json = await ReadBoundedUtf8Async(stream, MaxResponseBytes, ct);
            using var doc = JsonDocument.Parse(json);
            var stats = doc.RootElement
                .GetProperty("data")
                .GetProperty("attributes")
                .GetProperty("last_analysis_stats");

            int malicious = stats.TryGetProperty("malicious", out var m) ? m.GetInt32() : 0;
            int suspicious = stats.TryGetProperty("suspicious", out var s) ? s.GetInt32() : 0;
            int harmless = stats.TryGetProperty("harmless", out var h) ? h.GetInt32() : 0;
            int undetected = stats.TryGetProperty("undetected", out var u) ? u.GetInt32() : 0;

            string summary = DescribeAnalysis(malicious, suspicious, harmless, undetected);

            return new VirusTotalScanResult(true, sha256, malicious, suspicious, harmless, undetected, summary, $"https://www.virustotal.com/gui/file/{sha256}");
        }
        catch (Exception ex)
        {
            return new VirusTotalScanResult(false, sha256, 0, 0, 0, 0, $"VirusTotal lookup failed: {ex.Message}", "");
        }
    }

    internal static string DescribeAnalysis(int malicious, int suspicious, int harmless, int undetected)
    {
        if (malicious > 0 || suspicious > 0)
            return $"Flagged by VirusTotal vendors. Malicious {malicious}, suspicious {suspicious}.";
        if (harmless + undetected == 0)
            return "No vendor verdicts available.";
        return $"No detections among {harmless + undetected} vendor results.";
    }

    internal static async Task<string> ReadBoundedUtf8Async(Stream stream, int maxBytes, CancellationToken ct)
    {
        byte[] buffer = new byte[8192];
        using var ms = new MemoryStream();
        int remaining = maxBytes;
        while (remaining > 0)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, remaining)), ct);
            if (read <= 0) break;
            ms.Write(buffer, 0, read);
            remaining -= read;
        }
        if (remaining == 0 && await stream.ReadAsync(buffer.AsMemory(0, 1), ct) != 0)
            throw new InvalidDataException("VirusTotal response exceeded size limit.");
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }
}

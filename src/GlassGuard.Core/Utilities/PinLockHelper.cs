using System.Security.Cryptography;
using System.Text;

namespace GlassGuard.Core.Utilities;

/// <summary>
/// PBKDF2-SHA256 helper for GlassGuard's optional UI Lock PIN / Password.
/// </summary>
public static class PinLockHelper
{
    private const int SaltBytes = 16;
    private const int KeyBytes = 32;
    private const int Iterations = 100_000;
    private const string Prefix = "v1";

    public static string HashPin(string pin)
    {
        if (string.IsNullOrWhiteSpace(pin))
            return "";

        byte[] pinBytes = Encoding.UTF8.GetBytes(pin);
        byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
        byte[]? hash = null;
        try
        {
            hash = Rfc2898DeriveBytes.Pbkdf2(
                pinBytes,
                salt,
                Iterations,
                HashAlgorithmName.SHA256,
                KeyBytes);

            return $"{Prefix}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinBytes);
            if (hash is not null)
                CryptographicOperations.ZeroMemory(hash);
        }
    }

    public static bool VerifyPin(string pin, string? storedHash)
    {
        if (string.IsNullOrWhiteSpace(pin) || string.IsNullOrWhiteSpace(storedHash))
            return false;

        string[] parts = storedHash.Split('$');
        if (parts.Length != 3 || !string.Equals(parts[0], Prefix, StringComparison.Ordinal))
            return false;

        byte[]? pinBytes = null;
        byte[]? actual = null;
        try
        {
            byte[] salt = Convert.FromBase64String(parts[1]);
            byte[] expected = Convert.FromBase64String(parts[2]);
            if (salt.Length != SaltBytes || expected.Length != KeyBytes)
                return false;

            pinBytes = Encoding.UTF8.GetBytes(pin);
            actual = Rfc2898DeriveBytes.Pbkdf2(
                pinBytes,
                salt,
                Iterations,
                HashAlgorithmName.SHA256,
                KeyBytes);

            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch
        {
            return false;
        }
        finally
        {
            if (pinBytes is not null)
                CryptographicOperations.ZeroMemory(pinBytes);
            if (actual is not null)
                CryptographicOperations.ZeroMemory(actual);
        }
    }
}

public sealed class PinAttemptThrottle
{
    private const int MaxFreeAttempts = 5;
    private readonly Func<DateTimeOffset> _nowProvider;
    private readonly object _sync = new();
    private int _failedAttempts;
    private DateTimeOffset _lockedUntilUtc = DateTimeOffset.MinValue;

    public PinAttemptThrottle(Func<DateTimeOffset>? nowProvider = null)
    {
        _nowProvider = nowProvider ?? (() => DateTimeOffset.UtcNow);
    }

    public (bool Allowed, int RetryAfterSeconds) CheckAllowed()
    {
        lock (_sync)
        {
            var now = _nowProvider();
            if (now < _lockedUntilUtc)
            {
                int waitSec = Math.Max(1, (int)Math.Ceiling((_lockedUntilUtc - now).TotalSeconds));
                return (false, waitSec);
            }
            return (true, 0);
        }
    }

    public int RecordFailure()
    {
        lock (_sync)
        {
            _failedAttempts++;
            if (_failedAttempts < MaxFreeAttempts)
                return 0;

            int shift = Math.Min(5, _failedAttempts - MaxFreeAttempts);
            int backoffSec = Math.Min(300, 15 * (1 << shift));
            _lockedUntilUtc = _nowProvider().AddSeconds(backoffSec);
            return backoffSec;
        }
    }

    public void RecordSuccess()
    {
        lock (_sync)
        {
            _failedAttempts = 0;
            _lockedUntilUtc = DateTimeOffset.MinValue;
        }
    }

    public (bool Verified, bool Throttled, int RetryAfterSeconds, string Message) VerifyWithThrottle(string pin, string? storedHash)
    {
        var (allowed, waitSec) = CheckAllowed();
        if (!allowed)
            return (false, true, waitSec, $"Too many failed PIN attempts. Wait {waitSec}s before retrying.");

        if (PinLockHelper.VerifyPin(pin, storedHash))
        {
            RecordSuccess();
            return (true, false, 0, "Verified.");
        }

        int lockoutSec = RecordFailure();
        return lockoutSec > 0
            ? (false, true, lockoutSec, $"Incorrect PIN. Locked for {lockoutSec}s.")
            : (false, false, 0, "Incorrect PIN or password.");
    }
}

public sealed class IpcSessionManager
{
    private const int MaxActiveSessions = 16;
    private readonly object _lock = new();
    private readonly TimeSpan _ttl;
    private readonly Func<DateTimeOffset> _now;
    private readonly List<SessionEntry> _sessions = new();

    private sealed class SessionEntry
    {
        public required byte[] TokenHash { get; init; }
        public required int ClientPid { get; init; }
        public required long ClientCreationTicks { get; init; }
        public required DateTimeOffset ExpiresUtc { get; set; }
    }

    public IpcSessionManager(TimeSpan? ttl = null, Func<DateTimeOffset>? nowProvider = null)
    {
        _ttl = ttl ?? TimeSpan.FromMinutes(30);
        _now = nowProvider ?? (() => DateTimeOffset.UtcNow);
    }

    public string IssueToken(int clientPid, long clientCreationTicks)
    {
        if (clientPid <= 0)
            return "";

        byte[] raw = RandomNumberGenerator.GetBytes(32);
        string token = Convert.ToBase64String(raw);
        CryptographicOperations.ZeroMemory(raw);

        byte[] tokenBytes = Encoding.UTF8.GetBytes(token);
        byte[] hash;
        try
        {
            hash = SHA256.HashData(tokenBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tokenBytes);
        }

        DateTimeOffset now = _now();
        lock (_lock)
        {
            PruneExpiredLocked(now);
            while (_sessions.Count >= MaxActiveSessions)
            {
                CryptographicOperations.ZeroMemory(_sessions[0].TokenHash);
                _sessions.RemoveAt(0);
            }

            _sessions.Add(new SessionEntry
            {
                TokenHash = hash,
                ClientPid = clientPid,
                ClientCreationTicks = clientCreationTicks,
                ExpiresUtc = now + _ttl
            });
        }

        return token;
    }

    public bool Validate(string? token, int clientPid, long clientCreationTicks)
    {
        if (string.IsNullOrWhiteSpace(token) || clientPid <= 0)
            return false;

        byte[] tokenBytes = Encoding.UTF8.GetBytes(token);
        byte[] providedHash;
        try
        {
            providedHash = SHA256.HashData(tokenBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tokenBytes);
        }

        DateTimeOffset now = _now();
        lock (_lock)
        {
            PruneExpiredLocked(now);
            SessionEntry? matched = null;
            for (int i = 0; i < _sessions.Count; i++)
            {
                var s = _sessions[i];
                bool hashMatch = CryptographicOperations.FixedTimeEquals(s.TokenHash, providedHash);
                if (hashMatch && s.ClientPid == clientPid && s.ClientCreationTicks == clientCreationTicks)
                    matched ??= s;
            }

            CryptographicOperations.ZeroMemory(providedHash);
            if (matched is null)
                return false;

            matched.ExpiresUtc = now + _ttl;
            return true;
        }
    }

    public void Revoke(string? token, int clientPid)
    {
        byte[]? providedHash = null;
        if (!string.IsNullOrWhiteSpace(token))
        {
            byte[] tokenBytes = Encoding.UTF8.GetBytes(token);
            try { providedHash = SHA256.HashData(tokenBytes); }
            finally { CryptographicOperations.ZeroMemory(tokenBytes); }
        }

        try
        {
            lock (_lock)
            {
                for (int i = _sessions.Count - 1; i >= 0; i--)
                {
                    var s = _sessions[i];
                    bool match = providedHash is not null
                        ? s.ClientPid == clientPid && CryptographicOperations.FixedTimeEquals(s.TokenHash, providedHash)
                        : s.ClientPid == clientPid;
                    if (match)
                    {
                        CryptographicOperations.ZeroMemory(s.TokenHash);
                        _sessions.RemoveAt(i);
                    }
                }
            }
        }
        finally
        {
            if (providedHash is not null)
                CryptographicOperations.ZeroMemory(providedHash);
        }
    }

    public void RevokeAll()
    {
        lock (_lock)
        {
            for (int i = 0; i < _sessions.Count; i++)
                CryptographicOperations.ZeroMemory(_sessions[i].TokenHash);
            _sessions.Clear();
        }
    }

    private void PruneExpiredLocked(DateTimeOffset now)
    {
        for (int i = _sessions.Count - 1; i >= 0; i--)
        {
            if (_sessions[i].ExpiresUtc <= now)
            {
                CryptographicOperations.ZeroMemory(_sessions[i].TokenHash);
                _sessions.RemoveAt(i);
            }
        }
    }
}

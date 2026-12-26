using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using GlassGuard.Core.Models;
using GlassGuard.Core.Native;
using GlassGuard.Core.Utilities;
using Microsoft.Data.Sqlite;

namespace GlassGuard.Core.Storage;

public readonly record struct AppUsageDelta(
    string AppKey,
    string Name,
    string ExePath,
    long DlBytes,
    long UlBytes,
    string Sha256,
    bool IsSigned,
    string Publisher);

public sealed class SqliteHistoryStore : IDisposable
{
    private static readonly Regex WindowsAppsVersionRegex = new(
        @"\\windowsapps\\([^\\]+?)_\d+(?:\.\d+)+_[^\\]*(?=\\)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex SquirrelAppVersionRegex = new(
        @"\\app-\d+(?:\.\d+)+(?:-[^\\]+)?(?=\\)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex NumericVersionDirRegex = new(
        @"\\v?\d+(?:\.\d+){1,3}(?=\\)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private readonly string _connectionString;
    private readonly SqliteConnection _conn;
    private readonly object _sync = new();

    private readonly Dictionary<string, string> _knownAppSha = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _knownCanonicalIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _knownFullPathProcessNames = new(StringComparer.OrdinalIgnoreCase);
    private AppSettings? _cachedSettings;
    private long _alertsVersion;
    private long _lanVersion;
    private long _historyVersion;
    private bool _disposed;

    public string DatabasePath { get; }
    public long AlertsVersion => Interlocked.Read(ref _alertsVersion);
    public long LanVersion => Interlocked.Read(ref _lanVersion);
    public long HistoryVersion => Interlocked.Read(ref _historyVersion);

    public SqliteHistoryStore(string? databasePath = null)
    {
        if (string.IsNullOrWhiteSpace(databasePath))
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "GlassGuard");
            Directory.CreateDirectory(dir);
            DatabasePath = Path.Combine(dir, "glassguard.db");
        }
        else
        {
            string? parent = Path.GetDirectoryName(databasePath);
            if (!string.IsNullOrWhiteSpace(parent))
                Directory.CreateDirectory(parent);
            DatabasePath = databasePath;
        }

        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = DatabasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            Pooling = false
        }.ToString();

        _conn = new SqliteConnection(_connectionString);
        try
        {
            _conn.Open();
            using (var pragma = _conn.CreateCommand())
            {
                pragma.CommandText = "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=3000; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-8000; PRAGMA mmap_size=67108864;";
                pragma.ExecuteNonQuery();
            }

            InitializeSchema();
            LoadCaches();
        }
        catch
        {
            _conn.Dispose();
            throw;
        }
    }

    private void InitializeSchema()
    {
        lock (_sync)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE IF NOT EXISTS traffic_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_ms INTEGER NOT NULL,
                    dl_bps REAL NOT NULL,
                    ul_bps REAL NOT NULL,
                    event_label TEXT,
                    duration_sec REAL NOT NULL DEFAULT 1.0
                );
                CREATE INDEX IF NOT EXISTS idx_traffic_samples_ts ON traffic_samples(ts_ms);

                CREATE TABLE IF NOT EXISTS app_totals (
                    app_key TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    exe_path TEXT NOT NULL,
                    dl_bytes INTEGER NOT NULL DEFAULT 0,
                    ul_bytes INTEGER NOT NULL DEFAULT 0,
                    sha256 TEXT NOT NULL DEFAULT '',
                    is_signed INTEGER NOT NULL DEFAULT 0,
                    publisher TEXT NOT NULL DEFAULT 'Unsigned',
                    last_seen_ms INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS app_usage_buckets (
                    bucket_ms INTEGER NOT NULL,
                    app_key TEXT NOT NULL,
                    dl_bytes INTEGER NOT NULL DEFAULT 0,
                    ul_bytes INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (bucket_ms, app_key)
                );
                CREATE INDEX IF NOT EXISTS idx_app_usage_buckets_key ON app_usage_buckets(app_key, bucket_ms);

                CREATE TABLE IF NOT EXISTS firewall_rules (
                    app_key TEXT PRIMARY KEY,
                    profile_name TEXT NOT NULL DEFAULT 'Default',
                    display_name TEXT NOT NULL,
                    exe_path TEXT NOT NULL,
                    is_blocked INTEGER NOT NULL,
                    updated_ms INTEGER NOT NULL,
                    notes TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS custom_port_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    profile_name TEXT NOT NULL DEFAULT 'Default',
                    name TEXT NOT NULL,
                    remote_ip TEXT NOT NULL DEFAULT 'Any',
                    remote_port TEXT NOT NULL DEFAULT 'Any',
                    protocol TEXT NOT NULL DEFAULT 'ANY',
                    is_blocked INTEGER NOT NULL DEFAULT 1,
                    created_ms INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_ms INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    is_read INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts_ms DESC);

                CREATE TABLE IF NOT EXISTS lan_devices (
                    mac TEXT PRIMARY KEY,
                    ip TEXT NOT NULL,
                    hostname TEXT NOT NULL DEFAULT '',
                    custom_name TEXT NOT NULL DEFAULT '',
                    vendor TEXT NOT NULL DEFAULT 'Unknown Vendor',
                    device_type TEXT NOT NULL DEFAULT 'Network Device',
                    is_gateway INTEGER NOT NULL DEFAULT 0,
                    is_trusted INTEGER NOT NULL DEFAULT 0,
                    is_online INTEGER NOT NULL DEFAULT 1,
                    first_seen_ms INTEGER NOT NULL,
                    last_seen_ms INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS host_totals (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    dl_bytes INTEGER NOT NULL DEFAULT 0,
                    ul_bytes INTEGER NOT NULL DEFAULT 0
                );
                INSERT OR IGNORE INTO host_totals (id, dl_bytes, ul_bytes) VALUES (1, 0, 0);
                """;
            cmd.ExecuteNonQuery();

            EnsureColumnExists(_conn, "traffic_samples", "duration_sec", "ALTER TABLE traffic_samples ADD COLUMN duration_sec REAL NOT NULL DEFAULT 1.0;");
            EnsureColumnExists(_conn, "firewall_rules", "profile_name", "ALTER TABLE firewall_rules ADD COLUMN profile_name TEXT NOT NULL DEFAULT 'Default';");
            EnsureColumnExists(_conn, "lan_devices", "custom_name", "ALTER TABLE lan_devices ADD COLUMN custom_name TEXT NOT NULL DEFAULT '';");
            EnsureColumnExists(_conn, "lan_devices", "model_name", "ALTER TABLE lan_devices ADD COLUMN model_name TEXT NOT NULL DEFAULT '';");
            EnsureColumnExists(_conn, "alerts", "app_key", "ALTER TABLE alerts ADD COLUMN app_key TEXT NOT NULL DEFAULT '';");
            EnsureColumnExists(_conn, "alerts", "exe_path", "ALTER TABLE alerts ADD COLUMN exe_path TEXT NOT NULL DEFAULT '';");

            // Older databases do not have duration_sec until the column migration above.
            using var indexCmd = _conn.CreateCommand();
            indexCmd.CommandText = "CREATE INDEX IF NOT EXISTS idx_traffic_samples_ts_agg ON traffic_samples(ts_ms, dl_bps, ul_bps, duration_sec);";
            indexCmd.ExecuteNonQuery();

            RunMigrationsLocked();
        }
    }

    private void RunMigrationsLocked()
    {
        int currentVersion = 0;
        using (var verCmd = _conn.CreateCommand())
        {
            verCmd.CommandText = "SELECT value FROM settings WHERE key = 'schema_migration_version' LIMIT 1;";
            object? raw = verCmd.ExecuteScalar();
            if (raw is string s && int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
                currentVersion = parsed;
        }

        if (currentVersion >= 2)
            return;

        using var tx = _conn.BeginTransaction();

        if (currentVersion < 1)
        {
            // Remove impossible single-tick NIC-reconnect spike rows (> 20 Gbps = 2.5 GB/s) or negatives
            using var cleanCmd = _conn.CreateCommand();
            cleanCmd.Transaction = tx;
            cleanCmd.CommandText = "DELETE FROM traffic_samples WHERE dl_bps > 20000000000.0 OR ul_bps > 20000000000.0 OR dl_bps < 0 OR ul_bps < 0;";
            cleanCmd.ExecuteNonQuery();
        }

        double samplesDl = 0;
        double samplesUl = 0;
        using (var sumSamples = _conn.CreateCommand())
        {
            sumSamples.Transaction = tx;
            sumSamples.CommandText = """
                SELECT COALESCE(SUM(dl_bps / 8.0 * duration_sec), 0),
                       COALESCE(SUM(ul_bps / 8.0 * duration_sec), 0)
                FROM traffic_samples;
                """;
            using var r = sumSamples.ExecuteReader();
            if (r.Read())
            {
                samplesDl = r.GetDouble(0);
                samplesUl = r.GetDouble(1);
            }
        }

        long appDl = 0;
        long appUl = 0;
        using (var sumApps = _conn.CreateCommand())
        {
            sumApps.Transaction = tx;
            sumApps.CommandText = "SELECT COALESCE(SUM(dl_bytes), 0), COALESCE(SUM(ul_bytes), 0) FROM app_totals;";
            using var r = sumApps.ExecuteReader();
            if (r.Read())
            {
                appDl = r.GetInt64(0);
                appUl = r.GetInt64(1);
            }
        }

        // Migration v2: heal legacy 6x NDIS filter-driver / NIC-reconnect inflation in traffic_samples & host_totals
        bool rescaled = false;
        if (appDl > 0 && samplesDl > appDl * 1.35)
        {
            double dlScale = (double)appDl / samplesDl;
            using var scaleDlCmd = _conn.CreateCommand();
            scaleDlCmd.Transaction = tx;
            scaleDlCmd.CommandText = "UPDATE traffic_samples SET dl_bps = dl_bps * $scale WHERE dl_bps > 0;";
            scaleDlCmd.Parameters.AddWithValue("$scale", dlScale);
            scaleDlCmd.ExecuteNonQuery();
            rescaled = true;
        }
        if (appUl > 0 && samplesUl > appUl * 1.35)
        {
            double ulScale = (double)appUl / samplesUl;
            using var scaleUlCmd = _conn.CreateCommand();
            scaleUlCmd.Transaction = tx;
            scaleUlCmd.CommandText = "UPDATE traffic_samples SET ul_bps = ul_bps * $scale WHERE ul_bps > 0;";
            scaleUlCmd.Parameters.AddWithValue("$scale", ulScale);
            scaleUlCmd.ExecuteNonQuery();
            rescaled = true;
        }

        long existingHostSum = 0;
        using (var chkCmd = _conn.CreateCommand())
        {
            chkCmd.Transaction = tx;
            chkCmd.CommandText = "SELECT dl_bytes + ul_bytes FROM host_totals WHERE id = 1;";
            existingHostSum = Convert.ToInt64(chkCmd.ExecuteScalar() ?? 0L, CultureInfo.InvariantCulture);
        }

        if (existingHostSum == 0 || rescaled)
        {
            long healedDl = 0;
            long healedUl = 0;
            using (var sumHealed = _conn.CreateCommand())
            {
                sumHealed.Transaction = tx;
                sumHealed.CommandText = """
                    SELECT COALESCE(SUM(dl_bps / 8.0 * duration_sec), 0),
                           COALESCE(SUM(ul_bps / 8.0 * duration_sec), 0)
                    FROM traffic_samples;
                    """;
                using var r = sumHealed.ExecuteReader();
                if (r.Read())
                {
                    healedDl = (long)Math.Round(r.GetDouble(0));
                    healedUl = (long)Math.Round(r.GetDouble(1));
                }
            }

            if (healedDl == 0 && healedUl == 0)
            {
                healedDl = appDl;
                healedUl = appUl;
            }

            using var upHost = _conn.CreateCommand();
            upHost.Transaction = tx;
            upHost.CommandText = "UPDATE host_totals SET dl_bytes = $dl, ul_bytes = $ul WHERE id = 1;";
            upHost.Parameters.AddWithValue("$dl", healedDl);
            upHost.Parameters.AddWithValue("$ul", healedUl);
            upHost.ExecuteNonQuery();
        }

        CompactOldSamplesLocked(tx, keepRawHours: 24);

        using (var markCmd = _conn.CreateCommand())
        {
            markCmd.Transaction = tx;
            markCmd.CommandText = """
                INSERT INTO settings (key, value) VALUES ('schema_migration_version', '2')
                ON CONFLICT(key) DO UPDATE SET value = excluded.value;
                """;
            markCmd.ExecuteNonQuery();
        }

        tx.Commit();
    }

    private void LoadCaches()
    {
        lock (_sync)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT app_key, sha256, exe_path FROM app_totals;";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                _knownAppSha[reader.GetString(0)] = reader.GetString(1);
                TrackKnownExeLocked(reader.GetString(2));
            }
        }
        _ = GetSettings();
    }

    public static bool IsBareProcessName(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return false;
        string trimmed = exePath.Trim();
        return !trimmed.Contains('\\') && !trimmed.Contains('/') && !trimmed.Contains(':');
    }

    public static string ComputeCanonicalAppIdentity(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return "";
        string norm = exePath.Trim().Replace('/', '\\').ToLowerInvariant();
        if (IsBareProcessName(norm))
            return $"proc:{Path.GetFileNameWithoutExtension(norm)}";

        norm = WindowsAppsVersionRegex.Replace(norm, @"\windowsapps\$1");
        norm = SquirrelAppVersionRegex.Replace(norm, @"\app-ver");
        norm = NumericVersionDirRegex.Replace(norm, @"\ver");
        return $"path:{norm}";
    }

    private void TrackKnownExeLocked(string exePath)
    {
        string canonical = ComputeCanonicalAppIdentity(exePath);
        if (!string.IsNullOrEmpty(canonical))
            _knownCanonicalIds.Add(canonical);

        if (!IsBareProcessName(exePath))
        {
            string procName = Path.GetFileNameWithoutExtension(exePath.Trim());
            if (!string.IsNullOrEmpty(procName))
                _knownFullPathProcessNames.Add(procName);
        }
    }

    private static void EnsureColumnExists(SqliteConnection conn, string table, string column, string alterSql)
    {
        using var check = conn.CreateCommand();
        check.CommandText = $"PRAGMA table_info({table});";
        using var reader = check.ExecuteReader();
        while (reader.Read())
        {
            if (string.Equals(reader.GetString(1), column, StringComparison.OrdinalIgnoreCase))
                return;
        }
        using var alter = conn.CreateCommand();
        alter.CommandText = alterSql;
        alter.ExecuteNonQuery();
    }

    public void RecordSample(TrafficSample sample, int retentionDays = 30) =>
        RecordTickSamplesBatch([sample], [], retentionDays, runRetentionCleanup: true);

    public void RecordTickBatch(
        TrafficSample? sample,
        IReadOnlyList<AppUsageDelta> deltas,
        int retentionDays = 30,
        bool runRetentionCleanup = false) =>
        RecordTickSamplesBatch(sample is null ? [] : [sample], deltas, retentionDays, runRetentionCleanup);

    public void RecordTickSamplesBatch(
        IReadOnlyList<TrafficSample> samples,
        IReadOnlyList<AppUsageDelta> deltas,
        int retentionDays = 30,
        bool runRetentionCleanup = false)
    {
        if (samples.Count == 0 && deltas.Count == 0 && !runRetentionCleanup)
            return;

        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        long cutoff = retentionDays <= 0
            ? 0
            : DateTimeOffset.UtcNow.AddDays(-retentionDays).ToUnixTimeMilliseconds();

        lock (_sync)
        {
            if (_disposed) return;
            using var tx = _conn.BeginTransaction();

            long batchHostDl = 0;
            long batchHostUl = 0;
            long latestSampleTs = nowMs;

            if (samples.Count > 0)
            {
                using var cmd = _conn.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText = """
                    INSERT INTO traffic_samples (ts_ms, dl_bps, ul_bps, event_label, duration_sec)
                    VALUES ($ts, $dl, $ul, $ev, $dur);
                    """;
                var pTs = cmd.Parameters.Add("$ts", SqliteType.Integer);
                var pDl = cmd.Parameters.Add("$dl", SqliteType.Real);
                var pUl = cmd.Parameters.Add("$ul", SqliteType.Real);
                var pEv = cmd.Parameters.Add("$ev", SqliteType.Text);
                var pDur = cmd.Parameters.Add("$dur", SqliteType.Real);

                foreach (var sample in samples)
                {
                    double dur = sample.DurationSeconds > 0 ? sample.DurationSeconds : 1.0;
                    double dlBps = Math.Max(0, sample.DownloadBps);
                    double ulBps = Math.Max(0, sample.UploadBps);
                    pTs.Value = sample.TimestampUnixMs;
                    pDl.Value = dlBps;
                    pUl.Value = ulBps;
                    pEv.Value = (object?)sample.EventLabel ?? DBNull.Value;
                    pDur.Value = dur;
                    cmd.ExecuteNonQuery();

                    batchHostDl += (long)Math.Round(dlBps / 8.0 * dur);
                    batchHostUl += (long)Math.Round(ulBps / 8.0 * dur);
                    latestSampleTs = sample.TimestampUnixMs;
                }

                if (batchHostDl > 0 || batchHostUl > 0)
                {
                    using var hostCmd = _conn.CreateCommand();
                    hostCmd.Transaction = tx;
                    hostCmd.CommandText = "UPDATE host_totals SET dl_bytes = dl_bytes + $hdl, ul_bytes = ul_bytes + $hul WHERE id = 1;";
                    hostCmd.Parameters.AddWithValue("$hdl", batchHostDl);
                    hostCmd.Parameters.AddWithValue("$hul", batchHostUl);
                    hostCmd.ExecuteNonQuery();
                }
            }

            if (deltas.Count > 0)
            {
                long bucketMs = (latestSampleTs / 60_000L) * 60_000L;

                using var up = _conn.CreateCommand();
                up.Transaction = tx;
                up.CommandText = """
                    INSERT INTO app_totals (app_key, name, exe_path, dl_bytes, ul_bytes, sha256, is_signed, publisher, last_seen_ms)
                    VALUES ($key, $name, $exe, $dl, $ul, $sha, $sig, $pub, $now)
                    ON CONFLICT(app_key) DO UPDATE SET
                        name = excluded.name,
                        exe_path = excluded.exe_path,
                        dl_bytes = app_totals.dl_bytes + excluded.dl_bytes,
                        ul_bytes = app_totals.ul_bytes + excluded.ul_bytes,
                        sha256 = CASE WHEN excluded.sha256 <> '' THEN excluded.sha256 ELSE app_totals.sha256 END,
                        is_signed = excluded.is_signed,
                        publisher = CASE WHEN excluded.publisher <> '' AND excluded.publisher <> 'Verifying...' THEN excluded.publisher ELSE app_totals.publisher END,
                        last_seen_ms = excluded.last_seen_ms;
                    """;
                var pKey = up.Parameters.Add("$key", SqliteType.Text);
                var pName = up.Parameters.Add("$name", SqliteType.Text);
                var pExe = up.Parameters.Add("$exe", SqliteType.Text);
                var pDl = up.Parameters.Add("$dl", SqliteType.Integer);
                var pUl = up.Parameters.Add("$ul", SqliteType.Integer);
                var pSha = up.Parameters.Add("$sha", SqliteType.Text);
                var pSig = up.Parameters.Add("$sig", SqliteType.Integer);
                var pPub = up.Parameters.Add("$pub", SqliteType.Text);
                up.Parameters.AddWithValue("$now", nowMs);

                using var upBucket = _conn.CreateCommand();
                upBucket.Transaction = tx;
                upBucket.CommandText = """
                    INSERT INTO app_usage_buckets (bucket_ms, app_key, dl_bytes, ul_bytes)
                    VALUES ($bms, $bkey, $bdl, $bul)
                    ON CONFLICT(bucket_ms, app_key) DO UPDATE SET
                        dl_bytes = app_usage_buckets.dl_bytes + excluded.dl_bytes,
                        ul_bytes = app_usage_buckets.ul_bytes + excluded.ul_bytes;
                    """;
                var pbMs = upBucket.Parameters.Add("$bms", SqliteType.Integer);
                pbMs.Value = bucketMs;
                var pbKey = upBucket.Parameters.Add("$bkey", SqliteType.Text);
                var pbDl = upBucket.Parameters.Add("$bdl", SqliteType.Integer);
                var pbUl = upBucket.Parameters.Add("$bul", SqliteType.Integer);

                foreach (var d in deltas)
                {
                    long dlVal = Math.Max(0, d.DlBytes);
                    long ulVal = Math.Max(0, d.UlBytes);
                    pKey.Value = d.AppKey;
                    pName.Value = d.Name;
                    pExe.Value = d.ExePath;
                    pDl.Value = dlVal;
                    pUl.Value = ulVal;
                    pSha.Value = d.Sha256;
                    pSig.Value = d.IsSigned ? 1 : 0;
                    pPub.Value = d.Publisher;
                    up.ExecuteNonQuery();

                    if (dlVal > 0 || ulVal > 0)
                    {
                        pbKey.Value = d.AppKey;
                        pbDl.Value = dlVal;
                        pbUl.Value = ulVal;
                        upBucket.ExecuteNonQuery();
                    }
                }
            }

            if (runRetentionCleanup)
            {
                // Clean up after inserts so an expired batch cannot reintroduce old buckets.
                if (cutoff > 0)
                {
                    long cutoffBucket = (cutoff / 60_000L) * 60_000L;
                    using var del = _conn.CreateCommand();
                    del.Transaction = tx;
                    del.CommandText = """
                        DELETE FROM traffic_samples WHERE ts_ms < $cutoff;
                        DELETE FROM app_usage_buckets WHERE bucket_ms < $cutoffBucket;
                        """;
                    del.Parameters.AddWithValue("$cutoff", cutoff);
                    del.Parameters.AddWithValue("$cutoffBucket", cutoffBucket);
                    del.ExecuteNonQuery();
                }

                // Avoid aggregating samples that retention would immediately delete.
                CompactOldSamplesLocked(tx, keepRawHours: 24);
            }

            tx.Commit();

            // Only publish identities once their database transaction has succeeded.
            foreach (var d in deltas)
            {
                if (!string.IsNullOrEmpty(d.Sha256) || !_knownAppSha.ContainsKey(d.AppKey))
                    _knownAppSha[d.AppKey] = d.Sha256;
                TrackKnownExeLocked(d.ExePath);
            }
        }
    }

    public IReadOnlyList<TrafficSample> GetSamples(TimeSpan window, int maxPoints = 60)
    {
        long since = window == TimeSpan.MaxValue
            ? 0
            : DateTimeOffset.UtcNow.Subtract(window).ToUnixTimeMilliseconds();

        var result = new List<TrafficSample>(Math.Min(maxPoints + 4, 128));
        lock (_sync)
        {
            if (_disposed) return result;
            using var statCmd = _conn.CreateCommand();
            statCmd.CommandText = "SELECT COUNT(1), COALESCE(MIN(ts_ms), 0), COALESCE(MAX(ts_ms), 0) FROM traffic_samples WHERE ts_ms >= $since;";
            statCmd.Parameters.AddWithValue("$since", since);
            using var statReader = statCmd.ExecuteReader();
            if (!statReader.Read()) return result;

            long count = statReader.GetInt64(0);
            long minTs = statReader.GetInt64(1);
            long maxTs = statReader.GetInt64(2);
            statReader.Close();

            if (count == 0) return result;

            if (count <= maxPoints)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = "SELECT ts_ms, dl_bps, ul_bps, event_label, duration_sec FROM traffic_samples WHERE ts_ms >= $since ORDER BY ts_ms ASC;";
                cmd.Parameters.AddWithValue("$since", since);
                using var reader = cmd.ExecuteReader();
                while (reader.Read())
                {
                    result.Add(new TrafficSample
                    {
                        TimestampUnixMs = reader.GetInt64(0),
                        DownloadBps = reader.GetDouble(1),
                        UploadBps = reader.GetDouble(2),
                        EventLabel = reader.IsDBNull(3) ? null : reader.GetString(3),
                        DurationSeconds = reader.GetDouble(4)
                    });
                }
                return result;
            }

            long spanMs = Math.Max(1000L, maxTs - minTs);
            long bucketMs = Math.Max(1000L, (long)Math.Ceiling((double)spanMs / Math.Max(1, maxPoints - 1)));
            using var aggCmd = _conn.CreateCommand();
            aggCmd.CommandText = """
                SELECT CAST(AVG(ts_ms) AS INTEGER), MAX(dl_bps), MAX(ul_bps), MAX(event_label), SUM(duration_sec)
                FROM traffic_samples
                WHERE ts_ms >= $since
                GROUP BY ((ts_ms - $minTs) / $b)
                ORDER BY 1 ASC;
                """;
            aggCmd.Parameters.AddWithValue("$since", since);
            aggCmd.Parameters.AddWithValue("$minTs", minTs);
            aggCmd.Parameters.AddWithValue("$b", bucketMs);
            using var aggReader = aggCmd.ExecuteReader();
            while (aggReader.Read())
            {
                result.Add(new TrafficSample
                {
                    TimestampUnixMs = aggReader.GetInt64(0),
                    DownloadBps = aggReader.GetDouble(1),
                    UploadBps = aggReader.GetDouble(2),
                    EventLabel = aggReader.IsDBNull(3) ? null : aggReader.GetString(3),
                    DurationSeconds = aggReader.GetDouble(4)
                });
            }
        }
        return result;
    }

    public IReadOnlyList<HourlyTrafficBucket> GetHourlyBuckets(int hours = 6)
    {
        var nowUtc = DateTimeOffset.UtcNow;
        long currentUtcHourMs = (nowUtc.ToUnixTimeMilliseconds() / 3_600_000L) * 3_600_000L;
        long windowStartMs = currentUtcHourMs - (long)(hours - 1) * 3_600_000L;

        var totalsByHour = new Dictionary<long, double>();
        lock (_sync)
        {
            if (!_disposed)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = """
                    SELECT CAST((ts_ms / 3600000) * 3600000 AS INTEGER) AS hk,
                           COALESCE(SUM((dl_bps + ul_bps) / 8.0 * duration_sec), 0) / 1048576.0
                    FROM traffic_samples
                    WHERE ts_ms >= $since
                    GROUP BY hk;
                    """;
                cmd.Parameters.AddWithValue("$since", windowStartMs);
                using var reader = cmd.ExecuteReader();
                while (reader.Read())
                    totalsByHour[reader.GetInt64(0)] = reader.GetDouble(1);
            }
        }

        var buckets = new List<HourlyTrafficBucket>(hours);
        double peakVal = 0;
        for (int i = hours - 1; i >= 0; i--)
        {
            long key = currentUtcHourMs - (long)i * 3_600_000L;
            var localHour = DateTimeOffset.FromUnixTimeMilliseconds(key).ToLocalTime();
            double val = Math.Round(totalsByHour.GetValueOrDefault(key), 2);
            if (val > peakVal) peakVal = val;
            buckets.Add(new HourlyTrafficBucket
            {
                Label = localHour.ToString("htt", CultureInfo.InvariantCulture).ToLowerInvariant(),
                TotalMegabytes = val,
                IsPeak = false
            });
        }

        return buckets.Select(b => b with { IsPeak = peakVal > 0 && Math.Abs(b.TotalMegabytes - peakVal) < 0.001 }).ToList();
    }

    public long GetTrafficTotalBytesSince(long sinceUnixMs)
    {
        lock (_sync)
        {
            if (_disposed) return 0;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT COALESCE(SUM((dl_bps + ul_bps) / 8.0 * duration_sec), 0) FROM traffic_samples WHERE ts_ms >= $since;";
            cmd.Parameters.AddWithValue("$since", sinceUnixMs);
            object? val = cmd.ExecuteScalar();
            return val is null || val == DBNull.Value ? 0L : (long)Math.Round(Convert.ToDouble(val, CultureInfo.InvariantCulture));
        }
    }

    public void CompactOldSamples(int keepRawHours = 24)
    {
        lock (_sync)
        {
            if (_disposed) return;
            using var tx = _conn.BeginTransaction();
            CompactOldSamplesLocked(tx, keepRawHours);
            tx.Commit();
        }
    }

    private void CompactOldSamplesLocked(SqliteTransaction tx, int keepRawHours)
    {
        long cutoff = ((DateTimeOffset.UtcNow.AddHours(-Math.Max(0, keepRawHours)).ToUnixTimeMilliseconds()) / 60_000L) * 60_000L;
        using (var checkCmd = _conn.CreateCommand())
        {
            checkCmd.Transaction = tx;
            checkCmd.CommandText = """
                SELECT EXISTS (
                    SELECT 1 FROM traffic_samples
                    WHERE ts_ms < $cutoff
                    GROUP BY (ts_ms / 60000)
                    HAVING COUNT(*) > 1
                    LIMIT 1
                );
                """;
            checkCmd.Parameters.AddWithValue("$cutoff", cutoff);
            if (Convert.ToInt64(checkCmd.ExecuteScalar() ?? 0L, CultureInfo.InvariantCulture) == 0)
                return;
        }

        using var compactCmd = _conn.CreateCommand();
        compactCmd.Transaction = tx;
        compactCmd.CommandText = """
            DROP TABLE IF EXISTS temp._gg_compact_agg;
            CREATE TEMP TABLE _gg_compact_agg AS
            SELECT ((ts_ms / 60000) * 60000) AS bms,
                   CASE WHEN SUM(duration_sec) > 0 THEN SUM(dl_bps * duration_sec) / SUM(duration_sec) ELSE 0.0 END AS dl_bps,
                   CASE WHEN SUM(duration_sec) > 0 THEN SUM(ul_bps * duration_sec) / SUM(duration_sec) ELSE 0.0 END AS ul_bps,
                   MAX(event_label) AS event_label,
                   SUM(duration_sec) AS duration_sec
            FROM traffic_samples
            WHERE ts_ms < $cutoff
            GROUP BY (ts_ms / 60000)
            HAVING COUNT(*) > 1;

            DELETE FROM traffic_samples
            WHERE ts_ms < $cutoff
              AND ((ts_ms / 60000) * 60000) IN (SELECT bms FROM temp._gg_compact_agg);

            INSERT INTO traffic_samples (ts_ms, dl_bps, ul_bps, event_label, duration_sec)
            SELECT bms + 30000, dl_bps, ul_bps, event_label, duration_sec FROM temp._gg_compact_agg;

            DROP TABLE IF EXISTS temp._gg_compact_agg;
            """;
        compactCmd.Parameters.AddWithValue("$cutoff", cutoff);
        compactCmd.ExecuteNonQuery();
    }

    public (long TotalDownloadBytes, long TotalUploadBytes) GetHostTotals()
    {
        lock (_sync)
        {
            if (_disposed) return (0, 0);
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT dl_bytes, ul_bytes FROM host_totals WHERE id = 1;";
            using var reader = cmd.ExecuteReader();
            if (!reader.Read()) return (0, 0);
            return (reader.GetInt64(0), reader.GetInt64(1));
        }
    }

    public (long DlBytes, long UlBytes) GetWindowSplitBytes(TimeSpan window)
    {
        if (window == TimeSpan.MaxValue)
            return GetHostTotals();

        long since = DateTimeOffset.UtcNow.Subtract(window).ToUnixTimeMilliseconds();
        lock (_sync)
        {
            if (_disposed) return (0, 0);
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                SELECT COALESCE(SUM(dl_bps / 8.0 * duration_sec), 0),
                       COALESCE(SUM(ul_bps / 8.0 * duration_sec), 0)
                FROM traffic_samples
                WHERE ts_ms >= $since;
                """;
            cmd.Parameters.AddWithValue("$since", since);
            using var reader = cmd.ExecuteReader();
            if (!reader.Read()) return (0, 0);
            return ((long)Math.Round(reader.GetDouble(0)), (long)Math.Round(reader.GetDouble(1)));
        }
    }

    public void UpsertAppUsage(string appKey, string name, string exePath, long deltaDlBytes, long deltaUlBytes, string sha256, bool isSigned, string publisher)
    {
        RecordTickBatch(
            sample: null,
            [new AppUsageDelta(appKey, name, exePath, deltaDlBytes, deltaUlBytes, sha256, isSigned, publisher)],
            retentionDays: 0,
            runRetentionCleanup: false);
    }

    public void UpdateAppTrust(string appKey, string sha256, bool isSigned, string publisher)
    {
        if (string.IsNullOrWhiteSpace(appKey) || string.IsNullOrWhiteSpace(publisher) || publisher == "Verifying...")
            return;

        lock (_sync)
        {
            if (_disposed) return;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                UPDATE app_totals
                SET sha256 = CASE WHEN $sha <> '' THEN $sha ELSE sha256 END,
                    is_signed = $sig,
                    publisher = $pub
                WHERE app_key = $key;
                """;
            cmd.Parameters.AddWithValue("$key", appKey);
            cmd.Parameters.AddWithValue("$sha", sha256 ?? "");
            cmd.Parameters.AddWithValue("$sig", isSigned ? 1 : 0);
            cmd.Parameters.AddWithValue("$pub", publisher);
            int affected = cmd.ExecuteNonQuery();
            if (affected > 0 && !string.IsNullOrEmpty(sha256))
                _knownAppSha[appKey] = sha256;
        }
    }

    public (bool Known, string PreviousSha256) CheckKnownApp(string appKey)
    {
        lock (_sync)
        {
            return _knownAppSha.TryGetValue(appKey, out string? sha)
                ? (true, sha)
                : (false, "");
        }
    }

    public bool IsKnownAppOrVariant(string appKey, string exePath)
    {
        lock (_sync)
        {
            if (_knownAppSha.ContainsKey(appKey))
                return true;

            string canonical = ComputeCanonicalAppIdentity(exePath);
            if (!string.IsNullOrEmpty(canonical) && _knownCanonicalIds.Contains(canonical))
                return true;

            if (IsBareProcessName(exePath))
            {
                string procName = Path.GetFileNameWithoutExtension(exePath.Trim());
                if (!string.IsNullOrEmpty(procName) && _knownFullPathProcessNames.Contains(procName))
                    return true;
            }

            return false;
        }
    }

    public (long DlBytes, long UlBytes, string Sha256, bool IsSigned, string Publisher, DateTimeOffset LastSeenUtc)? GetAppTotalsByKey(string appKey)
    {
        if (string.IsNullOrWhiteSpace(appKey)) return null;
        lock (_sync)
        {
            if (_disposed) return null;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT dl_bytes, ul_bytes, sha256, is_signed, publisher, last_seen_ms FROM app_totals WHERE app_key = $key LIMIT 1;";
            cmd.Parameters.AddWithValue("$key", appKey);
            using var reader = cmd.ExecuteReader();
            if (!reader.Read()) return null;
            return (
                reader.GetInt64(0),
                reader.GetInt64(1),
                reader.GetString(2),
                reader.GetInt64(3) == 1,
                reader.GetString(4),
                DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(5)));
        }
    }

    public List<AppTrafficSnapshot> GetTopAppsForWindow(TimeSpan window, int limit = 40)
    {
        if (window == TimeSpan.MaxValue)
            return GetStoredTotals().Apps.Take(limit).ToList();

        long sinceBucket = (DateTimeOffset.UtcNow.Subtract(window).ToUnixTimeMilliseconds() / 60_000L) * 60_000L;
        var list = new List<AppTrafficSnapshot>(Math.Min(limit, 64));
        lock (_sync)
        {
            if (_disposed) return list;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                SELECT b.app_key, a.name, a.exe_path,
                       COALESCE(SUM(b.dl_bytes), 0), COALESCE(SUM(b.ul_bytes), 0),
                       a.sha256, a.is_signed, a.publisher, a.last_seen_ms
                FROM app_usage_buckets b
                INNER JOIN app_totals a ON a.app_key = b.app_key
                WHERE b.bucket_ms >= $since
                GROUP BY b.app_key
                ORDER BY (COALESCE(SUM(b.dl_bytes), 0) + COALESCE(SUM(b.ul_bytes), 0)) DESC
                LIMIT $limit;
                """;
            cmd.Parameters.AddWithValue("$since", sinceBucket);
            cmd.Parameters.AddWithValue("$limit", limit);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string exe = reader.GetString(2);
                string sha = reader.GetString(5);
                bool isSigned = reader.GetInt64(6) == 1;
                SignatureState sigState = isSigned
                    ? (string.IsNullOrEmpty(sha) ? SignatureState.ProtectedSystem : SignatureState.Signed)
                    : SignatureState.Unsigned;

                list.Add(new AppTrafficSnapshot
                {
                    AppKey = reader.GetString(0),
                    Name = reader.GetString(1),
                    ExecutablePath = exe,
                    ProcessName = Path.GetFileNameWithoutExtension(exe),
                    TotalDownloadBytes = reader.GetInt64(3),
                    TotalUploadBytes = reader.GetInt64(4),
                    Sha256 = sha,
                    IsSigned = isSigned,
                    SignatureState = sigState,
                    Publisher = reader.GetString(7),
                    LastSeenUtc = DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(8))
                });
            }
        }
        return list;
    }

    public (long TotalDownloadBytes, long TotalUploadBytes, List<AppTrafficSnapshot> Apps) GetStoredTotals()
    {
        long totalDl = 0;
        long totalUl = 0;
        var list = new List<AppTrafficSnapshot>();
        lock (_sync)
        {
            if (_disposed) return (0, 0, list);
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT app_key, name, exe_path, dl_bytes, ul_bytes, sha256, is_signed, publisher, last_seen_ms FROM app_totals ORDER BY (dl_bytes + ul_bytes) DESC;";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                long dl = reader.GetInt64(3);
                long ul = reader.GetInt64(4);
                totalDl += dl;
                totalUl += ul;
                string exe = reader.GetString(2);
                string sha = reader.GetString(5);
                bool isSigned = reader.GetInt64(6) == 1;
                SignatureState sigState = isSigned
                    ? (string.IsNullOrEmpty(sha) ? SignatureState.ProtectedSystem : SignatureState.Signed)
                    : SignatureState.Unsigned;

                list.Add(new AppTrafficSnapshot
                {
                    AppKey = reader.GetString(0),
                    Name = reader.GetString(1),
                    ExecutablePath = exe,
                    ProcessName = Path.GetFileNameWithoutExtension(exe),
                    TotalDownloadBytes = dl,
                    TotalUploadBytes = ul,
                    Sha256 = sha,
                    IsSigned = isSigned,
                    SignatureState = sigState,
                    Publisher = reader.GetString(7),
                    LastSeenUtc = DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(8))
                });
            }
        }
        return (totalDl, totalUl, list);
    }

    public void ClearHistory(string scope)
    {
        lock (_sync)
        {
            if (_disposed) return;
            using var tx = _conn.BeginTransaction();
            using var cmd = _conn.CreateCommand();
            cmd.Transaction = tx;
            if (string.Equals(scope, "all", StringComparison.OrdinalIgnoreCase))
            {
                cmd.CommandText = """
                    DELETE FROM traffic_samples;
                    DELETE FROM app_usage_buckets;
                    UPDATE app_totals SET dl_bytes = 0, ul_bytes = 0;
                    UPDATE host_totals SET dl_bytes = 0, ul_bytes = 0 WHERE id = 1;
                    """;
            }
            else
            {
                long since = scope.ToLowerInvariant() switch
                {
                    "1h" => DateTimeOffset.UtcNow.AddHours(-1).ToUnixTimeMilliseconds(),
                    "24h" => DateTimeOffset.UtcNow.AddHours(-24).ToUnixTimeMilliseconds(),
                    _ => DateTimeOffset.UtcNow.AddHours(-1).ToUnixTimeMilliseconds()
                };
                long sinceBucket = (since / 60_000L) * 60_000L;

                long clearHostDl = 0;
                long clearHostUl = 0;
                using (var sumClear = _conn.CreateCommand())
                {
                    sumClear.Transaction = tx;
                    sumClear.CommandText = """
                        SELECT COALESCE(SUM(dl_bps / 8.0 * duration_sec), 0),
                               COALESCE(SUM(ul_bps / 8.0 * duration_sec), 0)
                        FROM traffic_samples
                        WHERE ts_ms >= $since;
                        """;
                    sumClear.Parameters.AddWithValue("$since", since);
                    using var sr = sumClear.ExecuteReader();
                    if (sr.Read())
                    {
                        clearHostDl = (long)Math.Round(sr.GetDouble(0));
                        clearHostUl = (long)Math.Round(sr.GetDouble(1));
                    }
                }

                cmd.CommandText = """
                    UPDATE app_totals
                    SET dl_bytes = MAX(0, dl_bytes - COALESCE((
                            SELECT SUM(b.dl_bytes) FROM app_usage_buckets b
                            WHERE b.app_key = app_totals.app_key AND b.bucket_ms >= $sinceBucket
                        ), 0)),
                        ul_bytes = MAX(0, ul_bytes - COALESCE((
                            SELECT SUM(b.ul_bytes) FROM app_usage_buckets b
                            WHERE b.app_key = app_totals.app_key AND b.bucket_ms >= $sinceBucket
                        ), 0))
                    WHERE EXISTS (
                        SELECT 1 FROM app_usage_buckets b
                        WHERE b.app_key = app_totals.app_key AND b.bucket_ms >= $sinceBucket
                    );
                    UPDATE host_totals
                    SET dl_bytes = MAX(0, dl_bytes - $clearHostDl),
                        ul_bytes = MAX(0, ul_bytes - $clearHostUl)
                    WHERE id = 1;
                    DELETE FROM app_usage_buckets WHERE bucket_ms >= $sinceBucket;
                    DELETE FROM traffic_samples WHERE ts_ms >= $since;
                    """;
                cmd.Parameters.AddWithValue("$sinceBucket", sinceBucket);
                cmd.Parameters.AddWithValue("$since", since);
                cmd.Parameters.AddWithValue("$clearHostDl", clearHostDl);
                cmd.Parameters.AddWithValue("$clearHostUl", clearHostUl);
            }
            cmd.ExecuteNonQuery();
            tx.Commit();
            Interlocked.Increment(ref _historyVersion);
        }
    }

    public void UpsertFirewallRule(FirewallRuleRecord rule)
    {
        string scopedKey = $"{rule.ProfileName}::{rule.AppKey}";
        lock (_sync)
        {
            if (_disposed) return;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO firewall_rules (app_key, profile_name, display_name, exe_path, is_blocked, updated_ms, notes)
                VALUES ($key, $prof, $name, $exe, $blk, $ts, $notes)
                ON CONFLICT(app_key) DO UPDATE SET
                    profile_name = excluded.profile_name,
                    display_name = excluded.display_name,
                    exe_path = excluded.exe_path,
                    is_blocked = excluded.is_blocked,
                    updated_ms = excluded.updated_ms,
                    notes = excluded.notes;
                """;
            cmd.Parameters.AddWithValue("$key", scopedKey);
            cmd.Parameters.AddWithValue("$prof", rule.ProfileName);
            cmd.Parameters.AddWithValue("$name", rule.DisplayName);
            cmd.Parameters.AddWithValue("$exe", rule.ExecutablePath);
            cmd.Parameters.AddWithValue("$blk", rule.IsBlocked ? 1 : 0);
            cmd.Parameters.AddWithValue("$ts", rule.UpdatedAtUtc.ToUnixTimeMilliseconds());
            cmd.Parameters.AddWithValue("$notes", rule.Notes);
            cmd.ExecuteNonQuery();
        }
    }

    public void DeleteFirewallRule(string appKey, string profileName = "Default")
    {
        string scopedKey = $"{profileName}::{appKey}";
        lock (_sync)
        {
            if (_disposed) return;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "DELETE FROM firewall_rules WHERE app_key = $scoped OR (app_key = $raw AND profile_name = $prof);";
            cmd.Parameters.AddWithValue("$scoped", scopedKey);
            cmd.Parameters.AddWithValue("$raw", appKey);
            cmd.Parameters.AddWithValue("$prof", profileName);
            cmd.ExecuteNonQuery();
        }
    }

    public List<FirewallRuleRecord> GetFirewallRules(string? profileName = null)
    {
        var list = new List<FirewallRuleRecord>();
        lock (_sync)
        {
            if (_disposed) return list;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = string.IsNullOrWhiteSpace(profileName)
                ? "SELECT app_key, profile_name, display_name, exe_path, is_blocked, updated_ms, notes FROM firewall_rules ORDER BY updated_ms DESC;"
                : "SELECT app_key, profile_name, display_name, exe_path, is_blocked, updated_ms, notes FROM firewall_rules WHERE profile_name = $prof ORDER BY updated_ms DESC;";
            if (!string.IsNullOrWhiteSpace(profileName))
                cmd.Parameters.AddWithValue("$prof", profileName);

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string storedKey = reader.GetString(0);
                string prof = reader.GetString(1);
                string rawKey = storedKey.Contains("::", StringComparison.Ordinal)
                    ? storedKey[(storedKey.IndexOf("::", StringComparison.Ordinal) + 2)..]
                    : storedKey;

                list.Add(new FirewallRuleRecord
                {
                    AppKey = rawKey,
                    ProfileName = prof,
                    DisplayName = reader.GetString(2),
                    ExecutablePath = reader.GetString(3),
                    IsBlocked = reader.GetInt64(4) == 1,
                    IsActiveInWindowsFirewall = reader.GetInt64(4) == 1,
                    UpdatedAtUtc = DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(5)),
                    Notes = reader.GetString(6)
                });
            }
        }
        return list;
    }

    public CustomPortRuleRecord AddCustomPortRule(string profileName, string name, string remoteIp, string remotePort, string protocol, bool isBlocked)
    {
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        lock (_sync)
        {
            if (_disposed) throw new ObjectDisposedException(nameof(SqliteHistoryStore));
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO custom_port_rules (profile_name, name, remote_ip, remote_port, protocol, is_blocked, created_ms)
                VALUES ($prof, $name, $ip, $port, $proto, $blk, $ts);
                SELECT last_insert_rowid();
                """;
            cmd.Parameters.AddWithValue("$prof", profileName);
            cmd.Parameters.AddWithValue("$name", name);
            cmd.Parameters.AddWithValue("$ip", string.IsNullOrWhiteSpace(remoteIp) ? "Any" : remoteIp.Trim());
            cmd.Parameters.AddWithValue("$port", string.IsNullOrWhiteSpace(remotePort) ? "Any" : remotePort.Trim());
            cmd.Parameters.AddWithValue("$proto", string.IsNullOrWhiteSpace(protocol) ? "ANY" : protocol.Trim().ToUpperInvariant());
            cmd.Parameters.AddWithValue("$blk", isBlocked ? 1 : 0);
            cmd.Parameters.AddWithValue("$ts", nowMs);
            long id = (long)(cmd.ExecuteScalar() ?? 0L);

            return new CustomPortRuleRecord
            {
                Id = id,
                ProfileName = profileName,
                Name = name,
                RemoteIp = string.IsNullOrWhiteSpace(remoteIp) ? "Any" : remoteIp.Trim(),
                RemotePort = string.IsNullOrWhiteSpace(remotePort) ? "Any" : remotePort.Trim(),
                Protocol = string.IsNullOrWhiteSpace(protocol) ? "ANY" : protocol.Trim().ToUpperInvariant(),
                IsBlocked = isBlocked,
                CreatedAtUtc = DateTimeOffset.FromUnixTimeMilliseconds(nowMs)
            };
        }
    }

    public void DeleteCustomPortRule(long id)
    {
        lock (_sync)
        {
            if (_disposed) return;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "DELETE FROM custom_port_rules WHERE id = $id;";
            cmd.Parameters.AddWithValue("$id", id);
            cmd.ExecuteNonQuery();
        }
    }

    public List<CustomPortRuleRecord> GetCustomPortRules(string? profileName = null)
    {
        var list = new List<CustomPortRuleRecord>();
        lock (_sync)
        {
            if (_disposed) return list;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = string.IsNullOrWhiteSpace(profileName)
                ? "SELECT id, profile_name, name, remote_ip, remote_port, protocol, is_blocked, created_ms FROM custom_port_rules ORDER BY id DESC;"
                : "SELECT id, profile_name, name, remote_ip, remote_port, protocol, is_blocked, created_ms FROM custom_port_rules WHERE profile_name = $prof ORDER BY id DESC;";
            if (!string.IsNullOrWhiteSpace(profileName))
                cmd.Parameters.AddWithValue("$prof", profileName);

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(new CustomPortRuleRecord
                {
                    Id = reader.GetInt64(0),
                    ProfileName = reader.GetString(1),
                    Name = reader.GetString(2),
                    RemoteIp = reader.GetString(3),
                    RemotePort = reader.GetString(4),
                    Protocol = reader.GetString(5),
                    IsBlocked = reader.GetInt64(6) == 1,
                    CreatedAtUtc = DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(7))
                });
            }
        }
        return list;
    }

    public SecurityAlertRecord AddAlert(AlertSeverity severity, AlertKind kind, string title, string appName, string detail, string appKey = "", string executablePath = "")
    {
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        lock (_sync)
        {
            if (_disposed)
            {
                return new SecurityAlertRecord
                {
                    TimestampUtc = DateTimeOffset.FromUnixTimeMilliseconds(nowMs),
                    Severity = severity,
                    Kind = kind,
                    Title = title,
                    AppName = appName,
                    Detail = detail,
                    AppKey = appKey,
                    ExecutablePath = executablePath
                };
            }

            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO alerts (ts_ms, severity, kind, title, app_name, detail, is_read, app_key, exe_path)
                VALUES ($ts, $sev, $kind, $title, $app, $detail, 0, $akey, $exe);
                SELECT last_insert_rowid();
                """;
            cmd.Parameters.AddWithValue("$ts", nowMs);
            cmd.Parameters.AddWithValue("$sev", severity.ToString());
            cmd.Parameters.AddWithValue("$kind", kind.ToString());
            cmd.Parameters.AddWithValue("$title", title);
            cmd.Parameters.AddWithValue("$app", appName);
            cmd.Parameters.AddWithValue("$detail", detail);
            cmd.Parameters.AddWithValue("$akey", appKey);
            cmd.Parameters.AddWithValue("$exe", executablePath);
            long id = (long)(cmd.ExecuteScalar() ?? 0L);
            Interlocked.Increment(ref _alertsVersion);

            return new SecurityAlertRecord
            {
                Id = id,
                TimestampUtc = DateTimeOffset.FromUnixTimeMilliseconds(nowMs),
                Severity = severity,
                Kind = kind,
                Title = title,
                AppName = appName,
                Detail = detail,
                IsRead = false,
                AppKey = appKey,
                ExecutablePath = executablePath
            };
        }
    }

    public List<SecurityAlertRecord> GetAlerts(int limit = 150)
    {
        var list = new List<SecurityAlertRecord>();
        lock (_sync)
        {
            if (_disposed) return list;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT id, ts_ms, severity, kind, title, app_name, detail, is_read, app_key, exe_path FROM alerts ORDER BY ts_ms DESC, id DESC LIMIT $limit;";
            cmd.Parameters.AddWithValue("$limit", limit);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                _ = Enum.TryParse<AlertSeverity>(reader.GetString(2), out var sev);
                _ = Enum.TryParse<AlertKind>(reader.GetString(3), out var kind);
                list.Add(new SecurityAlertRecord
                {
                    Id = reader.GetInt64(0),
                    TimestampUtc = DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(1)),
                    Severity = sev,
                    Kind = kind,
                    Title = reader.GetString(4),
                    AppName = reader.GetString(5),
                    Detail = reader.GetString(6),
                    IsRead = reader.GetInt64(7) == 1,
                    AppKey = reader.GetString(8),
                    ExecutablePath = reader.GetString(9)
                });
            }
        }
        return list;
    }

    public void MarkAllAlertsRead()
    {
        lock (_sync)
        {
            if (_disposed) return;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "UPDATE alerts SET is_read = 1 WHERE is_read = 0;";
            cmd.ExecuteNonQuery();
            Interlocked.Increment(ref _alertsVersion);
        }
    }

    public void ClearAlerts()
    {
        lock (_sync)
        {
            if (_disposed) return;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "DELETE FROM alerts;";
            cmd.ExecuteNonQuery();
            Interlocked.Increment(ref _alertsVersion);
        }
    }

    public bool UpsertLanDevice(LanDeviceRecord device)
    {
        lock (_sync)
        {
            if (_disposed) return false;
            using var check = _conn.CreateCommand();
            check.CommandText = "SELECT COUNT(1) FROM lan_devices WHERE mac = $mac;";
            check.Parameters.AddWithValue("$mac", device.MacAddress);
            bool isNew = Convert.ToInt64(check.ExecuteScalar()) == 0;

            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO lan_devices (mac, ip, hostname, custom_name, model_name, vendor, device_type, is_gateway, is_trusted, is_online, first_seen_ms, last_seen_ms)
                VALUES ($mac, $ip, $host, $cname, $model, $vendor, $dtype, $gw, $trusted, $online, $first, $last)
                ON CONFLICT(mac) DO UPDATE SET
                    ip = excluded.ip,
                    hostname = CASE WHEN excluded.hostname <> '' THEN excluded.hostname ELSE lan_devices.hostname END,
                    model_name = CASE WHEN excluded.model_name <> '' THEN excluded.model_name ELSE lan_devices.model_name END,
                    vendor = CASE WHEN excluded.vendor <> 'Unknown Vendor' AND excluded.vendor <> 'Private / Randomized MAC' THEN excluded.vendor ELSE lan_devices.vendor END,
                    device_type = CASE WHEN lan_devices.custom_name <> '' THEN lan_devices.device_type ELSE excluded.device_type END,
                    is_gateway = excluded.is_gateway,
                    is_online = excluded.is_online,
                    last_seen_ms = excluded.last_seen_ms;
                """;
            cmd.Parameters.AddWithValue("$mac", device.MacAddress);
            cmd.Parameters.AddWithValue("$ip", device.IpAddress);
            cmd.Parameters.AddWithValue("$host", device.Hostname);
            cmd.Parameters.AddWithValue("$cname", device.CustomName);
            cmd.Parameters.AddWithValue("$model", device.ModelName);
            cmd.Parameters.AddWithValue("$vendor", device.Vendor);
            cmd.Parameters.AddWithValue("$dtype", device.DeviceType);
            cmd.Parameters.AddWithValue("$gw", device.IsGateway ? 1 : 0);
            cmd.Parameters.AddWithValue("$trusted", device.IsTrusted ? 1 : 0);
            cmd.Parameters.AddWithValue("$online", device.IsOnline ? 1 : 0);
            cmd.Parameters.AddWithValue("$first", device.FirstSeenUtc.ToUnixTimeMilliseconds());
            cmd.Parameters.AddWithValue("$last", device.LastSeenUtc.ToUnixTimeMilliseconds());
            cmd.ExecuteNonQuery();
            Interlocked.Increment(ref _lanVersion);
            return isNew;
        }
    }

    public void MarkAbsentLanDevicesOffline(IEnumerable<string> onlineMacs)
    {
        var seen = new HashSet<string>(onlineMacs, StringComparer.OrdinalIgnoreCase);
        lock (_sync)
        {
            if (_disposed) return;
            using var tx = _conn.BeginTransaction();
            var toOffline = new List<string>();
            using (var sel = _conn.CreateCommand())
            {
                sel.Transaction = tx;
                sel.CommandText = "SELECT mac FROM lan_devices WHERE is_online = 1;";
                using var r = sel.ExecuteReader();
                while (r.Read())
                {
                    string mac = r.GetString(0);
                    if (!seen.Contains(mac))
                        toOffline.Add(mac);
                }
            }

            if (toOffline.Count > 0)
            {
                using var upd = _conn.CreateCommand();
                upd.Transaction = tx;
                upd.CommandText = "UPDATE lan_devices SET is_online = 0 WHERE mac = $mac;";
                var pMac = upd.Parameters.Add("$mac", SqliteType.Text);
                foreach (string mac in toOffline)
                {
                    pMac.Value = mac;
                    upd.ExecuteNonQuery();
                }
                Interlocked.Increment(ref _lanVersion);
            }
            tx.Commit();
        }
    }

    public void SetLanDeviceTrust(string macAddress, bool trusted)
    {
        lock (_sync)
        {
            if (_disposed) return;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "UPDATE lan_devices SET is_trusted = $t WHERE mac = $mac;";
            cmd.Parameters.AddWithValue("$t", trusted ? 1 : 0);
            cmd.Parameters.AddWithValue("$mac", macAddress);
            cmd.ExecuteNonQuery();
            Interlocked.Increment(ref _lanVersion);
        }
    }

    public void UpdateLanDeviceMeta(string macAddress, string customName, string deviceType)
    {
        lock (_sync)
        {
            if (_disposed) return;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "UPDATE lan_devices SET custom_name = $cname, device_type = $dtype WHERE mac = $mac;";
            cmd.Parameters.AddWithValue("$cname", customName.Trim());
            cmd.Parameters.AddWithValue("$dtype", string.IsNullOrWhiteSpace(deviceType) ? "Host" : deviceType.Trim());
            cmd.Parameters.AddWithValue("$mac", macAddress);
            cmd.ExecuteNonQuery();
            Interlocked.Increment(ref _lanVersion);
        }
    }

    public List<LanDeviceRecord> GetLanDevices()
    {
        var list = new List<LanDeviceRecord>();
        lock (_sync)
        {
            if (_disposed) return list;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT mac, ip, hostname, custom_name, model_name, vendor, device_type, is_gateway, is_trusted, is_online, first_seen_ms, last_seen_ms FROM lan_devices ORDER BY is_gateway DESC, is_online DESC, last_seen_ms DESC;";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(new LanDeviceRecord
                {
                    MacAddress = reader.GetString(0),
                    IpAddress = reader.GetString(1),
                    Hostname = reader.GetString(2),
                    CustomName = reader.GetString(3),
                    ModelName = reader.GetString(4),
                    Vendor = reader.GetString(5),
                    DeviceType = reader.GetString(6),
                    IsGateway = reader.GetInt64(7) == 1,
                    IsTrusted = reader.GetInt64(8) == 1,
                    IsOnline = reader.GetInt64(9) == 1,
                    FirstSeenUtc = DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(10)),
                    LastSeenUtc = DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(11))
                });
            }
        }
        return list;
    }

    public AppSettings GetSettings()
    {
        lock (_sync)
        {
            if (_cachedSettings is not null)
                return _cachedSettings;
            if (_disposed)
                return new AppSettings();

            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT value FROM settings WHERE key = 'app_settings' LIMIT 1;";
            object? raw = cmd.ExecuteScalar();
            if (raw is string json && !string.IsNullOrWhiteSpace(json))
            {
                try
                {
                    var loaded = JsonSerializer.Deserialize<AppSettings>(json) ?? new AppSettings();
                    var unprot = loaded with { VirusTotalApiKey = DpapiHelper.Unprotect(loaded.VirusTotalApiKey) };
                    if (unprot.IncognitoMode)
                    {
                        unprot = unprot with { IncognitoMode = false };
                        var healedJson = JsonSerializer.Serialize(loaded with { IncognitoMode = false });
                        using var healCmd = _conn.CreateCommand();
                        healCmd.CommandText = """
                            INSERT INTO settings (key, value) VALUES ('app_settings', $val)
                            ON CONFLICT(key) DO UPDATE SET value = excluded.value;
                            """;
                        healCmd.Parameters.AddWithValue("$val", healedJson);
                        healCmd.ExecuteNonQuery();
                    }
                    _cachedSettings = unprot;
                    return _cachedSettings;
                }
                catch (Exception ex)
                {
                    AppLogger.LogError("SqliteHistoryStore.GetSettings", ex);
                }
            }
            _cachedSettings = new AppSettings();
            return _cachedSettings;
        }
    }

    public void SaveSettings(AppSettings settings)
    {
        // IncognitoMode is strictly session-only: never persist IncognitoMode=true to disk across restarts.
        var persisted = settings with
        {
            IncognitoMode = false,
            VirusTotalApiKey = string.IsNullOrWhiteSpace(settings.VirusTotalApiKey)
                ? ""
                : DpapiHelper.Protect(settings.VirusTotalApiKey.Trim())
        };
        string json = JsonSerializer.Serialize(persisted);
        lock (_sync)
        {
            if (_disposed) return;
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO settings (key, value) VALUES ('app_settings', $val)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value;
                """;
            cmd.Parameters.AddWithValue("$val", json);
            cmd.ExecuteNonQuery();
            _cachedSettings = settings;
        }
    }

    public string ExportSettingsJson()
    {
        var payload = new
        {
            exportedAtUtc = DateTimeOffset.UtcNow,
            settings = GetSettings() with { VirusTotalApiKey = "", UiLockHash = "" },
            firewallRules = GetFirewallRules(),
            customPortRules = GetCustomPortRules()
        };
        return JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true });
    }

    public bool ImportSettingsJson(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("settings", out var sEl))
                return false;

            var imported = JsonSerializer.Deserialize<AppSettings>(sEl.GetRawText());
            if (imported is null) return false;

            if (!Engine.FirewallManager.IsValidProfileName(imported.ActiveFirewallProfile))
                return false;

            List<FirewallRuleRecord>? validatedFwRules = null;
            if (doc.RootElement.TryGetProperty("firewallRules", out var fwEl) && fwEl.ValueKind == JsonValueKind.Array)
            {
                var rules = JsonSerializer.Deserialize<List<FirewallRuleRecord>>(fwEl.GetRawText());
                if (rules is null) return false;
                validatedFwRules = new List<FirewallRuleRecord>(rules.Count);
                foreach (var r in rules)
                {
                    if (string.IsNullOrWhiteSpace(r.AppKey) ||
                        string.IsNullOrWhiteSpace(r.DisplayName) ||
                        !Engine.FirewallManager.IsValidProfileName(r.ProfileName) ||
                        !Engine.FirewallManager.IsValidLocalExecutablePath(r.ExecutablePath))
                    {
                        return false;
                    }
                    validatedFwRules.Add(r with
                    {
                        ProfileName = r.ProfileName.Trim(),
                        DisplayName = r.DisplayName.Trim(),
                        ExecutablePath = Path.GetFullPath(r.ExecutablePath.Trim())
                    });
                }
            }

            List<CustomPortRuleRecord>? validatedPortRules = null;
            if (doc.RootElement.TryGetProperty("customPortRules", out var prEl) && prEl.ValueKind == JsonValueKind.Array)
            {
                var portRules = JsonSerializer.Deserialize<List<CustomPortRuleRecord>>(prEl.GetRawText());
                if (portRules is null) return false;
                validatedPortRules = new List<CustomPortRuleRecord>(portRules.Count);
                foreach (var pr in portRules)
                {
                    if (string.IsNullOrWhiteSpace(pr.Name) ||
                        !Engine.FirewallManager.IsValidProfileName(pr.ProfileName) ||
                        !Engine.FirewallManager.IsValidIpSpec(pr.RemoteIp) ||
                        !Engine.FirewallManager.IsValidPortSpec(pr.RemotePort) ||
                        !Engine.FirewallManager.IsValidProtocol(pr.Protocol))
                    {
                        return false;
                    }
                    validatedPortRules.Add(pr with
                    {
                        ProfileName = pr.ProfileName.Trim(),
                        Name = pr.Name.Trim(),
                        IsBlocked = true
                    });
                }
            }

            var current = GetSettings();
            SaveSettings(imported with
            {
                IncognitoMode = false,
                VirusTotalApiKey = current.VirusTotalApiKey,
                UiLockHash = current.UiLockHash
            });

            if (validatedFwRules is not null)
            {
                foreach (var r in validatedFwRules)
                    UpsertFirewallRule(r);
            }

            if (validatedPortRules is not null)
            {
                lock (_sync)
                {
                    using var tx = _conn.BeginTransaction();
                    using (var clear = _conn.CreateCommand())
                    {
                        clear.Transaction = tx;
                        clear.CommandText = "DELETE FROM custom_port_rules;";
                        clear.ExecuteNonQuery();
                    }
                    tx.Commit();
                }
                foreach (var pr in validatedPortRules)
                    _ = AddCustomPortRule(pr.ProfileName, pr.Name, pr.RemoteIp, pr.RemotePort, pr.Protocol, isBlocked: true);
            }

            Interlocked.Increment(ref _historyVersion);
            return true;
        }
        catch (Exception ex)
        {
            AppLogger.LogError("SqliteHistoryStore.ImportSettingsJson", ex);
            return false;
        }
    }

    public string ExportUsageCsv()
    {
        var (_, _, apps) = GetStoredTotals();
        var sb = new StringBuilder();
        sb.AppendLine("AppName,ExecutablePath,DownloadBytes,UploadBytes,TotalBytes,Signed,Publisher,LastSeenUtc");
        foreach (var a in apps)
        {
            sb.AppendLine(string.Join(",",
                CsvEscape(a.Name),
                CsvEscape(a.ExecutablePath),
                a.TotalDownloadBytes.ToString(CultureInfo.InvariantCulture),
                a.TotalUploadBytes.ToString(CultureInfo.InvariantCulture),
                (a.TotalDownloadBytes + a.TotalUploadBytes).ToString(CultureInfo.InvariantCulture),
                a.IsSigned ? "true" : "false",
                CsvEscape(a.Publisher),
                CsvEscape(a.LastSeenUtc.ToString("O"))));
        }
        return sb.ToString();
    }

    public string ExportUsageJson()
    {
        var (dl, ul) = GetHostTotals();
        var (_, _, apps) = GetStoredTotals();
        var payload = new
        {
            exportedAtUtc = DateTimeOffset.UtcNow,
            totalDownloadBytes = dl,
            totalUploadBytes = ul,
            applications = apps,
            alerts = GetAlerts(200),
            firewallRules = GetFirewallRules(),
            customPortRules = GetCustomPortRules()
        };
        return JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true });
    }

    public static string CsvEscape(string? input)
    {
        string raw = input ?? "";
        if (raw.Length > 0 && (raw[0] is '=' or '+' or '-' or '@' or '\t' or '\r'))
            raw = "'" + raw;
        return $"\"{raw.Replace("\"", "\"\"")}\"";
    }

    public void CheckpointWal(bool truncate = false)
    {
        lock (_sync)
        {
            if (_disposed) return;
            try
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = truncate ? "PRAGMA wal_checkpoint(TRUNCATE);" : "PRAGMA wal_checkpoint(PASSIVE);";
                cmd.ExecuteNonQuery();
            }
            catch (Exception ex)
            {
                AppLogger.LogError("SqliteHistoryStore.CheckpointWal", ex);
            }
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            try
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
                cmd.ExecuteNonQuery();
            }
            catch { }
            try { _conn.Close(); } catch { }
            _conn.Dispose();
        }
    }
}

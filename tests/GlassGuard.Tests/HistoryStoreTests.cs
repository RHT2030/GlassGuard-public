using GlassGuard.Core.Models;
using GlassGuard.Core.Storage;
using Microsoft.Data.Sqlite;
using Xunit;

namespace GlassGuard.Tests;

public sealed class HistoryStoreTests
{
    [Fact]
    public void LegacyTrafficSchema_MigratesDurationBeforeCreatingCoveringIndex()
    {
        using var database = new TemporaryHistoryDatabase();
        long timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        using (var connection = database.OpenConnection())
        using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                CREATE TABLE traffic_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_ms INTEGER NOT NULL,
                    dl_bps REAL NOT NULL,
                    ul_bps REAL NOT NULL,
                    event_label TEXT
                );
                INSERT INTO traffic_samples (ts_ms, dl_bps, ul_bps, event_label)
                VALUES ($ts, 800, 400, 'legacy sample');
                """;
            command.Parameters.AddWithValue("$ts", timestamp);
            command.ExecuteNonQuery();
        }

        using (var store = new SqliteHistoryStore(database.DatabasePath))
        {
            var sample = Assert.Single(store.GetSamples(TimeSpan.MaxValue));
            Assert.Equal(1.0, sample.DurationSeconds);
            Assert.Equal("legacy sample", sample.EventLabel);
            Assert.Equal((100L, 50L), store.GetHostTotals());
        }

        using (var connection = database.OpenConnection())
        using (var command = connection.CreateCommand())
        {
            command.CommandText = "PRAGMA index_info('idx_traffic_samples_ts_agg');";
            using var reader = command.ExecuteReader();
            var indexedColumns = new List<string>();
            while (reader.Read())
                indexedColumns.Add(reader.GetString(2));
            Assert.Contains("duration_sec", indexedColumns);
        }

        using var reopened = new SqliteHistoryStore(database.DatabasePath);
        Assert.Single(reopened.GetSamples(TimeSpan.MaxValue));
        Assert.Equal((100L, 50L), reopened.GetHostTotals());
    }

    [Fact]
    public void FailedBatch_RollsBackUsageAndDoesNotPublishApplicationCaches()
    {
        using var database = new TemporaryHistoryDatabase();
        using var store = new SqliteHistoryStore(database.DatabasePath);
        const string transientPath = @"C:\Apps\Transient\transient.exe";
        store.UpsertAppUsage("known", "Known", @"C:\Apps\Known\known.exe",
            10, 5, "previous-hash", true, "Publisher");

        database.ExecuteSql("""
            CREATE TRIGGER reject_test_batch BEFORE INSERT ON app_totals
            WHEN NEW.app_key = 'reject'
            BEGIN
                SELECT RAISE(ABORT, 'Test batch rejected');
            END;
            """);

        var sample = new TrafficSample
        {
            TimestampUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            DownloadBps = 4_000,
            UploadBps = 2_000
        };
        AppUsageDelta transient = new("transient", "Transient", transientPath,
            500, 250, "transient-hash", false, "Unsigned");
        AppUsageDelta[] rejectedBatch =
        [
            new("known", "Known", @"C:\Apps\Known\known.exe",
                20, 10, "uncommitted-hash", true, "Publisher"),
            transient,
            new("reject", "Rejected", @"C:\Apps\Rejected\rejected.exe",
                1, 1, "", false, "Unsigned")
        ];

        Assert.Throws<SqliteException>(() => store.RecordTickBatch(sample, rejectedBatch));

        Assert.Equal((true, "previous-hash"), store.CheckKnownApp("known"));
        Assert.Equal((false, ""), store.CheckKnownApp("transient"));
        Assert.False(store.IsKnownAppOrVariant("different-key", transientPath));
        Assert.False(store.IsKnownAppOrVariant("different-key", "transient"));
        Assert.Null(store.GetAppTotalsByKey("transient"));
        Assert.Equal(10L, store.GetAppTotalsByKey("known")!.Value.DlBytes);
        Assert.Empty(store.GetSamples(TimeSpan.MaxValue));
        Assert.Equal((0L, 0L), store.GetHostTotals());

        database.ExecuteSql("DROP TRIGGER reject_test_batch;");
        store.RecordTickBatch(sample, [transient]);

        Assert.Equal((true, "transient-hash"), store.CheckKnownApp("transient"));
        Assert.True(store.IsKnownAppOrVariant("different-key", transientPath));
        Assert.True(store.IsKnownAppOrVariant("different-key", "transient"));
        Assert.Equal((500L, 250L), store.GetHostTotals());
    }

    [Fact]
    public void RetentionCleanup_RemovesExpiredSamplesAndAppBucketsInsertedInSameBatch()
    {
        using var database = new TemporaryHistoryDatabase();
        using var store = new SqliteHistoryStore(database.DatabasePath);
        long currentTimestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        store.RecordTickBatch(
            new TrafficSample { TimestampUnixMs = currentTimestamp, DownloadBps = 800 },
            [new("recent", "Recent", @"C:\Apps\Recent.exe", 100, 0, "", false, "Unsigned")]);

        long expiredMinute = ((currentTimestamp - (long)TimeSpan.FromDays(10).TotalMilliseconds) / 60_000) * 60_000;
        store.RecordTickSamplesBatch(
            [
                new TrafficSample { TimestampUnixMs = expiredMinute + 1_000, DownloadBps = 800 },
                new TrafficSample { TimestampUnixMs = expiredMinute + 2_000, DownloadBps = 800 }
            ],
            [new("expired", "Expired", @"C:\Apps\Expired.exe", 200, 0, "", false, "Unsigned")],
            retentionDays: 7,
            runRetentionCleanup: true);

        Assert.Equal(currentTimestamp, Assert.Single(store.GetSamples(TimeSpan.MaxValue)).TimestampUnixMs);
        Assert.Equal("recent", Assert.Single(store.GetTopAppsForWindow(TimeSpan.FromDays(30))).AppKey);
        Assert.Equal(1L, database.ExecuteScalar("SELECT COUNT(*) FROM app_usage_buckets;"));
        Assert.Equal(0L, database.ExecuteScalar("SELECT COUNT(*) FROM app_usage_buckets WHERE app_key = 'expired';"));
        // Retention preserves lifetime counters, while removing detailed history.
        Assert.Equal((300L, 0L), store.GetHostTotals());
    }

    [Fact]
    public void FailedInitialization_ReleasesDatabaseFile()
    {
        using var database = new TemporaryHistoryDatabase();
        database.ExecuteSql("CREATE TABLE app_totals (app_key TEXT PRIMARY KEY);");

        Assert.Throws<SqliteException>(() => new SqliteHistoryStore(database.DatabasePath));

        string renamedPath = Path.Combine(Path.GetDirectoryName(database.DatabasePath)!, "failed.db");
        File.Move(database.DatabasePath, renamedPath);
        Assert.True(File.Exists(renamedPath));
    }

    private sealed class TemporaryHistoryDatabase : IDisposable
    {
        private readonly string _directory = Path.Combine(
            Path.GetTempPath(), $"glassguard-history-tests-{Guid.NewGuid():N}");

        public string DatabasePath { get; }

        public TemporaryHistoryDatabase()
        {
            Directory.CreateDirectory(_directory);
            DatabasePath = Path.Combine(_directory, "history.db");
        }

        public SqliteConnection OpenConnection()
        {
            var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = DatabasePath,
                Pooling = false
            }.ToString());
            try
            {
                connection.Open();
                return connection;
            }
            catch
            {
                connection.Dispose();
                throw;
            }
        }

        public void ExecuteSql(string sql)
        {
            using var connection = OpenConnection();
            using var command = connection.CreateCommand();
            command.CommandText = sql;
            command.ExecuteNonQuery();
        }

        public long ExecuteScalar(string sql)
        {
            using var connection = OpenConnection();
            using var command = connection.CreateCommand();
            command.CommandText = sql;
            return (long)command.ExecuteScalar()!;
        }

        public void Dispose()
        {
            if (Directory.Exists(_directory))
                Directory.Delete(_directory, recursive: true);
        }
    }
}

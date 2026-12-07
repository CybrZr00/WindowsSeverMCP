using System.Globalization;
using Microsoft.Data.Sqlite;
using WindowsServerMcp.Core.Hosting;

namespace WindowsServerMcp.Core.Storage;

/// <summary>
/// The SQLite database in the data directory. WAL mode plus a busy timeout lets the old and
/// new worker processes of an overlapped IIS recycle share it. The schema is versioned and
/// applied on first use.
/// </summary>
public sealed class ServerMcpDatabase
{
    public const string FileName = "servermcp.db";

    private static readonly string[] Migrations =
    [
        // 1: paired devices and pairing sessions
        """
        CREATE TABLE devices (
            id                      TEXT PRIMARY KEY,
            name                    TEXT NOT NULL,
            key_hash                TEXT NOT NULL UNIQUE,
            key_prefix              TEXT NOT NULL,
            owner_sub               TEXT NOT NULL,
            owner_name              TEXT NOT NULL,
            roles                   TEXT NOT NULL,
            created_utc             TEXT NOT NULL,
            expires_utc             TEXT NOT NULL,
            last_used_utc           TEXT,
            last_ip                 TEXT,
            paired_from_ip          TEXT NOT NULL,
            revoked_utc             TEXT,
            revoked_reason          TEXT,
            refresh_token_protected TEXT,
            revalidated_utc         TEXT,
            revalidation_lease_utc  TEXT
        );
        CREATE TABLE pairing_sessions (
            id                        TEXT PRIMARY KEY,
            device_name               TEXT NOT NULL,
            requested_from_ip         TEXT NOT NULL,
            device_code_protected     TEXT NOT NULL,
            user_code                 TEXT NOT NULL,
            verification_uri          TEXT NOT NULL,
            verification_uri_complete TEXT,
            interval_seconds          INTEGER NOT NULL,
            created_utc               TEXT NOT NULL,
            expires_utc               TEXT NOT NULL,
            next_poll_utc             TEXT NOT NULL,
            status                    TEXT NOT NULL,
            failure                   TEXT,
            device_id                 TEXT,
            key_protected             TEXT,
            key_delivered             INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX ix_pairing_created ON pairing_sessions (created_utc);
        """,

        // 2: approvals for Write/Destructive calls
        """
        CREATE TABLE approvals (
            id                 TEXT PRIMARY KEY,
            code               TEXT NOT NULL,
            device_id          TEXT NOT NULL,
            device_name        TEXT NOT NULL,
            owner_sub          TEXT NOT NULL,
            owner_name         TEXT NOT NULL,
            client_ip          TEXT,
            tool               TEXT NOT NULL,
            tier               TEXT NOT NULL,
            arguments_hash     TEXT NOT NULL,
            arguments_summary  TEXT NOT NULL,
            title              TEXT NOT NULL,
            summary            TEXT NOT NULL,
            details            TEXT,
            precondition       TEXT,
            created_utc        TEXT NOT NULL,
            expires_utc        TEXT NOT NULL,
            status             TEXT NOT NULL,
            decided_utc        TEXT,
            decided_by_sub     TEXT,
            decided_by_name    TEXT,
            decided_amr        TEXT,
            consumed_utc       TEXT,
            outcome            TEXT,
            denial_reported    INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX ix_approvals_lookup ON approvals (device_id, tool, arguments_hash, created_utc);
        CREATE INDEX ix_approvals_created ON approvals (created_utc);
        """,
    ];

    private readonly string _connectionString;
    // Not a Lazy<T>: that would cache a failed migration (a locked file, a full disk) until the app pool recycles.
    private readonly Lock _migrationGate = new();
    private volatile bool _migrated;

    public ServerMcpDatabase(ServerMcpHostInfo host)
        : this(System.IO.Path.Combine(host.DataDirectory, FileName))
    {
    }

    public ServerMcpDatabase(string path)
    {
        Path = path;
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = true,
            DefaultTimeout = 30,
        }.ToString();
    }

    public string Path { get; }

    public SqliteConnection Open()
    {
        EnsureMigrated();
        return OpenRaw();
    }

    /// <summary>UTC timestamps as fixed-width ISO 8601 text, so string comparison in SQL is chronological.</summary>
    public static string Stamp(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);

    public static DateTimeOffset ParseStamp(string value) =>
        DateTimeOffset.ParseExact(value, "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);

    public static DateTimeOffset? ParseStampOrNull(string? value) => value is { Length: > 0 } s ? ParseStamp(s) : null;

    private SqliteConnection OpenRaw()
    {
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(Path))!);
        var connection = new SqliteConnection(_connectionString);
        connection.Open();
        using var pragma = connection.CreateCommand();
        pragma.CommandText = "PRAGMA busy_timeout = 10000; PRAGMA foreign_keys = ON;";
        pragma.ExecuteNonQuery();
        return connection;
    }

    private void EnsureMigrated()
    {
        if (_migrated)
        {
            return;
        }

        lock (_migrationGate)
        {
            if (!_migrated)
            {
                _migrated = Migrate();
            }
        }
    }

    private bool Migrate()
    {
        using var connection = OpenRaw();
        using (var setup = connection.CreateCommand())
        {
            setup.CommandText = "PRAGMA journal_mode = WAL; CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);";
            setup.ExecuteNonQuery();
        }

        using var transaction = connection.BeginTransaction();
        long current;
        using (var read = connection.CreateCommand())
        {
            read.Transaction = transaction;
            read.CommandText = "SELECT COALESCE(MAX(version), 0) FROM schema_version";
            current = (long)read.ExecuteScalar()!;
        }

        for (var version = (int)current + 1; version <= Migrations.Length; version++)
        {
            using var apply = connection.CreateCommand();
            apply.Transaction = transaction;
            apply.CommandText = Migrations[version - 1] + $"\nINSERT INTO schema_version (version) VALUES ({version});";
            apply.ExecuteNonQuery();
        }

        transaction.Commit();
        return true;
    }
}

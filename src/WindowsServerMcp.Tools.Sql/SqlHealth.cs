using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Health;

namespace WindowsServerMcp.Tools.Sql;

public sealed record SqlServerHealth(
    string Connection,
    string? Server,
    string? Version,
    bool Reachable,
    int Databases,
    IReadOnlyList<HealthIssue> Issues,
    IReadOnlyList<string> Notes);

/// <summary>
/// Per-connection SQL Server checks: databases not ONLINE, stale or missing backups, failed Agent
/// jobs, blocking, long-running requests and nearly full transaction logs. Each check that the
/// login lacks rights for (VIEW SERVER STATE, msdb) is skipped with a note instead of failing.
/// </summary>
public sealed class SqlHealthChecker(SqlConnectionRegistry connections, IOptionsMonitor<ServerMcpOptions> options, TimeProvider time)
{
    public async Task<SqlServerHealth> CheckAsync(SqlConnectionInfo info, CancellationToken cancellationToken)
    {
        var issues = new List<HealthIssue>();
        var notes = new List<string>();
        SqlConnection sql;
        try
        {
            sql = await connections.OpenAsync(info.Name, forWrite: false, database: "master", connectTimeoutSeconds: 10, cancellationToken);
        }
        catch (McpException ex)
        {
            var severity = info.Source == "configured" ? HealthSeverity.Critical : HealthSeverity.Warning;
            return new SqlServerHealth(info.Name, info.DataSource, null, false, 0, [new HealthIssue(severity, $"[{info.Name}] {ex.Message}")], notes);
        }

        await using (sql)
        {
            var (server, version) = await SqlCatalog.ServerAsync(sql, cancellationToken);
            var databases = await Try(notes, "database states", () => DatabaseStatesAsync(sql, info.Name, issues, cancellationToken)) ?? 0;
            await Try(notes, "backups", () => BackupsAsync(sql, info.Name, issues, cancellationToken));
            await Try(notes, "SQL Agent jobs", () => FailedJobsAsync(sql, info.Name, issues, cancellationToken));
            await Try(notes, "blocking and long-running requests", () => RequestsAsync(sql, info.Name, issues, cancellationToken));
            await Try(notes, "log space", () => LogSpaceAsync(sql, info.Name, issues, cancellationToken));
            return new SqlServerHealth(info.Name, server, version, true, databases, issues, notes);
        }
    }

    private static async Task<int> DatabaseStatesAsync(SqlConnection sql, string name, List<HealthIssue> issues, CancellationToken cancellationToken)
    {
        await using var command = new SqlCommand("SELECT name, state_desc FROM sys.databases;", sql);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var count = 0;
        while (await reader.ReadAsync(cancellationToken))
        {
            count++;
            var (database, state) = (reader.GetString(0), reader.GetString(1));
            var severity = state switch
            {
                "ONLINE" => (HealthSeverity?)null,
                "SUSPECT" or "RECOVERY_PENDING" or "EMERGENCY" => HealthSeverity.Critical,
                "OFFLINE" or "RESTORING" or "RECOVERING" or "COPYING" => HealthSeverity.Info,
                _ => HealthSeverity.Warning,
            };
            if (severity is { } s)
            {
                issues.Add(new HealthIssue(s, $"[{name}] Database '{database}' is {state}."));
            }
        }

        return count;
    }

    private async Task<int> BackupsAsync(SqlConnection sql, string name, List<HealthIssue> issues, CancellationToken cancellationToken)
    {
        await using var command = new SqlCommand("""
            SELECT d.name, d.recovery_model_desc,
                   (SELECT MAX(b.backup_finish_date) FROM msdb.dbo.backupset b WHERE b.database_name = d.name AND b.type = 'D'),
                   (SELECT MAX(b.backup_finish_date) FROM msdb.dbo.backupset b WHERE b.database_name = d.name AND b.type = 'L')
            FROM sys.databases d
            WHERE d.database_id > 4 AND d.state_desc = 'ONLINE' AND d.is_read_only = 0 AND d.source_database_id IS NULL;
            """, sql);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var now = time.GetLocalNow().DateTime;
        var days = Math.Clamp(options.CurrentValue.Sql.BackupWarningDays, 1, 365);
        var never = new List<string>();
        var stale = new List<string>();
        var noLog = new List<string>();
        while (await reader.ReadAsync(cancellationToken))
        {
            var database = reader.GetString(0);
            var full = reader.IsDBNull(2) ? (DateTime?)null : reader.GetDateTime(2);
            var log = reader.IsDBNull(3) ? (DateTime?)null : reader.GetDateTime(3);
            if (full is null)
            {
                never.Add(database);
            }
            else if (now - full.Value > TimeSpan.FromDays(days))
            {
                stale.Add($"{database} ({full:d})");
            }

            if (reader.GetString(1) == "FULL" && full is not null && (log is null || now - log.Value > TimeSpan.FromHours(24)))
            {
                noLog.Add(database);
            }
        }

        // One issue per kind, so a server with many databases stays readable.
        AddGrouped(issues, name, never, "has never had a full backup recorded", "have never had a full backup recorded");
        AddGrouped(issues, name, stale, $"has no full backup in the last {days} days", $"have no full backup in the last {days} days");
        AddGrouped(issues, name, noLog, "uses FULL recovery but has no log backup in 24 h, so its log keeps growing",
            "use FULL recovery but have no log backup in 24 h, so their logs keep growing");
        return 0;
    }

    internal static void AddGrouped(List<HealthIssue> issues, string connection, List<string> databases, string singular, string plural)
    {
        const int MaxNamed = 10;
        if (databases.Count == 0)
        {
            return;
        }

        var sorted = databases.Order(StringComparer.OrdinalIgnoreCase).ToList();
        var message = sorted.Count == 1
            ? $"[{connection}] Database '{sorted[0]}' {singular}."
            : $"[{connection}] {sorted.Count} databases {plural}: {string.Join(", ", sorted.Take(MaxNamed))}{(sorted.Count > MaxNamed ? $" (+{sorted.Count - MaxNamed} more)" : string.Empty)}.";
        issues.Add(new HealthIssue(HealthSeverity.Warning, message));
    }

    private static async Task<int> FailedJobsAsync(SqlConnection sql, string name, List<HealthIssue> issues, CancellationToken cancellationToken)
    {
        // run_date is yyyyMMdd and run_time HHmmss, as ints. Converted inline rather than with msdb.dbo.agent_datetime,
        // which needs EXECUTE in msdb that db_datareader does not give.
        await using var command = new SqlCommand("""
            SELECT j.name, COUNT(*), MAX(t.run_at)
            FROM msdb.dbo.sysjobhistory h
            JOIN msdb.dbo.sysjobs j ON j.job_id = h.job_id
            CROSS APPLY (SELECT DATEADD(second, h.run_time / 10000 * 3600 + h.run_time / 100 % 100 * 60 + h.run_time % 100,
                                        TRY_CONVERT(datetime, CONVERT(char(8), h.run_date), 112)) AS run_at) t
            WHERE h.step_id = 0 AND h.run_status = 0 AND t.run_at > DATEADD(hour, -24, GETDATE())
            GROUP BY j.name;
            """, sql);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            issues.Add(new HealthIssue(HealthSeverity.Warning, $"[{name}] SQL Agent job '{reader.GetString(0)}' failed {reader.GetInt32(1)}× in 24 h, last at {reader.GetDateTime(2):g}."));
        }

        return 0;
    }

    private static async Task<int> RequestsAsync(SqlConnection sql, string name, List<HealthIssue> issues, CancellationToken cancellationToken)
    {
        await using var command = new SqlCommand("""
            SELECT
              (SELECT COUNT(*) FROM sys.dm_exec_requests WHERE blocking_session_id <> 0),
              (SELECT ISNULL(MAX(wait_time), 0) FROM sys.dm_exec_requests WHERE blocking_session_id <> 0),
              (SELECT COUNT(*) FROM sys.dm_exec_requests r JOIN sys.dm_exec_sessions s ON s.session_id = r.session_id
               WHERE s.is_user_process = 1 AND r.session_id <> @@SPID AND r.total_elapsed_time > 300000);
            """, sql);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        await reader.ReadAsync(cancellationToken);
        var (blocked, longestWaitMs, longRunning) = (reader.GetInt32(0), reader.GetInt32(1), reader.GetInt32(2));
        if (blocked > 0 && longestWaitMs > 30_000)
        {
            issues.Add(new HealthIssue(HealthSeverity.Warning, $"[{name}] {blocked} request(s) are blocked; the longest has waited {longestWaitMs / 1000} s."));
        }

        if (longRunning > 0)
        {
            issues.Add(new HealthIssue(HealthSeverity.Info, $"[{name}] {longRunning} user request(s) have been running for over 5 minutes."));
        }

        return 0;
    }

    private static async Task<int> LogSpaceAsync(SqlConnection sql, string name, List<HealthIssue> issues, CancellationToken cancellationToken)
    {
        await using var command = new SqlCommand("DBCC SQLPERF(LOGSPACE) WITH NO_INFOMSGS;", sql);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            var used = Convert.ToDouble(reader.GetValue(2), System.Globalization.CultureInfo.InvariantCulture);
            var sizeMb = Convert.ToDouble(reader.GetValue(1), System.Globalization.CultureInfo.InvariantCulture);
            if (used >= 90 && sizeMb >= 64)
            {
                issues.Add(new HealthIssue(HealthSeverity.Warning, $"[{name}] The transaction log of '{reader.GetString(0)}' is {used:0}% full ({sizeMb:0} MB)."));
            }
        }

        return 0;
    }

    private static async Task<int?> Try(List<string> notes, string what, Func<Task<int>> check)
    {
        try
        {
            return await check();
        }
        catch (SqlException ex)
        {
            notes.Add($"Could not check {what}: {ex.Message}");
            return null;
        }
    }
}

/// <summary>server_health section for every SQL connection (configured and discovered).</summary>
public sealed class SqlHealthContributor(SqlConnectionRegistry connections, SqlHealthChecker checker, IOptionsMonitor<ServerMcpOptions> options) : IHealthContributor
{
    public int Order => 50;

    public string Name => "sql";

    public async Task<HealthSection> CheckAsync(CancellationToken cancellationToken)
    {
        var all = options.CurrentValue.Sql.IncludeInHealth ? connections.List() : [];
        if (all.Count == 0)
        {
            return new HealthSection(Name, HealthStatus.Ok, "No SQL Server connections are configured or installed locally.", []);
        }

        var results = await Task.WhenAll(all.Select(c => checker.CheckAsync(c, cancellationToken)));
        var issues = results.SelectMany(r => r.Issues).ToList();
        issues.AddRange(results.SelectMany(r => r.Notes.Select(n => new HealthIssue(HealthSeverity.Info, $"[{r.Connection}] {n}"))));

        var summary = string.Join("; ", results.Select(r => r.Reachable ? $"{r.Connection}: {r.Server}, {r.Databases} database(s)" : $"{r.Connection}: unreachable"));
        return HealthSection.FromIssues(Name, summary + ".", issues, results);
    }
}

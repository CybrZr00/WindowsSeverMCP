using System.ComponentModel;
using System.Data;
using System.Diagnostics;
using System.Text;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Policy;

namespace WindowsServerMcp.Tools.Sql;

public sealed record SqlQueryResult(
    string Connection,
    string Database,
    IReadOnlyList<string> Statements,
    IReadOnlyList<SqlResultSet> ResultSets,
    IReadOnlyList<string> Messages,
    bool SecretsMasked,
    long ElapsedMs);

public sealed record SqlExecuteResult(
    string Connection,
    string Database,
    string Tier,
    bool Committed,
    IReadOnlyList<string> Statements,
    IReadOnlyList<int> RowCounts,
    IReadOnlyList<SqlResultSet> ResultSets,
    IReadOnlyList<string> Messages,
    long ElapsedMs);

[McpServerToolType]
public sealed class SqlTools(
    SqlConnectionRegistry connections,
    SqlCatalog catalog,
    SqlHealthChecker health,
    ToolActionContext action,
    IOptionsMonitor<ServerMcpOptions> options)
{
    private SqlOptions Settings => options.CurrentValue.Sql;

    [McpServerTool(Name = "sql_connections_list", Title = "SQL connections", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("The SQL Server connections this server can use: configured ones and read-only 'local' ones for instances installed here. Shows server, default database, how it authenticates and whether writes are allowed. Passwords are never shown.")]
    [RiskTier(RiskTier.Read)]
    public IReadOnlyList<SqlConnectionInfo> ListConnections() => connections.List();

    [McpServerTool(Name = "sql_databases_list", Title = "SQL databases", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Databases on a SQL Server connection: state, recovery model, compatibility level, size and the last full and log backups.")]
    [RiskTier(RiskTier.Read)]
    public Task<SqlDatabaseList> ListDatabases([Description("Connection name from sql_connections_list.")] string connection, CancellationToken cancellationToken = default) =>
        catalog.DatabasesAsync(connection, cancellationToken);

    [McpServerTool(Name = "sql_schema", Title = "SQL schema", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Tables, views, procedures, functions and triggers in a database, with row counts for tables. Filter with a LIKE pattern or * wildcards, e.g. 'dbo.Order*'.")]
    [RiskTier(RiskTier.Read)]
    public Task<SqlSchemaResult> Schema(
        [Description("Connection name.")] string connection,
        [Description("Database name.")] string database,
        [Description("Name filter, e.g. Order* or dbo.%Log%. Default: everything.")] string? filter = null,
        CancellationToken cancellationToken = default) =>
        catalog.SchemaAsync(connection, database, filter, cancellationToken);

    [McpServerTool(Name = "sql_describe_table", Title = "Describe a SQL table", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Columns (type, nullability, identity, defaults), indexes and foreign keys of a table or view, plus its row count.")]
    [RiskTier(RiskTier.Read)]
    public Task<SqlTableDescription> Describe(
        [Description("Connection name.")] string connection,
        [Description("Database name.")] string database,
        [Description("Table or view, ideally schema-qualified: dbo.Orders.")] string table,
        CancellationToken cancellationToken = default) =>
        catalog.DescribeAsync(connection, database, table, cancellationToken);

    [McpServerTool(Name = "sql_object_definition", Title = "SQL object definition", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("The T-SQL source of a view, stored procedure, function or trigger.")]
    [RiskTier(RiskTier.Read)]
    public Task<SqlObjectDefinition> Definition(
        [Description("Connection name.")] string connection,
        [Description("Database name.")] string database,
        [Description("Object name, ideally schema-qualified: dbo.usp_GetOrders.")] string name,
        CancellationToken cancellationToken = default) =>
        catalog.DefinitionAsync(connection, database, name, cancellationToken);

    [McpServerTool(Name = "sql_query", Title = "Run a read-only SQL query", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Runs read-only T-SQL (SELECT, plus DECLARE/SET/PRINT) and returns the result sets, capped per set. The SQL is parsed first and anything that could change data is refused (use sql_execute); it also runs in a transaction that is always rolled back. Columns whose names look secret (Password, ApiKey, Token, …) are masked unless revealSecrets is true, which needs the user's approval.")]
    [RiskTier(RiskTier.Read)]
    [EscalateTier("revealSecrets", RiskTier.Write)]
    [ApprovalPreview]
    public async Task<SqlQueryResult> Query(
        [Description("Connection name.")] string connection,
        [Description("The query.")] string sql,
        [Description("Database to run in (default: the connection's).")] string? database = null,
        [Description("Maximum rows per result set (default ServerMcp:Sql:MaxRows, 200).")] int? maxRows = null,
        [Description("Command timeout in seconds (default 30).")] int? timeoutSeconds = null,
        [Description("Show secret-looking columns unmasked. Needs the user's approval.")] bool revealSecrets = false,
        CancellationToken cancellationToken = default)
    {
        var classification = SqlClassifier.Classify(sql);
        if (!classification.IsValid)
        {
            throw new McpException("The SQL does not parse: " + string.Join(" ", classification.Errors));
        }

        if (!classification.IsReadOnly)
        {
            var writes = classification.Statements.Where(s => s.Tier > RiskTier.Read).Select(s => s.Kind).Distinct();
            throw new McpException($"sql_query only runs read-only SQL; this contains {string.Join(", ", writes)}. Use sql_execute, which asks the user for approval.");
        }

        if (revealSecrets && action.TryPreview(new ActionPreview($"Show secret columns from {connection}", $"Run this query with secret-looking columns unmasked:\n{Truncate(sql, 2000)}")))
        {
            return null!;
        }

        var stopwatch = Stopwatch.StartNew();
        await using var connectionHandle = await connections.OpenAsync(connection, forWrite: false, database, 15, cancellationToken);
        await using var transaction = (SqlTransaction)await connectionHandle.BeginTransactionAsync(IsolationLevel.ReadCommitted, cancellationToken);
        try
        {
            var outcome = await SqlRunner.RunAsync(connectionHandle, transaction, classification.Batches,
                timeoutSeconds ?? Settings.QueryTimeoutSeconds, Math.Clamp(maxRows ?? Settings.MaxRows, 1, 5000), cancellationToken, maskSecrets: !revealSecrets);
            return new SqlQueryResult(connection, connectionHandle.Database, classification.Statements.Select(s => s.Kind).ToList(), outcome.ResultSets, outcome.Messages, !revealSecrets, stopwatch.ElapsedMilliseconds);
        }
        catch (SqlException ex)
        {
            throw new McpException("SQL error: " + SqlRunner.Describe(ex));
        }
        finally
        {
            await SqlRunner.SafeRollbackAsync(transaction);
        }
    }

    [McpServerTool(Name = "sql_execute", Title = "Run SQL that changes data", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false)]
    [Description("Runs T-SQL that changes data or schema (INSERT, UPDATE, DELETE, MERGE, CREATE, ALTER, DROP, EXEC and so on). Always needs the user's approval: first it does a dry run inside a transaction that is rolled back and shows the user the SQL and the rows affected. After approval the identical call runs inside a transaction and commits only if the row counts still match the dry run. Stored procedures, dynamic SQL and OPENQUERY/OPENROWSET are never dry-run (a rollback cannot undo what they may do): the user approves the SQL text and it runs once. DELETE, DROP, TRUNCATE, ALTER, dynamic SQL and UPDATE without WHERE are classed Destructive. Do not include BEGIN/COMMIT/ROLLBACK: the transaction is managed for you.")]
    [RiskTier(RiskTier.Write)]
    [DynamicTier(typeof(SqlClassifier.TierResolver))]
    [ApprovalPreview]
    public async Task<SqlExecuteResult> Execute(
        [Description("Connection name (must allow writes).")] string connection,
        [Description("The T-SQL to run. Batches separated by GO are allowed.")] string sql,
        [Description("Database to run in (default: the connection's).")] string? database = null,
        [Description("Command timeout in seconds (default 60).")] int? timeoutSeconds = null,
        CancellationToken cancellationToken = default)
    {
        var classification = SqlClassifier.Classify(sql);
        if (!classification.IsValid)
        {
            throw new McpException("The SQL does not parse: " + string.Join(" ", classification.Errors));
        }

        if (classification.IsReadOnly)
        {
            throw new McpException("This SQL only reads data; use sql_query (no approval needed).");
        }

        if (classification.HasTransactionControl)
        {
            throw new McpException("Remove BEGIN TRANSACTION / COMMIT / ROLLBACK: sql_execute runs the whole batch in one transaction and commits it only after approval.");
        }

        var transactional = !classification.HasNonTransactional;
        if (!transactional && classification.Statements.Count > 1)
        {
            throw new McpException("Run database-level statements (BACKUP, RESTORE, DBCC, KILL, CREATE/ALTER/DROP DATABASE) on their own: they cannot run inside a transaction alongside other statements.");
        }

        var timeout = timeoutSeconds ?? Settings.ExecuteTimeoutSeconds;
        var stopwatch = Stopwatch.StartNew();
        await using var handle = await connections.OpenAsync(connection, forWrite: true, database, 15, cancellationToken);
        var kinds = classification.Statements.Select(s => s.Kind).ToList();
        var warnings = classification.Statements.Where(s => s.Warning is not null).Select(s => $"{s.Kind}: {s.Warning}").Distinct().ToList();
        var title = $"{classification.Tier} SQL on {connection}/{handle.Database}";

        if (!transactional)
        {
            if (action.TryPreview(new ActionPreview(title,
                    $"{kinds[0]} cannot run inside a transaction, so it was not dry-run.{Warn(warnings)}", sql, Verbatim: true)))
            {
                return null!;
            }

            try
            {
                var direct = await SqlRunner.RunAsync(handle, null, classification.Batches, timeout, 50, cancellationToken);
                return new SqlExecuteResult(connection, handle.Database, classification.Tier.ToString(), true, kinds, direct.RowCounts, direct.ResultSets, direct.Messages, stopwatch.ElapsedMilliseconds);
            }
            catch (SqlException ex)
            {
                throw new McpException("SQL error: " + SqlRunner.Describe(ex));
            }
        }

        await using var transaction = (SqlTransaction)await handle.BeginTransactionAsync(IsolationLevel.ReadCommitted, cancellationToken);
        var committed = false;
        try
        {
            await using (var abort = new SqlCommand("SET XACT_ABORT ON;", handle, transaction))
            {
                await abort.ExecuteNonQueryAsync(cancellationToken);
            }

            // Procedures, dynamic SQL and remote calls can do things a rollback cannot undo (xp_cmdshell,
            // mail, Agent jobs, other servers), so they are shown to the approver as text and run only once.
            var dryRun = classification.IsDryRunSafe;
            if (!dryRun && action.TryPreview(new ActionPreview(title,
                    $"{kinds.Count} statement(s): {string.Join("; ", kinds)}. Not dry-run: a stored procedure, dynamic SQL or another server can do things a rollback " +
                    $"cannot undo, so it runs only after approval, once, inside a transaction that is then committed.{Warn(warnings)}",
                    sql,
                    Verbatim: true)))
            {
                return null!;
            }

            SqlBatchOutcome outcome;
            try
            {
                outcome = await SqlRunner.RunAsync(handle, transaction, classification.Batches, timeout, 20, cancellationToken);
            }
            catch (SqlException ex)
            {
                throw new McpException($"{(action.Mode == ToolActionMode.Preview ? "The dry run failed, so nothing was sent for approval" : "SQL error; nothing was committed")}: {SqlRunner.Describe(ex)}");
            }

            var fingerprint = "rows=" + string.Join(",", outcome.RowCounts);
            if (action.TryPreview(new ActionPreview(title,
                    $"{kinds.Count} statement(s): {string.Join("; ", kinds)}. Dry run (rolled back): {RowsText(outcome.RowCounts)}.{Warn(warnings)}",
                    $"{sql}\n\n-- Dry run inside a transaction that was rolled back --\n-- Row counts per statement: {RowsText(outcome.RowCounts)}",
                    fingerprint,
                    Verbatim: true)))
            {
                return null!; // the transaction is rolled back when disposed
            }

            // Refuses (and rolls back) when the rows affected differ from what was approved.
            if (dryRun)
            {
                action.EnsurePrecondition(fingerprint);
            }
            await transaction.CommitAsync(cancellationToken);
            committed = true;
            return new SqlExecuteResult(connection, handle.Database, classification.Tier.ToString(), true, kinds, outcome.RowCounts, outcome.ResultSets, outcome.Messages, stopwatch.ElapsedMilliseconds);
        }
        finally
        {
            if (!committed && transaction.Connection is not null)
            {
                await SqlRunner.SafeRollbackAsync(transaction);
            }
        }
    }

    [McpServerTool(Name = "sql_health", Title = "SQL Server health", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Checks SQL Server connections: databases not ONLINE, stale or missing backups, FULL-recovery databases without log backups, failed SQL Agent jobs in 24 h, blocking, long-running requests and nearly full logs. Also part of server_health.")]
    [RiskTier(RiskTier.Read)]
    public async Task<IReadOnlyList<SqlServerHealth>> Health(
        [Description("Only this connection (default: all).")] string? connection = null,
        CancellationToken cancellationToken = default)
    {
        var all = connections.List().Where(c => connection is null || c.Name.Equals(connection, StringComparison.OrdinalIgnoreCase)).ToList();
        if (all.Count == 0)
        {
            throw new McpException(connection is null ? "No SQL connections are configured or installed locally." : $"No SQL connection named '{connection}'.");
        }

        return await Task.WhenAll(all.Select(c => health.CheckAsync(c, cancellationToken)));
    }

    private static string RowsText(IReadOnlyList<int> counts) =>
        counts.Count == 0 ? "no row counts reported" : string.Join(", ", counts.Select(c => c < 0 ? "n/a" : $"{c} row(s)"));

    private static string Warn(List<string> warnings) => warnings.Count == 0 ? string.Empty : " WARNING: " + string.Join(" ", warnings);

    private static string Truncate(string text, int max) => text.Length <= max ? text : text[..max] + "\n… (truncated)";
}

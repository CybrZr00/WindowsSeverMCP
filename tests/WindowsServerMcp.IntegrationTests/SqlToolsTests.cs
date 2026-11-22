using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Storage;

namespace WindowsServerMcp.IntegrationTests;

/// <summary>The host wired to a throwaway LocalDB database (skipped when LocalDB is not installed).</summary>
public sealed class SqlFactory : ServerMcpFactory, IAsyncLifetime
{
    private const string LocalDbServer = @"(localdb)\MSSQLLocalDB";

    public string Database { get; } = "SmcpTest_" + Guid.NewGuid().ToString("N")[..8];

    public string? Unavailable { get; private set; }

    public string ConnectionString => $"Data Source={LocalDbServer};Initial Catalog={Database};Integrated Security=true;TrustServerCertificate=true";

    public async ValueTask InitializeAsync()
    {
        try
        {
            await using var master = new SqlConnection($"Data Source={LocalDbServer};Initial Catalog=master;Integrated Security=true;TrustServerCertificate=true;Connect Timeout=60");
            await master.OpenAsync();
            await Exec(master, $"CREATE DATABASE [{Database}];");
            await using var db = new SqlConnection(ConnectionString);
            await db.OpenAsync();
            await Exec(db, """
                CREATE TABLE dbo.Orders (Id int IDENTITY PRIMARY KEY, Status nvarchar(20) NOT NULL, Total decimal(10,2) NULL, ApiKey nvarchar(50) NULL);
                INSERT INTO dbo.Orders (Status, Total, ApiKey) VALUES ('Open', 10, 'key-1'), ('Open', 20, 'key-2'), ('Shipped', 30, 'key-3');
                """);
            await Exec(db, "CREATE VIEW dbo.OpenOrders AS SELECT Id, Status FROM dbo.Orders WHERE Status = 'Open';");
        }
        catch (SqlException ex)
        {
            Unavailable = $"LocalDB is not available: {ex.Message}";
        }
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        Settings["ServerMcp:Sql:DiscoverLocalInstances"] = "false";
        Settings["ServerMcp:Sql:Connections:test:ConnectionString"] = ConnectionString;
        Settings["ServerMcp:Sql:Connections:test:AllowWrites"] = "true";
        Settings["ServerMcp:Sql:Connections:ro:ConnectionString"] = ConnectionString;
        base.ConfigureWebHost(builder);
    }

    public override async ValueTask DisposeAsync()
    {
        if (Unavailable is null)
        {
            SqlConnection.ClearAllPools();
            await using var master = new SqlConnection($"Data Source={LocalDbServer};Initial Catalog=master;Integrated Security=true;TrustServerCertificate=true");
            await master.OpenAsync();
            await Exec(master, $"ALTER DATABASE [{Database}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{Database}];");
        }

        await base.DisposeAsync();
    }

    public async Task<object?> ScalarAsync(string sql)
    {
        await using var db = new SqlConnection(ConnectionString);
        await db.OpenAsync();
        await using var command = new SqlCommand(sql, db);
        return await command.ExecuteScalarAsync();
    }

    public async Task ExecAsync(string sql)
    {
        await using var db = new SqlConnection(ConnectionString);
        await db.OpenAsync();
        await Exec(db, sql);
    }

    private static async Task Exec(SqlConnection connection, string sql)
    {
        await using var command = new SqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync();
    }
}

[Collection("LocalDB")] // one database server: keep these tests serial
public sealed partial class SqlToolsTests : IClassFixture<SqlFactory>
{
    private readonly SqlFactory _factory;

    public SqlToolsTests(SqlFactory factory) => _factory = factory;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static string Text(CallToolResult result) => string.Concat(result.Content.OfType<TextContentBlock>().Select(t => t.Text));

    private static JsonElement Json(CallToolResult result)
    {
        Assert.NotEqual(true, result.IsError);
        return JsonDocument.Parse(Text(result)).RootElement;
    }

    private void RequireLocalDb()
    {
        if (_factory.Unavailable is { } reason)
        {
            Assert.Skip(reason);
        }
    }

    private string ApprovalIdFrom(CallToolResult result)
    {
        var match = ApprovalIdPattern().Match(Text(result));
        Assert.True(match.Success, $"No approvalId in: {Text(result)}");
        return match.Groups[1].Value;
    }

    private ApprovalRecord Approve(CallToolResult held)
    {
        var store = _factory.Services.GetRequiredService<ApprovalStore>();
        var id = ApprovalIdFrom(held);
        Assert.True(store.TryDecide(id, ApprovalStatus.Approved, DateTimeOffset.UtcNow, "sub-1", "Tester", "mfa", DateTimeOffset.UtcNow.AddMinutes(10)));
        return store.Get(id)!;
    }

    private static Dictionary<string, object?> Args(string sql, string connection = "test") => new() { ["connection"] = connection, ["sql"] = sql };

    [Fact]
    public async Task Queries_return_rows_and_mask_secret_columns()
    {
        RequireLocalDb();
        await using var client = await _factory.CreateMcpClientAsync();

        var result = Json(await client.CallToolAsync("sql_query", Args("SELECT Id, Status, ApiKey FROM dbo.Orders WHERE Status = 'Shipped'"), cancellationToken: Ct));
        var set = result.GetProperty("resultSets")[0];
        Assert.Equal(["Id", "Status", "ApiKey"], set.GetProperty("columns").EnumerateArray().Select(c => c.GetProperty("name").GetString()));
        var row = set.GetProperty("rows")[0];
        Assert.Equal("Shipped", row[1].GetString());
        Assert.Equal("***", row[2].GetString());

        var capped = Json(await client.CallToolAsync("sql_query", new Dictionary<string, object?> { ["connection"] = "test", ["sql"] = "SELECT * FROM dbo.Orders", ["maxRows"] = 1 }, cancellationToken: Ct));
        Assert.True(capped.GetProperty("resultSets")[0].GetProperty("truncated").GetBoolean());
        Assert.True(capped.GetProperty("resultSets")[0].GetProperty("rowCount").GetInt32() >= 3);
    }

    [Fact]
    public async Task Query_refuses_anything_that_writes_or_does_not_parse()
    {
        RequireLocalDb();
        await using var client = await _factory.CreateMcpClientAsync();

        var update = await client.CallToolAsync("sql_query", Args("UPDATE dbo.Orders SET Status = 'x' WHERE Id = 1"), cancellationToken: Ct);
        Assert.True(update.IsError);
        Assert.Contains("sql_execute", Text(update), StringComparison.Ordinal);

        var broken = await client.CallToolAsync("sql_query", Args("SELECT * FROM WHERE"), cancellationToken: Ct);
        Assert.True(broken.IsError);
        Assert.Contains("does not parse", Text(broken), StringComparison.Ordinal);

        // T-SQL quirk: a batch starting with a bare name is an implicit EXEC, so this is a procedure call, not a typo.
        var implicitExec = await client.CallToolAsync("sql_query", Args("SELEC 1"), cancellationToken: Ct);
        Assert.True(implicitExec.IsError);
        Assert.Contains("EXEC SELEC", Text(implicitExec), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_update_is_dry_run_then_committed_once_after_approval()
    {
        RequireLocalDb();
        await _factory.ExecAsync("INSERT INTO dbo.Orders (Status) VALUES ('Hold'), ('Hold');");
        await using var client = await _factory.CreateMcpClientAsync();
        var args = Args("UPDATE dbo.Orders SET Status = 'Released' WHERE Status = 'Hold'");

        var held = await client.CallToolAsync("sql_execute", args, cancellationToken: Ct);
        Assert.StartsWith("NOT RUN YET: this is a Write action", Text(held), StringComparison.Ordinal);
        Assert.Equal(2, await _factory.ScalarAsync("SELECT COUNT(*) FROM dbo.Orders WHERE Status = 'Hold'")); // dry run rolled back

        var record = Approve(held);
        Assert.Contains("2 row(s)", record.Summary, StringComparison.Ordinal);
        Assert.Contains("UPDATE dbo.Orders SET Status = 'Released'", record.Details, StringComparison.Ordinal);

        var ran = Json(await client.CallToolAsync("sql_execute", args, cancellationToken: Ct));
        Assert.True(ran.GetProperty("committed").GetBoolean());
        Assert.Equal([2], ran.GetProperty("rowCounts").EnumerateArray().Select(c => c.GetInt32()));
        Assert.Equal(0, await _factory.ScalarAsync("SELECT COUNT(*) FROM dbo.Orders WHERE Status = 'Hold'"));
        Assert.Equal(2, await _factory.ScalarAsync("SELECT COUNT(*) FROM dbo.Orders WHERE Status = 'Released'"));
    }

    [Fact]
    public async Task Rows_that_changed_after_approval_block_the_commit()
    {
        RequireLocalDb();
        await _factory.ExecAsync("INSERT INTO dbo.Orders (Status) VALUES ('Review'), ('Review');");
        await using var client = await _factory.CreateMcpClientAsync();
        var args = Args("UPDATE dbo.Orders SET Status = 'Done' WHERE Status = 'Review'");

        Approve(await client.CallToolAsync("sql_execute", args, cancellationToken: Ct)); // approved for 2 rows
        await _factory.ExecAsync("INSERT INTO dbo.Orders (Status) VALUES ('Review');");  // now it would be 3

        var refused = await client.CallToolAsync("sql_execute", args, cancellationToken: Ct);
        Assert.True(refused.IsError);
        Assert.Contains("changed after you approved", Text(refused), StringComparison.Ordinal);
        Assert.Equal(0, await _factory.ScalarAsync("SELECT COUNT(*) FROM dbo.Orders WHERE Status = 'Done'")); // rolled back
    }

    [Fact]
    public async Task Delete_without_where_is_destructive_and_the_dry_run_deletes_nothing()
    {
        RequireLocalDb();
        await using var client = await _factory.CreateMcpClientAsync();
        var before = await _factory.ScalarAsync("SELECT COUNT(*) FROM dbo.Orders");

        var held = await client.CallToolAsync("sql_execute", Args("DELETE FROM dbo.Orders"), cancellationToken: Ct);
        Assert.StartsWith("NOT RUN YET: this is a Destructive action", Text(held), StringComparison.Ordinal);
        Assert.Contains("every row", Text(held), StringComparison.Ordinal);
        Assert.Equal(before, await _factory.ScalarAsync("SELECT COUNT(*) FROM dbo.Orders"));
    }

    [Fact]
    public async Task Bad_requests_fail_immediately_without_an_approval()
    {
        RequireLocalDb();
        await using var client = await _factory.CreateMcpClientAsync();

        var transaction = await client.CallToolAsync("sql_execute", Args("BEGIN TRAN; UPDATE dbo.Orders SET Status = 'x' WHERE Id = 1; COMMIT"), cancellationToken: Ct);
        Assert.True(transaction.IsError);
        Assert.Contains("BEGIN TRANSACTION", Text(transaction), StringComparison.Ordinal);

        var readOnly = await client.CallToolAsync("sql_execute", Args("UPDATE dbo.Orders SET Status = 'x' WHERE Id = 1", "ro"), cancellationToken: Ct);
        Assert.True(readOnly.IsError);
        Assert.Contains("read-only", Text(readOnly), StringComparison.Ordinal);

        var select = await client.CallToolAsync("sql_execute", Args("SELECT 1"), cancellationToken: Ct);
        Assert.True(select.IsError);
        Assert.Contains("sql_query", Text(select), StringComparison.Ordinal);

        var failing = await client.CallToolAsync("sql_execute", Args("UPDATE dbo.NoSuchTable SET A = 1 WHERE Id = 1"), cancellationToken: Ct);
        Assert.True(failing.IsError);
        Assert.Contains("dry run failed", Text(failing), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Catalog_tools_describe_the_database()
    {
        RequireLocalDb();
        await using var client = await _factory.CreateMcpClientAsync();
        var db = _factory.Database;

        var connections = Json(await client.CallToolAsync("sql_connections_list", cancellationToken: Ct));
        Assert.Contains(connections.EnumerateArray(), c => c.GetProperty("name").GetString() == "test" && c.GetProperty("allowWrites").GetBoolean());

        var databases = Json(await client.CallToolAsync("sql_databases_list", new Dictionary<string, object?> { ["connection"] = "test" }, cancellationToken: Ct));
        Assert.Contains(databases.GetProperty("databases").EnumerateArray(), d => d.GetProperty("name").GetString() == db);

        var schema = Json(await client.CallToolAsync("sql_schema", new Dictionary<string, object?> { ["connection"] = "test", ["database"] = db }, cancellationToken: Ct));
        Assert.Contains(schema.GetProperty("objects").EnumerateArray(), o => o.GetProperty("name").GetString() == "Orders" && o.GetProperty("type").GetString() == "USER_TABLE");
        Assert.Contains(schema.GetProperty("objects").EnumerateArray(), o => o.GetProperty("name").GetString() == "OpenOrders");

        var table = Json(await client.CallToolAsync("sql_describe_table", new Dictionary<string, object?> { ["connection"] = "test", ["database"] = db, ["table"] = "dbo.Orders" }, cancellationToken: Ct));
        Assert.Equal("nvarchar(20)", table.GetProperty("columns").EnumerateArray().Single(c => c.GetProperty("name").GetString() == "Status").GetProperty("type").GetString());
        Assert.Contains(table.GetProperty("indexes").EnumerateArray(), i => i.GetProperty("primaryKey").GetBoolean() && i.GetProperty("columns").GetString() == "Id");

        var view = Json(await client.CallToolAsync("sql_object_definition", new Dictionary<string, object?> { ["connection"] = "test", ["database"] = db, ["name"] = "dbo.OpenOrders" }, cancellationToken: Ct));
        Assert.Contains("WHERE Status = 'Open'", view.GetProperty("definition").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Health_reports_each_connection()
    {
        RequireLocalDb();
        await using var client = await _factory.CreateMcpClientAsync();

        var health = Json(await client.CallToolAsync("sql_health", new Dictionary<string, object?> { ["connection"] = "test" }, cancellationToken: Ct));
        var test = health.EnumerateArray().Single();
        Assert.True(test.GetProperty("reachable").GetBoolean());
        Assert.True(test.GetProperty("databases").GetInt32() > 0);
        // A brand-new database has no backup: the check must notice (grouped with any others on this server).
        Assert.Contains(test.GetProperty("issues").EnumerateArray(), i => i.GetProperty("message").GetString()!.Contains("never had a full backup", StringComparison.Ordinal));
    }

    [GeneratedRegex("approvalId \"([^\"]+)\"")]
    private static partial Regex ApprovalIdPattern();
}

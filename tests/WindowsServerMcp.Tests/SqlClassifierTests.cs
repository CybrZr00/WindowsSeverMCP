using System.Text.Json;
using Microsoft.Extensions.Configuration;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Core.Secrets;
using WindowsServerMcp.Tools.Sql;

namespace WindowsServerMcp.Tests;

public sealed class SqlClassifierTests
{
    [Theory]
    [InlineData("SELECT * FROM dbo.Orders", RiskTier.Read)]
    [InlineData("WITH x AS (SELECT 1 AS A) SELECT * FROM x", RiskTier.Read)]
    [InlineData("DECLARE @x int = 1; SET @x = 2; PRINT @x; SELECT @x", RiskTier.Read)]
    [InlineData("SET NOCOUNT ON; SELECT 1", RiskTier.Read)]
    [InlineData("SELECT * INTO dbo.Copy FROM dbo.Orders", RiskTier.Write)]
    [InlineData("INSERT INTO dbo.Orders (Status) VALUES ('x')", RiskTier.Write)]
    [InlineData("UPDATE dbo.Orders SET Status = 'x' WHERE Id = 1", RiskTier.Write)]
    [InlineData("UPDATE dbo.Orders SET Status = 'x'", RiskTier.Destructive)]
    [InlineData("DELETE FROM dbo.Orders WHERE Id = 1", RiskTier.Destructive)]
    [InlineData("TRUNCATE TABLE dbo.Orders", RiskTier.Destructive)]
    [InlineData("DROP TABLE dbo.Orders", RiskTier.Destructive)]
    [InlineData("ALTER TABLE dbo.Orders ADD X int", RiskTier.Destructive)]
    [InlineData("CREATE TABLE dbo.T (Id int)", RiskTier.Write)]
    [InlineData("CREATE INDEX IX_T ON dbo.T (Id)", RiskTier.Write)]
    [InlineData("CREATE OR ALTER VIEW dbo.V AS SELECT 1 AS A", RiskTier.Destructive)]
    [InlineData("EXEC dbo.usp_Archive @days = 30", RiskTier.Write)]
    [InlineData("EXEC dbo.usp_DeleteOldOrders", RiskTier.Destructive)]
    [InlineData("EXEC ('DROP TABLE dbo.Orders')", RiskTier.Destructive)]
    [InlineData("EXEC sp_executesql N'SELECT 1'", RiskTier.Destructive)]
    [InlineData("EXEC xp_cmdshell 'dir'", RiskTier.Destructive)]
    [InlineData("MERGE dbo.T AS t USING dbo.S AS s ON t.Id = s.Id WHEN MATCHED THEN UPDATE SET t.A = s.A;", RiskTier.Write)]
    [InlineData("MERGE dbo.T AS t USING dbo.S AS s ON t.Id = s.Id WHEN NOT MATCHED BY SOURCE THEN DELETE;", RiskTier.Destructive)]
    [InlineData("GRANT SELECT ON dbo.Orders TO someone", RiskTier.Destructive)]
    [InlineData("IF 1 = 1 BEGIN DELETE FROM dbo.Orders WHERE Id = 1 END", RiskTier.Destructive)]
    [InlineData("BEGIN TRY UPDATE dbo.Orders SET Status = 'x' WHERE Id = 1 END TRY BEGIN CATCH SELECT 1 END CATCH", RiskTier.Write)]
    [InlineData("CREATE PROCEDURE dbo.p AS DELETE FROM dbo.Orders WHERE Id = 1", RiskTier.Destructive)] // the body counts: fail safe
    public void Classifies_by_the_most_dangerous_statement(string sql, RiskTier expected)
    {
        var classification = SqlClassifier.Classify(sql);

        Assert.True(classification.IsValid, string.Join(" ", classification.Errors));
        Assert.Equal(expected, classification.Tier);
        Assert.Equal(expected == RiskTier.Read, classification.IsReadOnly);
    }

    [Theory]
    [InlineData("UPDATE dbo.Orders SET Status = 'x' WHERE Id = 1", true)]
    [InlineData("INSERT INTO dbo.Orders (Status) VALUES ('x')", true)]
    [InlineData("DELETE FROM dbo.Orders WHERE Id = 1", true)]
    [InlineData("EXEC dbo.usp_Archive @days = 30", false)] // a procedure can send mail, call out or commit on its own
    [InlineData("EXEC xp_cmdshell 'dir'", false)]
    [InlineData("EXEC ('DELETE FROM dbo.Orders WHERE Id = 1')", false)]
    [InlineData("EXEC sp_executesql N'SELECT 1'", false)]
    [InlineData("INSERT INTO dbo.T (A) EXEC dbo.usp_Get", false)]
    [InlineData("UPDATE dbo.T SET A = 1 WHERE Id = 1; EXEC dbo.usp_Notify", false)] // one unsafe statement spoils the batch
    [InlineData("SELECT * FROM OPENQUERY(Remote, 'DELETE FROM x')", false)]
    [InlineData("INSERT INTO dbo.T (A) SELECT A FROM OPENROWSET('SQLNCLI', 'Server=x;Trusted_Connection=yes', 'SELECT 1 AS A')", false)]
    [InlineData("IF EXISTS (SELECT 1 FROM OPENQUERY(Remote, 'SELECT 1')) UPDATE dbo.T SET A = 1 WHERE Id = 1", false)]
    public void Only_batches_a_rollback_can_undo_are_dry_run(string sql, bool expected)
    {
        var classification = SqlClassifier.Classify(sql);

        Assert.Equal(expected, classification.IsDryRunSafe);
    }

    [Fact]
    public void Remote_access_is_destructive_even_inside_a_select()
    {
        var classification = SqlClassifier.Classify("SELECT * FROM OPENQUERY(Remote, 'SELECT 1')");

        Assert.Equal(RiskTier.Destructive, classification.Tier);
        Assert.False(classification.IsReadOnly);
    }

    [Fact]
    public void Missing_where_clauses_carry_a_warning()
    {
        var update = SqlClassifier.Classify("UPDATE dbo.Orders SET Status = 'x'").Statements.Single();
        Assert.Equal("UPDATE dbo.Orders", update.Kind);
        Assert.Contains("every row", update.Warning, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("BACKUP DATABASE Shop TO DISK = 'c:\\b.bak'", RiskTier.Write)]
    [InlineData("ALTER DATABASE Shop SET RECOVERY SIMPLE", RiskTier.Destructive)]
    [InlineData("KILL 55", RiskTier.Destructive)]
    [InlineData("DBCC SHRINKFILE (Shop_log, 100)", RiskTier.Write)]
    [InlineData("RESTORE DATABASE Shop FROM DISK = 'c:\\b.bak'", RiskTier.Destructive)]
    public void Database_level_statements_are_flagged_as_non_transactional(string sql, RiskTier expected)
    {
        var classification = SqlClassifier.Classify(sql);

        Assert.Equal(expected, classification.Tier);
        Assert.True(classification.HasNonTransactional);
    }

    [Fact]
    public void Transaction_control_and_parse_errors_are_detected()
    {
        Assert.True(SqlClassifier.Classify("BEGIN TRAN; UPDATE dbo.Orders SET A = 1 WHERE Id = 1; COMMIT").HasTransactionControl);

        var broken = SqlClassifier.Classify("SELEC * FROM dbo.Orders");
        Assert.False(broken.IsValid);
        Assert.Equal(RiskTier.Destructive, broken.Tier);
        Assert.Contains("Line 1", broken.Errors[0], StringComparison.Ordinal);

        Assert.False(SqlClassifier.Classify("   ").IsValid);
    }

    [Fact]
    public void Go_separates_batches()
    {
        var classification = SqlClassifier.Classify("SELECT 1\nGO\nUPDATE dbo.T SET A = 1 WHERE Id = 2\nGO\n");

        Assert.Equal(2, classification.Batches.Count);
        Assert.Equal(RiskTier.Write, classification.Tier);
        Assert.DoesNotContain("GO", classification.Batches[1].Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Tier_resolver_reads_the_sql_argument_and_fails_closed()
    {
        var resolver = new SqlClassifier.TierResolver();
        Dictionary<string, JsonElement> Args(string json) => JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(json)!;

        Assert.Equal(RiskTier.Destructive, resolver.Resolve(Args("""{"sql":"DELETE FROM dbo.T WHERE Id = 1"}""")));
        Assert.Equal(RiskTier.Write, resolver.Resolve(Args("""{"sql":"INSERT INTO dbo.T VALUES (1)"}""")));
        Assert.Null(resolver.Resolve(Args("""{"sql":"NOT SQL AT ALL ((("}""")));
        Assert.Null(resolver.Resolve(Args("{}")));
    }
}

public sealed class SqlHealthGroupingTests
{
    [Fact]
    public void One_database_is_named_and_many_are_grouped_and_capped()
    {
        var issues = new List<WindowsServerMcp.Core.Health.HealthIssue>();
        SqlHealthChecker.AddGrouped(issues, "c", ["Only"], "is lonely", "are lonely");
        SqlHealthChecker.AddGrouped(issues, "c", Enumerable.Range(1, 14).Select(i => $"Db{i:00}").ToList(), "is lonely", "are lonely");
        SqlHealthChecker.AddGrouped(issues, "c", [], "is lonely", "are lonely");

        Assert.Equal(2, issues.Count);
        Assert.Equal("[c] Database 'Only' is lonely.", issues[0].Message);
        Assert.Equal("[c] 14 databases are lonely: Db01, Db02, Db03, Db04, Db05, Db06, Db07, Db08, Db09, Db10 (+4 more).", issues[1].Message);
    }
}

public sealed class SqlConnectionRegistryTests
{
    private static SqlConnectionRegistry Registry(Action<SqlOptions> configure)
    {
        var options = TestOptions.Create(o =>
        {
            o.Sql.DiscoverLocalInstances = false;
            configure(o.Sql);
        });
        var host = new ServerMcpHostInfo(HostingMode.Console, null, null, 1, "x", false, Path.GetTempPath(), Path.Combine(Path.GetTempPath(), "smcp-none"), "1", DateTimeOffset.UtcNow);
        return new SqlConnectionRegistry(new StaticOptionsMonitor<ServerMcpOptions>(options), new SecretStore(host, new ConfigurationBuilder().Build()));
    }

    [Fact]
    public void Lists_configured_connections_with_how_they_authenticate()
    {
        var registry = Registry(sql =>
        {
            sql.Connections["main"] = new SqlConnectionOptions { ConnectionString = "Server=sql01;Database=Shop;Integrated Security=true", AllowWrites = true };
            sql.Connections["report"] = new SqlConnectionOptions { ConnectionString = "Server=sql02;Integrated Security=true" };
        });

        var list = registry.List();
        Assert.Equal(["main", "report"], list.Select(c => c.Name));
        var main = list[0];
        Assert.Equal("sql01", main.DataSource);
        Assert.Equal("Shop", main.Database);
        Assert.True(main.AllowWrites);
        Assert.StartsWith("Windows", main.Authentication, StringComparison.Ordinal);
        Assert.False(list[1].AllowWrites);
    }

    [Fact]
    public void Passwords_in_configuration_are_refused_and_never_listed()
    {
        var registry = Registry(sql => sql.Connections["bad"] = new SqlConnectionOptions { ConnectionString = "Server=sql01;User ID=sa;Password=hunter2" });

        var bad = registry.List().Single();
        Assert.Contains("contains a password", bad.Authentication, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", bad.Authentication + bad.DataSource, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Writes_are_refused_on_read_only_connections_before_connecting()
    {
        var registry = Registry(sql => sql.Connections["ro"] = new SqlConnectionOptions { ConnectionString = "Server=nowhere;Integrated Security=true" });

        var ex = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => registry.OpenAsync("ro", forWrite: true, null, 1, CancellationToken.None));
        Assert.Contains("read-only", ex.Message, StringComparison.Ordinal);

        var unknown = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => registry.OpenAsync("nope", forWrite: false, null, 1, CancellationToken.None));
        Assert.Contains("Known: ro", unknown.Message, StringComparison.Ordinal);
    }
}

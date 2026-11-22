using System.Text.Json;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace WindowsServerMcp.IntegrationTests;

/// <summary>
/// Read-only tools against the real machine running the tests. They assert on shape, not on
/// the machine's state, so they pass whether or not anything on the box is unhealthy.
/// </summary>
public sealed class WindowsToolsLiveTests : IClassFixture<ServerMcpFactory>
{
    private readonly ServerMcpFactory _factory;

    public WindowsToolsLiveTests(ServerMcpFactory factory) => _factory = factory;

    private static JsonElement Json(CallToolResult result)
    {
        Assert.NotEqual(true, result.IsError);
        var text = string.Concat(result.Content.OfType<TextContentBlock>().Select(t => t.Text));
        return JsonDocument.Parse(text).RootElement;
    }

    [Fact]
    public async Task Server_health_reports_every_windows_section()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var report = Json(await client.CallToolAsync("server_health", cancellationToken: TestContext.Current.CancellationToken));

        Assert.Equal(Environment.MachineName, report.GetProperty("machine").GetString());
        Assert.Contains(report.GetProperty("status").GetString(), new[] { "Ok", "Warning", "Critical" });
        var sections = report.GetProperty("sections").EnumerateArray().Select(s => s.GetProperty("name").GetString()).ToList();
        Assert.Equal(["system", "services", "eventlogs", "iis"], sections.Take(4));
        Assert.False(string.IsNullOrWhiteSpace(report.GetProperty("headline").GetString()));
    }

    [Fact]
    public async Task Iis_tools_work_or_degrade_cleanly_when_iis_is_absent_or_not_elevated()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var result = await client.CallToolAsync("iis_sites_list", cancellationToken: TestContext.Current.CancellationToken);

        if (result.IsError == true)
        {
            Assert.Matches("IIS is not installed|Access denied", string.Concat(result.Content.OfType<TextContentBlock>().Select(t => t.Text)));
        }
        else
        {
            Assert.Equal(JsonValueKind.Array, Json(result).ValueKind);
        }
    }

    [Fact]
    public async Task Certificates_list_reads_the_machine_store()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var result = Json(await client.CallToolAsync("certificates_list", new Dictionary<string, object?> { ["store"] = "Root" }, cancellationToken: TestContext.Current.CancellationToken));

        Assert.NotEmpty(result.EnumerateArray()); // every Windows machine has trusted roots
    }

    [Fact]
    public async Task Services_list_and_get_work_for_a_service_every_machine_has()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var ct = TestContext.Current.CancellationToken;

        var list = Json(await client.CallToolAsync("services_list", new Dictionary<string, object?> { ["nameContains"] = "EventLog" }, cancellationToken: ct));
        Assert.Contains(list.GetProperty("services").EnumerateArray(), s => s.GetProperty("name").GetString() == "EventLog");

        var detail = Json(await client.CallToolAsync("service_get", new Dictionary<string, object?> { ["name"] = "Windows Event Log" }, cancellationToken: ct));
        Assert.Equal("EventLog", detail.GetProperty("name").GetString());
        Assert.Equal("Running", detail.GetProperty("status").GetString());
        Assert.StartsWith("Automatic", detail.GetProperty("startType").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unknown_service_gives_a_helpful_error()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var result = await client.CallToolAsync("service_get", new Dictionary<string, object?> { ["name"] = "NoSuchService_xyz" }, cancellationToken: TestContext.Current.CancellationToken);

        Assert.True(result.IsError);
        Assert.Contains("services_list", string.Concat(result.Content.OfType<TextContentBlock>().Select(t => t.Text)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Protected_service_stop_is_refused_before_touching_the_service()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var result = await client.CallToolAsync("service_stop", new Dictionary<string, object?> { ["name"] = "EventLog" }, cancellationToken: TestContext.Current.CancellationToken);

        Assert.True(result.IsError);
        Assert.Contains("Refusing to stop", string.Concat(result.Content.OfType<TextContentBlock>().Select(t => t.Text)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Event_log_query_and_summary_return_structured_results()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var ct = TestContext.Current.CancellationToken;

        var query = Json(await client.CallToolAsync("eventlog_query",
            new Dictionary<string, object?> { ["log"] = "System", ["minLevel"] = "all", ["sinceHours"] = 720, ["max"] = 3 }, cancellationToken: ct));
        Assert.True(query.GetProperty("returned").GetInt32() <= 3);

        var summary = Json(await client.CallToolAsync("eventlog_summary", new Dictionary<string, object?> { ["sinceHours"] = 24 }, cancellationToken: ct));
        Assert.True(summary.TryGetProperty("groups", out _));

        var bad = await client.CallToolAsync("eventlog_query", new Dictionary<string, object?> { ["log"] = "No-Such-Log-xyz" }, cancellationToken: ct);
        Assert.True(bad.IsError);
    }

    [Fact]
    public async Task System_resources_and_processes()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var ct = TestContext.Current.CancellationToken;

        var resources = Json(await client.CallToolAsync("system_resources", cancellationToken: ct));
        Assert.True(resources.GetProperty("memory").GetProperty("totalGb").GetDouble() > 0);
        Assert.NotEmpty(resources.GetProperty("disks").EnumerateArray());

        var processes = Json(await client.CallToolAsync("processes_top", new Dictionary<string, object?> { ["top"] = 5, ["sortBy"] = "memory" }, cancellationToken: ct));
        Assert.Equal(5, processes.GetArrayLength());
    }
}

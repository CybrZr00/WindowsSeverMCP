using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Storage;

namespace WindowsServerMcp.IntegrationTests;

/// <summary>Phase 7 tools against the machine running the tests: shapes, refusals and the approval path, never changes.</summary>
public sealed partial class OperationsToolsLiveTests : IClassFixture<ServerMcpFactory>
{
    private readonly ServerMcpFactory _factory;

    public OperationsToolsLiveTests(ServerMcpFactory factory) => _factory = factory;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static string Text(CallToolResult result) => string.Concat(result.Content.OfType<TextContentBlock>().Select(t => t.Text));

    private static JsonElement Json(CallToolResult result)
    {
        Assert.True(result.IsError != true, Text(result));
        return JsonDocument.Parse(Text(result)).RootElement;
    }

    private static Task<CallToolResult> Call(McpClient client, string tool, Dictionary<string, object?>? args = null) =>
        client.CallToolAsync(tool, args ?? [], cancellationToken: Ct).AsTask();

    [Fact]
    public async Task Read_only_powershell_runs_and_anything_else_is_refused()
    {
        await using var client = await _factory.CreateMcpClientAsync();

        var ok = Json(await Call(client, "powershell_run_readonly", new() { ["script"] = "Get-Service -Name EventLog | Select-Object Name, Status | Format-List" }));
        Assert.Equal(0, ok.GetProperty("exitCode").GetInt32());
        Assert.Contains("Name   : EventLog", ok.GetProperty("output").GetString(), StringComparison.Ordinal);
        Assert.Equal("ConstrainedLanguage", ok.GetProperty("languageMode").GetString());

        var refused = await Call(client, "powershell_run_readonly", new() { ["script"] = "Get-Service EventLog | Stop-Service" });
        Assert.True(refused.IsError);
        Assert.Contains("Stop-Service", Text(refused), StringComparison.Ordinal);
        Assert.Contains("powershell_run", Text(refused), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Full_powershell_waits_for_approval_and_runs_the_exact_script_once()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var args = new Dictionary<string, object?> { ["script"] = "Write-Output ('approved ' + (6 * 7))" };

        var held = await Call(client, "powershell_run", args);
        Assert.StartsWith("NOT RUN YET: this is a Destructive action", Text(held), StringComparison.Ordinal);

        var store = _factory.Services.GetRequiredService<ApprovalStore>();
        var id = ApprovalIdPattern().Match(Text(held)).Groups[1].Value;
        var record = store.Get(id)!;
        Assert.Contains("Write-Output", record.Summary, StringComparison.Ordinal);
        Assert.Contains("approved ' + (6 * 7)", record.Details, StringComparison.Ordinal);
        Assert.True(store.TryDecide(id, ApprovalStatus.Approved, DateTimeOffset.UtcNow, "sub-1", "Tester", "mfa", DateTimeOffset.UtcNow.AddMinutes(10)));

        var ran = Json(await Call(client, "powershell_run", args));
        Assert.Equal("approved 42", ran.GetProperty("output").GetString());
        Assert.Equal("FullLanguage", ran.GetProperty("languageMode").GetString());

        var again = await Call(client, "powershell_run", args);
        Assert.StartsWith("NOT RUN YET", Text(again), StringComparison.Ordinal); // the approval was used up
    }

    [Fact]
    public async Task Scheduled_tasks_firewall_and_updates_read_the_machine()
    {
        await using var client = await _factory.CreateMcpClientAsync();

        var tasks = await Call(client, "scheduled_tasks_list", new() { ["includeMicrosoft"] = true, ["limit"] = 5 });
        Assert.True(tasks.IsError != true, Text(tasks));
        var first = Json(tasks).EnumerateArray().First();
        Assert.StartsWith("\\", first.GetProperty("path").GetString(), StringComparison.Ordinal);

        var detail = Json(await Call(client, "scheduled_task_get", new() { ["path"] = first.GetProperty("path").GetString() }));
        Assert.True(detail.TryGetProperty("triggers", out _));

        var missing = await Call(client, "scheduled_task_get", new() { ["path"] = "\\No\\Such\\Task_xyz" });
        Assert.True(missing.IsError);
        Assert.Contains("scheduled_tasks_list", Text(missing), StringComparison.Ordinal);

        var firewall = Json(await Call(client, "firewall_status"));
        Assert.Equal(["Domain", "Private", "Public"], firewall.GetProperty("profiles").EnumerateArray().Select(p => p.GetProperty("name").GetString()));
        Assert.True(firewall.GetProperty("rules").GetInt32() > 0);

        var rules = Json(await Call(client, "firewall_rules_list", new() { ["direction"] = "In", ["limit"] = 3 }));
        Assert.All(rules.EnumerateArray(), r => Assert.Equal("In", r.GetProperty("direction").GetString()));

        var updates = await Call(client, "windows_updates", new() { ["historyCount"] = 3 });
        if (updates.IsError != true)
        {
            var status = Json(updates);
            Assert.True(status.GetProperty("history").GetArrayLength() <= 3);
            Assert.Contains("not searched", status.GetProperty("pendingNote").GetString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Network_and_inventory_tools_return_structured_results()
    {
        await using var client = await _factory.CreateMcpClientAsync();

        var connections = Json(await Call(client, "network_connections", new() { ["state"] = "Listen", ["limit"] = 10 }));
        Assert.True(connections.GetProperty("listening").GetInt32() > 0);
        Assert.All(connections.GetProperty("connections").EnumerateArray(), c => Assert.Equal("Listen", c.GetProperty("state").GetString()));

        Assert.NotEmpty(Json(await Call(client, "network_config")).EnumerateArray());

        var ping = Json(await Call(client, "net_ping", new() { ["host"] = "127.0.0.1", ["count"] = 1 }));
        Assert.Equal(1, ping.GetProperty("received").GetInt32());

        var closed = Json(await Call(client, "net_port_test", new() { ["host"] = "127.0.0.1", ["port"] = 1, ["timeoutMs"] = 1000 }));
        Assert.False(closed.GetProperty("open").GetBoolean());

        var dns = Json(await Call(client, "net_dns_resolve", new() { ["name"] = "localhost" }));
        Assert.NotEmpty(dns.GetProperty("addresses").EnumerateArray());

        var metadata = Json(await Call(client, "net_http_check", new() { ["url"] = "http://169.254.169.254/latest/meta-data/" }));
        Assert.Contains("link-local", metadata.GetProperty("error").GetString(), StringComparison.Ordinal);

        var software = Json(await Call(client, "software_list", new() { ["limit"] = 5 }));
        Assert.InRange(software.GetArrayLength(), 1, 5);
    }

    [Fact]
    public async Task Server_health_includes_the_new_sections()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var report = Json(await Call(client, "server_health"));
        var sections = report.GetProperty("sections").EnumerateArray().Select(s => s.GetProperty("name").GetString()).ToList();
        Assert.Contains("scheduled-tasks", sections);
        Assert.Contains("windows-update", sections);
    }

    [GeneratedRegex("approvalId \"([^\"]+)\"")]
    private static partial Regex ApprovalIdPattern();
}

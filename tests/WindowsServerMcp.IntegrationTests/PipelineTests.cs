using System.Net;
using System.Text;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using WindowsServerMcp.Core.Audit;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.IntegrationTests;

public sealed class PipelineTests : IClassFixture<ServerMcpFactory>
{
    private static readonly string InitializeBody = """
        {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}
        """;

    private readonly ServerMcpFactory _factory;

    public PipelineTests(ServerMcpFactory factory) => _factory = factory;

    private static StringContent Initialize() => new(InitializeBody, Encoding.UTF8, "application/json");

    private static HttpRequestMessage McpPost()
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/mcp") { Content = Initialize() };
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.Accept.ParseAdd("text/event-stream");
        return request;
    }

    private static string Text(CallToolResult result) => string.Concat(result.Content.OfType<TextContentBlock>().Select(t => t.Text));

    [Fact]
    public async Task Request_without_a_key_gets_a_plain_401_without_oauth_discovery()
    {
        using var client = _factory.CreateHttpClient();
        using var response = await client.SendAsync(McpPost(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.DoesNotContain("resource_metadata", response.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);

        using var discovery = await client.GetAsync("/.well-known/oauth-protected-resource", TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.NotFound, discovery.StatusCode);
    }

    [Fact]
    public async Task Unknown_or_malformed_keys_are_rejected()
    {
        using var unknown = _factory.CreateHttpClient(bearer: DeviceKeys.Generate());
        using var malformed = _factory.CreateHttpClient(bearer: "not-a-key");

        Assert.Equal(HttpStatusCode.Unauthorized, (await unknown.SendAsync(McpPost(), TestContext.Current.CancellationToken)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await malformed.SendAsync(McpPost(), TestContext.Current.CancellationToken)).StatusCode);
    }

    [Fact]
    public async Task Address_off_the_allow_list_gets_403_even_with_a_valid_key()
    {
        using var client = _factory.CreateHttpClient(remoteIp: "198.51.100.9", bearer: ServerMcpFactory.DevKey);
        using var response = await client.SendAsync(McpPost(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);

        using var health = await client.GetAsync("/healthz", TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Forbidden, health.StatusCode);
    }

    [Fact]
    public async Task Dev_key_only_works_from_loopback()
    {
        using var client = _factory.CreateHttpClient(remoteIp: "203.0.113.7", bearer: ServerMcpFactory.DevKey);
        using var response = await client.SendAsync(McpPost(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Healthz_answers_loopback_only()
    {
        using var loopback = _factory.CreateHttpClient();
        using var remote = _factory.CreateHttpClient(remoteIp: "203.0.113.7");

        Assert.Equal("ok", await loopback.GetStringAsync("/healthz", TestContext.Current.CancellationToken));
        Assert.Equal(HttpStatusCode.NotFound, (await remote.GetAsync("/healthz", TestContext.Current.CancellationToken)).StatusCode);
    }

    [Fact]
    public async Task Mcp_client_lists_tools_and_calls_server_info()
    {
        await using var client = await _factory.CreateMcpClientAsync();

        Assert.Equal("windows-server-mcp", client.ServerInfo?.Name);
        Assert.Contains("server_health", client.ServerInstructions ?? string.Empty, StringComparison.Ordinal);

        var tools = await client.ListToolsAsync(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Contains(tools, t => t.Name == "server_info");

        var result = await client.CallToolAsync("server_info", cancellationToken: TestContext.Current.CancellationToken);
        Assert.NotEqual(true, result.IsError);
        Assert.Contains(Environment.MachineName, Text(result), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Read_and_operate_run_write_is_held_and_untiered_tools_fail_closed()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var ct = TestContext.Current.CancellationToken;

        Assert.Equal("read ok", Text(await client.CallToolAsync("test_read", cancellationToken: ct)));
        Assert.Equal("operate ok", Text(await client.CallToolAsync("test_operate", cancellationToken: ct)));

        var write = await client.CallToolAsync("test_write", cancellationToken: ct);
        Assert.NotEqual(true, write.IsError);
        Assert.StartsWith("NOT RUN YET", Text(write), StringComparison.Ordinal);
        Assert.Contains("approval_wait", Text(write), StringComparison.Ordinal);
        Assert.DoesNotContain("write ok", Text(write), StringComparison.Ordinal);

        var untiered = await client.CallToolAsync("test_untiered", cancellationToken: ct);
        Assert.StartsWith("NOT RUN YET: this is a Destructive action", Text(untiered), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Every_call_is_audited_with_device_and_client_ip_and_secrets_are_redacted()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var ct = TestContext.Current.CancellationToken;

        await client.CallToolAsync("test_read", new Dictionary<string, object?> { ["password"] = "hunter2" }, cancellationToken: ct);
        await client.CallToolAsync("test_write", cancellationToken: ct);
        var thrown = await client.CallToolAsync("test_throws", cancellationToken: ct);

        var read = _factory.Audit.Entries.Last(e => e.Tool == "test_read");
        Assert.Equal(AuditOutcome.Succeeded, read.Outcome);
        Assert.Equal(RiskTier.Read, read.Tier);
        Assert.Equal("development key", read.DeviceName);
        Assert.Equal("127.0.0.1", read.ClientIp);
        Assert.Contains("password=***", read.ArgumentsSummary, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", read.ArgumentsSummary, StringComparison.Ordinal);

        var held = _factory.Audit.Entries.Last(e => e.Tool == "test_write");
        Assert.Equal(AuditOutcome.ApprovalRequired, held.Outcome);
        Assert.NotNull(held.ApprovalId);

        Assert.True(thrown.IsError);
        Assert.DoesNotContain("hunter2", Text(thrown), StringComparison.Ordinal);
        var failed = _factory.Audit.Entries.Last(e => e.Tool == "test_throws");
        Assert.Equal(AuditOutcome.Failed, failed.Outcome);
        Assert.DoesNotContain("hunter2", failed.Detail ?? string.Empty, StringComparison.Ordinal);
    }
}

public sealed class ReadOnlyModeTests : IDisposable
{
    private readonly ServerMcpFactory _factory = new();

    public ReadOnlyModeTests() => _factory.Settings["ServerMcp:Policy:ReadOnlyMode"] = "true";

    public void Dispose() => _factory.Dispose();

    [Fact]
    public async Task Read_only_mode_blocks_operate_tools_but_not_reads()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var ct = TestContext.Current.CancellationToken;

        Assert.NotEqual(true, (await client.CallToolAsync("test_read", cancellationToken: ct)).IsError);

        var operate = await client.CallToolAsync("test_operate", cancellationToken: ct);
        Assert.True(operate.IsError);
        Assert.Contains("read-only mode", string.Concat(operate.Content.OfType<TextContentBlock>().Select(t => t.Text)), StringComparison.Ordinal);
    }
}

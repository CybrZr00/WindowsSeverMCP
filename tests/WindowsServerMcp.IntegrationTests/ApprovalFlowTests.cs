using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Storage;

namespace WindowsServerMcp.IntegrationTests;

/// <summary>The host with the file tools pointed at a temp folder.</summary>
public sealed class FileToolsFactory : ServerMcpFactory
{
    public string Root { get; } = Directory.CreateTempSubdirectory("smcp-files-").FullName;

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        Settings["ServerMcp:Files:AllowedRoots:0"] = Root;
        Settings["ServerMcp:Files:IncludeIisSitePaths"] = "false";
        base.ConfigureWebHost(builder);
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        try
        {
            Directory.Delete(Root, recursive: true);
        }
        catch (IOException)
        {
            // best effort
        }
    }
}

public sealed partial class ApprovalFlowTests : IClassFixture<FileToolsFactory>
{
    private readonly FileToolsFactory _factory;

    public ApprovalFlowTests(FileToolsFactory factory) => _factory = factory;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static string Text(CallToolResult result) => string.Concat(result.Content.OfType<TextContentBlock>().Select(t => t.Text));

    private static string ApprovalIdFrom(CallToolResult result)
    {
        var match = ApprovalIdPattern().Match(Text(result));
        Assert.True(match.Success, $"No approvalId in: {Text(result)}");
        return match.Groups[1].Value;
    }

    private ApprovalStore Store => _factory.Services.GetRequiredService<ApprovalStore>();

    private void Decide(string id, ApprovalStatus decision) =>
        Assert.True(Store.TryDecide(id, decision, DateTimeOffset.UtcNow, "sub-1", "Tester", "pwd,mfa", DateTimeOffset.UtcNow.AddMinutes(10)));

    private string NewFile(string name, string content)
    {
        var path = Path.Combine(_factory.Root, $"{Guid.NewGuid():N}-{name}");
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public async Task A_setting_change_waits_for_approval_then_runs_once_with_a_backup()
    {
        var path = NewFile("appsettings.json", "{\n  // comment\n  \"Logging\": { \"LogLevel\": { \"Default\": \"Information\" } }\n}\n");
        var original = File.ReadAllText(path);
        await using var client = await _factory.CreateMcpClientAsync();
        var args = new Dictionary<string, object?> { ["path"] = path, ["key"] = "Logging:LogLevel:Default", ["value"] = "\"Debug\"" };

        var held = await client.CallToolAsync("config_set_json_value", args, cancellationToken: Ct);
        Assert.StartsWith("NOT RUN YET", Text(held), StringComparison.Ordinal);
        Assert.Contains("/approve/", Text(held), StringComparison.Ordinal);
        Assert.Equal(original, File.ReadAllText(path)); // nothing written yet

        var id = ApprovalIdFrom(held);
        var record = Store.Get(id)!;
        Assert.Contains("-  \"Logging\": { \"LogLevel\": { \"Default\": \"Information\" } }", record.Details, StringComparison.Ordinal);
        Assert.Contains("Logging:LogLevel:Default: \"Information\" → \"Debug\"", record.Summary, StringComparison.Ordinal);

        // Asking again before a decision reuses the same request.
        Assert.Equal(id, ApprovalIdFrom(await client.CallToolAsync("config_set_json_value", args, cancellationToken: Ct)));

        Decide(id, ApprovalStatus.Approved);
        var waited = await client.CallToolAsync("approval_wait", new Dictionary<string, object?> { ["approvalId"] = id, ["timeoutSeconds"] = 1 }, cancellationToken: Ct);
        Assert.Contains("\"status\":\"Approved\"", Text(waited).Replace(" ", string.Empty, StringComparison.Ordinal), StringComparison.Ordinal);

        var ran = await client.CallToolAsync("config_set_json_value", args, cancellationToken: Ct);
        Assert.NotEqual(true, ran.IsError);
        var result = JsonDocument.Parse(Text(ran)).RootElement;
        Assert.Equal("written", result.GetProperty("action").GetString());
        Assert.False(string.IsNullOrEmpty(result.GetProperty("backupId").GetString()));
        Assert.Equal(original.Replace("\"Information\"", "\"Debug\"", StringComparison.Ordinal), File.ReadAllText(path)); // comment kept
        Assert.Equal(ApprovalStatus.Consumed, Store.Get(id)!.Status);
        Assert.StartsWith("OK:", Store.Get(id)!.Outcome, StringComparison.Ordinal);

        // The approval is spent, and repeating the call is caught by validation before any new request.
        var again = await client.CallToolAsync("config_set_json_value", args, cancellationToken: Ct);
        Assert.True(again.IsError);
        Assert.Contains("No change", Text(again), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Several_json_settings_change_under_one_approval_with_secrets_masked()
    {
        var path = NewFile("service.json", "{\n  // comment\n  \"Smtp\": { \"Host\": \"mail\", \"Password\": \"hunter2\" },\n  \"Beta\": true\n}\n");
        await using var client = await _factory.CreateMcpClientAsync();
        var args = new Dictionary<string, object?>
        {
            ["path"] = path,
            ["set"] = JsonDocument.Parse("{\"Smtp:Host\": \"relay\", \"Smtp:Port\": 25, \"Smtp:Password\": \"s3cret\"}").RootElement,
            ["remove"] = JsonDocument.Parse("[\"Beta\"]").RootElement,
        };

        var held = await client.CallToolAsync("config_edit_json", args, cancellationToken: Ct);
        Assert.StartsWith("NOT RUN YET", Text(held), StringComparison.Ordinal);
        var record = Store.Get(ApprovalIdFrom(held))!;
        Assert.Contains("Smtp:Host: \"mail\" -> \"relay\"", record.Summary, StringComparison.Ordinal);
        Assert.Contains("Smtp:Port: (new) 25", record.Summary, StringComparison.Ordinal);
        Assert.Contains("Beta: removed (was true)", record.Summary, StringComparison.Ordinal);
        foreach (var secret in new[] { "hunter2", "s3cret" })
        {
            Assert.DoesNotContain(secret, record.Summary, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, record.Details, StringComparison.Ordinal);
        }

        Decide(record.Id, ApprovalStatus.Approved);
        var ran = await client.CallToolAsync("config_edit_json", args, cancellationToken: Ct);
        Assert.NotEqual(true, ran.IsError);
        Assert.Equal("written", JsonDocument.Parse(Text(ran)).RootElement.GetProperty("action").GetString());

        var written = File.ReadAllText(path);
        Assert.Contains("// comment", written, StringComparison.Ordinal);
        using var document = JsonDocument.Parse(written, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip });
        var smtp = document.RootElement.GetProperty("Smtp");
        Assert.Equal("relay", smtp.GetProperty("Host").GetString());
        Assert.Equal(25, smtp.GetProperty("Port").GetInt32());
        Assert.Equal("s3cret", smtp.GetProperty("Password").GetString());
        Assert.False(document.RootElement.TryGetProperty("Beta", out _));
    }

    [Fact]
    public async Task A_tool_without_dry_run_support_never_runs_before_approval()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var args = new Dictionary<string, object?> { ["label"] = "a" };
        var before = TestTools.CountingRuns;

        var held = await client.CallToolAsync("test_write_counting", args, cancellationToken: Ct);
        Assert.Equal(before, TestTools.CountingRuns);
        // Without a dry run the approver sees every argument, in full.
        Assert.Contains("label = a", Store.Get(ApprovalIdFrom(held))!.Details, StringComparison.Ordinal);

        // Different arguments do not ride on someone else's approval.
        Decide(ApprovalIdFrom(held), ApprovalStatus.Approved);
        var other = await client.CallToolAsync("test_write_counting", new Dictionary<string, object?> { ["label"] = "b" }, cancellationToken: Ct);
        Assert.StartsWith("NOT RUN YET", Text(other), StringComparison.Ordinal);
        Assert.Equal(before, TestTools.CountingRuns);

        var ran = await client.CallToolAsync("test_write_counting", args, cancellationToken: Ct);
        Assert.Equal("ran a", Text(ran));
        Assert.Equal(before + 1, TestTools.CountingRuns);
    }

    [Fact]
    public async Task A_file_edited_after_approval_is_not_overwritten()
    {
        var path = NewFile("web.config", "<configuration><appSettings><add key=\"Mode\" value=\"A\" /></appSettings></configuration>");
        await using var client = await _factory.CreateMcpClientAsync();
        var args = new Dictionary<string, object?> { ["path"] = path, ["oldText"] = "value=\"A\"", ["newText"] = "value=\"B\"" };

        var id = ApprovalIdFrom(await client.CallToolAsync("fs_replace_text", args, cancellationToken: Ct));
        Decide(id, ApprovalStatus.Approved);
        File.WriteAllText(path, File.ReadAllText(path).Replace("<appSettings>", "<appSettings><!-- someone else -->", StringComparison.Ordinal));

        var refused = await client.CallToolAsync("fs_replace_text", args, cancellationToken: Ct);
        Assert.True(refused.IsError);
        Assert.Contains("changed after you approved", Text(refused), StringComparison.Ordinal);
        Assert.Contains("someone else", File.ReadAllText(path), StringComparison.Ordinal);
        Assert.Contains("value=\"A\"", File.ReadAllText(path), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_denial_is_reported_once_then_a_new_request_can_be_made()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var args = new Dictionary<string, object?> { ["label"] = "denied" };
        var id = ApprovalIdFrom(await client.CallToolAsync("test_write_counting", args, cancellationToken: Ct));
        Decide(id, ApprovalStatus.Denied);

        var denied = await client.CallToolAsync("test_write_counting", args, cancellationToken: Ct);
        Assert.True(denied.IsError);
        Assert.Contains("DENIED", Text(denied), StringComparison.Ordinal);

        var fresh = await client.CallToolAsync("test_write_counting", args, cancellationToken: Ct);
        Assert.NotEqual(id, ApprovalIdFrom(fresh));
    }

    [Fact]
    public async Task Validation_errors_come_back_immediately_without_an_approval_request()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var outside = await client.CallToolAsync("fs_write", new Dictionary<string, object?> { ["path"] = @"C:\Windows\win.ini", ["content"] = "x" }, cancellationToken: Ct);
        Assert.True(outside.IsError);
        Assert.Contains("outside the folders", Text(outside), StringComparison.Ordinal);

        var json = NewFile("bad.json", "{\"a\":1}");
        var invalid = await client.CallToolAsync("fs_write", new Dictionary<string, object?> { ["path"] = json, ["content"] = "{ broken" }, cancellationToken: Ct);
        Assert.True(invalid.IsError);
        Assert.Contains("not be valid JSON", Text(invalid), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Reading_masks_secrets_and_revealing_them_needs_approval()
    {
        var path = NewFile("appsettings.json", "{ \"ConnectionStrings\": { \"Db\": \"Server=sql;Password=hunter2\" }, \"Smtp\": { \"Password\": \"p4ss\" } }");
        await using var client = await _factory.CreateMcpClientAsync();

        var masked = Text(await client.CallToolAsync("fs_read", new Dictionary<string, object?> { ["path"] = path }, cancellationToken: Ct));
        Assert.DoesNotContain("hunter2", masked, StringComparison.Ordinal);
        Assert.DoesNotContain("p4ss", masked, StringComparison.Ordinal);

        var config = Text(await client.CallToolAsync("config_read", new Dictionary<string, object?> { ["path"] = path }, cancellationToken: Ct));
        Assert.Contains("Server=sql;Password=***", config, StringComparison.Ordinal);
        Assert.DoesNotContain("p4ss", config, StringComparison.Ordinal);

        var reveal = await client.CallToolAsync("fs_read", new Dictionary<string, object?> { ["path"] = path, ["revealSecrets"] = true }, cancellationToken: Ct);
        Assert.StartsWith("NOT RUN YET: this is a Write action", Text(reveal), StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", Text(reveal), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Searching_cannot_be_used_to_guess_a_masked_secret()
    {
        var folder = Path.Combine(_factory.Root, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        File.WriteAllText(Path.Combine(folder, "appsettings.json"), "{ \"Smtp\": { \"Password\": \"hunter2\" } }");
        await using var client = await _factory.CreateMcpClientAsync();

        async Task<string> SearchAsync(string query) => Text(await client.CallToolAsync("fs_search",
            new Dictionary<string, object?> { ["path"] = folder, ["query"] = query, ["isRegex"] = true }, cancellationToken: Ct));

        // A wrong guess and a right guess must look the same, or the secret leaks a character at a time.
        var right = JsonDocument.Parse(await SearchAsync("\"Password\":\\s*\"h")).RootElement;
        var wrong = JsonDocument.Parse(await SearchAsync("\"Password\":\\s*\"x")).RootElement;
        Assert.Equal(0, right.GetProperty("matches").GetInt32());
        Assert.Equal(0, wrong.GetProperty("matches").GetInt32());

        // Searching for the key itself still finds the line, masked.
        var key = await SearchAsync("\"Password\"");
        Assert.Contains("appsettings.json", key, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", key, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Deleting_keeps_a_backup_that_can_be_restored()
    {
        var path = NewFile("old.txt", "keep me");
        await using var client = await _factory.CreateMcpClientAsync();

        var deleteArgs = new Dictionary<string, object?> { ["path"] = path };
        Decide(ApprovalIdFrom(await client.CallToolAsync("fs_delete", deleteArgs, cancellationToken: Ct)), ApprovalStatus.Approved);
        var deleted = JsonDocument.Parse(Text(await client.CallToolAsync("fs_delete", deleteArgs, cancellationToken: Ct))).RootElement;
        Assert.False(File.Exists(path));

        var restoreArgs = new Dictionary<string, object?> { ["backupId"] = deleted.GetProperty("backupId").GetString() };
        Decide(ApprovalIdFrom(await client.CallToolAsync("backup_restore", restoreArgs, cancellationToken: Ct)), ApprovalStatus.Approved);
        await client.CallToolAsync("backup_restore", restoreArgs, cancellationToken: Ct);
        Assert.Equal("keep me", File.ReadAllText(path));
    }

    [Fact]
    public async Task Approval_wait_is_only_for_the_requesting_device()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        var id = ApprovalIdFrom(await client.CallToolAsync("test_write_counting", new Dictionary<string, object?> { ["label"] = "mine" }, cancellationToken: Ct));

        var record = Store.Get(id)!;
        Assert.Equal("development key", record.DeviceName);
        Assert.True(record.IsDevelopmentKey);

        var unknown = await client.CallToolAsync("approval_wait", new Dictionary<string, object?> { ["approvalId"] = "nope", ["timeoutSeconds"] = 1 }, cancellationToken: Ct);
        Assert.True(unknown.IsError);
    }

    [GeneratedRegex("approvalId \"([^\"]+)\"")]
    private static partial Regex ApprovalIdPattern();
}

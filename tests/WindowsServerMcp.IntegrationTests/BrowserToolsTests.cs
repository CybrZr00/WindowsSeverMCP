using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Security;
using WindowsServerMcp.Core.Storage;
using WindowsServerMcp.Tools.Browser;

namespace WindowsServerMcp.IntegrationTests;

/// <summary>A tiny admin-like site on a random loopback port, with fake credentials.</summary>
public sealed class TestSite : IAsyncDisposable
{
    private WebApplication? _app;

    public Uri BaseUri { get; private set; } = null!;

    public async Task StartAsync()
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = "Testing", ContentRootPath = AppContext.BaseDirectory });
        builder.WebHost.UseKestrel(o => o.Listen(IPAddress.Loopback, 0));
        builder.Logging.ClearProviders();
        _app = builder.Build();

        _app.MapGet("/", () => Page("Test admin", """
            <h1>Test admin</h1>
            <p>Welcome to the test site.</p>
            <a href="/login">Sign in</a>
            <a href="https://example.com/">Outside link</a>
            <a href="/approve/ABCD">Approve link</a>
            """));
        _app.MapGet("/login", () => Page("Sign in", """
            <h1>Sign in</h1>
            <form method="post" action="/login">
              <label for="username">Username</label> <input id="username" name="username">
              <label for="password">Password</label> <input id="password" name="password" type="password">
              <button type="submit">Sign in</button>
            </form>
            """));
        _app.MapPost("/login", async (HttpContext context) =>
        {
            var form = await context.Request.ReadFormAsync();
            var user = WebUtility.HtmlEncode(form["username"].ToString());
            var password = WebUtility.HtmlEncode(form["password"].ToString());
            context.Response.Cookies.Append("signed-in", "yes");
            return Page($"Welcome {user}", $"""
                <h1>Signed in</h1>
                <p>Signed in as {user}.</p>
                <p>Echo: {password}</p>
                <label for="echo">Echo field</label> <input id="echo" value="{user}">
                <a href="/whoami?u={Uri.EscapeDataString(form["username"].ToString())}">Who am I</a>
                """);
        }).DisableAntiforgery();
        _app.MapGet("/whoami", (HttpContext context) =>
            Page("Who am I", $"<p>Cookie: {(context.Request.Cookies.ContainsKey("signed-in") ? "present" : "missing")}</p>"));
        _app.MapGet("/confirm", () => Page("Confirm", """
            <button onclick="document.getElementById('out').textContent = confirm('Delete everything?') ? 'confirmed' : 'cancelled'">Delete</button>
            <div id="out">idle</div>
            """));

        await _app.StartAsync();
        var address = _app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        BaseUri = new Uri(address.Replace("[::]", "127.0.0.1", StringComparison.Ordinal) + "/");
    }

    public string Url(string path) => new Uri(BaseUri, path).ToString();

    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }
    }

    private static IResult Page(string title, string body) =>
        Results.Content($"<!doctype html><html><head><title>{title}</title></head><body>{body}</body></html>", "text/html; charset=utf-8");
}

/// <summary>The host with a second dev key and test-only fillable secrets (fake values, never real credentials).</summary>
public sealed class BrowserFactory : ServerMcpFactory, IAsyncLifetime
{
    public const string FakeUser = "tester-account-42";
    public const string FakePassword = "Sup3r-Secret!Pass";

    public static readonly string SecondKey = DeviceKeys.Generate();

    public TestSite Site { get; } = new();

    public async ValueTask InitializeAsync() => await Site.StartAsync();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        Settings["ServerMcp:Auth:DevKeyHashes:1"] = DeviceKeys.Hash(SecondKey);
        Settings["ServerMcp:Secrets:test-user"] = FakeUser;
        Settings["ServerMcp:Secrets:test-pass"] = FakePassword;
        Settings["ServerMcp:Browser:FillableSecrets:test-user:0"] = "127.0.0.1";
        Settings["ServerMcp:Browser:FillableSecrets:test-pass:0"] = "127.0.0.1";
        base.ConfigureWebHost(builder);
    }

    public override async ValueTask DisposeAsync()
    {
        await base.DisposeAsync();
        await Site.DisposeAsync();
    }
}

[Collection("Browser")] // one browser process per factory: keep these serial
public sealed partial class BrowserToolsTests : IClassFixture<BrowserFactory>
{
    private readonly BrowserFactory _factory;

    public BrowserToolsTests(BrowserFactory factory) => _factory = factory;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static string Text(CallToolResult result) => string.Concat(result.Content.OfType<TextContentBlock>().Select(t => t.Text));

    private static JsonElement Json(CallToolResult result)
    {
        Assert.True(result.IsError != true, Text(result));
        return JsonDocument.Parse(Text(result)).RootElement;
    }

    private static string Snapshot(CallToolResult result) => Json(result).GetProperty("snapshot").GetString()!;

    private static string Notes(CallToolResult result) => string.Join(" | ", Json(result).GetProperty("notes").EnumerateArray().Select(n => n.GetString()));

    private static string Ref(string snapshot, string role, string name)
    {
        var match = Regex.Match(snapshot, $@"\[(e\d+)\] {role} ""{Regex.Escape(name)}""");
        Assert.True(match.Success, $"No {role} \"{name}\" in:\n{snapshot}");
        return match.Groups[1].Value;
    }

    private static Task<CallToolResult> Call(McpClient client, string tool, Dictionary<string, object?>? args = null) =>
        client.CallToolAsync(tool, args ?? [], cancellationToken: Ct).AsTask();

    /// <summary>Opens the test site's home page, skipping the test when no browser can be started here.</summary>
    private async Task<CallToolResult> OpenHomeAsync(McpClient client)
    {
        var home = await Call(client, "browser_navigate", new() { ["url"] = _factory.Site.Url("/") });
        if (home.IsError == true && Text(home).Contains("Could not start the browser", StringComparison.Ordinal))
        {
            Assert.Skip(Text(home));
        }

        return home;
    }

    private void Approve(CallToolResult held)
    {
        var match = ApprovalIdPattern().Match(Text(held));
        Assert.True(match.Success, $"No approvalId in: {Text(held)}");
        var store = _factory.Services.GetRequiredService<ApprovalStore>();
        Assert.True(store.TryDecide(match.Groups[1].Value, ApprovalStatus.Approved, DateTimeOffset.UtcNow, "sub-1", "Tester", "mfa", DateTimeOffset.UtcNow.AddMinutes(10)));
    }

    [Fact]
    public async Task Reading_works_without_approval_but_clicking_does_not()
    {
        await using var client = await _factory.CreateMcpClientAsync(key: BrowserFactory.SecondKey);

        var home = Snapshot(await OpenHomeAsync(client));
        Assert.Contains("# Test admin", home, StringComparison.Ordinal);
        Assert.Contains("Welcome to the test site.", home, StringComparison.Ordinal);
        Assert.Contains("link \"Sign in\" -> /login", home, StringComparison.Ordinal);

        var click = await Call(client, "browser_click", new() { ["element"] = Ref(home, "link", "Sign in") });
        Assert.True(click.IsError);
        Assert.Contains("browser_session_start", Text(click), StringComparison.Ordinal);

        var type = await Call(client, "browser_type", new() { ["element"] = "e1", ["text"] = "x" });
        Assert.True(type.IsError);

        var status = Json(await Call(client, "browser_status"));
        Assert.True(status.GetProperty("open").GetBoolean());
        Assert.False(HasValue(status, "interactUntil"));
        Assert.Contains(status.GetProperty("fillableSecrets").EnumerateArray(), s => s.GetString()!.StartsWith("test-pass (127.0.0.1)", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Pages_outside_the_allow_list_and_this_servers_own_pages_are_blocked()
    {
        await using var client = await _factory.CreateMcpClientAsync(key: BrowserFactory.SecondKey);
        await OpenHomeAsync(client);

        var outside = await Call(client, "browser_navigate", new() { ["url"] = "https://example.com/" });
        Assert.True(outside.IsError);
        Assert.Contains("not one of the browser's allowed hosts", Text(outside), StringComparison.Ordinal);

        var own = await Call(client, "browser_navigate", new() { ["url"] = _factory.Site.Url("/approve/ABCD") });
        Assert.True(own.IsError);
        Assert.Contains("own approval", Text(own), StringComparison.Ordinal);

        var file = await Call(client, "browser_navigate", new() { ["url"] = "file:///C:/Windows/win.ini" });
        Assert.True(file.IsError);
    }

    [Fact]
    public async Task An_approved_session_signs_in_with_secrets_it_never_sees()
    {
        await using var client = await _factory.CreateMcpClientAsync();
        await OpenHomeAsync(client);

        // 1. Ask for a session: held for approval, then granted on the identical call.
        var sessionArgs = new Dictionary<string, object?> { ["purpose"] = "Sign in to the test site", ["minutes"] = 5 };
        var held = await Call(client, "browser_session_start", sessionArgs);
        Assert.StartsWith("NOT RUN YET: this is a Write action", Text(held), StringComparison.Ordinal);
        Approve(held);
        var granted = Json(await Call(client, "browser_session_start", sessionArgs));
        Assert.True(granted.GetProperty("interactUntil").GetDateTimeOffset() > DateTimeOffset.UtcNow);

        // 2. Sign in with secrets typed by name.
        var login = Snapshot(await Call(client, "browser_navigate", new() { ["url"] = _factory.Site.Url("/login") }));
        Assert.Contains("password \"Password\" (empty)", login, StringComparison.Ordinal);
        Json(await Call(client, "browser_fill_secret", new() { ["element"] = Ref(login, "textbox", "Username"), ["secret"] = "test-user" }));
        var filled = Snapshot(await Call(client, "browser_snapshot"));
        Assert.Contains("textbox \"Username\" value=\"***\"", filled, StringComparison.Ordinal);

        var signedIn = await Call(client, "browser_fill_secret", new()
        {
            ["element"] = Ref(filled, "password", "Password"),
            ["secret"] = "test-pass",
            ["submit"] = true,
        });
        var page = Snapshot(signedIn);
        Assert.Contains("# Signed in", page, StringComparison.Ordinal);
        Assert.Contains("Signed in as ***.", page, StringComparison.Ordinal);
        Assert.Contains("Echo: ***", page, StringComparison.Ordinal);
        Assert.Equal("Welcome ***", Json(signedIn).GetProperty("title").GetString());
        AssertNoSecrets(Text(signedIn));

        // 3. Nothing else leaks the values either: full text, the URL, screenshots, the audit trail.
        var text = await Call(client, "browser_get_text");
        Assert.Contains("Signed in as ***.", Json(text).GetProperty("text").GetString(), StringComparison.Ordinal);
        AssertNoSecrets(Text(text));

        var whoami = await Call(client, "browser_click", new() { ["element"] = Ref(page, "link", "Who am I") });
        Assert.Contains("Cookie: present", Snapshot(whoami), StringComparison.Ordinal);
        Assert.DoesNotContain("tester-account", Json(whoami).GetProperty("url").GetString(), StringComparison.Ordinal);
        AssertNoSecrets(Text(whoami));

        var shot = await Call(client, "browser_screenshot", new() { ["fullPage"] = true });
        Assert.True(shot.IsError != true, Text(shot));
        Assert.Equal("image/jpeg", shot.Content.OfType<ImageContentBlock>().Single().MimeType);

        Assert.All(_factory.Audit.Entries, e => AssertNoSecrets(e.ArgumentsSummary + " " + e.Detail));

        // 4. Secrets that are not configured as fillable are never typed.
        var refused = await Call(client, "browser_fill_secret", new() { ["element"] = "e1", ["secret"] = "sts-client-secret" });
        Assert.True(refused.IsError);
        Assert.Contains("not one the browser may type", Text(refused), StringComparison.Ordinal);

        // 5. A link to a host outside the allow list goes nowhere, and says why.
        var home = Snapshot(await Call(client, "browser_navigate", new() { ["url"] = _factory.Site.Url("/") }));
        var outside = await Call(client, "browser_click", new() { ["element"] = Ref(home, "link", "Outside link") });
        Assert.Contains("Blocked https://example.com/", Notes(outside), StringComparison.Ordinal);
        Assert.StartsWith(_factory.Site.Url("/"), Json(outside).GetProperty("url").GetString(), StringComparison.Ordinal);

        // 6. Dialogs are dismissed unless the click asks to accept them.
        var confirmPage = Snapshot(await Call(client, "browser_navigate", new() { ["url"] = _factory.Site.Url("/confirm") }));
        var dismissed = await Call(client, "browser_click", new() { ["element"] = Ref(confirmPage, "button", "Delete") });
        Assert.Contains("cancelled", Snapshot(dismissed), StringComparison.Ordinal);
        Assert.Contains("\"Delete everything?\" and was dismissed", Notes(dismissed), StringComparison.Ordinal);
        var accepted = await Call(client, "browser_click", new() { ["element"] = Ref(Snapshot(dismissed), "button", "Delete"), ["acceptDialog"] = true });
        Assert.Contains("confirmed", Snapshot(accepted), StringComparison.Ordinal);

        // 7. Closing drops the session and the approval.
        Assert.Contains("Closed", Text(await Call(client, "browser_close")), StringComparison.Ordinal);
        Assert.False(HasValue(Json(await Call(client, "browser_status")), "interactUntil"));
    }

    [Fact]
    public async Task Requests_from_the_servers_own_browser_are_refused()
    {
        var marker = _factory.Services.GetRequiredService<BrowserIdentity>().Marker;
        using var http = _factory.CreateHttpClient();

        Assert.Equal(HttpStatusCode.OK, (await http.GetAsync("healthz", Ct)).StatusCode);

        using var request = new HttpRequestMessage(HttpMethod.Get, "healthz");
        request.Headers.TryAddWithoutValidation("User-Agent", $"Mozilla/5.0 Chrome/131.0 {marker}");
        Assert.Equal(HttpStatusCode.Forbidden, (await http.SendAsync(request, Ct)).StatusCode);
    }

    private static bool HasValue(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind != JsonValueKind.Null;

    private static void AssertNoSecrets(string? text)
    {
        Assert.DoesNotContain(BrowserFactory.FakeUser, text ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(BrowserFactory.FakePassword, text ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Uri.EscapeDataString(BrowserFactory.FakePassword), text ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [GeneratedRegex("approvalId \"([^\"]+)\"")]
    private static partial Regex ApprovalIdPattern();
}

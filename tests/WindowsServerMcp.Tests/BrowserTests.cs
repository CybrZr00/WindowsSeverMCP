using Microsoft.Extensions.Configuration;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Core.Secrets;
using WindowsServerMcp.Tools.Browser;

namespace WindowsServerMcp.Tests;

public sealed class BrowserUrlPolicyTests
{
    /// <summary>Treats "myserver" (and loopback) as this machine without touching DNS.</summary>
    private sealed class FakeSelf : SelfHostDetector
    {
        public override ValueTask<bool> IsSelfAsync(string host) =>
            ValueTask.FromResult(host is "myserver" or "127.0.0.1" or "localhost" or "[::1]" or "::1");
    }

    private static BrowserUrlPolicy Policy(Action<ServerMcpOptions>? configure = null)
    {
        var options = TestOptions.Create(o =>
        {
            o.Sts.Authority = "https://login.example.test";
            o.Browser.AllowedHosts.AddRange(["admin.example.test", "*.corp.example.test", "myserver"]);
            configure?.Invoke(o);
        });
        return new BrowserUrlPolicy(new StaticOptionsMonitor<ServerMcpOptions>(options), new FakeSelf());
    }

    private static async Task<UrlDecision> Decide(BrowserUrlPolicy policy, string url, bool navigation = true) =>
        await policy.DecideAsync(new Uri(url), navigation);

    [Theory]
    [InlineData("https://admin.example.test/clients")]
    [InlineData("https://ADMIN.example.test/")]
    [InlineData("https://a.corp.example.test/x")]
    [InlineData("https://deep.a.corp.example.test/x")]
    [InlineData("http://localhost:5000/")]
    [InlineData("http://127.0.0.1:8080/status")]
    [InlineData("http://[::1]:8080/status")]
    [InlineData("https://myserver/approved-list")] // only the MCP's own paths are off limits, not every path on this machine
    public async Task Allowed_pages(string url) => Assert.True((await Decide(Policy(), url)).Allowed, url);

    [Theory]
    [InlineData("https://example.com/", "not one of the browser's allowed hosts")]
    [InlineData("https://corp.example.test/", "not one of the browser's allowed hosts")] // *.corp needs a subdomain
    [InlineData("https://evilcorp.example.test/", "not one of the browser's allowed hosts")]
    [InlineData("https://admin.example.test.evil.com/", "not one of the browser's allowed hosts")]
    [InlineData("file:///C:/Windows/win.ini", "Only http and https")]
    [InlineData("javascript:alert(1)", "Only http and https")]
    [InlineData("http://127.0.0.1:8443/approve/K7Q2", "own approval")]
    [InlineData("https://localhost:8443/APPROVE", "own approval")]
    [InlineData("https://myserver:8443/pair", "own approval")]
    [InlineData("https://myserver:8443/devices/", "own approval")]
    [InlineData("https://myserver:8443/signin-oidc", "own approval")]
    [InlineData("https://myserver:8443/mcp", "own approval")]
    [InlineData("https://login.example.test/device", "device-approval")]
    [InlineData("https://login.example.test/device/callback?x=1", "device-approval")]
    public async Task Blocked_pages(string url, string reason)
    {
        var decision = await Decide(Policy(o => o.Browser.AllowedHosts.Add("login.example.test")), url);
        Assert.False(decision.Allowed, url);
        Assert.Contains(reason, decision.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Loopback_can_be_switched_off()
    {
        var decision = await Decide(Policy(o => o.Browser.AllowLoopback = false), "http://127.0.0.1:5000/");
        Assert.False(decision.Allowed);
    }

    [Fact]
    public async Task Resources_from_other_hosts_load_unless_blocked()
    {
        Assert.True((await Decide(Policy(), "https://cdn.example.net/app.js", navigation: false)).Allowed);
        Assert.True((await Decide(Policy(), "data:image/png;base64,AAAA", navigation: false)).Allowed);
        Assert.False((await Decide(Policy(o => o.Browser.BlockThirdPartyResources = true), "https://cdn.example.net/app.js", navigation: false)).Allowed);

        // The MCP's own endpoints are refused for scripts and XHR too, not just pages.
        Assert.False((await Decide(Policy(), "https://myserver:8443/mcp", navigation: false)).Allowed);
    }

    [Fact]
    public void Secrets_are_typed_only_where_configured()
    {
        var policy = Policy(o =>
        {
            o.Browser.AllowedHosts.Add("login.example.test");
            o.Browser.FillableSecrets["STS_PASSWORD"] = ["login.example.test"];
            o.Browser.FillableSecrets["portal-pin"] = [];
        });

        Assert.True(policy.MayFillSecret("STS_PASSWORD", "login.example.test", out _));
        Assert.True(policy.MayFillSecret("sts_password", "LOGIN.example.test", out _));
        Assert.False(policy.MayFillSecret("STS_PASSWORD", "admin.example.test", out var wrongHost));
        Assert.Contains("only be typed on login.example.test", wrongHost, StringComparison.Ordinal);

        // An empty host list means any allowed host, but never one outside the allow list.
        Assert.True(policy.MayFillSecret("portal-pin", "a.corp.example.test", out _));
        Assert.False(policy.MayFillSecret("portal-pin", "example.com", out _));

        Assert.False(policy.MayFillSecret("sts-client-secret", "login.example.test", out var notListed));
        Assert.Contains("not one the browser may type", notListed, StringComparison.Ordinal);
    }
}

public sealed class BrowserSecretScrubTests
{
    [Fact]
    public void Filled_secrets_are_masked_raw_and_encoded()
    {
        var session = new BrowserSession(null!, null!);
        session.FilledSecrets.TryAdd("p@ss word&<1>", 0);

        var text = session.Scrub("raw=p@ss word&<1> url=p%40ss%20word%26%3C1%3E form=p%40ss+word%26%3c1%3e html=p@ss word&amp;&lt;1&gt;");

        Assert.DoesNotContain("ss word", text, StringComparison.Ordinal);
        Assert.DoesNotContain("%20word", text, StringComparison.Ordinal);
        Assert.DoesNotContain("+word", text, StringComparison.Ordinal);
        Assert.Equal(4, text.Split("***").Length - 1);
    }

    [Fact]
    public void Connection_string_passwords_are_masked_too() =>
        Assert.DoesNotContain("hunter2", new BrowserSession(null!, null!).Scrub("Server=.;User Id=sa;Password=hunter2;"), StringComparison.Ordinal);

    [Fact]
    public void Own_browser_is_recognised_by_its_marker()
    {
        var identity = new BrowserIdentity();
        Assert.Matches("^WindowsServerMcpBrowser/[0-9a-f]{24}$", identity.Marker);
        Assert.True(identity.IsOwnBrowser($"Mozilla/5.0 Chrome/131 Safari/537.36 {identity.Marker}"));
        Assert.False(identity.IsOwnBrowser("Mozilla/5.0 Chrome/131 WindowsServerMcpBrowser/000000000000000000000000"));
        Assert.False(identity.IsOwnBrowser(null));
    }
}

public sealed class SecretStoreEnvironmentTests
{
    private static SecretStore Store(params string[] allowedEnvironmentNames)
    {
        var settings = allowedEnvironmentNames.Select((name, i) => KeyValuePair.Create($"ServerMcp:SecretsFromEnvironment:{i}", (string?)name));
        var directory = Path.Combine(Path.GetTempPath(), "smcp-none-" + Guid.NewGuid().ToString("N"));
        var host = new ServerMcpHostInfo(HostingMode.Console, null, null, 1, "x", false, directory, directory, "1", DateTimeOffset.UtcNow);
        return new SecretStore(host, new ConfigurationBuilder().AddInMemoryCollection(settings).Build());
    }

    [Fact]
    public void Only_listed_environment_variables_are_secrets()
    {
        var listed = "SMCP_TEST_LISTED_" + Guid.NewGuid().ToString("N")[..8].ToUpperInvariant();
        var unlisted = "SMCP_TEST_UNLISTED_" + Guid.NewGuid().ToString("N")[..8].ToUpperInvariant();
        Environment.SetEnvironmentVariable(listed, "listed-value");
        Environment.SetEnvironmentVariable(unlisted, "unlisted-value");
        try
        {
            var store = Store(listed, "SMCP_TEST_NOT_SET");

            Assert.Equal("listed-value", store.Find(listed));
            Assert.Equal("listed-value", store.Find(listed.ToLowerInvariant())); // Windows environment names are case-insensitive
            Assert.Null(store.Find(unlisted));
            Assert.Null(store.Find("PATH"));
            Assert.Contains(listed, store.Names());
            Assert.DoesNotContain("SMCP_TEST_NOT_SET", store.Names()); // listed but not set: not offered
            Assert.DoesNotContain(unlisted, store.Names());
        }
        finally
        {
            Environment.SetEnvironmentVariable(listed, null);
            Environment.SetEnvironmentVariable(unlisted, null);
        }
    }
}

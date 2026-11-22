using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using WindowsServerMcp.Core.Storage;
using WindowsServerMcp.Core.Sts;
using WindowsServerMcp.Tests;

namespace WindowsServerMcp.IntegrationTests;

/// <summary>The real host with a scripted STS and a hand-moved clock.</summary>
public sealed class PairingFactory : ServerMcpFactory
{
    public FakeStsClient Sts { get; } = new();

    public ManualTime Time { get; } = new(DateTimeOffset.UtcNow);

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);
        builder.UseSetting("ServerMcp:Sts:Authority", "https://sts.test");
        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<IStsClient>(Sts);
            services.AddSingleton<TimeProvider>(Time);
            // Static OIDC metadata, so the admin sign-in challenge never goes to the network.
            services.PostConfigure<OpenIdConnectOptions>("Sts", o =>
            {
                o.Configuration = new OpenIdConnectConfiguration
                {
                    Issuer = "https://sts.test",
                    AuthorizationEndpoint = "https://sts.test/connect/authorize",
                    TokenEndpoint = "https://sts.test/connect/token",
                };
                o.ConfigurationManager = new Microsoft.IdentityModel.Protocols.StaticConfigurationManager<OpenIdConnectConfiguration>(o.Configuration);
            });
        });
    }
}

public sealed class PairingEndpointTests : IClassFixture<PairingFactory>
{
    private readonly PairingFactory _factory;

    public PairingEndpointTests(PairingFactory factory) => _factory = factory;

    private static async Task<JsonElement> Json(HttpResponseMessage response) =>
        JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;

    [Fact]
    public async Task Pair_over_http_then_use_the_key_from_the_lan_until_revoked()
    {
        var ct = TestContext.Current.CancellationToken;
        const string laptop = "203.0.113.20";
        using var http = _factory.CreateHttpClient(remoteIp: laptop);

        using var started = await http.PostAsJsonAsync("/pair/start", new { deviceName = "test-laptop" }, ct);
        Assert.Equal(HttpStatusCode.OK, started.StatusCode);
        Assert.Equal("no-store", started.Headers.CacheControl?.ToString());
        var start = await Json(started);
        var pairingId = start.GetProperty("pairingId").GetString()!;
        Assert.Equal("ABCD-EFGH", start.GetProperty("userCode").GetString());

        // Too early: pending, and the STS was not asked.
        var early = await Json(await http.GetAsync($"/pair/status/{pairingId}", ct));
        Assert.Equal("pending", early.GetProperty("status").GetString());
        Assert.Equal(0, _factory.Sts.PollCalls);

        // Another machine on the allowed network cannot collect it.
        using var other = _factory.CreateHttpClient(remoteIp: "203.0.113.21");
        Assert.Equal(HttpStatusCode.Forbidden, (await other.GetAsync($"/pair/status/{pairingId}", ct)).StatusCode);

        _factory.Sts.PollResults.Enqueue(FakeStsClient.Tokens());
        _factory.Time.Advance(TimeSpan.FromSeconds(6));
        var done = await Json(await http.GetAsync($"/pair/status/{pairingId}", ct));
        Assert.Equal("completed", done.GetProperty("status").GetString());
        var key = done.GetProperty("key").GetString()!;
        Assert.Contains($"Bearer {key}", done.GetProperty("claudeCommand").GetString(), StringComparison.Ordinal);
        Assert.EndsWith("/mcp", done.GetProperty("mcpUrl").GetString(), StringComparison.Ordinal);

        var again = await Json(await http.GetAsync($"/pair/status/{pairingId}", ct));
        Assert.True(again.GetProperty("keyAlreadyDelivered").GetBoolean());
        Assert.False(again.TryGetProperty("key", out _));

        // The paired key works from a non-loopback address (dev keys would not).
        await using (var client = await _factory.CreateMcpClientAsync(remoteIp: laptop, key: key))
        {
            var devices = await client.CallToolAsync("devices_list", cancellationToken: ct);
            var text = string.Concat(devices.Content.OfType<TextContentBlock>().Select(t => t.Text));
            var me = JsonDocument.Parse(text).RootElement.EnumerateArray().Single(d => d.GetProperty("name").GetString() == "test-laptop");
            Assert.True(me.GetProperty("isThisDevice").GetBoolean());
            Assert.Equal("Mark", me.GetProperty("owner").GetString());
            Assert.DoesNotContain(key, text, StringComparison.Ordinal);
        }

        var store = _factory.Services.GetRequiredService<DeviceStore>();
        store.Revoke(done.GetProperty("deviceId").GetString()!, "test", DateTimeOffset.UtcNow);

        using var revoked = _factory.CreateHttpClient(remoteIp: laptop, bearer: key);
        using var request = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = new StringContent("""{"jsonrpc":"2.0","id":1,"method":"tools/list"}""", Encoding.UTF8, "application/json"),
        };
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.Accept.ParseAdd("text/event-stream");
        Assert.Equal(HttpStatusCode.Unauthorized, (await revoked.SendAsync(request, ct)).StatusCode);
    }

    [Fact]
    public async Task Start_requires_json_and_a_valid_name()
    {
        var ct = TestContext.Current.CancellationToken;
        using var http = _factory.CreateHttpClient(remoteIp: "203.0.113.30");

        using var form = await http.PostAsync("/pair/start", new FormUrlEncodedContent([new("deviceName", "x")]), ct);
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, form.StatusCode);

        using var bad = await http.PostAsJsonAsync("/pair/start", new { deviceName = "<script>" }, ct);
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        Assert.Contains("Device names", (await Json(bad)).GetProperty("error").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Starts_are_rate_limited_per_client()
    {
        var ct = TestContext.Current.CancellationToken;
        using var http = _factory.CreateHttpClient(remoteIp: "203.0.113.40");

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 11; i++)
        {
            using var response = await http.PostAsJsonAsync("/pair/start", new { deviceName = $"burst-{i}" }, ct);
            statuses.Add(response.StatusCode);
        }

        Assert.Equal(10, statuses.Count(s => s == HttpStatusCode.OK));
        Assert.Equal(HttpStatusCode.TooManyRequests, statuses[^1]);
    }

    [Fact]
    public async Task Pairing_is_still_behind_the_ip_allow_list()
    {
        using var http = _factory.CreateHttpClient(remoteIp: "198.51.100.9");
        using var response = await http.PostAsJsonAsync("/pair/start", new { deviceName = "outsider" }, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Devices_page_sends_people_to_a_fresh_sts_login_with_pkce()
    {
        using var http = _factory.CreateHttpClient(remoteIp: "203.0.113.50");
        using var response = await http.GetAsync("/devices", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!.ToString();
        Assert.StartsWith("https://sts.test/connect/authorize?", location, StringComparison.Ordinal);
        Assert.Contains("client_id=windows-server-mcp", location, StringComparison.Ordinal);
        Assert.Contains("prompt=login", location, StringComparison.Ordinal);
        Assert.DoesNotContain("max_age", location, StringComparison.Ordinal); // IdentityServer4 loops on max_age=0
        Assert.Contains("code_challenge_method=S256", location, StringComparison.Ordinal);
        Assert.Contains("redirect_uri=http%3A%2F%2Flocalhost%2Fsignin-oidc", location, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Pair_and_home_pages_render()
    {
        var ct = TestContext.Current.CancellationToken;
        using var http = _factory.CreateHttpClient(remoteIp: "203.0.113.60");

        var pair = await http.GetStringAsync("/pair", ct);
        Assert.Contains("Start pairing", pair, StringComparison.Ordinal);

        var home = await http.GetStringAsync("/", ct);
        Assert.Contains("/mcp", home, StringComparison.Ordinal);
    }
}

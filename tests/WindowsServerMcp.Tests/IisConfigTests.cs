using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ModelContextProtocol;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Tools.Iis;
using WindowsServerMcp.Tools.Iis.Logs;

namespace WindowsServerMcp.Tests;

public sealed class AspNetCoreConfigEditorTests
{
    private static readonly string WebConfig = """
        <?xml version="1.0" encoding="utf-8"?>
        <!-- deployed by CI -->
        <configuration>
          <location path="." inheritInChildApplications="false">
            <system.webServer>
              <aspNetCore processPath=".\Shop.exe" stdoutLogEnabled="false" stdoutLogFile=".\logs\stdout" hostingModel="inprocess">
                <environmentVariables>
                  <environmentVariable name="ASPNETCORE_ENVIRONMENT" value="Production" />
                </environmentVariables>
              </aspNetCore>
            </system.webServer>
          </location>
        </configuration>
        """.ReplaceLineEndings("\n");

    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public void Changes_only_the_attribute_and_keeps_the_rest_of_the_file(string newLine)
    {
        var text = WebConfig.ReplaceLineEndings(newLine);

        var (after, changes) = AspNetCoreConfigEditor.Apply(text, new AspNetCoreChanges(StdoutLogEnabled: true));

        Assert.Equal(text.Replace("stdoutLogEnabled=\"false\"", "stdoutLogEnabled=\"true\"", StringComparison.Ordinal), after);
        Assert.Equal(["stdoutLogEnabled: false -> true"], changes);
    }

    [Fact]
    public void Adds_and_removes_environment_variables_at_the_siblings_indent()
    {
        var (after, changes) = AspNetCoreConfigEditor.Apply(WebConfig, new AspNetCoreChanges(EnvironmentVariables: new Dictionary<string, string?>
        {
            ["Smtp__Host"] = "mail",
            ["aspnetcore_environment"] = null,
        }));

        Assert.Equal(WebConfig.Replace(
            "<environmentVariable name=\"ASPNETCORE_ENVIRONMENT\" value=\"Production\" />",
            "<environmentVariable name=\"Smtp__Host\" value=\"mail\" />",
            StringComparison.Ordinal), after);
        Assert.Equal(["environment variable Smtp__Host: (new) mail", "environment variable aspnetcore_environment: removed (was Production)"], changes);
    }

    [Fact]
    public void Creates_the_environment_variables_element_in_a_self_closing_aspNetCore()
    {
        var text = "<configuration>\n  <system.webServer>\n    <aspNetCore processPath=\"dotnet\" arguments=\".\\App.dll\" />\n  </system.webServer>\n</configuration>\n";

        var (after, _) = AspNetCoreConfigEditor.Apply(text, new AspNetCoreChanges(EnvironmentVariables: new Dictionary<string, string?> { ["A"] = "1" }));

        Assert.Equal(
            "<configuration>\n  <system.webServer>\n    <aspNetCore processPath=\"dotnet\" arguments=\".\\App.dll\">\n" +
            "      <environmentVariables>\n        <environmentVariable name=\"A\" value=\"1\" />\n      </environmentVariables>\n" +
            "    </aspNetCore>\n  </system.webServer>\n</configuration>\n",
            after);
    }

    [Fact]
    public void Reports_the_module_default_when_an_attribute_was_not_set()
    {
        var text = "<configuration><system.webServer><aspNetCore processPath=\"dotnet\" /></system.webServer></configuration>";

        var (after, changes) = AspNetCoreConfigEditor.Apply(text, new AspNetCoreChanges(HostingModel: "InProcess"));

        Assert.Contains("hostingModel=\"inprocess\"", after, StringComparison.Ordinal);
        Assert.Equal(["hostingModel: (not set, so outofprocess) -> inprocess"], changes);
    }

    [Fact]
    public void Masks_secret_values_in_the_change_list()
    {
        var (_, changes) = AspNetCoreConfigEditor.Apply(WebConfig, new AspNetCoreChanges(EnvironmentVariables: new Dictionary<string, string?>
        {
            ["ConnectionStrings__Main"] = "Server=sql;Password=hunter2",
            ["Stripe__ApiKey"] = "sk_live_123",
        }));

        Assert.DoesNotContain(changes, c => c.Contains("hunter2", StringComparison.Ordinal) || c.Contains("sk_live_123", StringComparison.Ordinal));
    }

    [Fact]
    public void Refuses_what_it_cannot_edit_safely()
    {
        Assert.Throws<McpException>(() => AspNetCoreConfigEditor.Apply(WebConfig, new AspNetCoreChanges(StdoutLogEnabled: false)));
        Assert.Throws<McpException>(() => AspNetCoreConfigEditor.Apply(WebConfig, new AspNetCoreChanges(HostingModel: "sideways")));
        Assert.Throws<McpException>(() => AspNetCoreConfigEditor.Apply("<configuration />", new AspNetCoreChanges(StdoutLogEnabled: true)));
        Assert.Throws<McpException>(() => AspNetCoreConfigEditor.Apply(
            "<configuration><location path=\"a\"><aspNetCore /></location><location path=\"b\"><aspNetCore /></location></configuration>",
            new AspNetCoreChanges(StdoutLogEnabled: true)));
        Assert.Throws<McpException>(() => AspNetCoreConfigEditor.Apply("<configuration>", new AspNetCoreChanges(StdoutLogEnabled: true)));
    }
}

public sealed class IisBindingRulesTests
{
    private const string Hash1 = "0123456789ABCDEF0123456789ABCDEF01234567";
    private const string Hash2 = "89ABCDEF0123456789ABCDEF0123456789ABCDEF";

    [Fact]
    public void Normalizes_binding_parts()
    {
        var spec = IisBindingRules.Normalize("HTTPS", 443, "Shop.Example.com.", null);
        Assert.Equal(new BindingSpec("https", "*", 443, "shop.example.com"), spec);
        Assert.Equal("*:443:shop.example.com", spec.Information);
        Assert.Equal("hostnameport=shop.example.com:443", spec.CertificateEndpoint(sni: true));
        Assert.Equal("ipport=0.0.0.0:443", spec.CertificateEndpoint(sni: false));

        var v6 = IisBindingRules.Normalize("http", 80, null, "[::1]");
        Assert.Equal("[::1]:80:", v6.Information);
        Assert.Equal(v6, IisBindingRules.Parse("http", "[::1]:80:"));
        Assert.Equal(spec, IisBindingRules.Parse("https", "*:443:Shop.Example.com"));
        Assert.Null(IisBindingRules.Parse("net.tcp", "808:*"));
    }

    [Theory]
    [InlineData("ftp", 21, null, null)]
    [InlineData("http", 0, null, null)]
    [InlineData("http", 80, "bad host", null)]
    [InlineData("http", 80, null, "not-an-ip")]
    public void Rejects_bad_binding_parts(string protocol, int port, string? host, string? ip) =>
        Assert.Throws<McpException>(() => IisBindingRules.Normalize(protocol, port, host, ip));

    private static readonly ExistingBinding[] Existing =
    [
        new("A", new BindingSpec("http", "*", 80, "shop"), false, null),
        new("B", new BindingSpec("https", "*", 443, ""), false, Hash1),
        new("C", new BindingSpec("https", "*", 443, "api"), true, Hash2),
    ];

    [Fact]
    public void Finds_bindings_that_cannot_coexist()
    {
        Assert.Contains("site 'A' already has", IisBindingRules.Clash(new("http", "*", 80, "shop"), false, null, Existing), StringComparison.Ordinal);
        Assert.Contains("cannot share a port", IisBindingRules.Clash(new("http", "*", 443, "x"), false, null, Existing), StringComparison.Ordinal);
        Assert.Contains("one certificate per address", IisBindingRules.Clash(new("https", "*", 443, "shop"), false, "FFFF" + Hash1[4..], Existing), StringComparison.Ordinal);
        Assert.Contains($"already serves certificate {Hash2} for api:443", IisBindingRules.Clash(new("https", "10.0.0.1", 443, "api"), true, Hash1, Existing), StringComparison.Ordinal);
    }

    [Fact]
    public void Allows_bindings_that_can_coexist()
    {
        Assert.Null(IisBindingRules.Clash(new("http", "10.0.0.1", 80, "shop"), false, null, Existing)); // a specific IP beats *
        Assert.Null(IisBindingRules.Clash(new("https", "*", 443, "shop"), false, Hash1, Existing)); // same certificate as B
        Assert.Null(IisBindingRules.Clash(new("https", "*", 443, "shop"), true, Hash2, Existing)); // SNI, its own host
        Assert.Null(IisBindingRules.Clash(new("http", "*", 8080, ""), false, null, Existing));
    }

    [Fact]
    public void Wildcards_cover_one_label()
    {
        string[] names = ["*.example.com", "Exact.Test"];
        Assert.True(IisBindingRules.NameCovers(names, "shop.example.com"));
        Assert.True(IisBindingRules.NameCovers(names, "exact.test"));
        Assert.False(IisBindingRules.NameCovers(names, "example.com"));
        Assert.False(IisBindingRules.NameCovers(names, "a.b.example.com"));
    }

    [Fact]
    public void Thumbprints_lose_spaces_and_invisible_marks()
    {
        // The certificate dialog's copy puts a left-to-right mark in front of the thumbprint.
        var pasted = "\u200e" + string.Join(" ", Enumerable.Range(0, 20).Select(i => Hash1.Substring(i * 2, 2))).ToLowerInvariant();
        Assert.Equal(Hash1, IisBindingRules.NormalizeThumbprint(pasted));
        Assert.Throws<McpException>(() => IisBindingRules.NormalizeThumbprint("abc"));
        Assert.Equal("My", IisBindingRules.NormalizeStore("personal"));
        Assert.Throws<McpException>(() => IisBindingRules.NormalizeStore("Root"));
    }

    [Fact]
    public void Checks_a_certificate_for_https()
    {
        var now = DateTime.Now;
        using var good = Certificate(now, ["shop.example.com", "*.example.com"], "1.3.6.1.5.5.7.3.1");
        Assert.Empty(IisBindingRules.CertificateProblems(good, "shop.example.com", now));
        Assert.Empty(IisBindingRules.CertificateProblems(good, "api.example.com", now));
        Assert.Contains(IisBindingRules.CertificateProblems(good, "other.test", now), p => p.Contains("does not cover other.test", StringComparison.Ordinal));
        Assert.Contains(IisBindingRules.CertificateProblems(good, string.Empty, now.AddDays(90)), p => p.StartsWith("it expired", StringComparison.Ordinal));

        using var client = Certificate(now, ["shop.example.com"], "1.3.6.1.5.5.7.3.2");
        Assert.Contains(IisBindingRules.CertificateProblems(client, "shop.example.com", now), p => p.Contains("server authentication", StringComparison.Ordinal));

        using var publicOnly = X509CertificateLoader.LoadCertificate(good.Export(X509ContentType.Cert));
        Assert.Contains(IisBindingRules.CertificateProblems(publicOnly, "shop.example.com", now), p => p.Contains("no private key", StringComparison.Ordinal));
    }

    private static X509Certificate2 Certificate(DateTime now, string[] names, string usage)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={names[0]}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var name in names)
        {
            san.AddDnsName(name);
        }

        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], critical: false));
        return request.CreateSelfSigned(now.AddDays(-1), now.AddDays(60));
    }
}

public sealed class HttpErrLogTests : IDisposable
{
    private const string Fields = "#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid sc-status s-siteid s-reason s-queuename";

    private readonly string _directory = Directory.CreateTempSubdirectory("smcp-httperr-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private static string SiteName(long id) => id == 3 ? "Shop" : null!;

    [Fact]
    public void Parses_error_lines_with_their_reason_and_site()
    {
        var parser = new HttpErrParser();
        Assert.Null(parser.Parse("#Software: Microsoft HTTP API 2.0", SiteName));
        Assert.Null(parser.Parse(Fields, SiteName));

        var offline = parser.Parse("2026-12-07 10:00:01 10.0.0.5 51234 10.0.0.2 443 HTTP/1.1 GET /api/orders - 503 3 AppOffline ShopPool", SiteName)!;
        Assert.Equal(new DateTime(2026, 12, 7, 10, 0, 1, DateTimeKind.Utc), offline.Time.UtcDateTime);
        Assert.Equal((503, 3L, "Shop", "AppOffline", "ShopPool", "GET", "/api/orders"), (offline.Status!.Value, offline.SiteId!.Value, offline.Site, offline.Reason, offline.Queue, offline.Method, offline.Uri));

        var idle = parser.Parse("2026-12-07 10:00:02 10.0.0.6 51235 10.0.0.2 80 - - - - - - Timer_ConnectionIdle -", SiteName)!;
        Assert.Equal(("Timer_ConnectionIdle", (int?)null, (long?)null), (idle.Reason, idle.Status, idle.SiteId));

        Assert.Null(parser.Parse("2026-12-07 10:00:02 too few fields", SiteName));
    }

    [Fact]
    public void Counts_recent_errors_by_reason_and_site_newest_first()
    {
        string Line(DateTime utc, string rest) => $"{utc:yyyy-MM-dd HH:mm:ss} {rest}";
        var now = DateTime.UtcNow;
        File.WriteAllLines(Path.Combine(_directory, "httperr1.log"),
        [
            "#Software: Microsoft HTTP API 2.0",
            Fields,
            Line(now.AddDays(-2), "10.0.0.5 1 10.0.0.2 443 HTTP/1.1 GET /old - 503 3 AppOffline ShopPool"),
            Line(now.AddMinutes(-30), "10.0.0.5 2 10.0.0.2 443 HTTP/1.1 GET /a - 503 3 AppOffline ShopPool"),
            Line(now.AddMinutes(-10), "10.0.0.6 3 10.0.0.2 80 - - - - - - Timer_ConnectionIdle -"),
        ]);

        var all = HttpErrLog.Read(_directory, now.AddHours(-1), new HttpErrFilter(null, null, null), SiteName, 10);
        Assert.Equal((1, 5L, 2L), (all.FilesRead, all.LinesRead, all.Matched));
        Assert.Equal("Timer_ConnectionIdle", all.Entries[0].Reason);
        Assert.Contains(all.ByReason, r => r.Reason == "AppOffline" && r.Count == 1 && r.Meaning!.StartsWith("503", StringComparison.Ordinal));
        Assert.Contains(all.BySite, s => s.Site == "Shop" && s.Count == 1);

        Assert.Equal(1, HttpErrLog.Read(_directory, now.AddHours(-1), new HttpErrFilter(3, null, null), SiteName, 10).Matched);
        Assert.Equal(1, HttpErrLog.Read(_directory, now.AddHours(-1), new HttpErrFilter(null, "appoffline", null), SiteName, 10).Matched);
        Assert.Equal(0, HttpErrLog.Read(Path.Combine(_directory, "missing"), now.AddHours(-1), new HttpErrFilter(null, null, null), SiteName, 10).FilesRead);
    }
}

public sealed class AppPoolSettingsTests
{
    [Theory]
    [InlineData("{\"identity\": \"localsystem\"}", RiskTier.Destructive)]
    [InlineData("{\"identity\": \"NetworkService\"}", RiskTier.Write)]
    [InlineData("{\"idleTimeoutMinutes\": 0}", RiskTier.Write)]
    public void LocalSystem_needs_the_destructive_approval(string arguments, RiskTier expected)
    {
        var parsed = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(arguments)!;
        Assert.Equal(expected, new AppPoolTierResolver().Resolve(parsed));
    }

    [Fact]
    public void Recycle_times_are_times_of_day()
    {
        Assert.Equal(TimeSpan.FromHours(3), IisConfigTools.ParseTimeOfDay("03:00"));
        Assert.Equal(new TimeSpan(3, 30, 0), IisConfigTools.ParseTimeOfDay(" 3:30 "));
        Assert.Throws<McpException>(() => IisConfigTools.ParseTimeOfDay("25:00"));
        Assert.Throws<McpException>(() => IisConfigTools.ParseTimeOfDay("noon"));
    }
}

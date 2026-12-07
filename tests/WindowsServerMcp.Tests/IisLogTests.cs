using WindowsServerMcp.Tools.Iis;
using WindowsServerMcp.Tools.Iis.Logs;

namespace WindowsServerMcp.Tests;

public sealed class W3cLogParserTests
{
    private const string Header = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken";

    [Fact]
    public void Parses_a_standard_line_as_utc()
    {
        var parser = new W3cLogParser();
        Assert.Null(parser.Parse(Header));

        var entry = parser.Parse("2026-11-22 13:45:01 10.0.0.5 GET /api/orders id=7 443 - 192.168.1.20 Mozilla/5.0+(Windows+NT+10.0) - 500 19 0 1234");

        Assert.NotNull(entry);
        Assert.Equal(new DateTime(2026, 11, 22, 13, 45, 1, DateTimeKind.Utc), entry.TimeUtc);
        Assert.Equal(DateTimeKind.Utc, entry.TimeUtc.Kind);
        Assert.Equal("GET", entry.Method);
        Assert.Equal("/api/orders", entry.UriStem);
        Assert.Equal("id=7", entry.UriQuery);
        Assert.Null(entry.Username);
        Assert.Equal("192.168.1.20", entry.ClientIp);
        Assert.Equal("Mozilla/5.0 (Windows NT 10.0)", entry.UserAgent);
        Assert.Equal(500, entry.Status);
        Assert.Equal(19, entry.SubStatus);
        Assert.Equal(1234, entry.TimeTakenMs);
    }

    [Fact]
    public void A_new_fields_directive_remaps_columns()
    {
        var parser = new W3cLogParser();
        parser.Parse(Header);
        parser.Parse("#Software: Microsoft Internet Information Services 10.0");
        parser.Parse("#Fields: date time cs-method cs-uri-stem sc-status time-taken cs-host");

        var entry = parser.Parse("2026-11-22 08:00:00 POST /login 302 15 shop.example.com");

        Assert.NotNull(entry);
        Assert.Equal("POST", entry.Method);
        Assert.Equal(302, entry.Status);
        Assert.Equal(15, entry.TimeTakenMs);
        Assert.Equal("shop.example.com", entry.Host);
        Assert.Null(entry.ClientIp);
    }

    [Theory]
    [InlineData("")]
    [InlineData("#Date: 2026-11-22 00:00:00")]
    [InlineData("2026-11-22 13:45:01 too few columns")]
    [InlineData("not-a-date 13:45:01 10.0.0.5 GET / - 443 - 1.2.3.4 ua - 200 0 0 5")]
    [InlineData("2026-11-22 13:45:01 10.0.0.5 GET / - 443 - 1.2.3.4 ua - abc 0 0 5")]
    public void Ignores_directives_and_malformed_lines(string line)
    {
        var parser = new W3cLogParser();
        Assert.Null(parser.Parse(line));
    }
}

public sealed class IisLogSummaryTests
{
    private static W3cEntry Entry(int minute, string path, int status, int taken, string ip = "1.1.1.1") =>
        new(new DateTime(2026, 11, 22, 10, minute, 0, DateTimeKind.Utc), "GET", path, null, 443, null, ip, "ua", null, null, status, 0, 0, taken);

    [Fact]
    public void Summarises_status_classes_error_paths_slow_requests_and_clients()
    {
        var entries = new[]
        {
            Entry(1, "/", 200, 10),
            Entry(2, "/api/orders", 500, 900, "2.2.2.2"),
            Entry(3, "/api/orders", 500, 1500, "2.2.2.2"),
            Entry(4, "/missing", 404, 5),
            Entry(5, "/report", 200, 8000),
            Entry(6, "/api/pay", 503, 30),
        };

        var summary = IisLogReader.Summarize("Shop", @"C:\logs\W3SVC2", entries, entries[0].TimeUtc, () => (6, false), top: 2);

        Assert.Equal(6, summary.Requests);
        Assert.Equal(2, summary.StatusClasses["2xx"]);
        Assert.Equal(1, summary.StatusClasses["4xx"]);
        Assert.Equal(3, summary.StatusClasses["5xx"]);

        var topError = summary.TopServerErrors[0];
        Assert.Equal(("/api/orders", 500, 2L), (topError.Path, topError.Status, topError.Count));
        Assert.Equal("/missing", summary.TopClientErrors.Single().Path);

        Assert.Equal(["/report", "/api/orders"], summary.Slowest.Select(s => s.Path)); // slowest first, top 2
        Assert.Equal(8000, summary.Slowest[0].TimeTakenMs);

        Assert.Equal("1.1.1.1", summary.TopClients[0].ClientIp);
        Assert.Equal(4, summary.TopClients[0].Count);
    }

    [Fact]
    public void Filter_combines_every_condition()
    {
        var filter = new IisLogFilter(StatusMin: 500, StatusMax: 599, PathContains: "orders", ClientIp: null, MinTimeTakenMs: 1000, Method: "get");

        Assert.True(filter.Matches(Entry(1, "/api/Orders", 500, 1500)));
        Assert.False(filter.Matches(Entry(1, "/api/orders", 500, 900)));   // too fast
        Assert.False(filter.Matches(Entry(1, "/api/orders", 404, 1500)));  // status
        Assert.False(filter.Matches(Entry(1, "/api/pay", 500, 1500)));     // path
    }
}

public sealed class IisLogWindowTests : IDisposable
{
    private const string Header = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken";
    private static readonly DateTime Midnight = new(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);
    private readonly string _directory = Directory.CreateTempSubdirectory("smcp-w3c-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    /// <summary>A day's log: one request every <paramref name="every"/>, with a restart (and a reordered #Fields) at noon.</summary>
    private string WriteDay(string name, TimeSpan every)
    {
        var path = Path.Combine(_directory, name);
        using var writer = new StreamWriter(path) { NewLine = "\r\n" };
        writer.WriteLine("#Software: Microsoft Internet Information Services 10.0");
        writer.WriteLine(Header);
        var restarted = false;
        for (var t = Midnight; t < Midnight.AddDays(1); t += every)
        {
            if (!restarted && t.Hour >= 12)
            {
                // After a restart IIS writes the directives again; here the status column moves to the front.
                writer.WriteLine("#Fields: sc-status date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-substatus sc-win32-status time-taken");
                restarted = true;
            }

            var stamp = t.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
            writer.WriteLine(restarted
                ? $"201 {stamp} 10.0.0.1 GET /after - 443 - 1.1.1.1 agent - 0 0 15"
                : $"{stamp} 10.0.0.1 GET /before - 443 - 1.1.1.1 agent - 200 0 0 15");
        }

        return path;
    }

    [Fact]
    public void Reading_starts_at_the_window_not_at_midnight_and_keeps_the_column_map()
    {
        var path = WriteDay("u_ex261201.log", TimeSpan.FromSeconds(5)); // 17,280 lines
        var since = Midnight.AddHours(23);

        using (var stream = File.OpenRead(path))
        {
            var start = W3cLogSeek.FindWindowStart(stream, since);
            Assert.True(start > stream.Length * 0.9, $"Started at {start} of {stream.Length}.");
        }

        long lines = 0;
        var truncated = true;
        var entries = new IisLogReader().Read(_directory, since, 1_000_000, (l, t) => (lines, truncated) = (l, t)).ToList();

        Assert.Equal(720, entries.Count); // one per 5 s for the last hour
        Assert.All(entries, e => Assert.Equal(("/after", 201), (e.UriStem, e.Status))); // mapped with the noon #Fields
        Assert.False(truncated);
        Assert.True(lines < 1000, $"Scanned {lines} lines.");
    }

    [Fact]
    public void Over_the_line_limit_the_newest_requests_are_kept()
    {
        WriteDay("u_ex261201.log", TimeSpan.FromSeconds(10));
        var since = Midnight;

        var truncated = false;
        var entries = new IisLogReader().Read(_directory, since, 500, (_, t) => truncated = t).ToList();

        Assert.True(truncated);
        Assert.InRange(entries.Count, 490, 500);
        Assert.Equal(Midnight.AddDays(1).AddSeconds(-10), entries[^1].TimeUtc); // the last request of the day is there
    }

    [Fact]
    public void Keep_last_counts_lines_from_the_end()
    {
        var bytes = System.Text.Encoding.ASCII.GetBytes("a\nbb\nccc\ndddd\n");
        using var stream = new MemoryStream(bytes);

        Assert.Equal((5L, 2L, true), W3cLogSeek.KeepLast(stream, 0, bytes.Length, 2)); // "ccc\ndddd\n"
        Assert.Equal((0L, 4L, false), W3cLogSeek.KeepLast(stream, 0, bytes.Length, 10));
    }
}

public sealed class AspNetCoreEnvironmentTests
{
    private static Dictionary<string, string> Vars(params (string Name, string Value)[] items) =>
        items.ToDictionary(i => i.Name, i => i.Value, StringComparer.OrdinalIgnoreCase);

    [Fact]
    public void Web_config_beats_the_app_pool_which_beats_the_machine()
    {
        var machine = Vars(("ASPNETCORE_ENVIRONMENT", "Production"), ("Feature__X", "machine"));
        var pool = Vars(("ASPNETCORE_ENVIRONMENT", "Staging"), ("Feature__X", "pool"));

        var fromPool = AspNetCoreEnvironment.Resolve(Vars(), pool, machine, "ShopPool");
        Assert.Equal("Staging", fromPool.Name);
        Assert.Contains("app pool 'ShopPool'", fromPool.Source, StringComparison.Ordinal);
        Assert.Equal("pool", fromPool.Variables["Feature__X"].Value);

        var fromWebConfig = AspNetCoreEnvironment.Resolve(Vars(("ASPNETCORE_ENVIRONMENT", "Development")), pool, machine);
        Assert.Equal("Development", fromWebConfig.Name);
        Assert.Equal(AspNetCoreEnvironment.WebConfigSource + " ASPNETCORE_ENVIRONMENT", fromWebConfig.Source);
    }

    [Fact]
    public void Aspnetcore_environment_beats_dotnet_environment_whatever_the_level()
    {
        var result = AspNetCoreEnvironment.Resolve(Vars(("DOTNET_ENVIRONMENT", "Development")), Vars(), Vars(("ASPNETCORE_ENVIRONMENT", "Staging")));

        Assert.Equal("Staging", result.Name);
    }

    [Fact]
    public void Nothing_set_means_production() =>
        Assert.Equal("Production", AspNetCoreEnvironment.Resolve(Vars(), Vars(), Vars(("PATH", "anything"))).Name);
}

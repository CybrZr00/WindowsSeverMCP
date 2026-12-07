using Microsoft.Extensions.Options;
using ModelContextProtocol;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Tools.Windows.EventLogs;
using WindowsServerMcp.Tools.Windows.Services;
using WindowsServerMcp.Tools.Windows.SystemInfo;

namespace WindowsServerMcp.Tests;

public sealed class EventLogXPathTests
{
    [Fact]
    public void Builds_level_provider_ids_and_time_window()
    {
        var xpath = EventLogXPath.Build([1, 2], TimeSpan.FromHours(1), "Service Control Manager", [7031, 7034]);

        Assert.Equal(
            "*[System[(Level=1 or Level=2) and Provider[@Name='Service Control Manager'] and (EventID=7031 or EventID=7034) and TimeCreated[timediff(@SystemTime) <= 3600000]]]",
            xpath);
    }

    [Fact]
    public void No_filters_means_everything() => Assert.Equal("*", EventLogXPath.Build(null, null));

    [Fact]
    public void Event_data_filters_are_added_outside_system()
    {
        var xpath = EventLogXPath.Build(null, null, eventData: new Dictionary<string, string> { ["param1"] = "World Wide Web Publishing Service" });

        Assert.Equal("*[EventData[Data[@Name='param1']='World Wide Web Publishing Service']]", xpath);
    }

    [Fact]
    public void Scm_events_match_the_service_key_name_in_their_binary_data()
    {
        var predicate = EventLogXPath.ScmServicePredicate("smcp-test-svc", "SMCP test service (changed)");

        Assert.StartsWith("(EventData[Data[@Name='param1']='SMCP test service (changed)'] or ", predicate, StringComparison.Ordinal);
        // The binary data of a 7034 and a 7036 event for smcp-test-svc, as logged on Server 2016.
        Assert.Contains("EventData[Binary='73006D00630070002D0074006500730074002D007300760063000000']", predicate, StringComparison.Ordinal);
        Assert.Contains("EventData[Binary='73006D00630070002D0074006500730074002D007300760063002F0034000000']", predicate, StringComparison.Ordinal);
        // No unterminated name: the event log matches binary data by prefix, so that would also find smcp-test-svc2.
        Assert.DoesNotContain("EventData[Binary='73006D00630070002D0074006500730074002D007300760063']", predicate, StringComparison.Ordinal);
    }

    [Fact]
    public void A_predicate_is_added_alongside_the_system_filter()
    {
        var xpath = EventLogXPath.Build(null, TimeSpan.FromMinutes(1), "Service Control Manager", predicate: "(EventData[Binary='00'])");

        Assert.Equal("*[System[Provider[@Name='Service Control Manager'] and TimeCreated[timediff(@SystemTime) <= 60000]] and (EventData[Binary='00'])]", xpath);
    }

    [Theory]
    [InlineData("plain", "'plain'")]
    [InlineData("O'Brien's service", "\"O'Brien's service\"")]
    public void Quote_picks_the_unused_quote(string value, string expected) => Assert.Equal(expected, EventLogXPath.Quote(value));

    [Fact]
    public void Quote_rejects_values_with_both_quotes() => Assert.Throws<ArgumentException>(() => EventLogXPath.Quote("a'b\"c"));

    [Theory]
    [InlineData("critical", new[] { 1 })]
    [InlineData("error", new[] { 1, 2 })]
    [InlineData("WARNING", new[] { 1, 2, 3 })]
    [InlineData("information", new[] { 0, 1, 2, 3, 4 })]
    public void Levels_are_cumulative(string level, int[] expected) => Assert.Equal(expected, EventLogXPath.LevelsFor(level));

    [Fact]
    public void All_means_no_level_filter() => Assert.Null(EventLogXPath.LevelsFor("all"));

    [Fact]
    public void Unknown_level_is_rejected() => Assert.Throws<ArgumentException>(() => EventLogXPath.LevelsFor("loud"));
}

public sealed class ServiceParsingTests
{
    [Fact]
    public void Recovery_settings_are_reported_in_seconds_with_never_as_null()
    {
        var config = new FailureActionsConfig(
            TimeSpan.FromDays(1),
            null,
            @"C:\Tools\alert.cmd",
            [new(RecoveryActionType.Restart, TimeSpan.FromMinutes(1)), new(RecoveryActionType.Restart, TimeSpan.FromMinutes(2)), new(RecoveryActionType.None, TimeSpan.Zero)],
            OnNonCrashFailures: true);

        var recovery = RecoveryOptions.From(config);

        Assert.NotNull(recovery);
        Assert.Equal(86400, recovery.ResetFailCountAfterSeconds);
        Assert.Equal(["restart service", "restart service", "none"], recovery.Actions.Select(a => a.Action));
        Assert.Equal([60, 120, 0], recovery.Actions.Select(a => a.DelaySeconds));
        Assert.True(recovery.OnNonCrashFailures);
        Assert.Null(RecoveryOptions.From(config with { ResetPeriod = null })!.ResetFailCountAfterSeconds);
    }

    [Fact]
    public void No_recovery_configured_is_null() =>
        Assert.Null(RecoveryOptions.From(new FailureActionsConfig(null, null, null, [], false)));

    [Theory]
    [InlineData(0u, 0u, null)]
    [InlineData(1066u, 42u, "own error code 42")]
    [InlineData(0x80070005u, 0u, "0x80070005")] // above int.MaxValue: used to throw OverflowException
    [InlineData(1067u, 0u, "0x0000042B")]
    public void Exit_codes_are_read_as_dwords_and_explained(uint exitCode, uint specific, string? expected)
    {
        var meaning = WindowsServiceManager.DescribeExitCode(exitCode, specific);

        if (expected is null)
        {
            Assert.Null(meaning);
        }
        else
        {
            Assert.Contains(expected, meaning, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("Auto", false, false, "Automatic")]
    [InlineData("Auto", true, false, "Automatic (Delayed Start)")]
    [InlineData("Auto", false, true, "Automatic (Trigger Start)")]
    [InlineData("Manual", false, true, "Manual (Trigger Start)")]
    [InlineData("Disabled", false, false, "Disabled")]
    public void Start_type_matches_services_msc_wording(string mode, bool delayed, bool trigger, string expected) =>
        Assert.Equal(expected, new ServiceRow("x", "X", "Stopped", mode, delayed, trigger, null, null).StartType);

    [Theory]
    [InlineData("""c:\windows\system32\inetsrv\w3wp.exe -ap "DefaultAppPool" -v "v4.0" -l "webengine4.dll" """, "DefaultAppPool")]
    [InlineData("""w3wp.exe -ap "My Site Pool" -v "" """, "My Site Pool")]
    [InlineData("w3wp.exe -ap Plain -h x", "Plain")]
    [InlineData("w3wp.exe -h x", null)]
    public void App_pool_is_read_from_the_w3wp_command_line(string commandLine, string? expected) =>
        Assert.Equal(expected, IisWorkerProcess.AppPool(commandLine));

    [Fact]
    public void A_windows_service_is_never_taken_for_iis()
    {
        var (mode, pool) = IisWorkerProcess.Detect(true, "SomePool", @"C:\Windows\System32\inetsrv\w3wp.exe", () => """w3wp.exe -ap "SomePool" """);
        Assert.Equal(HostingMode.WindowsService, mode);
        Assert.Null(pool);
    }

    [Fact]
    public void App_pool_variable_means_iis()
    {
        var (mode, pool) = IisWorkerProcess.Detect(false, "WindowsServerMcp", @"C:\Program Files\dotnet\dotnet.exe", () => throw new InvalidOperationException("not read"));
        Assert.Equal(HostingMode.Iis, mode);
        Assert.Equal("WindowsServerMcp", pool);
    }

    [Fact]
    public void W3wp_without_the_variable_is_iis_with_the_pool_from_its_command_line()
    {
        // What Server 2016 gives an in-process app: no APP_POOL_ID, but the worker's own command line.
        var (mode, pool) = IisWorkerProcess.Detect(
            false,
            null,
            @"c:\windows\system32\inetsrv\w3wp.exe",
            () => """c:\windows\system32\inetsrv\w3wp.exe -ap "WindowsServerMcp" -a \\.\pipe\iisipm1 -h "C:\inetpub\temp\apppools\WindowsServerMcp\WindowsServerMcp.config" -w "" -m 0""");
        Assert.Equal(HostingMode.Iis, mode);
        Assert.Equal("WindowsServerMcp", pool);
    }

    [Fact]
    public void W3wp_with_no_pool_argument_is_still_iis()
    {
        var (mode, pool) = IisWorkerProcess.Detect(false, "", @"C:\Windows\SysWOW64\inetsrv\W3WP.EXE", () => null);
        Assert.Equal(HostingMode.Iis, mode);
        Assert.Null(pool);
    }

    [Fact]
    public void Anything_else_is_a_console_run()
    {
        var (mode, pool) = IisWorkerProcess.Detect(false, null, @"C:\inetpub\WindowsServerMcp\WindowsServerMcp.Host.exe", () => throw new InvalidOperationException("not read"));
        Assert.Equal(HostingMode.Console, mode);
        Assert.Null(pool);
    }

    [Theory]
    [InlineData("svc", "svc")]
    [InlineData(@"a\b", @"a\\b")]
    [InlineData("o'brien", @"o\'brien")]
    public void Wmi_values_are_escaped(string value, string expected) => Assert.Equal(expected, WindowsServiceManager.WmiEscape(value));
}

public sealed class ServiceGuardTests
{
    private static ServiceGuard Guard(HostingMode mode, string? serviceName = null, params string[] protectedServices)
    {
        var options = new ServerMcpOptions();
        options.Policy.ProtectedServices.AddRange(protectedServices);
        ServerMcpOptionsDefaults.Apply(options);
        var host = new ServerMcpHostInfo(mode, mode == HostingMode.Iis ? "WindowsServerMcp" : null, serviceName, 1, "x", true, ".", ".", "1", DateTimeOffset.UtcNow);
        return new ServiceGuard(new StaticOptions(options), host);
    }

    [Fact]
    public void Configured_protected_services_are_refused() =>
        Assert.Throws<McpException>(() => Guard(HostingMode.Console).EnsureMayStop("WinRM", []));

    [Fact]
    public void Ordinary_services_are_allowed() => Guard(HostingMode.Console).EnsureMayStop("Spooler", []);

    [Fact]
    public void Under_iis_the_web_stack_is_always_protected_even_if_removed_from_config()
    {
        var guard = Guard(HostingMode.Iis, null, "SomethingElse"); // configured list replaces defaults, without W3SVC

        var ex = Assert.Throws<McpException>(() => guard.EnsureMayStop("W3SVC", []));
        Assert.Contains("hosts this MCP", ex.Message, StringComparison.Ordinal);
        Assert.Throws<McpException>(() => guard.EnsureMayStop("HTTP", ["WAS", "W3SVC"])); // via dependents
    }

    [Theory]
    [InlineData("manual", ServiceStartChoice.Manual)]
    [InlineData(" Demand ", ServiceStartChoice.Manual)]
    [InlineData("on-demand", ServiceStartChoice.Manual)]
    [InlineData("DISABLED", ServiceStartChoice.Disabled)]
    [InlineData("auto", ServiceStartChoice.Automatic)]
    [InlineData("delayed-auto", ServiceStartChoice.AutomaticDelayed)]
    [InlineData("automatic-delayed", ServiceStartChoice.AutomaticDelayed)]
    public void Start_types_are_normalised_before_the_guard_sees_them(string input, ServiceStartChoice expected)
    {
        var choice = ServiceStartTypes.Parse(input);

        Assert.Equal(expected, choice);
        Assert.Equal(expected is ServiceStartChoice.Manual or ServiceStartChoice.Disabled, ServiceStartTypes.StopsAutoStart(choice));
    }

    [Theory]
    [InlineData("boot")]
    [InlineData("system")]
    [InlineData("")]
    [InlineData(null)]
    public void Driver_and_unknown_start_types_are_refused(string? input) =>
        Assert.Throws<McpException>(() => ServiceStartTypes.Parse(input));

    [Fact]
    public void As_a_windows_service_its_own_service_is_protected() =>
        Assert.Throws<McpException>(() => Guard(HostingMode.WindowsService, "WindowsServerMcp", "None").EnsureMayStop("windowsservermcp", []));

    private sealed class StaticOptions(ServerMcpOptions value) : IOptionsMonitor<ServerMcpOptions>
    {
        public ServerMcpOptions CurrentValue => value;

        public ServerMcpOptions Get(string? name) => value;

        public IDisposable? OnChange(Action<ServerMcpOptions, string?> listener) => null;
    }
}

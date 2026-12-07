using System.Text.Json;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Tools.Windows.Services;

namespace WindowsServerMcp.Tests;

public sealed class ServiceAccountTests
{
    [Theory]
    [InlineData("LocalSystem", "LocalSystem", ServiceAccountKind.LocalSystem)]
    [InlineData(" system ", "LocalSystem", ServiceAccountKind.LocalSystem)]
    [InlineData("NT AUTHORITY\\SYSTEM", "LocalSystem", ServiceAccountKind.LocalSystem)]
    [InlineData("LocalService", "NT AUTHORITY\\LocalService", ServiceAccountKind.LocalService)]
    [InlineData("nt authority\\local service", "NT AUTHORITY\\LocalService", ServiceAccountKind.LocalService)]
    [InlineData("Network Service", "NT AUTHORITY\\NetworkService", ServiceAccountKind.NetworkService)]
    [InlineData("nt service\\MyApp", "NT SERVICE\\MyApp", ServiceAccountKind.Virtual)]
    [InlineData("REDROSE\\gmsa-app$", "REDROSE\\gmsa-app$", ServiceAccountKind.Managed)]
    [InlineData("REDROSE\\svc-app", "REDROSE\\svc-app", ServiceAccountKind.User)]
    [InlineData(".\\svc-local", ".\\svc-local", ServiceAccountKind.User)]
    [InlineData("svc-app@redrose.local", "svc-app@redrose.local", ServiceAccountKind.User)]
    public void Accounts_are_normalised_to_what_the_scm_stores(string input, string name, ServiceAccountKind kind)
    {
        var account = ServiceConfigRules.ParseAccount(input);

        Assert.Equal(name, account.Name);
        Assert.Equal(kind, account.Kind);
        Assert.Equal(kind == ServiceAccountKind.User, account.NeedsPassword);
    }

    [Theory]
    [InlineData("")]
    [InlineData("svc-app")]
    [InlineData("a\\b\\c")]
    [InlineData("\\svc-app")]
    [InlineData("REDROSE\\")]
    [InlineData("svc-app@")]
    [InlineData("NT SERVICE\\")]
    [InlineData(null)]
    public void Unclear_accounts_are_refused(string? input) =>
        Assert.Throws<McpException>(() => ServiceConfigRules.ParseAccount(input));

    [Fact]
    public void Password_argument_follows_the_scm_rules()
    {
        // Built-in accounts take an empty string; virtual and managed accounts must get NULL.
        Assert.Equal(string.Empty, ServiceConfigRules.ParseAccount("NetworkService").PasswordArgument(null));
        Assert.Null(ServiceConfigRules.ParseAccount("NT SERVICE\\MyApp").PasswordArgument("ignored"));
        Assert.Null(ServiceConfigRules.ParseAccount("REDROSE\\gmsa$").PasswordArgument(null));
        Assert.Equal("from-store", ServiceConfigRules.ParseAccount("REDROSE\\svc").PasswordArgument("from-store"));
        Assert.Throws<McpException>(() => ServiceConfigRules.ParseAccount("REDROSE\\svc").PasswordArgument(null));
    }

    [Theory]
    [InlineData("LocalSystem", "system", true)]
    [InlineData(null, "LocalSystem", true)]
    [InlineData("NT Authority\\NetworkService", "networkservice", true)]
    [InlineData("LocalSystem", "NT AUTHORITY\\LocalService", false)]
    [InlineData("REDROSE\\svc-a", "REDROSE\\svc-b", false)]
    public void Same_account_ignores_spelling(string? current, string wanted, bool same) =>
        Assert.Equal(same, ServiceConfigRules.SameAccount(current, ServiceConfigRules.ParseAccount(wanted)));
}

public sealed class ServiceBinaryPathTests
{
    private static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    [Theory]
    [InlineData("\"C:\\Program Files\\App\\App.exe\" --service", "C:\\Program Files\\App\\App.exe")]
    [InlineData("C:\\Program Files\\App\\App.exe -k", "C:\\Program Files\\App\\App.exe")]
    [InlineData("C:\\Services\\App.exe", "C:\\Services\\App.exe")]
    [InlineData("C:\\a\\b.exeX\\c.exe arg", "C:\\a\\b.exeX\\c.exe")]
    [InlineData("C:\\Tools\\run.cmd arg", "C:\\Tools\\run.cmd")]
    [InlineData("\\??\\C:\\Services\\App.exe", "C:\\Services\\App.exe")]
    public void Executable_is_read_the_way_windows_reads_it(string binaryPath, string expected) =>
        Assert.Equal(expected, ServiceConfigRules.ExecutableOf(binaryPath));

    [Theory]
    [InlineData("%SystemRoot%\\System32\\svchost.exe -k netsvcs -p")]
    [InlineData("\\SystemRoot\\System32\\svchost.exe -k netsvcs")]
    public void System_root_forms_expand_to_the_windows_folder(string binaryPath) =>
        Assert.Equal(Path.Combine(Windows, "System32", "svchost.exe"), ServiceConfigRules.ExecutableOf(binaryPath), ignoreCase: true);

    [Theory]
    [InlineData("C:\\Program Files\\App\\App.exe --service", "Quote the program path")]
    [InlineData("\"C:\\Program Files\\App\\App.exe --service", "never closes")]
    [InlineData("App.exe", "full path")]
    [InlineData("C:\\Services\\App.exe\n--evil", "control characters")]
    [InlineData("   ", "cannot be empty")]
    public void Unsafe_or_unclear_binary_paths_are_refused(string binaryPath, string reason)
    {
        var ex = Assert.Throws<McpException>(() => ServiceConfigRules.CheckBinaryPath(binaryPath));
        Assert.Contains(reason, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Quoted_paths_with_spaces_are_accepted()
    {
        var (path, exe) = ServiceConfigRules.CheckBinaryPath("  \"C:\\Program Files\\App\\App.exe\" --urls http://*:5000 ");

        Assert.Equal("\"C:\\Program Files\\App\\App.exe\" --urls http://*:5000", path);
        Assert.Equal("C:\\Program Files\\App\\App.exe", exe);
    }

    [Theory]
    [InlineData("C:\\Windows\\System32\\svchost.exe", "C:\\Windows", true)]
    [InlineData("c:\\windows\\notepad.exe", "C:\\Windows\\", true)]
    [InlineData("C:\\WindowsApps\\App.exe", "C:\\Windows", false)]
    [InlineData("C:\\Windows\\..\\Services\\App.exe", "C:\\Windows", false)]
    public void Windows_folder_check_does_not_match_lookalikes(string path, string directory, bool expected) =>
        Assert.Equal(expected, ServiceConfigRules.IsUnderDirectory(path, directory));

    [Theory]
    [InlineData("MyApp", true)]
    [InlineData("  My App  ", true)]
    [InlineData("My/App", false)]
    [InlineData("My\\App", false)]
    [InlineData("", false)]
    public void Service_names_follow_the_scm_rules(string name, bool valid)
    {
        if (valid)
        {
            Assert.Equal(name.Trim(), ServiceConfigRules.CheckServiceName(name));
        }
        else
        {
            Assert.Throws<McpException>(() => ServiceConfigRules.CheckServiceName(name));
        }
    }

    [Fact]
    public void Service_names_longer_than_256_are_refused() =>
        Assert.Throws<McpException>(() => ServiceConfigRules.CheckServiceName(new string('a', 257)));

    [Fact]
    public void Dependencies_are_trimmed_and_deduplicated()
    {
        Assert.Equal(["Tcpip", "+NetworkProvider"], ServiceConfigRules.NormalizeDependencies([" Tcpip ", "tcpip", "+NetworkProvider"]));
        Assert.Throws<McpException>(() => ServiceConfigRules.NormalizeDependencies(["+"]));
        Assert.Throws<McpException>(() => ServiceConfigRules.NormalizeDependencies([" "]));
    }

    [Theory]
    [InlineData("lsass", true)]
    [InlineData("LSASS.EXE", true)]
    [InlineData("csrss", true)]
    [InlineData("svchost", false)]
    [InlineData("MyWorker", false)]
    public void Critical_processes_are_recognised(string name, bool critical) =>
        Assert.Equal(critical, ServiceConfigRules.IsCriticalProcess(name));

    [Fact]
    public void Config_fingerprint_changes_with_the_account()
    {
        var config = new ServiceConfig("App", "App", 0x10, 3, 1, "C:\\Services\\App.exe", null, [], "LocalSystem", null, false);

        Assert.Equal(ServiceConfigRules.Fingerprint(config), ServiceConfigRules.Fingerprint(config with { }));
        Assert.NotEqual(ServiceConfigRules.Fingerprint(config), ServiceConfigRules.Fingerprint(config with { Account = "NT SERVICE\\App" }));
    }
}

public sealed class ServiceRecoveryRuleTests
{
    [Fact]
    public void Actions_take_a_type_and_an_optional_delay()
    {
        var actions = ServiceConfigRules.ParseRecoveryActions(["restart", " Restart:120 ", "none"]);

        Assert.Equal([RecoveryActionType.Restart, RecoveryActionType.Restart, RecoveryActionType.None], actions.Select(a => a.Type));
        Assert.Equal([60, 120, 0], actions.Select(a => (int)a.Delay.TotalSeconds));
        Assert.Equal(RecoveryActionType.RunCommand, ServiceConfigRules.ParseRecoveryActions(["run-command:0"])[0].Type);
        Assert.Empty(ServiceConfigRules.ParseRecoveryActions([]));
    }

    [Theory]
    [InlineData("reboot", "Reboot actions are refused")]
    [InlineData("restart-computer:60", "Reboot actions are refused")]
    [InlineData("restart:-1", "whole number")]
    [InlineData("restart:abc", "whole number")]
    [InlineData("restart:86401", "whole number")]
    [InlineData("explode", "Unknown recovery action")]
    public void Bad_actions_are_refused(string action, string reason)
    {
        var ex = Assert.Throws<McpException>(() => ServiceConfigRules.ParseRecoveryActions([action]));
        Assert.Contains(reason, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void At_most_three_actions() =>
        Assert.Throws<McpException>(() => ServiceConfigRules.ParseRecoveryActions(["restart", "restart", "restart", "none"]));

    [Theory]
    [InlineData("restart", false)]
    [InlineData("restart:60", false)]
    [InlineData("none", false)]
    [InlineData("run-command", true)]
    [InlineData("run-command:0", true)]
    [InlineData("reboot", true)]
    [InlineData("something-new", true)]
    [InlineData(null, true)]
    public void Anything_but_none_or_restart_counts_as_a_command(string? action, bool expected) =>
        Assert.Equal(expected, ServiceConfigRules.MayRunCommand(action));

    [Fact]
    public void Recovery_is_described_for_before_and_after_previews()
    {
        var config = new FailureActionsConfig(TimeSpan.FromDays(1), null, null,
            [new(RecoveryActionType.Restart, TimeSpan.FromMinutes(1)), new(RecoveryActionType.Restart, TimeSpan.FromSeconds(90)), new(RecoveryActionType.None, TimeSpan.Zero)],
            OnNonCrashFailures: false);

        var described = ServiceConfigRules.DescribeRecovery(config).ToDictionary(d => d.Setting, d => d.Value);

        Assert.Equal("restart service after 1 min; restart service after 90 s; none", described["actions"]);
        Assert.Equal("1 day(s)", described["reset fail count after"]);
        Assert.Equal("(none)", described["command"]);
        Assert.Equal("no", described["on non-crash failures"]);
        Assert.Equal("never", ServiceConfigRules.DescribeRecovery(config with { ResetPeriod = null })[1].Value);
    }
}

public sealed class ServiceTierResolverTests
{
    private static Dictionary<string, JsonElement> Args(string json)
    {
        using var document = JsonDocument.Parse(json);
        return document.RootElement.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.Clone());
    }

    [Theory]
    [InlineData("""{"name":"App","binaryPath":"C:\\Services\\App.exe"}""", RiskTier.Destructive)]
    [InlineData("""{"name":"App","account":"LocalSystem"}""", RiskTier.Destructive)]
    [InlineData("""{"name":"App","account":"nt authority\\system"}""", RiskTier.Destructive)]
    [InlineData("""{"name":"App","account":"NT SERVICE\\App"}""", RiskTier.Write)]
    [InlineData("""{"name":"App","description":"x","binaryPath":null}""", RiskTier.Write)]
    public void Config_changes_that_change_what_runs_are_destructive(string json, RiskTier expected) =>
        Assert.Equal(expected, new ServiceConfigTierResolver().Resolve(Args(json)));

    [Theory]
    [InlineData("""{"name":"App","actions":["restart:60","restart:120","none"]}""", RiskTier.Write)]
    [InlineData("""{"name":"App","resetFailCountAfterSeconds":86400}""", RiskTier.Write)]
    [InlineData("""{"name":"App","command":""}""", RiskTier.Write)]
    [InlineData("""{"name":"App","actions":["restart","run-command"]}""", RiskTier.Destructive)]
    [InlineData("""{"name":"App","command":"C:\\Tools\\alert.cmd"}""", RiskTier.Destructive)]
    [InlineData("""{"name":"App","actions":[1]}""", RiskTier.Destructive)]
    public void Recovery_commands_are_destructive(string json, RiskTier expected) =>
        Assert.Equal(expected, new ServiceRecoveryTierResolver().Resolve(Args(json)));
}

public sealed class ServiceChangeGuardTests
{
    [Fact]
    public void Change_refusals_name_the_action()
    {
        var options = new ServerMcpOptions();
        ServerMcpOptionsDefaults.Apply(options);
        var host = new ServerMcpHostInfo(HostingMode.Iis, "WindowsServerMcp", null, 1, "x", true, ".", ".", "1", DateTimeOffset.UtcNow);
        var guard = new ServiceGuard(new StaticOptions(options), host);

        var ex = Assert.Throws<McpException>(() => guard.EnsureMayChange("delete", ["W3SVC"]));
        Assert.StartsWith("Refusing to delete 'W3SVC': it hosts this MCP", ex.Message, StringComparison.Ordinal);
        Assert.Throws<McpException>(() => guard.EnsureMayChange("kill the process of", ["MyApp", "WAS"]));
        guard.EnsureMayChange("delete", ["MyApp"]);
    }

    [Fact]
    public void The_scm_reports_whether_a_service_exists()
    {
        Assert.True(ServiceControlManager.Exists("EventLog"));
        Assert.False(ServiceControlManager.Exists("WindowsServerMcp-no-such-service"));
    }

    private sealed class StaticOptions(ServerMcpOptions value) : IOptionsMonitor<ServerMcpOptions>
    {
        public ServerMcpOptions CurrentValue => value;

        public ServerMcpOptions Get(string? name) => value;

        public IDisposable? OnChange(Action<ServerMcpOptions, string?> listener) => null;
    }
}

using System.Net;
using Microsoft.Extensions.Configuration;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Core.Secrets;
using WindowsServerMcp.Tools.Windows.Firewall;
using WindowsServerMcp.Tools.Windows.Network;
using WindowsServerMcp.Tools.Windows.PowerShell;
using WindowsServerMcp.Tools.Windows.ScheduledTasks;
using WindowsServerMcp.Tools.Windows.Software;

namespace WindowsServerMcp.Tests;

public sealed class ReadOnlyScriptValidatorTests
{
    [Theory]
    [InlineData("Get-Service")]
    [InlineData("Get-Service -Name W32Time | Select-Object Name, Status")]
    [InlineData("gsv | ? Status -eq 'Running' | sort Name | select -First 5 | ft -AutoSize")]
    [InlineData("Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 Name, Id, @{n='MB';e={[math]::Round($_.WorkingSet64 / 1MB, 1)}}")]
    [InlineData("Get-WinEvent -FilterHashtable @{LogName='System'; Level=2; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 20 | Format-List TimeCreated, Id, Message")]
    [InlineData("Get-CimInstance Win32_OperatingSystem | Select-Object Caption, LastBootUpTime")]
    [InlineData("Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 443")]
    [InlineData("$svc = Get-Service; $svc | Group-Object Status | ForEach-Object { \"$($_.Name): $($_.Count)\" }")]
    [InlineData("foreach ($d in Get-Volume) { if ($d.SizeRemaining -lt 10GB) { Write-Output $d.DriveLetter } }")]
    [InlineData("Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } | Get-ScheduledTaskInfo | Select-Object TaskName, LastTaskResult")]
    [InlineData("\"$env:COMPUTERNAME is up since $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('u'))\"")]
    [InlineData("netstat -ano")]
    [InlineData("ipconfig /all")]
    [InlineData("whoami.exe")]
    [InlineData("Test-NetConnection sql01 -Port 1433 | Select-Object TcpTestSucceeded")]
    [InlineData("Get-Service | ConvertTo-Json -Depth 2 > $null")]
    [InlineData("Microsoft.PowerShell.Management\\Get-Service -Name Spooler")]
    [InlineData("[int]$n = 5; $n++; $n")]
    [InlineData("(Get-Date).ToUniversalTime().AddDays(-1)")]
    [InlineData("[Environment]::MachineName")]
    [InlineData("Get-Process | Select-Object -ExpandProperty Name | Select-String 'sql'")]
    [InlineData("try { Get-Service NoSuch -ErrorAction Stop } catch { 'missing' }")]
    public void Read_only_scripts_pass(string script)
    {
        var check = ReadOnlyScriptValidator.Check(script);
        Assert.True(check.IsReadOnly, string.Join("; ", check.Problems.Concat(check.ParseErrors)));
    }

    [Theory]
    [InlineData("Stop-Service Spooler", "not on the read-only command list")]
    [InlineData("Get-Service Spooler | Stop-Service", "not on the read-only command list")]
    [InlineData("Restart-Computer -Force", "not on the read-only command list")]
    [InlineData("Remove-Item C:\\temp -Recurse", "not on the read-only command list")]
    [InlineData("Get-Content C:\\inetpub\\WindowsServerMcp\\App_Data\\secrets.json", "not on the read-only command list")]
    [InlineData("Invoke-Expression 'Stop-Service x'", "not on the read-only command list")]
    [InlineData("iex 'x'", "not on the read-only command list")]
    [InlineData("(Get-Service Spooler).Stop()", "method .Stop()")]
    [InlineData("(Get-Process notepad).Kill()", "method .Kill()")]
    [InlineData("Get-Service Spooler | ForEach-Object Stop", "ForEach-Object only takes script blocks")]
    [InlineData("Get-Service | ForEach-Object -MemberName Stop", "-MemberName")]
    [InlineData("(Get-Service).ForEach('Stop')", "only takes a script block")]
    [InlineData("[System.IO.File]::ReadAllText('C:\\x')", "static method")]
    [InlineData("[Environment]::GetEnvironmentVariable('STS_PASSWORD')", "static method")]
    [InlineData("$env:STS_PASSWORD", "$env:STS_PASSWORD is not allowed")]
    [InlineData("${C:\\Windows\\win.ini}", "is not allowed")]
    [InlineData("$env:Path = 'x'", "only plain variables")]
    [InlineData("$PSDefaultParameterValues = @{ 'Get-Service:ComputerName' = 'x' }", "cannot be changed")]
    [InlineData("Get-Service -ComputerName other", "-ComputerName")]
    [InlineData("Get-Service -Comp other", "-ComputerName")]
    [InlineData("Get-WmiObject Win32_Process -Credential (Get-Credential)", "-Credential")]
    [InlineData("$p = @{ Name = 'x' }; Get-Service @p", "splatting")]
    [InlineData("& $cmd", "called by name")]
    [InlineData("& (Get-Command Stop-Service) Spooler", "called by name")]
    [InlineData(". .\\evil.ps1", "dot-sourcing")]
    [InlineData("function Get-Service { Stop-Service x }", "defining a function")]
    [InlineData("Get-Service > C:\\temp\\out.txt", "redirecting output to a file")]
    [InlineData("Select-String -Path C:\\inetpub\\web.config -Pattern password", "-Path")]
    [InlineData("ipconfig /release", "ipconfig is only allowed")]
    [InlineData("C:\\tools\\netstat.exe", "not on the read-only command list")]
    [InlineData("cmd /c del x", "not on the read-only command list")]
    [InlineData("[System.Net.WebClient]::new().DownloadString('http://x')", "is not allowed")]
    [InlineData("$x = 'Stop'; (Get-Service a).$x()", "dynamic method names")]
    [InlineData("Get-Service | Out-File C:\\x.txt", "not on the read-only command list")]
    [InlineData("Start-Process notepad", "not on the read-only command list")]
    public void Anything_that_could_change_or_leak_is_refused(string script, string reason)
    {
        var check = ReadOnlyScriptValidator.Check(script);
        Assert.False(check.IsReadOnly, script);
        Assert.Contains(check.Problems, p => p.Contains(reason, StringComparison.Ordinal));
    }

    [Fact]
    public void Scripts_that_do_not_parse_are_refused_with_the_parser_message()
    {
        var check = ReadOnlyScriptValidator.Check("Get-Service | Where-Object {");
        Assert.False(check.Parses);
        Assert.NotEmpty(check.ParseErrors);
    }

    [Fact]
    public void Extra_commands_can_be_allowed_by_configuration()
    {
        Assert.False(ReadOnlyScriptValidator.Check("Get-ADUser -Filter *").IsReadOnly);
        Assert.True(ReadOnlyScriptValidator.Check("Get-ADUser -Filter *", ["Get-ADUser"]).IsReadOnly);
    }

    [Fact]
    public void Commands_are_reported_with_aliases_resolved()
    {
        var check = ReadOnlyScriptValidator.Check("gsv | ? Status -eq Running | select Name");
        Assert.Equal(["Get-Service", "Select-Object", "Where-Object"], check.Commands);
        Assert.Equal(["Get-Service", "Restart-Service", "Where-Object"], ReadOnlyScriptValidator.CommandNames("Get-Service | ? Name -like 'W3*' | Restart-Service"));
    }

    [Fact]
    public void Bootstrap_loads_modules_before_constraining_the_session()
    {
        var bootstrap = PowerShellRunner.Bootstrap(constrained: true, ["Get-NetTCPConnection", "netstat"]);
        var import = bootstrap.IndexOf("Import-Module", StringComparison.Ordinal);
        var constrain = bootstrap.IndexOf("ConstrainedLanguage", StringComparison.Ordinal);
        Assert.True(import >= 0 && constrain > import);
        Assert.Contains("'Get-NetTCPConnection'", bootstrap, StringComparison.Ordinal);
        Assert.DoesNotContain("'netstat'", bootstrap, StringComparison.Ordinal);
        Assert.DoesNotContain("ConstrainedLanguage", PowerShellRunner.Bootstrap(constrained: false, []), StringComparison.Ordinal);
    }

    [Fact]
    public void Clixml_errors_on_stderr_are_turned_into_text() =>
        Assert.Equal("Something broke\nat line 1", PowerShellRunner.CleanStandardError(
            "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S S=\"Error\">Something broke_x000D__x000A_</S><S S=\"Error\">at line 1</S></Objs>"));
}

public sealed class PowerShellRunnerLiveTests
{
    private static PowerShellRunner Runner(params (string Name, string Value)[] secrets)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(secrets.Select(s => KeyValuePair.Create($"ServerMcp:Secrets:{s.Name}", (string?)s.Value))).Build();
        var directory = Path.Combine(Path.GetTempPath(), "smcp-none-" + Guid.NewGuid().ToString("N"));
        var host = new ServerMcpHostInfo(HostingMode.Console, null, null, 1, "x", false, directory, directory, "1", DateTimeOffset.UtcNow);
        return new PowerShellRunner(new StaticOptionsMonitor<ServerMcpOptions>(TestOptions.Create()), new KnownSecretScrubber(new SecretStore(host, configuration)));
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_read_only_script_runs_constrained_with_its_modules_loaded()
    {
        const string script = "Get-NetTCPConnection -State Listen | Select-Object -First 1 LocalPort | Format-List; $ExecutionContext.SessionState.LanguageMode";
        var check = ReadOnlyScriptValidator.Check("Get-NetTCPConnection -State Listen | Select-Object -First 1 LocalPort | Format-List");
        var result = await Runner().RunAsync(script, constrained: true, check.Commands, 60, Ct);

        Assert.True(result.ExitCode == 0, result.Output);
        Assert.Contains("LocalPort :", result.Output, StringComparison.Ordinal);
        Assert.Contains("ConstrainedLanguage", result.Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Constrained_mode_blocks_dotnet_calls_even_if_the_validator_missed_one()
    {
        var result = await Runner().RunAsync("[System.IO.File]::ReadAllText('C:\\Windows\\win.ini')", constrained: true, [], 60, Ct);
        Assert.NotEqual(0, result.ExitCode);
        Assert.Contains("language mode", result.Output, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Errors_set_the_exit_code_and_known_secrets_are_masked()
    {
        var result = await Runner(("demo-secret", "s3cr3t-value-123")).RunAsync("'token is s3cr3t-value-123'; Get-Service -Name NoSuchService_xyz", constrained: false, [], 60, Ct);
        Assert.Equal(1, result.ExitCode);
        Assert.True(result.HadErrors);
        Assert.True(result.Output.Contains("token is ***", StringComparison.Ordinal), result.Output);
        Assert.Contains("token is ***", result.Output, StringComparison.Ordinal);
        Assert.DoesNotContain("s3cr3t-value-123", result.Output, StringComparison.Ordinal);
        Assert.Contains("NoSuchService_xyz", result.Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Long_scripts_are_stopped_at_the_timeout()
    {
        var result = await Runner().RunAsync("Start-Sleep -Seconds 30; 'done'", constrained: false, [], 2, Ct);
        Assert.True(result.TimedOut);
        Assert.DoesNotContain("done", result.Output, StringComparison.Ordinal);
        Assert.True(result.ElapsedMs < 20_000);
    }

    [Fact]
    public async Task Unicode_survives_the_round_trip()
    {
        var result = await Runner().RunAsync("'Grüße – 你好'", constrained: false, [], 60, Ct);
        Assert.Equal("Grüße – 你好", result.Output);
    }
}

public sealed class OperationsToolTests
{
    [Theory]
    [InlineData(0, "Success", false)]
    [InlineData(0x41301, "Running", false)]
    [InlineData(0x41303, "Has not run yet", false)]
    [InlineData(1, "Failed: exit code 1", true)]
    [InlineData(unchecked((int)0x8004130F), "Failed: no account information", true)]
    [InlineData(0x41306, "Terminated", true)]
    public void Task_results_are_decoded(int code, string text, bool failed)
    {
        var lastRun = new DateTime(2026, 1, 1);
        Assert.StartsWith(text, ScheduledTaskService.DescribeResult(code, lastRun), StringComparison.Ordinal);
        Assert.Equal(failed, ScheduledTaskService.IsFailure(code, lastRun));
        Assert.False(ScheduledTaskService.IsFailure(code, null)); // never run is never a failure
    }

    [Theory]
    [InlineData("PT1H", "1 h")]
    [InlineData("PT90M", "1.5 h")]
    [InlineData("PT5M", "5 min")]
    [InlineData("P3D", "3 day(s)")]
    [InlineData("PT0S", null)]
    [InlineData(null, null)]
    public void Task_durations_are_readable(string? iso, string? expected) => Assert.Equal(expected, ScheduledTaskService.FormatDuration(iso));

    [Theory]
    [InlineData("443", "443", true)]
    [InlineData("80,443,8080", "443", true)]
    [InlineData("8000-8010", "8005", true)]
    [InlineData("8000-8010", "8011", false)]
    [InlineData("RPC", "RPC", true)]
    [InlineData(null, "443", false)]
    public void Firewall_port_filters_understand_ranges_and_lists(string? ports, string port, bool matches) =>
        Assert.Equal(matches, FirewallService.PortMatches(ports, port));

    [Fact]
    public void New_firewall_rules_are_validated()
    {
        var rule = FirewallService.Normalize("Web 8080", "inbound", "allow", "tcp", " 8080, 8443 ", "LocalSubnet", null, null, null);
        Assert.Equal(("In", "Allow", "TCP", "8080,8443", "Domain,Private,Public"), (rule.Direction, rule.Action, rule.Protocol, rule.LocalPorts, rule.Profiles));

        Assert.Throws<ModelContextProtocol.McpException>(() => FirewallService.Normalize("Open all", "In", "Allow", "Any", null, null, null, null, null));
        Assert.Throws<ModelContextProtocol.McpException>(() => FirewallService.Normalize("Bad port", "In", "Allow", "TCP", "80;443", null, null, null, null));
        Assert.Throws<ModelContextProtocol.McpException>(() => FirewallService.Normalize("Ports on any", "In", "Allow", "Any", "80", null, null, null, null));
        Assert.Throws<ModelContextProtocol.McpException>(() => FirewallService.Normalize("x", "sideways", "Allow", "TCP", "80", null, null, null, null));
        Assert.Equal(1 | 2, FirewallService.ProfileMask("Domain, Private"));
        Assert.Equal(0x7FFFFFFF, FirewallService.ProfileMask("All"));
    }

    [Theory]
    [InlineData("169.254.169.254", true)]
    [InlineData("169.254.0.1", true)]
    [InlineData("fe80::1", true)]
    [InlineData("fd00:ec2::254", true)]
    [InlineData("::ffff:169.254.169.254", true)]
    [InlineData("10.0.0.5", false)]
    [InlineData("127.0.0.1", false)]
    public void Cloud_metadata_addresses_are_recognised(string address, bool linkLocal) =>
        Assert.Equal(linkLocal, NetworkDiagnostics.IsLinkLocal(IPAddress.Parse(address)));

    [Fact]
    public async Task Http_check_refuses_cloud_metadata()
    {
        var result = await new NetworkDiagnostics().HttpCheckAsync("http://169.254.169.254/latest/meta-data/", head: false, 5, includeBody: true, TestContext.Current.CancellationToken);
        Assert.Null(result.Status);
        Assert.Contains("link-local", result.Error, StringComparison.Ordinal);
        Assert.Null(result.Body);
    }

    [Fact]
    public void Install_dates_parse()
    {
        Assert.Equal(new DateOnly(2026, 3, 14), InstalledSoftware.ParseDate("20260314"));
        Assert.Null(InstalledSoftware.ParseDate("14/03/2026"));
        Assert.Null(InstalledSoftware.ParseDate(null));
    }

    [Fact]
    public void Known_secret_values_are_masked_in_free_text()
    {
        var directory = Path.Combine(Path.GetTempPath(), "smcp-none-" + Guid.NewGuid().ToString("N"));
        var host = new ServerMcpHostInfo(HostingMode.Console, null, null, 1, "x", false, directory, directory, "1", DateTimeOffset.UtcNow);
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["ServerMcp:Secrets:api"] = "abcd-1234-efgh" }).Build();
        var scrubber = new KnownSecretScrubber(new SecretStore(host, configuration));

        var text = scrubber.Scrub("key abcd-1234-efgh and Server=x;Password=hunter2;");
        Assert.DoesNotContain("abcd-1234-efgh", text, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", text, StringComparison.Ordinal);
    }
}

using System.Diagnostics;
using System.Text;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Secrets;

namespace WindowsServerMcp.Tools.Windows.PowerShell;

public sealed record PowerShellResult(
    int ExitCode,
    bool HadErrors,
    bool TimedOut,
    string Output,
    bool Truncated,
    string LanguageMode,
    IReadOnlyList<string> Commands,
    long ElapsedMs);

/// <summary>
/// Runs a script in a fresh Windows PowerShell process (never in the server process), as the server's
/// account. Read-only scripts run in ConstrainedLanguage mode after the modules they use are loaded.
/// The script comes in on stdin, every output stream comes back as text, the process tree is killed at
/// the timeout, and known secret values are masked in the output.
/// </summary>
public sealed class PowerShellRunner(IOptionsMonitor<ServerMcpOptions> options, KnownSecretScrubber scrubber)
{
    private SemaphoreSlim? _gate;

    private PowerShellOptions Settings => options.CurrentValue.PowerShell;

    public async Task<PowerShellResult> RunAsync(string script, bool constrained, IReadOnlyList<string> commands, int? timeoutSeconds, CancellationToken cancellationToken)
    {
        if (!Settings.Enabled)
        {
            throw new McpException("PowerShell is switched off on this server (ServerMcp:PowerShell:Enabled).");
        }

        var gate = LazyInitializer.EnsureInitialized(ref _gate, () => new SemaphoreSlim(Math.Max(1, Settings.MaxConcurrent)));
        if (!await gate.WaitAsync(TimeSpan.FromSeconds(30), cancellationToken))
        {
            throw new McpException("Too many PowerShell scripts are already running; try again shortly.");
        }

        try
        {
            return await RunCoreAsync(script, constrained, commands, timeoutSeconds, cancellationToken);
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>The wrapper that runs the agent's script, passed with -EncodedCommand; the script itself arrives on stdin.</summary>
    internal static string Bootstrap(bool constrained, IReadOnlyList<string> commands)
    {
        var builder = new StringBuilder();
        builder.AppendLine("$ProgressPreference = 'SilentlyContinue'");
        builder.AppendLine("$InformationPreference = 'Continue'");
        builder.AppendLine("[Console]::InputEncoding = New-Object System.Text.UTF8Encoding $false");
        builder.AppendLine("[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false");
        builder.AppendLine("$__smcpScript = [Console]::In.ReadToEnd()");
        if (constrained)
        {
            // CDXML modules (NetTCPIP, ScheduledTasks, NetSecurity, …) cannot load once the session is constrained, so load them first.
            var names = commands.Where(c => !ReadOnlyScriptValidator.ReadPrograms.Contains(c)).Select(c => "'" + c.Replace("'", "''", StringComparison.Ordinal) + "'");
            builder.AppendLine($"$null = Get-Command -Name @({string.Join(",", names)}) -ErrorAction SilentlyContinue | ForEach-Object {{ if ($_.Module) {{ Import-Module $_.Module -ErrorAction SilentlyContinue }} }}");
        }

        // A method call, so it must come before the session is constrained (and after the imports, whose misses it forgets).
        builder.AppendLine("$Error.Clear()");
        if (constrained)
        {
            builder.AppendLine("$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'");
        }

        builder.AppendLine("try { & { Invoke-Expression $__smcpScript } *>&1 | Out-String -Stream -Width 200 | ForEach-Object { $_.TrimEnd() } }");
        builder.AppendLine("catch { 'TERMINATING ERROR: ' + $_.Exception.Message; exit 2 }");
        builder.AppendLine("if ($Error.Count -gt 0) { exit 1 } else { exit 0 }");
        return builder.ToString();
    }

    private async Task<PowerShellResult> RunCoreAsync(string script, bool constrained, IReadOnlyList<string> commands, int? timeoutSeconds, CancellationToken cancellationToken)
    {
        var settings = Settings;
        var timeout = TimeSpan.FromSeconds(Math.Clamp(timeoutSeconds ?? settings.DefaultTimeoutSeconds, 1, Math.Max(1, settings.MaxTimeoutSeconds)));
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(Bootstrap(constrained, commands)));
        var executable = Environment.ExpandEnvironmentVariables(settings.Executable);

        var start = new ProcessStartInfo(executable, $"-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardInputEncoding = new UTF8Encoding(false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = Environment.SystemDirectory,
        };

        // Variables that hold secrets for other tools (e.g. STS_PASSWORD) are not handed to scripts.
        foreach (var name in options.CurrentValue.SecretsFromEnvironment)
        {
            start.Environment.Remove(name);
        }

        if (Path.GetFileName(executable).Equals("powershell.exe", StringComparison.OrdinalIgnoreCase))
        {
            // A server started from PowerShell 7 would pass on PS7 module paths that Windows PowerShell cannot load.
            start.Environment["PSModulePath"] = string.Join(';',
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsPowerShell", "Modules"),
                Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "Modules"));
        }

        var stopwatch = Stopwatch.StartNew();
        using var process = new Process { StartInfo = start };
        try
        {
            process.Start();
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            throw new McpException($"Could not start {executable}: {ex.Message}");
        }

        var output = new BoundedText(settings.MaxOutputChars);
        var errors = new BoundedText(8_000);
        var readOutput = PumpAsync(process.StandardOutput, output);
        var readErrors = PumpAsync(process.StandardError, errors);

        await process.StandardInput.WriteAsync(script.AsMemory(), cancellationToken);
        process.StandardInput.Close();

        var timedOut = false;
        using (var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            timeoutSource.CancelAfter(timeout);
            try
            {
                await process.WaitForExitAsync(timeoutSource.Token);
            }
            catch (OperationCanceledException)
            {
                timedOut = !cancellationToken.IsCancellationRequested;
                Kill(process);
                if (!timedOut)
                {
                    throw;
                }
            }
        }

        await Task.WhenAll(readOutput, readErrors).WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None).ContinueWith(_ => { }, TaskScheduler.Default);

        var text = output.ToString().Replace("\r\n", "\n", StringComparison.Ordinal).Trim('\n').TrimEnd();
        var stderr = CleanStandardError(errors.ToString());
        if (stderr.Length > 0)
        {
            text += (text.Length > 0 ? "\n" : string.Empty) + "[stderr] " + stderr;
        }

        if (timedOut)
        {
            text += $"\n[stopped: the script ran longer than {timeout.TotalSeconds:0} s]";
        }

        var exitCode = timedOut ? -1 : process.ExitCode;
        return new PowerShellResult(exitCode, exitCode != 0, timedOut, scrubber.Scrub(text), output.Truncated, constrained ? "ConstrainedLanguage" : "FullLanguage", commands, stopwatch.ElapsedMilliseconds);
    }

    private static async Task PumpAsync(StreamReader reader, BoundedText sink)
    {
        var buffer = new char[4096];
        int read;
        while ((read = await reader.ReadAsync(buffer)) > 0)
        {
            sink.Append(buffer.AsSpan(0, read));
        }
    }

    /// <summary>Windows PowerShell writes errors on stderr as CLIXML when it is redirected; keep just the messages.</summary>
    internal static string CleanStandardError(string stderr)
    {
        if (!stderr.StartsWith("#< CLIXML", StringComparison.Ordinal))
        {
            return stderr.Trim();
        }

        var messages = System.Text.RegularExpressions.Regex.Matches(stderr, "<S S=\"Error\">(.*?)</S>")
            .Select(m => System.Net.WebUtility.HtmlDecode(m.Groups[1].Value).Replace("_x000D__x000A_", "\n", StringComparison.Ordinal));
        return string.Concat(messages).Trim();
    }

    private static void Kill(Process process)
    {
        try
        {
            process.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
            // already exited
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // exiting
        }
    }

    private sealed class BoundedText(int limit)
    {
        private readonly StringBuilder _builder = new();
        private readonly Lock _lock = new();

        public bool Truncated { get; private set; }

        public void Append(ReadOnlySpan<char> text)
        {
            lock (_lock)
            {
                var room = limit - _builder.Length;
                if (room <= 0)
                {
                    Truncated = true;
                    return;
                }

                if (text.Length > room)
                {
                    _builder.Append(text[..room]);
                    Truncated = true;
                }
                else
                {
                    _builder.Append(text);
                }
            }
        }

        public override string ToString()
        {
            lock (_lock)
            {
                return _builder.ToString();
            }
        }
    }
}

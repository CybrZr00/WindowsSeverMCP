using Microsoft.Extensions.Options;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Health;
using WindowsServerMcp.Tools.Windows.ScheduledTasks;
using WindowsServerMcp.Tools.Windows.Updates;

namespace WindowsServerMcp.Tools.Windows.Health;

/// <summary>Non-Windows scheduled tasks whose last run (within the lookback) failed.</summary>
public sealed class ScheduledTaskHealthContributor(ScheduledTaskService tasks, IOptionsMonitor<ServerMcpOptions> options) : IHealthContributor
{
    public int Order => 60;

    public string Name => "scheduled-tasks";

    public Task<HealthSection> CheckAsync(CancellationToken cancellationToken) => Task.Run(() =>
    {
        try
        {
            var since = DateTime.Now.AddDays(-Math.Max(1, options.CurrentValue.Health.ScheduledTaskLookbackDays));
            var all = tasks.List(null, includeMicrosoft: false, null, null, failedOnly: false, 2000);
            var failed = all.Where(t => t.Enabled && t.LastRunFailed && t.LastRun >= since).ToList();
            var issues = failed.Select(t => new HealthIssue(HealthSeverity.Warning, $"Scheduled task {t.Path} failed at {t.LastRun:yyyy-MM-dd HH:mm}: {t.LastResult}.")).ToList();
            var summary = $"{all.Count} task(s) outside \\Microsoft, {failed.Count} failed on their last run in the last {options.CurrentValue.Health.ScheduledTaskLookbackDays} day(s).";
            return HealthSection.FromIssues(Name, summary, issues);
        }
        catch (Exception ex) when (ex is ModelContextProtocol.McpException or System.Runtime.InteropServices.COMException or UnauthorizedAccessException)
        {
            return HealthSection.Unavailable(Name, ex.Message);
        }
    }, cancellationToken);
}

/// <summary>Whether Windows Update is still searching and installing, and recent failures.</summary>
public sealed class WindowsUpdateHealthContributor(WindowsUpdateService updates, IOptionsMonitor<ServerMcpOptions> options) : IHealthContributor
{
    public int Order => 70;

    public string Name => "windows-update";

    public async Task<HealthSection> CheckAsync(CancellationToken cancellationToken)
    {
        try
        {
            var status = await updates.StatusAsync(0, includePending: false, 0, cancellationToken);
            var warnDays = Math.Max(1, options.CurrentValue.Health.UpdateWarningDays);
            var issues = new List<HealthIssue>();
            if (status.LastInstallSuccess is { } installed && installed < DateTime.Now.AddDays(-warnDays))
            {
                issues.Add(new HealthIssue(HealthSeverity.Warning, $"No updates have installed successfully since {installed:yyyy-MM-dd} ({(DateTime.Now - installed).Days} days)."));
            }

            if (status.LastSearchSuccess is { } searched && searched < DateTime.Now.AddDays(-14))
            {
                issues.Add(new HealthIssue(HealthSeverity.Warning, $"Windows Update has not searched successfully since {searched:yyyy-MM-dd}."));
            }

            if (status.FailedInLast30Days > 0)
            {
                issues.Add(new HealthIssue(HealthSeverity.Info, $"{status.FailedInLast30Days} update install(s) failed in the last 30 days (see windows_updates)."));
            }

            var summary = $"Last search {status.LastSearchSuccess?.ToString("yyyy-MM-dd") ?? "never"}, last install {status.LastInstallSuccess?.ToString("yyyy-MM-dd") ?? "never"}" +
                          (status.RebootRequired ? ", reboot required." : ".");
            return HealthSection.FromIssues(Name, summary, issues);
        }
        catch (Exception ex) when (ex is ModelContextProtocol.McpException or System.Runtime.InteropServices.COMException or UnauthorizedAccessException)
        {
            return HealthSection.Unavailable(Name, ex.Message);
        }
    }
}

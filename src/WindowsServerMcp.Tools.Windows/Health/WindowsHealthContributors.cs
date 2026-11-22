using Microsoft.Extensions.Options;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Health;
using WindowsServerMcp.Tools.Windows.EventLogs;
using WindowsServerMcp.Tools.Windows.Services;
using WindowsServerMcp.Tools.Windows.SystemInfo;

namespace WindowsServerMcp.Tools.Windows.Health;

/// <summary>CPU, memory, disks, uptime and pending reboot.</summary>
public sealed class SystemHealthContributor(SystemResources resources, IOptionsMonitor<ServerMcpOptions> options) : IHealthContributor
{
    public int Order => 10;

    public string Name => "system";

    public async Task<HealthSection> CheckAsync(CancellationToken cancellationToken)
    {
        var snapshot = await resources.SnapshotAsync(cancellationToken);
        var threshold = options.CurrentValue.Health.DiskFreePercentWarning;
        var issues = new List<HealthIssue>();

        foreach (var disk in snapshot.Disks)
        {
            if (disk.FreePercent < threshold / 2)
            {
                issues.Add(new HealthIssue(HealthSeverity.Critical, $"Disk {disk.Drive} has only {disk.FreeGb} GB free ({disk.FreePercent}%)."));
            }
            else if (disk.FreePercent < threshold)
            {
                issues.Add(new HealthIssue(HealthSeverity.Warning, $"Disk {disk.Drive} is low on space: {disk.FreeGb} GB free ({disk.FreePercent}%)."));
            }
        }

        if (snapshot.Memory.LoadPercent >= 97)
        {
            issues.Add(new HealthIssue(HealthSeverity.Critical, $"Memory is exhausted: {snapshot.Memory.LoadPercent}% in use, {snapshot.Memory.AvailableGb} GB available."));
        }
        else if (snapshot.Memory.LoadPercent >= 90)
        {
            issues.Add(new HealthIssue(HealthSeverity.Warning, $"Memory pressure: {snapshot.Memory.LoadPercent}% in use, {snapshot.Memory.AvailableGb} GB available."));
        }

        if (snapshot.CpuPercent >= 90)
        {
            issues.Add(new HealthIssue(HealthSeverity.Warning, $"CPU is at {snapshot.CpuPercent}% (0.5 s sample); see processes_top."));
        }

        if (snapshot.PendingReboot.Pending)
        {
            issues.Add(new HealthIssue(HealthSeverity.Info, $"A reboot is pending: {string.Join("; ", snapshot.PendingReboot.Reasons)}."));
        }

        if (Environment.TickCount64 < TimeSpan.FromMinutes(15).TotalMilliseconds)
        {
            issues.Add(new HealthIssue(HealthSeverity.Info, $"The server booted recently ({snapshot.Uptime} ago); delayed-start services may still be starting."));
        }

        var summary = $"CPU {snapshot.CpuPercent}%, memory {snapshot.Memory.LoadPercent}% of {snapshot.Memory.TotalGb} GB, " +
                      $"{snapshot.Disks.Count} disk(s), up {snapshot.Uptime}.";
        return HealthSection.FromIssues(Name, summary, issues, snapshot);
    }
}

/// <summary>Automatic services that are not running.</summary>
public sealed class ServicesHealthContributor(WindowsServiceManager services, IOptionsMonitor<ServerMcpOptions> options) : IHealthContributor
{
    public int Order => 20;

    public string Name => "services";

    public Task<HealthSection> CheckAsync(CancellationToken cancellationToken)
    {
        var rows = services.ListRows();
        var ignored = new NamePatterns(options.CurrentValue.Health.IgnoredStoppedServices);
        var recentlyBooted = Environment.TickCount64 < TimeSpan.FromMinutes(10).TotalMilliseconds;

        var stopped = rows
            .Where(r => r.IsAutomatic && !r.Trigger && !ignored.Matches(r.Name)
                        && !r.State.Equals("Running", StringComparison.OrdinalIgnoreCase)
                        && !(recentlyBooted && r.Delayed))
            .ToList();

        var issues = stopped
            .Select(r => new HealthIssue(HealthSeverity.Warning, $"Automatic service '{r.DisplayName}' ({r.Name}) is {r.State}."))
            .ToList();

        var automatic = rows.Count(r => r.IsAutomatic);
        var summary = stopped.Count == 0
            ? $"All {automatic} automatic services that should be running are running."
            : $"{stopped.Count} of {automatic} automatic services are not running.";
        return Task.FromResult(HealthSection.FromIssues(Name, summary, issues, stopped.Select(r => r.ToSummary()).ToList()));
    }
}

/// <summary>Critical and Error events in System and Application over the look-back window.</summary>
public sealed class EventLogHealthContributor(EventLogService events, IOptionsMonitor<ServerMcpOptions> options) : IHealthContributor
{
    private const int RepeatingThreshold = 10;

    public int Order => 30;

    public string Name => "eventlogs";

    public Task<HealthSection> CheckAsync(CancellationToken cancellationToken)
    {
        var hours = Math.Clamp(options.CurrentValue.Health.EventLogLookbackHours, 1, 720);
        var summary = events.Summarize(["System", "Application"], "error", TimeSpan.FromHours(hours), top: 15);
        var issues = new List<HealthIssue>();

        foreach (var group in summary.Groups)
        {
            if (group.Level == "Critical")
            {
                issues.Add(new HealthIssue(HealthSeverity.Warning,
                    $"{group.Count} critical event(s) from {group.Provider} (ID {group.EventId}) in {group.Log}, last at {group.Last:g}: {Shorten(group.SampleMessage)}"));
            }
            else if (group.Count >= RepeatingThreshold)
            {
                issues.Add(new HealthIssue(HealthSeverity.Warning,
                    $"Repeating error: {group.Count}× {group.Provider} (ID {group.EventId}) in {group.Log}, last at {group.Last:g}: {Shorten(group.SampleMessage)}"));
            }
        }

        var other = summary.Groups.Where(g => g.Level != "Critical" && g.Count < RepeatingThreshold).ToList();
        if (other.Count > 0)
        {
            issues.Add(new HealthIssue(HealthSeverity.Info,
                $"{other.Sum(g => g.Count)} other error(s) from {other.Select(g => g.Provider).Distinct().Count()} source(s): " +
                string.Join(", ", other.Take(5).Select(g => $"{g.Provider} {g.EventId} ×{g.Count}")) + "."));
        }

        issues.AddRange(summary.Errors.Select(e => new HealthIssue(HealthSeverity.Info, e)));

        var text = summary.TotalEvents == 0
            ? $"No Critical or Error events in System or Application in the last {hours} h."
            : $"{summary.TotalEvents} Critical/Error event(s) in the last {hours} h across {summary.Groups.Count} source/ID group(s)" +
              (summary.Truncated ? " (scan limit reached)." : ".");
        return Task.FromResult(HealthSection.FromIssues(Name, text, issues, summary.Groups));
    }

    private static string Shorten(string message)
    {
        var firstLine = message.Split('\n', 2)[0].Trim();
        return firstLine.Length > 200 ? firstLine[..200] + "…" : firstLine;
    }
}

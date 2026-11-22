using System.ComponentModel;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Health;
using WindowsServerMcp.Core.Policy;

namespace WindowsServerMcp.Tools.Windows.Health;

public sealed record ReportedIssue(string Section, HealthSeverity Severity, string Message);

public sealed record ServerHealthReport(
    string Machine,
    DateTimeOffset CheckedAt,
    HealthStatus Status,
    string Headline,
    IReadOnlyList<ReportedIssue> Issues,
    IReadOnlyList<HealthSection> Sections);

[McpServerToolType]
public sealed class HealthTools(IEnumerable<IHealthContributor> contributors)
{
    private static readonly TimeSpan SectionTimeout = TimeSpan.FromSeconds(25);

    [McpServerTool(Name = "server_health", Title = "Is everything OK?", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("One-call health check for 'is everything running, do the logs show problems?'. Checks CPU, memory, disk space, pending reboot, automatic services that are not running, recent Critical/Error events, and IIS sites, app pools and certificates where IIS is installed. Returns an overall status, a flat list of issues worst-first, and one section per area. Start here, then drill down with the specific tools.")]
    [RiskTier(RiskTier.Read)]
    public async Task<ServerHealthReport> Check(
        [Description("Include each section's raw details (disks, stopped services, event groups, …). Off by default to keep the answer short.")] bool includeDetails = false,
        CancellationToken cancellationToken = default)
    {
        var ordered = contributors.OrderBy(c => c.Order).ToList();
        var sections = await Task.WhenAll(ordered.Select(c => RunAsync(c, cancellationToken)));

        var issues = sections
            .SelectMany(s => s.Issues.Select(i => new ReportedIssue(s.Name, i.Severity, i.Message)))
            .OrderByDescending(i => i.Severity)
            .ToList();

        var status = sections.Any(s => s.Status == HealthStatus.Critical) ? HealthStatus.Critical
            : sections.Any(s => s.Status == HealthStatus.Warning) ? HealthStatus.Warning
            : HealthStatus.Ok;

        var critical = issues.Count(i => i.Severity == HealthSeverity.Critical);
        var warnings = issues.Count(i => i.Severity == HealthSeverity.Warning);
        var unavailable = sections.Where(s => s.Status == HealthStatus.Unavailable).Select(s => s.Name).ToList();
        var headline = (critical, warnings) switch
        {
            (0, 0) => "OK: no problems found.",
            _ => $"{critical} critical, {warnings} warning(s).",
        };
        if (unavailable.Count > 0)
        {
            headline += $" Not checked: {string.Join(", ", unavailable)}.";
        }

        return new ServerHealthReport(
            Environment.MachineName,
            DateTimeOffset.Now,
            status,
            headline,
            issues,
            includeDetails ? sections : sections.Select(s => s with { Details = null }).ToList());
    }

    private static async Task<HealthSection> RunAsync(IHealthContributor contributor, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(SectionTimeout);
        try
        {
            // Contributors are mostly synchronous Windows API calls; run them side by side.
            return await Task.Run(() => contributor.CheckAsync(timeout.Token), timeout.Token).WaitAsync(timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return HealthSection.Unavailable(contributor.Name, $"Timed out after {SectionTimeout.TotalSeconds:0} s.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var message = ex is UnauthorizedAccessException || ex.InnerException is UnauthorizedAccessException
                ? "Access denied; the MCP process needs administrative rights for this check."
                : $"{ex.GetType().Name}: {ex.Message}";
            return HealthSection.Unavailable(contributor.Name, message);
        }
    }
}

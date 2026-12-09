using System.ServiceProcess;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Health;
using WindowsServerMcp.Tools.Iis.Logs;

namespace WindowsServerMcp.Tools.Iis;

/// <summary>IIS services, stopped sites and app pools, binding certificates, and 5xx spikes in the last hour.</summary>
public sealed class IisHealthContributor(IisManager iis, IisLogReader logs, IOptionsMonitor<ServerMcpOptions> options) : IHealthContributor
{
    private const long LinesPerSite = 300_000;
    private const int ServerErrorThreshold = 10;

    public int Order => 40;

    public string Name => "iis";

    public Task<HealthSection> CheckAsync(CancellationToken cancellationToken)
    {
        if (!iis.IsInstalled)
        {
            return Task.FromResult(new HealthSection(Name, HealthStatus.Ok, "IIS is not installed.", []));
        }

        var issues = new List<HealthIssue>();
        foreach (var serviceName in new[] { "WAS", "W3SVC" })
        {
            using var service = new ServiceController(serviceName);
            try
            {
                if (service.Status != ServiceControllerStatus.Running)
                {
                    issues.Add(new HealthIssue(HealthSeverity.Critical, $"IIS service {serviceName} is {service.Status}; no sites can serve requests."));
                }
            }
            catch (InvalidOperationException)
            {
                issues.Add(new HealthIssue(HealthSeverity.Critical, $"IIS service {serviceName} is missing."));
            }
        }

        IReadOnlyList<IisSiteSummary> sites;
        IReadOnlyList<IisAppPoolInfo> pools;
        try
        {
            sites = iis.ListSites();
            pools = iis.ListAppPools();
        }
        catch (McpException ex)
        {
            return Task.FromResult(HealthSection.Unavailable(Name, ex.Message));
        }

        var expiryDays = options.CurrentValue.Health.CertificateExpiryWarningDays;
        foreach (var site in sites)
        {
            issues.AddRange(SiteIssues(site, expiryDays));
        }

        foreach (var pool in pools)
        {
            if (pool.AutoStart && !pool.State.Equals("Started", StringComparison.OrdinalIgnoreCase) && pool.Applications.Count > 0)
            {
                issues.Add(new HealthIssue(HealthSeverity.Warning,
                    $"App pool '{pool.Name}' is {pool.State}, so {string.Join(", ", pool.Applications.Take(5))} return 503. Rapid-fail protection may have stopped it; check eventlog_query with provider 'Microsoft-Windows-WAS'."));
            }
        }

        issues.AddRange(ServerErrorSpikes(sites, cancellationToken));

        var started = sites.Count(s => s.State.Equals("Started", StringComparison.OrdinalIgnoreCase));
        var poolsStarted = pools.Count(p => p.State.Equals("Started", StringComparison.OrdinalIgnoreCase));
        var summary = $"IIS {iis.Version}: {started}/{sites.Count} sites started, {poolsStarted}/{pools.Count} app pools started.";
        return Task.FromResult(HealthSection.FromIssues(Name, summary, issues));
    }

    /// <summary>
    /// A site that should be running but is not, and its HTTPS certificates. A site that is stopped and not set to
    /// start automatically has been switched off on purpose, so its certificates are not checked: nothing is served
    /// with them. A stopped site that is set to start automatically is still checked, because it is meant to come back.
    /// </summary>
    internal static IEnumerable<HealthIssue> SiteIssues(IisSiteSummary site, int expiryDays)
    {
        var started = site.State.Equals("Started", StringComparison.OrdinalIgnoreCase);
        if (site.AutoStart && !started)
        {
            yield return new HealthIssue(HealthSeverity.Warning, $"Site '{site.Name}' is {site.State} (it is set to start automatically).");
        }

        if (!started && !site.AutoStart)
        {
            yield break;
        }

        foreach (var binding in site.Bindings.Where(b => b.Protocol == "https"))
        {
            if (binding.Certificate is { } cert)
            {
                if (cert.DaysLeft < 0)
                {
                    yield return new HealthIssue(HealthSeverity.Critical, $"Site '{site.Name}' binding {binding.BindingInformation} uses an EXPIRED certificate ({cert.Subject}, expired {cert.NotAfter:d}).");
                }
                else if (cert.DaysLeft <= expiryDays)
                {
                    yield return new HealthIssue(HealthSeverity.Warning, $"Site '{site.Name}' binding {binding.BindingInformation} certificate expires in {cert.DaysLeft} day(s) ({cert.Subject}, {cert.NotAfter:d}).");
                }
            }
            else if (binding.CertificateNote is { } note && !note.Contains("Central", StringComparison.Ordinal))
            {
                yield return new HealthIssue(HealthSeverity.Critical, $"Site '{site.Name}' binding {binding.BindingInformation}: {note}");
            }
        }
    }

    private IEnumerable<HealthIssue> ServerErrorSpikes(IReadOnlyList<IisSiteSummary> sites, CancellationToken cancellationToken)
    {
        var since = DateTime.UtcNow.AddHours(-1);
        foreach (var site in sites.Where(s => s.State.Equals("Started", StringComparison.OrdinalIgnoreCase)))
        {
            cancellationToken.ThrowIfCancellationRequested();
            IisLogSummary summary;
            try
            {
                var detail = iis.GetSite(site.Name);
                if (detail.LogDirectory is null || !detail.LoggingEnabled || !detail.LogFormat.Equals("W3c", StringComparison.OrdinalIgnoreCase) || !Directory.Exists(detail.LogDirectory))
                {
                    continue;
                }

                long lines = 0;
                var truncated = false;
                var entries = logs.Read(detail.LogDirectory, since, LinesPerSite, (l, t) => (lines, truncated) = (l, t));
                summary = IisLogReader.Summarize(site.Name, detail.LogDirectory, entries, since, () => (lines, truncated), top: 3);
            }
            catch (Exception ex) when (ex is McpException or IOException or UnauthorizedAccessException)
            {
                continue;
            }

            var errors = summary.StatusClasses.GetValueOrDefault("5xx");
            if (errors >= ServerErrorThreshold && summary.Requests > 0 && errors * 50 >= summary.Requests)
            {
                var worst = summary.TopServerErrors.Count > 0 ? summary.TopServerErrors[0] : null;
                yield return new HealthIssue(HealthSeverity.Warning,
                    $"Site '{site.Name}' returned {errors} 5xx responses out of {summary.Requests} in the last hour" +
                    (worst is null ? "." : $"; most common: {worst.Status} on {worst.Path} ×{worst.Count}. See iis_logs_summary."));
            }
        }
    }
}

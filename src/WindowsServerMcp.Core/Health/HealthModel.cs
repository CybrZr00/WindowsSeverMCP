using System.Text.Json.Serialization;

namespace WindowsServerMcp.Core.Health;

[JsonConverter(typeof(JsonStringEnumConverter<HealthSeverity>))]
public enum HealthSeverity
{
    Info,
    Warning,
    Critical,
}

[JsonConverter(typeof(JsonStringEnumConverter<HealthStatus>))]
public enum HealthStatus
{
    Ok,
    Warning,
    Critical,

    /// <summary>The check could not run (for example access denied, or the feature is not installed).</summary>
    Unavailable,
}

public sealed record HealthIssue(HealthSeverity Severity, string Message);

/// <summary>One area of server_health (system, services, event logs, IIS, …).</summary>
public sealed record HealthSection(string Name, HealthStatus Status, string Summary, IReadOnlyList<HealthIssue> Issues, object? Details = null)
{
    public static HealthSection FromIssues(string name, string summary, IReadOnlyList<HealthIssue> issues, object? details = null)
    {
        var status = issues.Any(i => i.Severity == HealthSeverity.Critical) ? HealthStatus.Critical
            : issues.Any(i => i.Severity == HealthSeverity.Warning) ? HealthStatus.Warning
            : HealthStatus.Ok;
        return new HealthSection(name, status, summary, issues, details);
    }

    public static HealthSection Unavailable(string name, string reason) => new(name, HealthStatus.Unavailable, reason, []);
}

/// <summary>
/// Contributes one section to server_health. Tool assemblies register their own (IIS adds
/// sites and app pools, SQL adds databases and Agent jobs) without server_health knowing them.
/// </summary>
public interface IHealthContributor
{
    /// <summary>Display order; lower runs first in the report.</summary>
    int Order { get; }

    string Name { get; }

    Task<HealthSection> CheckAsync(CancellationToken cancellationToken);
}

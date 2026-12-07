using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Windows.Services;

/// <summary>The start types the tools can set. Boot and System are driver start types and are never set from here.</summary>
public enum ServiceStartChoice
{
    Automatic,
    AutomaticDelayed,
    Manual,
    Disabled,
}

public static class ServiceStartTypes
{
    /// <summary>Accepts the names people and sc.exe use; everything is normalised before any guard looks at it.</summary>
    public static ServiceStartChoice Parse(string? startType) => (startType ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "automatic" or "auto" => ServiceStartChoice.Automatic,
        "automatic-delayed" or "automatic (delayed start)" or "delayed" or "delayed-auto" or "auto-delayed" => ServiceStartChoice.AutomaticDelayed,
        "manual" or "demand" or "on-demand" => ServiceStartChoice.Manual,
        "disabled" => ServiceStartChoice.Disabled,
        var other => throw new McpException($"Unknown start type '{other}'. Use automatic, automatic-delayed, manual or disabled."),
    };

    /// <summary>True when the service would no longer start by itself, which the protected-service guard must check.</summary>
    public static bool StopsAutoStart(ServiceStartChoice choice) => choice is ServiceStartChoice.Manual or ServiceStartChoice.Disabled;

    public static string Label(ServiceStartChoice choice) => choice switch
    {
        ServiceStartChoice.Automatic => "Automatic",
        ServiceStartChoice.AutomaticDelayed => "Automatic (Delayed Start)",
        ServiceStartChoice.Manual => "Manual",
        _ => "Disabled",
    };

    /// <summary>The current start type as a choice, or null for Boot/System (drivers) and anything unknown.</summary>
    internal static ServiceStartChoice? FromWmi(string startMode, bool delayed) => startMode.ToLowerInvariant() switch
    {
        "auto" => delayed ? ServiceStartChoice.AutomaticDelayed : ServiceStartChoice.Automatic,
        "manual" => ServiceStartChoice.Manual,
        "disabled" => ServiceStartChoice.Disabled,
        _ => null,
    };
}

public sealed record ServiceSummary(
    string Name,
    string DisplayName,
    string Status,
    string StartType,
    string? Account,
    int? ProcessId);

public sealed record ServiceDependency(string Name, string DisplayName, string Status);

public sealed record RecoveryAction(string Action, int DelaySeconds);

/// <param name="ResetFailCountAfterSeconds">Seconds without a failure before the count resets; null means never.</param>
/// <param name="OnNonCrashFailures">Also act when the service stops itself with an error code, not only when it crashes.</param>
public sealed record RecoveryOptions(
    int? ResetFailCountAfterSeconds,
    IReadOnlyList<RecoveryAction> Actions,
    string? Command,
    string? RebootMessage,
    bool OnNonCrashFailures)
{
    public static string Describe(RecoveryActionType type) => type switch
    {
        RecoveryActionType.None => "none",
        RecoveryActionType.Restart => "restart service",
        RecoveryActionType.Reboot => "reboot computer",
        RecoveryActionType.RunCommand => "run command",
        _ => $"unknown ({(int)type})",
    };

    /// <summary>The SCM's failure actions in the shape the tools report, or null when nothing is configured.</summary>
    public static RecoveryOptions? From(FailureActionsConfig config) =>
        config.Actions.Count == 0 && config.Command is null && config.RebootMessage is null
            ? null
            : new RecoveryOptions(
                config.ResetPeriod is { } reset ? (int)Math.Min(int.MaxValue, reset.TotalSeconds) : null,
                config.Actions.Select(a => new RecoveryAction(Describe(a.Type), (int)a.Delay.TotalSeconds)).ToList(),
                config.Command,
                config.RebootMessage,
                config.OnNonCrashFailures);
}

public sealed record ServiceEvent(DateTimeOffset Time, int EventId, string Level, string Message);

public sealed record ServiceDetail(
    string Name,
    string DisplayName,
    string Status,
    string StartType,
    string? Account,
    int? ProcessId,
    string? BinaryPath,
    string? Description,
    uint ExitCode,
    uint ServiceSpecificExitCode,
    string? ExitCodeMeaning,
    bool CanStop,
    IReadOnlyList<ServiceDependency> DependsOn,
    IReadOnlyList<ServiceDependency> Dependents,
    RecoveryOptions? Recovery,
    IReadOnlyList<ServiceEvent> RecentEvents);

public sealed record ServiceControlResult(string Name, string DisplayName, string PreviousStatus, string Status, IReadOnlyList<string> AlsoAffected, string Message);

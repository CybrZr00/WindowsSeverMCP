namespace WindowsServerMcp.Tools.Windows.Services;

public sealed record ServiceSummary(
    string Name,
    string DisplayName,
    string Status,
    string StartType,
    string? Account,
    int? ProcessId);

public sealed record ServiceDependency(string Name, string DisplayName, string Status);

public sealed record RecoveryAction(string Action, int DelaySeconds);

public sealed record RecoveryOptions(int ResetFailCountAfterSeconds, IReadOnlyList<RecoveryAction> Actions);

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
    int ExitCode,
    int ServiceSpecificExitCode,
    bool CanStop,
    IReadOnlyList<ServiceDependency> DependsOn,
    IReadOnlyList<ServiceDependency> Dependents,
    RecoveryOptions? Recovery,
    IReadOnlyList<ServiceEvent> RecentEvents);

public sealed record ServiceControlResult(string Name, string DisplayName, string PreviousStatus, string Status, IReadOnlyList<string> AlsoAffected, string Message);

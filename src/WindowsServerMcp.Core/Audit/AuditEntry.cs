using Microsoft.Extensions.Logging;
using WindowsServerMcp.Core.Policy;

namespace WindowsServerMcp.Core.Audit;

public enum AuditOutcome
{
    Succeeded,
    Failed,
    Blocked,
    ApprovalRequired,
}

/// <summary>One tool call, as recorded in the audit trail.</summary>
public sealed record AuditEntry(
    DateTimeOffset TimestampUtc,
    string Tool,
    RiskTier Tier,
    AuditOutcome Outcome,
    string? DeviceId,
    string? DeviceName,
    string? User,
    string? ClientIp,
    string ArgumentsHash,
    string ArgumentsSummary,
    long DurationMs,
    string? Detail,
    string? ApprovalId = null);

/// <summary>Destination for audit entries. Every registered sink receives every entry.</summary>
public interface IAuditSink
{
    ValueTask WriteAsync(AuditEntry entry, CancellationToken cancellationToken);
}

/// <summary>Writes audit entries as structured log events (category <c>WindowsServerMcp.Audit</c>), which Serilog routes to the audit log file.</summary>
public sealed partial class LoggingAuditSink(ILoggerFactory loggerFactory) : IAuditSink
{
    public const string Category = "WindowsServerMcp.Audit";

    private readonly ILogger _logger = loggerFactory.CreateLogger(Category);

    public ValueTask WriteAsync(AuditEntry entry, CancellationToken cancellationToken)
    {
        var level = entry.Outcome switch
        {
            AuditOutcome.Succeeded => LogLevel.Information,
            AuditOutcome.ApprovalRequired => LogLevel.Information,
            _ => LogLevel.Warning,
        };

        // Enums go in as strings so the log reads "Read Succeeded", not JSON-quoted values.
        LogEntry(_logger, level, entry.Tool, entry.Tier.ToString(), entry.Outcome.ToString(), entry.DeviceName, entry.DeviceId, entry.User, entry.ClientIp,
            entry.DurationMs, entry.ArgumentsHash[..16], entry.ArgumentsSummary, entry.Detail ?? string.Empty, entry.ApprovalId ?? "-");
        return ValueTask.CompletedTask;
    }

    [LoggerMessage(Message = "AUDIT {Tool} {Tier} {Outcome} by {User} on {DeviceName} ({DeviceId}) from {ClientIp} in {DurationMs} ms | args#{ArgumentsHash} {ArgumentsSummary} | approval {ApprovalId} | {Detail}")]
    private static partial void LogEntry(ILogger logger, LogLevel level, string tool, string tier, string outcome, string? deviceName,
        string? deviceId, string? user, string? clientIp, long durationMs, string argumentsHash, string argumentsSummary, string detail, string approvalId);
}

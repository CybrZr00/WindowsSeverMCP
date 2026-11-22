using System.Diagnostics;
using Microsoft.Extensions.Logging;

namespace WindowsServerMcp.Core.Audit;

/// <summary>
/// Security-relevant events (device paired, revoked, refused) go to the audit log and, when the
/// installer has registered the source, to the Windows Application log so normal monitoring sees them.
/// </summary>
public sealed partial class SecurityEventLog(ILoggerFactory loggerFactory)
{
    public const string Source = "WindowsServerMcp";

    public const int DevicePaired = 1001;
    public const int DeviceRevoked = 1002;
    public const int PairingRefused = 1003;
    public const int RevalidationRevoked = 1004;
    public const int ActionApproved = 1005;
    public const int ActionDenied = 1006;

    private readonly ILogger _logger = loggerFactory.CreateLogger(LoggingAuditSink.Category);
    private readonly Lazy<bool> _sourceRegistered = new(() =>
    {
        try
        {
            return EventLog.SourceExists(Source);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or InvalidOperationException or UnauthorizedAccessException)
        {
            return false; // checking needs rights to every log; non-admin processes cannot tell
        }
    });

    public void Write(int eventId, string message, bool warning)
    {
        LogSecurity(_logger, warning ? LogLevel.Warning : LogLevel.Information, eventId, message);
        if (!_sourceRegistered.Value)
        {
            return;
        }

        try
        {
            EventLog.WriteEntry(Source, message, warning ? EventLogEntryType.Warning : EventLogEntryType.Information, eventId);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or System.Security.SecurityException)
        {
            // The file log above already has it.
        }
    }

    // Not "eventId": that name binds to the logger's own EventId and prints its struct.
    [LoggerMessage(Message = "SECURITY {SecurityEventId}: {Message}")]
    private static partial void LogSecurity(ILogger logger, LogLevel level, int securityEventId, string message);
}

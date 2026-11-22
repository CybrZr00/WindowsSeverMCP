using System.Diagnostics.Eventing.Reader;
using System.Text.RegularExpressions;
using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Windows.EventLogs;

public sealed record EventEntry(DateTimeOffset? Time, string Log, string Level, string Provider, int EventId, long? RecordId, string Message);

public sealed record EventQueryResult(string Log, string Filter, int Returned, int Scanned, bool Truncated, IReadOnlyList<EventEntry> Events);

public sealed record EventGroup(string Log, string Provider, int EventId, string Level, int Count, DateTimeOffset? First, DateTimeOffset? Last, string SampleMessage);

public sealed record EventSummary(int SinceHours, string MinLevel, int TotalEvents, bool Truncated, IReadOnlyList<EventGroup> Groups, IReadOnlyList<string> Errors);

public sealed record EventLogInfo(string Name, long? RecordCount, DateTimeOffset? LastWrite, double? FileSizeMb);

/// <summary>Reads Windows event logs through EventLogReader (newest first).</summary>
public sealed partial class EventLogService
{
    private const int MessageChars = 2000;
    private const int SampleChars = 600;

    public EventQueryResult Query(string log, string xpath, string? contains, int max, int scanLimit = 5000)
    {
        max = Math.Clamp(max, 1, 500);
        var events = new List<EventEntry>(max);
        var scanned = 0;
        var truncated = false;

        using var reader = OpenReader(log, xpath);
        for (var record = reader.ReadEvent(); record is not null; record = reader.ReadEvent())
        {
            using (record)
            {
                if (++scanned > scanLimit)
                {
                    truncated = true;
                    break;
                }

                var message = FormatMessage(record, MessageChars);
                if (contains is { Length: > 0 } && !message.Contains(contains, StringComparison.OrdinalIgnoreCase)
                    && !(record.ProviderName?.Contains(contains, StringComparison.OrdinalIgnoreCase) ?? false))
                {
                    continue;
                }

                events.Add(ToEntry(log, record, message));
                if (events.Count >= max)
                {
                    truncated = reader.ReadEvent() is { } next && Dispose(next);
                    break;
                }
            }
        }

        return new EventQueryResult(log, xpath, events.Count, Math.Min(scanned, scanLimit), truncated, events);
    }

    public EventSummary Summarize(IEnumerable<string> logs, string minLevel, TimeSpan since, int top, int scanLimitPerLog = 20000)
    {
        var xpath = EventLogXPath.Build(EventLogXPath.LevelsFor(minLevel), since);
        var groups = new Dictionary<(string Log, string Provider, int Id, string Level), GroupBuilder>();
        var errors = new List<string>();
        var total = 0;
        var truncated = false;

        foreach (var log in logs)
        {
            try
            {
                using var reader = OpenReader(log, xpath);
                var scanned = 0;
                for (var record = reader.ReadEvent(); record is not null; record = reader.ReadEvent())
                {
                    using (record)
                    {
                        if (++scanned > scanLimitPerLog)
                        {
                            truncated = true;
                            break;
                        }

                        total++;
                        var key = (log, record.ProviderName ?? "(unknown)", record.Id, EventLogXPath.LevelName(record.Level));
                        if (!groups.TryGetValue(key, out var group))
                        {
                            // Newest first, so the first record seen is the latest; format only that one.
                            group = new GroupBuilder { Last = record.TimeCreated, Sample = FormatMessage(record, SampleChars) };
                            groups[key] = group;
                        }

                        group.Count++;
                        group.First = record.TimeCreated;
                    }
                }
            }
            catch (McpException ex)
            {
                errors.Add(ex.Message);
            }
        }

        var ordered = groups
            .OrderByDescending(g => g.Key.Level == "Critical")
            .ThenByDescending(g => g.Value.Count)
            .Take(Math.Clamp(top, 1, 200))
            .Select(g => new EventGroup(g.Key.Log, g.Key.Provider, g.Key.Id, g.Key.Level, g.Value.Count, Local(g.Value.First), Local(g.Value.Last), g.Value.Sample))
            .ToList();

        return new EventSummary((int)since.TotalHours, minLevel, total, truncated, ordered, errors);
    }

    public IReadOnlyList<EventLogInfo> ListLogs(string? filter)
    {
        using var session = new EventLogSession();
        var result = new List<EventLogInfo>();
        foreach (var name in session.GetLogNames().Order(StringComparer.OrdinalIgnoreCase))
        {
            if (filter is { Length: > 0 } && !name.Contains(filter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                var info = session.GetLogInformation(name, PathType.LogName);
                if (info.RecordCount is null or 0)
                {
                    continue;
                }

                result.Add(new EventLogInfo(name, info.RecordCount, Local(info.LastWriteTime), info.FileSize is { } size ? Math.Round(size / 1048576d, 1) : null));
            }
            catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException)
            {
                // Logs this account cannot read are skipped.
            }
        }

        return result;
    }

    internal static EventLogReader OpenReader(string log, string xpath)
    {
        try
        {
            return new EventLogReader(new EventLogQuery(log, PathType.LogName, xpath) { ReverseDirection = true });
        }
        catch (EventLogNotFoundException)
        {
            throw new McpException($"Event log '{log}' does not exist. Use eventlog_list_logs to see the available logs.");
        }
        catch (UnauthorizedAccessException)
        {
            throw new McpException($"Access denied reading the '{log}' log. The Security log needs an administrator account.");
        }
        catch (EventLogException ex)
        {
            throw new McpException($"Cannot read '{log}': {ex.Message}");
        }
    }

    internal static string FormatMessage(EventRecord record, int maxChars)
    {
        string? message = null;
        try
        {
            message = record.FormatDescription();
        }
        catch (EventLogException)
        {
            // Provider metadata missing (uninstalled app); fall back to the raw properties.
        }

        if (string.IsNullOrWhiteSpace(message))
        {
            var properties = record.Properties?.Select(p => p.Value?.ToString()).Where(v => !string.IsNullOrWhiteSpace(v)) ?? [];
            message = $"(no message text; data: {string.Join(" | ", properties)})";
        }

        message = BlankLines().Replace(message.Trim(), "\n");
        return message.Length > maxChars ? string.Concat(message.AsSpan(0, maxChars), "…") : message;
    }

    private static EventEntry ToEntry(string log, EventRecord record, string message) =>
        new(Local(record.TimeCreated), log, EventLogXPath.LevelName(record.Level), record.ProviderName ?? "(unknown)", record.Id, record.RecordId, message);

    private static DateTimeOffset? Local(DateTime? time) => time is { } t ? new DateTimeOffset(t.ToLocalTime()) : null;

    private static bool Dispose(EventRecord record)
    {
        record.Dispose();
        return true;
    }

    [GeneratedRegex(@"(\r?\n\s*){2,}")]
    private static partial Regex BlankLines();

    private sealed class GroupBuilder
    {
        public int Count { get; set; }

        public DateTime? First { get; set; }

        public DateTime? Last { get; set; }

        public string Sample { get; set; } = string.Empty;
    }
}

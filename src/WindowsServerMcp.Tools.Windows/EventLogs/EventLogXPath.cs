using System.Globalization;
using System.Text;

namespace WindowsServerMcp.Tools.Windows.EventLogs;

/// <summary>Builds the structured XPath subset that EventLogReader understands.</summary>
public static class EventLogXPath
{
    /// <summary>Levels at or above <paramref name="minLevel"/>; null means no level filter.</summary>
    public static IReadOnlyList<int>? LevelsFor(string? minLevel) => (minLevel ?? "warning").Trim().ToLowerInvariant() switch
    {
        "critical" => [1],
        "error" => [1, 2],
        "warning" => [1, 2, 3],
        "information" or "info" => [0, 1, 2, 3, 4],
        "verbose" or "all" or "" => null,
        var other => throw new ArgumentException($"Unknown level '{other}'. Use critical, error, warning, information or all."),
    };

    public static string Build(
        IReadOnlyList<int>? levels,
        TimeSpan? since,
        string? provider = null,
        IReadOnlyCollection<int>? eventIds = null,
        IReadOnlyDictionary<string, string>? eventData = null)
    {
        var system = new List<string>();

        if (levels is { Count: > 0 })
        {
            system.Add("(" + string.Join(" or ", levels.Select(l => $"Level={l}")) + ")");
        }

        if (!string.IsNullOrWhiteSpace(provider))
        {
            system.Add($"Provider[@Name={Quote(provider.Trim())}]");
        }

        if (eventIds is { Count: > 0 })
        {
            system.Add("(" + string.Join(" or ", eventIds.Select(id => $"EventID={id}")) + ")");
        }

        if (since is { } window)
        {
            system.Add(string.Create(CultureInfo.InvariantCulture, $"TimeCreated[timediff(@SystemTime) <= {(long)window.TotalMilliseconds}]"));
        }

        var builder = new StringBuilder("*");
        var predicates = new List<string>();
        if (system.Count > 0)
        {
            predicates.Add("System[" + string.Join(" and ", system) + "]");
        }

        if (eventData is { Count: > 0 })
        {
            predicates.AddRange(eventData.Select(kv => $"EventData[Data[@Name={Quote(kv.Key)}]={Quote(kv.Value)}]"));
        }

        if (predicates.Count > 0)
        {
            builder.Append('[').Append(string.Join(" and ", predicates)).Append(']');
        }

        return builder.ToString();
    }

    /// <summary>XPath 1.0 has no escapes: use whichever quote the value does not contain.</summary>
    public static string Quote(string value)
    {
        if (!value.Contains('\'', StringComparison.Ordinal))
        {
            return $"'{value}'";
        }

        if (!value.Contains('"', StringComparison.Ordinal))
        {
            return $"\"{value}\"";
        }

        throw new ArgumentException("Values containing both single and double quotes are not supported in event log filters.");
    }

    public static string LevelName(byte? level) => level switch
    {
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        4 or 0 => "Information",
        5 => "Verbose",
        null => "Information",
        _ => $"Level {level}",
    };
}

using System.Text;
using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Iis.Logs;

public sealed record StatusCount(int Status, long Count);

public sealed record PathCount(string Path, int Status, long Count, DateTimeOffset LastSeen);

public sealed record ClientCount(string ClientIp, long Count);

public sealed record LoggedRequest(DateTimeOffset Time, string? Method, string? Path, string? Query, int Status, int SubStatus, long Win32Status, int? TimeTakenMs, string? ClientIp, string? UserAgent);

public sealed record IisLogSummary(
    string Site,
    string LogDirectory,
    DateTimeOffset Since,
    long Requests,
    long LinesScanned,
    bool Truncated,
    IReadOnlyDictionary<string, long> StatusClasses,
    IReadOnlyList<StatusCount> Statuses,
    IReadOnlyList<PathCount> TopServerErrors,
    IReadOnlyList<PathCount> TopClientErrors,
    IReadOnlyList<LoggedRequest> Slowest,
    IReadOnlyList<ClientCount> TopClients,
    string Note);

public sealed record IisLogQueryResult(string Site, string LogDirectory, DateTimeOffset Since, long LinesScanned, bool Truncated, long Matched, IReadOnlyList<LoggedRequest> Requests, string Note);

/// <summary>Filters applied by iis_logs_query.</summary>
public sealed record IisLogFilter(int? StatusMin, int? StatusMax, string? PathContains, string? ClientIp, int? MinTimeTakenMs, string? Method)
{
    public bool Matches(W3cEntry e) =>
        (StatusMin is null || e.Status >= StatusMin)
        && (StatusMax is null || e.Status <= StatusMax)
        && (PathContains is null || (e.UriStem?.Contains(PathContains, StringComparison.OrdinalIgnoreCase) ?? false))
        && (ClientIp is null || string.Equals(e.ClientIp, ClientIp, StringComparison.OrdinalIgnoreCase))
        && (MinTimeTakenMs is null || (e.TimeTakenMs ?? 0) >= MinTimeTakenMs)
        && (Method is null || string.Equals(e.Method, Method, StringComparison.OrdinalIgnoreCase));
}

/// <summary>Streams W3C log entries for a time window, oldest first, sharing the files with IIS.</summary>
public sealed class IisLogReader
{
    public const string FlushNote = "IIS buffers log writes, so requests from roughly the last minute may not be in the files yet. Times are shown in server local time.";

    public const long DefaultLineLimit = 2_000_000;

    public IEnumerable<W3cEntry> Read(string directory, DateTime sinceUtc, long lineLimit, Action<long, bool> onFinished)
    {
        if (!Directory.Exists(directory))
        {
            throw new McpException($"The log directory '{directory}' does not exist (logging may be disabled, or the site has not served a request yet).");
        }

        var files = new DirectoryInfo(directory)
            .EnumerateFiles("*.log")
            .Where(f => f.LastWriteTimeUtc >= sinceUtc)
            .OrderBy(f => f.LastWriteTimeUtc)
            .ToList();

        long lines = 0;
        var truncated = false;
        foreach (var file in files)
        {
            var parser = new W3cLogParser();
            using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            while (reader.ReadLine() is { } line)
            {
                if (++lines > lineLimit)
                {
                    truncated = true;
                    break;
                }

                if (parser.Parse(line) is { } entry && entry.TimeUtc >= sinceUtc)
                {
                    yield return entry;
                }
            }

            if (truncated)
            {
                break;
            }
        }

        onFinished(Math.Min(lines, lineLimit), truncated);
    }

    public static IisLogSummary Summarize(string site, string directory, IEnumerable<W3cEntry> entries, DateTime sinceUtc, Func<(long Lines, bool Truncated)> scanState, int top = 10)
    {
        long requests = 0;
        var classes = new Dictionary<string, long>(StringComparer.Ordinal) { ["2xx"] = 0, ["3xx"] = 0, ["4xx"] = 0, ["5xx"] = 0 };
        var statuses = new Dictionary<int, long>();
        var serverErrors = new Dictionary<(string Path, int Status), (long Count, DateTime Last)>();
        var clientErrors = new Dictionary<(string Path, int Status), (long Count, DateTime Last)>();
        var clients = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        var slowest = new PriorityQueue<W3cEntry, int>();

        foreach (var entry in entries)
        {
            requests++;
            var statusClass = entry.Status / 100;
            if (statusClass is >= 2 and <= 5)
            {
                classes[$"{statusClass}xx"]++;
            }

            statuses[entry.Status] = statuses.GetValueOrDefault(entry.Status) + 1;

            var path = entry.UriStem ?? "(none)";
            if (statusClass == 5)
            {
                Count(serverErrors, (path, entry.Status), entry.TimeUtc);
            }
            else if (statusClass == 4)
            {
                Count(clientErrors, (path, entry.Status), entry.TimeUtc);
            }

            if (entry.ClientIp is { } ip)
            {
                clients[ip] = clients.GetValueOrDefault(ip) + 1;
            }

            if (entry.TimeTakenMs is { } taken)
            {
                slowest.Enqueue(entry, taken);
                if (slowest.Count > top)
                {
                    slowest.Dequeue();
                }
            }
        }

        var (lines, truncated) = scanState();
        var slow = new List<LoggedRequest>();
        while (slowest.TryDequeue(out var e, out _))
        {
            slow.Add(ToRequest(e));
        }

        slow.Reverse();

        return new IisLogSummary(
            site,
            directory,
            Local(sinceUtc),
            requests,
            lines,
            truncated,
            classes,
            statuses.OrderByDescending(s => s.Value).Select(s => new StatusCount(s.Key, s.Value)).ToList(),
            TopPaths(serverErrors, top),
            TopPaths(clientErrors, top),
            slow,
            clients.OrderByDescending(c => c.Value).Take(top).Select(c => new ClientCount(c.Key, c.Value)).ToList(),
            FlushNote);
    }

    public static LoggedRequest ToRequest(W3cEntry e) =>
        new(Local(e.TimeUtc), e.Method, e.UriStem, e.UriQuery, e.Status, e.SubStatus, e.Win32Status, e.TimeTakenMs, e.ClientIp, e.UserAgent);

    public static DateTimeOffset Local(DateTime utc) => new DateTimeOffset(DateTime.SpecifyKind(utc, DateTimeKind.Utc)).ToLocalTime();

    private static void Count(Dictionary<(string Path, int Status), (long Count, DateTime Last)> map, (string, int) key, DateTime time)
    {
        var current = map.GetValueOrDefault(key);
        map[key] = (current.Count + 1, time > current.Last ? time : current.Last);
    }

    private static List<PathCount> TopPaths(Dictionary<(string Path, int Status), (long Count, DateTime Last)> map, int top) =>
        map.OrderByDescending(p => p.Value.Count)
            .Take(top)
            .Select(p => new PathCount(p.Key.Path, p.Key.Status, p.Value.Count, Local(p.Value.Last)))
            .ToList();
}

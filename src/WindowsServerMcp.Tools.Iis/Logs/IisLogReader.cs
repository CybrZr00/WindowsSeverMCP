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

    /// <summary>
    /// Entries logged at or after <paramref name="sinceUtc"/>. Each file is entered at the window rather than read
    /// from the top, and when the window holds more than <paramref name="lineLimit"/> lines the oldest are dropped,
    /// so the newest requests are always there (truncated is then reported through <paramref name="onFinished"/>).
    /// </summary>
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

        var (segments, truncated) = Plan(files, sinceUtc, lineLimit);

        long lines = 0;
        foreach (var (file, start) in segments)
        {
            using var stream = Open(file.FullName);
            var parser = new W3cLogParser();
            if (start > 0 && W3cLogSeek.FieldsDirectiveBefore(stream, start) is { } fields)
            {
                parser.Parse(fields);
            }

            stream.Position = start;
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: start == 0);
            while (reader.ReadLine() is { } line)
            {
                lines++;
                if (parser.Parse(line) is { } entry && entry.TimeUtc >= sinceUtc)
                {
                    yield return entry;
                }
            }
        }

        onFinished(lines, truncated);
    }

    /// <summary>Where to start in each file: at the window, and for the oldest kept file late enough to stay within the limit.</summary>
    internal static (List<(FileInfo File, long Start)> Segments, bool Truncated) Plan(IReadOnlyList<FileInfo> files, DateTime sinceUtc, long lineLimit)
    {
        var ranges = new List<(FileInfo File, long Start, long End)>(files.Count);
        foreach (var file in files)
        {
            using var stream = Open(file.FullName);
            ranges.Add((file, W3cLogSeek.FindWindowStart(stream, sinceUtc), stream.Length));
        }

        var budget = lineLimit;
        var truncated = false;
        var first = 0;
        for (var i = ranges.Count - 1; i >= 0; i--)
        {
            using var stream = Open(ranges[i].File.FullName);
            var (offset, count, cut) = W3cLogSeek.KeepLast(stream, ranges[i].Start, ranges[i].End, budget);
            budget -= count;
            if (cut || (budget <= 0 && i > 0))
            {
                ranges[i] = (ranges[i].File, offset, ranges[i].End);
                truncated = true;
                first = i;
                break;
            }
        }

        return (ranges.Skip(first).Select(r => (r.File, r.Start)).ToList(), truncated);
    }

    private static FileStream Open(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.None);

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

using System.Globalization;
using System.Text;
using Microsoft.Win32;

namespace WindowsServerMcp.Tools.Iis.Logs;

/// <summary>One line of the HTTP.sys error log: requests and connections that failed before IIS saw them.</summary>
public sealed record HttpErrEntry(
    DateTimeOffset Time,
    string? ClientIp,
    int? ClientPort,
    string? ServerIp,
    int? ServerPort,
    string? Method,
    string? Uri,
    int? Status,
    long? SiteId,
    string? Site,
    string Reason,
    string? Queue);

public sealed record ReasonCount(string Reason, long Count, string? Meaning);

public sealed record SiteErrorCount(string Site, long Count);

public sealed record HttpErrLogResult(
    string Directory,
    DateTimeOffset Since,
    int FilesRead,
    long LinesRead,
    long Matched,
    IReadOnlyList<ReasonCount> ByReason,
    IReadOnlyList<SiteErrorCount> BySite,
    IReadOnlyList<HttpErrEntry> Entries,
    string Note);

/// <summary>Filters for iis_httperr_log; site is matched against the IIS site ID HTTP.sys logs.</summary>
public sealed record HttpErrFilter(long? SiteId, string? Reason, string? ClientIp)
{
    public bool Matches(HttpErrEntry e) =>
        (SiteId is null || e.SiteId == SiteId)
        && (Reason is null || e.Reason.Equals(Reason, StringComparison.OrdinalIgnoreCase))
        && (ClientIp is null || string.Equals(e.ClientIp, ClientIp, StringComparison.OrdinalIgnoreCase));
}

/// <summary>
/// Stateful parser for httperr*.log, which is W3C-like: a <c>#Fields:</c> directive maps the columns, times
/// are UTC, and the reason phrase is always present.
/// </summary>
public sealed class HttpErrParser
{
    public static readonly string[] DefaultFields =
    [
        "date", "time", "c-ip", "c-port", "s-ip", "s-port", "cs-version", "cs-method", "cs-uri", "streamid",
        "sc-status", "s-siteid", "s-reason", "s-queuename",
    ];

    private string[] _fields = DefaultFields;
    private Dictionary<string, int> _index = Map(DefaultFields);

    public HttpErrEntry? Parse(string line, Func<long, string?> siteName)
    {
        if (line.Length == 0)
        {
            return null;
        }

        if (line[0] == '#')
        {
            if (line.StartsWith("#Fields:", StringComparison.Ordinal))
            {
                _fields = line[8..].Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                _index = Map(_fields);
            }

            return null;
        }

        var parts = line.Split(' ');
        if (parts.Length != _fields.Length
            || Value(parts, "date") is not { } date || Value(parts, "time") is not { } time
            || !DateTime.TryParseExact($"{date} {time}", "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var utc))
        {
            return null;
        }

        var siteId = Value(parts, "s-siteid") is { } id && long.TryParse(id, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : (long?)null;
        return new HttpErrEntry(
            IisLogReader.Local(utc),
            Value(parts, "c-ip"),
            Int(parts, "c-port"),
            Value(parts, "s-ip"),
            Int(parts, "s-port"),
            Value(parts, "cs-method"),
            Value(parts, "cs-uri"),
            Int(parts, "sc-status"),
            siteId,
            siteId is { } known ? siteName(known) : null,
            Value(parts, "s-reason") ?? "-",
            Value(parts, "s-queuename"));
    }

    private static Dictionary<string, int> Map(string[] fields)
    {
        var map = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < fields.Length; i++)
        {
            map.TryAdd(fields[i], i);
        }

        return map;
    }

    private string? Value(string[] parts, string field) =>
        _index.TryGetValue(field, out var i) && parts[i] != "-" ? parts[i] : null;

    private int? Int(string[] parts, string field) =>
        Value(parts, field) is { } text && int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) ? value : null;
}

/// <summary>Reads the HTTP.sys error logs (HTTPERR), newest entries kept.</summary>
public static class HttpErrLog
{
    /// <summary>What the common reason phrases mean, from the HTTP Server API documentation, with what to check.</summary>
    public static readonly IReadOnlyDictionary<string, string> Meanings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["AppOffline"] = "503: the app pool was taken offline after application errors (usually rapid-fail protection stopped it).",
        ["AppPoolTimer"] = "503: the app pool process was too busy to take the request.",
        ["AppShutdown"] = "503: the application shut down by administrator policy.",
        ["BadRequest"] = "400: the request could not be parsed.",
        ["Connection_Abandoned_By_AppPool"] = "The worker process crashed, recycled or closed its handle with this request pending.",
        ["Connection_Dropped"] = "The client disconnected before the response was logged; often harmless.",
        ["ConnLimit"] = "503: the site's connection limit was reached.",
        ["Disabled"] = "503: an administrator stopped the app pool.",
        ["EntityTooLarge"] = "The request body exceeded the allowed size.",
        ["FieldLength"] = "A header field was longer than HTTP.sys allows (MaxFieldLength).",
        ["Hostname"] = "400: the Host header could not be parsed.",
        ["Internal"] = "500 inside HTTP.sys.",
        ["N/A"] = "503 from an internal HTTP.sys error such as a failed memory allocation.",
        ["QueueFull"] = "503: the app pool's request queue was full (queueLength).",
        ["RequestLength"] = "The request headers were larger than HTTP.sys allows (MaxRequestBytes).",
        ["Timer_AppPool"] = "The request waited too long in the app pool queue: the app is too slow or hung.",
        ["Timer_ConnectionIdle"] = "An idle keep-alive connection timed out; normal.",
        ["Timer_EntityBody"] = "The client stopped sending the request body.",
        ["Timer_HeaderWait"] = "The client took over two minutes to send headers.",
        ["Timer_MinBytesPerSecond"] = "The client read the response slower than the minimum rate (150 bytes a second by default).",
        ["URL"] = "400: the URL could not be parsed.",
        ["URL_Length"] = "The URL exceeded the maximum allowed size.",
        ["Verb"] = "400: the HTTP method could not be parsed.",
        ["Version_N/S"] = "505: the HTTP version is not supported.",
    };

    /// <summary>The HTTPERR folder: ErrorLoggingDir (default %SystemRoot%\System32\LogFiles) plus HTTPERR.</summary>
    public static string Directory()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\HTTP\Parameters");
        var configured = key?.GetValue("ErrorLoggingDir") as string;
        var root = string.IsNullOrWhiteSpace(configured) ? @"%SystemRoot%\System32\LogFiles" : configured;
        return Path.Combine(Environment.ExpandEnvironmentVariables(root), "HTTPERR");
    }

    public static HttpErrLogResult Read(string directory, DateTime sinceUtc, HttpErrFilter filter, Func<long, string?> siteName, int max)
    {
        if (!System.IO.Directory.Exists(directory))
        {
            return new HttpErrLogResult(directory, IisLogReader.Local(sinceUtc), 0, 0, 0, [], [], [],
                "The HTTPERR folder does not exist: HTTP.sys has logged no errors, or error logging is off (EnableErrorLogging).");
        }

        // Files roll over by size, so any written to since the window opened can hold matches; read oldest first.
        var files = new DirectoryInfo(directory).EnumerateFiles("httperr*.log")
            .Where(f => f.LastWriteTimeUtc >= sinceUtc)
            .OrderBy(f => f.LastWriteTimeUtc)
            .ToList();

        long lines = 0, matched = 0;
        var reasons = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        var sites = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        var newest = new Queue<HttpErrEntry>(max);
        foreach (var file in files)
        {
            var parser = new HttpErrParser();
            using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            while (reader.ReadLine() is { } line)
            {
                lines++;
                if (parser.Parse(line, siteName) is not { } entry || entry.Time.UtcDateTime < sinceUtc || !filter.Matches(entry))
                {
                    continue;
                }

                matched++;
                reasons[entry.Reason] = reasons.GetValueOrDefault(entry.Reason) + 1;
                var site = entry.Site ?? (entry.SiteId is { } id ? $"site id {id}" : "(no site)");
                sites[site] = sites.GetValueOrDefault(site) + 1;
                if (newest.Count == max)
                {
                    newest.Dequeue();
                }

                newest.Enqueue(entry);
            }
        }

        return new HttpErrLogResult(
            directory,
            IisLogReader.Local(sinceUtc),
            files.Count,
            lines,
            matched,
            [.. reasons.OrderByDescending(r => r.Value).Select(r => new ReasonCount(r.Key, r.Value, Meanings.GetValueOrDefault(r.Key)))],
            [.. sites.OrderByDescending(s => s.Value).Select(s => new SiteErrorCount(s.Key, s.Value))],
            [.. newest.Reverse()],
            "HTTP.sys logs here what never reached IIS (or what IIS abandoned): 503s from stopped or overloaded app pools, malformed requests, " +
            "and timed-out or dropped connections. Timer_ConnectionIdle and Connection_Dropped are usually normal. Times are server local time.");
    }
}

using System.Globalization;

namespace WindowsServerMcp.Tools.Iis.Logs;

/// <summary>One request line from an IIS W3C log. Times are UTC, as IIS writes them.</summary>
public sealed record W3cEntry(
    DateTime TimeUtc,
    string? Method,
    string? UriStem,
    string? UriQuery,
    int? ServerPort,
    string? Username,
    string? ClientIp,
    string? UserAgent,
    string? Referer,
    string? Host,
    int Status,
    int SubStatus,
    long Win32Status,
    int? TimeTakenMs);

/// <summary>
/// Stateful W3C parser: a <c>#Fields:</c> directive (repeated after every IIS restart, and
/// possibly with a different field set) re-maps the columns for the lines that follow.
/// </summary>
public sealed class W3cLogParser
{
    public static readonly string[] DefaultFields =
    [
        "date", "time", "s-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "s-port", "cs-username", "c-ip",
        "cs(User-Agent)", "cs(Referer)", "sc-status", "sc-substatus", "sc-win32-status", "time-taken",
    ];

    private int _fieldCount;
    private int _date = -1, _time = -1, _method = -1, _stem = -1, _query = -1, _port = -1, _user = -1, _client = -1,
        _agent = -1, _referer = -1, _host = -1, _status = -1, _subStatus = -1, _win32 = -1, _timeTaken = -1;

    public W3cLogParser() => SetFields(DefaultFields);

    public IReadOnlyList<string> Fields { get; private set; } = DefaultFields;

    /// <summary>Returns an entry for a request line; null for directives, blanks and malformed lines.</summary>
    public W3cEntry? Parse(string line)
    {
        if (line.Length == 0)
        {
            return null;
        }

        if (line[0] == '#')
        {
            if (line.StartsWith("#Fields:", StringComparison.Ordinal))
            {
                SetFields(line[8..].Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            }

            return null;
        }

        var parts = line.Split(' ');
        if (parts.Length != _fieldCount || _date < 0 || _time < 0 || _status < 0)
        {
            return null;
        }

        if (!DateTime.TryParseExact($"{parts[_date]} {parts[_time]}", "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time))
        {
            return null;
        }

        if (!int.TryParse(parts[_status], NumberStyles.Integer, CultureInfo.InvariantCulture, out var status))
        {
            return null;
        }

        return new W3cEntry(
            TimeUtc: time,
            Method: Value(parts, _method),
            UriStem: Value(parts, _stem),
            UriQuery: Value(parts, _query),
            ServerPort: Int(parts, _port),
            Username: Value(parts, _user),
            ClientIp: Value(parts, _client),
            UserAgent: Value(parts, _agent)?.Replace('+', ' '),
            Referer: Value(parts, _referer),
            Host: Value(parts, _host),
            Status: status,
            SubStatus: Int(parts, _subStatus) ?? 0,
            Win32Status: _win32 >= 0 && long.TryParse(parts[_win32], NumberStyles.Integer, CultureInfo.InvariantCulture, out var w) ? w : 0,
            TimeTakenMs: Int(parts, _timeTaken));
    }

    private void SetFields(string[] fields)
    {
        Fields = fields;
        _fieldCount = fields.Length;
        int Index(string name) => Array.FindIndex(fields, f => f.Equals(name, StringComparison.OrdinalIgnoreCase));
        _date = Index("date");
        _time = Index("time");
        _method = Index("cs-method");
        _stem = Index("cs-uri-stem");
        _query = Index("cs-uri-query");
        _port = Index("s-port");
        _user = Index("cs-username");
        _client = Index("c-ip");
        _agent = Index("cs(User-Agent)");
        _referer = Index("cs(Referer)");
        _host = Index("cs-host");
        _status = Index("sc-status");
        _subStatus = Index("sc-substatus");
        _win32 = Index("sc-win32-status");
        _timeTaken = Index("time-taken");
    }

    private static string? Value(string[] parts, int index) => index < 0 || parts[index] == "-" ? null : parts[index];

    private static int? Int(string[] parts, int index) =>
        index >= 0 && int.TryParse(parts[index], NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) ? value : null;
}

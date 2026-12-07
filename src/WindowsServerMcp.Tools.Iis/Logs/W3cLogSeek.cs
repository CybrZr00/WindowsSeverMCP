using System.Globalization;
using System.Text;

namespace WindowsServerMcp.Tools.Iis.Logs;

/// <summary>
/// Byte-level helpers that let the reader start near a time window instead of at the top of a daily file,
/// and keep the newest lines when the window holds more than the line limit. W3C lines are written in
/// (nearly) time order, which is all the binary search needs; any line it cannot read makes it fall back
/// towards the start of the file, so the worst case is the old behaviour, never a missed request.
/// </summary>
internal static class W3cLogSeek
{
    private const int Chunk = 64 * 1024;

    /// <summary>The offset of a line start at or before the first request logged at or after <paramref name="sinceUtc"/>.</summary>
    public static long FindWindowStart(Stream stream, DateTime sinceUtc)
    {
        // Narrow to 8 KB (about a hundred lines read before the window); each step reads only one line.
        long lo = 0, hi = stream.Length;
        while (hi - lo > 8 * 1024)
        {
            var mid = lo + ((hi - lo) / 2);
            var time = FirstRequestTimeAfter(stream, mid);
            if (time is { } t && t < sinceUtc)
            {
                lo = mid;
            }
            else
            {
                hi = mid; // in the window, or unreadable: look earlier
            }
        }

        // The first whole line after lo is older than the window (or lo is 0), so starting there misses nothing.
        return lo == 0 ? 0 : NextLineStart(stream, lo);
    }

    /// <summary>
    /// The start of the last <paramref name="maxLines"/> lines in [start, end). When there are no more than
    /// that, returns start, the number of lines, and false.
    /// </summary>
    public static (long Offset, long Lines, bool Cut) KeepLast(Stream stream, long start, long end, long maxLines)
    {
        if (end <= start)
        {
            return (start, 0, false);
        }

        if (maxLines <= 0)
        {
            return (end, 0, true);
        }

        var buffer = new byte[Chunk];
        var skipFinalNewline = ByteAt(stream, end - 1) == '\n'; // it ends the last line rather than starting another
        long newlines = 0;
        var position = end;
        while (position > start)
        {
            var size = (int)Math.Min(Chunk, position - start);
            position -= size;
            stream.Position = position;
            stream.ReadExactly(buffer, 0, size);
            for (var i = size - 1; i >= 0; i--)
            {
                if (buffer[i] != '\n')
                {
                    continue;
                }

                if (skipFinalNewline)
                {
                    skipFinalNewline = false;
                    continue;
                }

                if (++newlines == maxLines)
                {
                    return (position + i + 1, maxLines, true);
                }
            }
        }

        return (start, newlines + 1, false);
    }

    /// <summary>The last <c>#Fields:</c> directive before <paramref name="offset"/>, so columns map correctly when reading starts mid-file.</summary>
    public static string? FieldsDirectiveBefore(Stream stream, long offset)
    {
        const string marker = "#Fields:";
        var buffer = new byte[Chunk + marker.Length];
        var position = Math.Min(offset, stream.Length);
        while (position > 0)
        {
            // Overlap chunks by the marker length so a directive split across two reads is still found.
            var size = (int)Math.Min(Chunk, position);
            var start = position - size;
            var length = (int)Math.Min(size + marker.Length, stream.Length - start);
            stream.Position = start;
            stream.ReadExactly(buffer, 0, length);
            var text = Encoding.Latin1.GetString(buffer, 0, length);
            for (var index = text.LastIndexOf(marker, StringComparison.Ordinal); index >= 0; index = index == 0 ? -1 : text.LastIndexOf(marker, index - 1, StringComparison.Ordinal))
            {
                var absolute = start + index;
                if (absolute < offset && (absolute == 0 || (index > 0 ? text[index - 1] == '\n' : ByteAt(stream, absolute - 1) == '\n')))
                {
                    return ReadLineAt(stream, absolute);
                }
            }

            position = start;
        }

        return null;
    }

    internal static DateTime? FirstRequestTimeAfter(Stream stream, long offset)
    {
        stream.Position = offset == 0 ? 0 : NextLineStart(stream, offset);
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, Chunk, leaveOpen: true);
        for (var read = 0; read < 64 && reader.ReadLine() is { } line; read++)
        {
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            return LineTime(line);
        }

        return null;
    }

    /// <summary>
    /// The timestamp of a request line: IIS always writes the date and time columns side by side (first, unless
    /// they were deselected), so look for that pair rather than trusting a column map this far into the file.
    /// </summary>
    internal static DateTime? LineTime(string line)
    {
        var tokens = line.Split(' ');
        for (var i = 0; i + 1 < tokens.Length; i++)
        {
            if (tokens[i].Length == 10 && tokens[i + 1].Length == 8
                && DateTime.TryParseExact($"{tokens[i]} {tokens[i + 1]}", "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time))
            {
                return time;
            }
        }

        return null;
    }

    private static long NextLineStart(Stream stream, long offset)
    {
        var buffer = new byte[4096];
        var position = offset;
        stream.Position = offset;
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            var index = Array.IndexOf(buffer, (byte)'\n', 0, read);
            if (index >= 0)
            {
                return position + index + 1;
            }

            position += read;
        }

        return stream.Length;
    }

    private static int ByteAt(Stream stream, long offset)
    {
        stream.Position = offset;
        return stream.ReadByte();
    }

    private static string ReadLineAt(Stream stream, long offset)
    {
        stream.Position = offset;
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, 4096, leaveOpen: true);
        return reader.ReadLine() ?? string.Empty;
    }
}

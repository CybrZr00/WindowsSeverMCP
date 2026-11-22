using System.Text;

namespace WindowsServerMcp.Tools.Windows.Files;

/// <summary>Reads the last lines of a file that another process may still be writing (IIS, app logs).</summary>
public static class TailReader
{
    public static IReadOnlyList<string> ReadLastLines(string path, int lines, int maxBytes = 512 * 1024)
    {
        lines = Math.Clamp(lines, 1, 5000);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var start = Math.Max(0, stream.Length - maxBytes);
        stream.Seek(start, SeekOrigin.Begin);

        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        if (start > 0)
        {
            reader.ReadLine(); // drop the partial first line
        }

        var buffer = new Queue<string>(lines);
        while (reader.ReadLine() is { } line)
        {
            if (buffer.Count == lines)
            {
                buffer.Dequeue();
            }

            buffer.Enqueue(line);
        }

        return buffer.ToList();
    }
}

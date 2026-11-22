using System.Globalization;
using System.Text;

namespace WindowsServerMcp.Tools.Windows.Files;

public sealed record DiffResult(string Unified, int Added, int Removed)
{
    public bool HasChanges => Added > 0 || Removed > 0;
}

/// <summary>
/// A small unified-diff generator for previews. Common prefix and suffix are trimmed first (edits
/// are usually small); the middle uses an LCS table, or a plain remove-then-add block when it is too
/// big for that.
/// </summary>
public static class LineDiff
{
    private const long MaxCells = 4_000_000;

    private enum Op
    {
        Equal,
        Remove,
        Add,
    }

    public static DiffResult Unified(string before, string after, string name, int context = 3, int maxLines = 400)
    {
        var a = SplitLines(before);
        var b = SplitLines(after);

        var prefix = 0;
        while (prefix < a.Length && prefix < b.Length && a[prefix] == b[prefix])
        {
            prefix++;
        }

        var suffix = 0;
        while (suffix < a.Length - prefix && suffix < b.Length - prefix && a[a.Length - 1 - suffix] == b[b.Length - 1 - suffix])
        {
            suffix++;
        }

        var ops = new List<(Op Op, string Line)>(a.Length + b.Length);
        ops.AddRange(a.Take(prefix).Select(l => (Op.Equal, l)));
        ops.AddRange(Middle(a[prefix..(a.Length - suffix)], b[prefix..(b.Length - suffix)]));
        ops.AddRange(a.Skip(a.Length - suffix).Select(l => (Op.Equal, l)));

        var added = ops.Count(o => o.Op == Op.Add);
        var removed = ops.Count(o => o.Op == Op.Remove);
        if (added == 0 && removed == 0)
        {
            return new DiffResult(string.Empty, 0, 0);
        }

        return new DiffResult(Render(ops, name, context, maxLines), added, removed);
    }

    private static string[] SplitLines(string text) =>
        text.Length == 0 ? [] : text.Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd('\n').Split('\n');

    private static IEnumerable<(Op, string)> Middle(string[] a, string[] b)
    {
        if ((long)a.Length * b.Length > MaxCells)
        {
            return a.Select(l => (Op.Remove, l)).Concat(b.Select(l => (Op.Add, l)));
        }

        // lcs[i, j] = length of the LCS of a[i..] and b[j..]
        var lcs = new int[a.Length + 1, b.Length + 1];
        for (var i = a.Length - 1; i >= 0; i--)
        {
            for (var j = b.Length - 1; j >= 0; j--)
            {
                lcs[i, j] = a[i] == b[j] ? lcs[i + 1, j + 1] + 1 : Math.Max(lcs[i + 1, j], lcs[i, j + 1]);
            }
        }

        var result = new List<(Op, string)>();
        int x = 0, y = 0;
        while (x < a.Length && y < b.Length)
        {
            if (a[x] == b[y])
            {
                result.Add((Op.Equal, a[x]));
                x++;
                y++;
            }
            else if (lcs[x + 1, y] >= lcs[x, y + 1])
            {
                result.Add((Op.Remove, a[x++]));
            }
            else
            {
                result.Add((Op.Add, b[y++]));
            }
        }

        while (x < a.Length)
        {
            result.Add((Op.Remove, a[x++]));
        }

        while (y < b.Length)
        {
            result.Add((Op.Add, b[y++]));
        }

        return result;
    }

    private static string Render(List<(Op Op, string Line)> ops, string name, int context, int maxLines)
    {
        var output = new StringBuilder();
        output.Append("--- a/").AppendLine(name).Append("+++ b/").AppendLine(name);
        var written = 0;
        var total = ops.Count(o => o.Op != Op.Equal);

        var index = 0;
        while (index < ops.Count)
        {
            // Find the next change, then the extent of the hunk (changes separated by <= 2*context equal lines).
            while (index < ops.Count && ops[index].Op == Op.Equal)
            {
                index++;
            }

            if (index >= ops.Count)
            {
                break;
            }

            var start = Math.Max(0, index - context);
            var end = index;
            var lastChange = index;
            while (end < ops.Count)
            {
                if (ops[end].Op != Op.Equal)
                {
                    lastChange = end;
                }
                else if (end - lastChange > context * 2)
                {
                    break;
                }

                end++;
            }

            end = Math.Min(ops.Count, lastChange + context + 1);

            var (oldStart, newStart) = LineNumbers(ops, start);
            var oldCount = ops.Skip(start).Take(end - start).Count(o => o.Op != Op.Add);
            var newCount = ops.Skip(start).Take(end - start).Count(o => o.Op != Op.Remove);
            output.AppendLine(CultureInfo.InvariantCulture, $"@@ -{oldStart},{oldCount} +{newStart},{newCount} @@");

            for (var i = start; i < end; i++)
            {
                if (written >= maxLines)
                {
                    output.AppendLine(CultureInfo.InvariantCulture, $"… diff truncated ({total} changed lines in total)");
                    return output.ToString();
                }

                var (op, line) = ops[i];
                output.Append(op switch { Op.Add => '+', Op.Remove => '-', _ => ' ' }).AppendLine(line);
                written++;
            }

            index = end;
        }

        return output.ToString();
    }

    private static (int Old, int New) LineNumbers(List<(Op Op, string Line)> ops, int upTo)
    {
        int oldLine = 1, newLine = 1;
        for (var i = 0; i < upTo; i++)
        {
            if (ops[i].Op != Op.Add)
            {
                oldLine++;
            }

            if (ops[i].Op != Op.Remove)
            {
                newLine++;
            }
        }

        return (oldLine, newLine);
    }
}

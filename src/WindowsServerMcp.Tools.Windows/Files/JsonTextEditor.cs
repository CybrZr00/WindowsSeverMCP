using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Windows.Files;

public sealed record JsonEditResult(string Text, string? OldValue, string NewValue, bool Created, bool ValueTreatedAsString);

/// <summary>One key's change in a batch edit. NewValue is null when the key was removed.</summary>
public sealed record JsonKeyChange(string Key, string? OldValue, string? NewValue, bool Created, bool ValueTreatedAsString)
{
    public bool Removed => NewValue is null;
}

/// <summary>
/// Changes values in a JSON (or JSON-with-comments) document by editing its text in place: the
/// reader finds the byte range of the value at a pointer and only those bytes are replaced, so
/// comments, property order, spacing and line endings elsewhere are untouched. New properties
/// (createMissing) are inserted with the indentation of their siblings, array items can be appended
/// ("-" or the next index), and keys can be removed with their comma.
/// Keys match case-insensitively, as .NET configuration does; a key that appears twice (in any case)
/// on the path is refused, because ASP.NET Core will not load such a file.
/// </summary>
public static class JsonTextEditor
{
    private static readonly JsonReaderOptions ReaderOptions = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };
    private static readonly JsonDocumentOptions DocumentOptions = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    /// <summary>
    /// Accepts an RFC 6901 pointer (<c>/Logging/LogLevel/Default</c>, with ~0 and ~1 escapes) or a
    /// configuration key (<c>Logging:LogLevel:Default</c>).
    /// </summary>
    public static IReadOnlyList<string> ParsePointer(string key)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            throw new McpException("A key is required, e.g. /Logging/LogLevel/Default or Logging:LogLevel:Default.");
        }

        var text = key.Trim();
        string[] segments = text.StartsWith('/')
            ? text[1..].Split('/').Select(s => s.Replace("~1", "/", StringComparison.Ordinal).Replace("~0", "~", StringComparison.Ordinal)).ToArray()
            : text.Contains(':', StringComparison.Ordinal) ? text.Split(':')
            : text.Split('/');

        if (segments.Length == 0 || segments.Any(s => s.Length == 0))
        {
            throw new McpException($"'{key}' is not a valid key: it has an empty segment.");
        }

        return segments;
    }

    public static JsonEditResult SetValue(string json, string key, string newValueJson, bool createMissing)
    {
        var (node, asString) = ParseValue(newValueJson);
        return SetValue(json, key, node, createMissing, asString);
    }

    public static JsonEditResult SetValue(string json, string key, JsonNode? node, bool createMissing, bool valueTreatedAsString = false)
    {
        var segments = ParsePointer(key);
        var asString = valueTreatedAsString;
        var bytes = Encoding.UTF8.GetBytes(json);
        var newLine = TextFileCodec.DetectNewLine(json);
        var unit = DetectIndentUnit(json);

        var location = Find(bytes, segments);
        string edited;
        string? oldValue = null;
        var created = false;

        switch (location)
        {
            case Found found:
                oldValue = Encoding.UTF8.GetString(bytes, (int)found.Start, (int)(found.End - found.Start));
                var valueText = Format(node, IndentOfLine(bytes, found.Start), unit, newLine);
                edited = Splice(bytes, found.Start, found.End, valueText);
                break;

            case Missing missing when createMissing:
                created = true;
                edited = Insert(bytes, missing, segments, node, unit, newLine);
                break;

            case MissingItem item when createMissing:
                created = true;
                edited = InsertItem(bytes, item, node, unit, newLine);
                break;

            case Missing or MissingItem:
                throw new McpException($"'{key}' does not exist in the file. Pass createMissing=true to add it.");

            default:
                throw new InvalidOperationException();
        }

        Verify(edited, AppendTarget(segments, location), node);
        return new JsonEditResult(edited, oldValue, node?.ToJsonString(Compact) ?? "null", created, asString);
    }

    /// <summary>Removes a property (or array item) together with its comma; comments around it stay.</summary>
    public static (string Text, string OldValue) Remove(string json, string key)
    {
        var segments = ParsePointer(key);
        if (segments[^1] == "-")
        {
            throw new McpException($"'{key}' names the end of an array, not an item; give the item's index to remove it.");
        }

        var bytes = Encoding.UTF8.GetBytes(json);
        if (Find(bytes, segments) is not Found found)
        {
            throw new McpException($"'{key}' does not exist in the file, so there is nothing to remove.");
        }

        var oldValue = Encoding.UTF8.GetString(bytes, (int)found.Start, (int)(found.End - found.Start));
        var next = SkipTrivia(bytes, found.End);
        string edited;
        if (next < bytes.Length && bytes[next] == (byte)',')
        {
            // A member followed by a comma: take the comma with it.
            edited = Cut(bytes, WholeLines(bytes, found.MemberStart, next + 1));
        }
        else if (found.PreviousEnd is { } previousEnd && SkipTrivia(bytes, previousEnd) is var comma && comma < bytes.Length && bytes[comma] == (byte)',')
        {
            // The last member: drop the comma after the one before it instead, leaving any comment there alone.
            edited = Cut(bytes, (comma, comma + 1), WholeLines(bytes, found.MemberStart, found.End));
        }
        else
        {
            edited = Cut(bytes, WholeLines(bytes, found.MemberStart, found.End));
        }

        JsonNode? parentAfter;
        try
        {
            parentAfter = Navigate(JsonNode.Parse(edited, documentOptions: DocumentOptions), segments.SkipLast(1));
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException($"Removing '{key}' produced invalid JSON ({ex.Message}); nothing was written.", ex);
        }

        // An array closes up, so the index still exists afterwards: check the array got one shorter instead.
        var gone = Navigate(JsonNode.Parse(json, documentOptions: DocumentOptions), segments.SkipLast(1)) is JsonArray parentBefore
            ? parentAfter is JsonArray shorter && shorter.Count == parentBefore.Count - 1
            : Find(Encoding.UTF8.GetBytes(edited), segments) is not Found;
        if (!gone)
        {
            throw new InvalidOperationException($"'{key}' is still there after removing it; nothing was written.");
        }

        return (edited, oldValue);
    }

    /// <summary>
    /// Applies several sets and removes to one document, in order, each on the result of the last. Keys may
    /// not repeat or overlap (A and A:B), so the outcome does not depend on the order they were given in.
    /// </summary>
    public static (string Text, IReadOnlyList<JsonKeyChange> Changes) Edit(string json, IReadOnlyList<(string Key, JsonNode? Value)> set, IReadOnlyList<string> remove, bool createMissing)
    {
        var keys = set.Select(s => s.Key).Concat(remove).ToList();
        if (keys.Count == 0)
        {
            throw new McpException("Nothing to do: give at least one key to set or remove.");
        }

        var paths = keys.Select(k => (Key: k, Path: ParsePointer(k))).ToList();
        for (var i = 0; i < paths.Count; i++)
        {
            for (var j = i + 1; j < paths.Count; j++)
            {
                if (IsPrefix(paths[i].Path, paths[j].Path) || IsPrefix(paths[j].Path, paths[i].Path))
                {
                    throw new McpException($"'{paths[i].Key}' and '{paths[j].Key}' overlap (the same setting, or one inside the other). Give each setting once.");
                }
            }
        }

        var text = json;
        var changes = new List<JsonKeyChange>(keys.Count);
        foreach (var (key, value) in set)
        {
            var result = SetValue(text, key, value, createMissing);
            text = result.Text;
            changes.Add(new JsonKeyChange(key, result.OldValue, result.NewValue, result.Created, result.ValueTreatedAsString));
        }

        foreach (var key in remove)
        {
            var (edited, oldValue) = Remove(text, key);
            text = edited;
            changes.Add(new JsonKeyChange(key, oldValue, null, false, false));
        }

        return (text, changes);
    }

    /// <summary>True when the key exists in the document (matched case-insensitively).</summary>
    public static bool Contains(string json, string key)
    {
        try
        {
            return Find(Encoding.UTF8.GetBytes(json), ParsePointer(key)) is Found;
        }
        catch (McpException)
        {
            return false; // e.g. a path that runs into a single value
        }
    }

    private static bool IsPrefix(IReadOnlyList<string> shorter, IReadOnlyList<string> longer) =>
        shorter.Count <= longer.Count && shorter.Select((s, i) => string.Equals(s, longer[i], StringComparison.OrdinalIgnoreCase)).All(x => x);

    private static Location Find(byte[] bytes, IReadOnlyList<string> segments)
    {
        try
        {
            var reader = new Utf8JsonReader(bytes, ReaderOptions);
            if (!reader.Read())
            {
                throw new McpException("The file is empty.");
            }

            return Locate(ref reader, segments, 0, 0, null);
        }
        catch (JsonException ex)
        {
            throw new McpException($"The file is not valid JSON (line {ex.LineNumber + 1}): {ex.Message}");
        }
    }

    /// <summary>For an append, the index the new item ends up at, so Verify can find it.</summary>
    private static IReadOnlyList<string> AppendTarget(IReadOnlyList<string> segments, Location location) =>
        location is MissingItem item ? [.. segments.Take(segments.Count - 1), item.Count.ToString(System.Globalization.CultureInfo.InvariantCulture)] : segments;

    private abstract record Location;

    /// <param name="MemberStart">Where the property name (or, in an array, the item) starts.</param>
    /// <param name="PreviousEnd">Where the previous member's value ends, if there is one.</param>
    private sealed record Found(long Start, long End, long MemberStart, long? PreviousEnd) : Location;

    /// <summary>An array append: "-" or the index just past the end.</summary>
    private sealed record MissingItem(long ArrayStart, long ArrayEnd, long? LastValueEnd, long? LastItemStart, int Count) : Location;

    /// <param name="Depth">Index of the first segment that does not exist.</param>
    /// <param name="ObjectStart">Offset of the '{' of the deepest existing object.</param>
    /// <param name="ObjectEnd">Offset of its '}'.</param>
    private sealed record Missing(int Depth, long ObjectStart, long ObjectEnd, long? LastValueEnd, long? LastPropertyStart) : Location;

    private static Location Locate(ref Utf8JsonReader reader, IReadOnlyList<string> segments, int depth, long memberStart, long? previousEnd)
    {
        if (depth == segments.Count)
        {
            var start = reader.TokenStartIndex;
            if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
            {
                reader.Skip();
            }

            return new Found(start, reader.BytesConsumed, depth == 0 ? start : memberStart, previousEnd);
        }

        switch (reader.TokenType)
        {
            case JsonTokenType.StartObject:
            {
                var objectStart = reader.TokenStartIndex;
                var match = default(Utf8JsonReader);
                var matches = new List<string>();
                long matchStart = 0;
                long? matchPrevious = null;
                long? lastValueEnd = null, lastPropertyStart = null;

                while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
                {
                    var propertyStart = reader.TokenStartIndex;
                    var name = reader.GetString()!;
                    if (string.Equals(name, segments[depth], StringComparison.OrdinalIgnoreCase))
                    {
                        if (matches.Count == 0)
                        {
                            match = reader; // copy of the reader state at this property
                            matchStart = propertyStart;
                            matchPrevious = lastValueEnd;
                        }

                        matches.Add(name);
                    }

                    reader.Read();
                    if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                    {
                        reader.Skip();
                    }

                    lastValueEnd = reader.BytesConsumed;
                    lastPropertyStart = propertyStart;
                }

                if (matches.Count > 1)
                {
                    throw new McpException(
                        $"{Path(segments, depth)} has '{segments[depth]}' {matches.Count} times ({string.Join(", ", matches.Select(m => $"\"{m}\""))}). " +
                        "Configuration keys are case-insensitive and ASP.NET Core refuses a file with duplicates, so fix that first (fs_replace_text).");
                }

                if (matches.Count == 1)
                {
                    match.Read();
                    return Locate(ref match, segments, depth + 1, matchStart, matchPrevious);
                }

                return new Missing(depth, objectStart, reader.TokenStartIndex, lastValueEnd, lastPropertyStart);
            }

            case JsonTokenType.StartArray:
            {
                var arrayStart = reader.TokenStartIndex;
                var append = segments[depth] == "-";
                if (!append && (!int.TryParse(segments[depth], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _) ))
                {
                    throw new McpException($"'{segments[depth]}' is not an array index (the value at {Path(segments, depth)} is an array). Use a number, or - to add to the end.");
                }

                var wanted = append ? -1 : int.Parse(segments[depth], System.Globalization.CultureInfo.InvariantCulture);
                var index = 0;
                long? lastValueEnd = null, lastItemStart = null;
                while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
                {
                    if (index == wanted)
                    {
                        return Locate(ref reader, segments, depth + 1, reader.TokenStartIndex, lastValueEnd);
                    }

                    lastItemStart = reader.TokenStartIndex;
                    if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                    {
                        reader.Skip();
                    }

                    lastValueEnd = reader.BytesConsumed;
                    index++;
                }

                if ((append || wanted == index) && depth == segments.Count - 1)
                {
                    return new MissingItem(arrayStart, reader.TokenStartIndex, lastValueEnd, lastItemStart, index);
                }

                throw new McpException(append || wanted == index
                    ? $"Items can only be added at the end of a key: {Path(segments, depth + 1)} does not exist yet."
                    : $"Index {wanted} is out of range: the array at {Path(segments, depth)} has {index} item(s). Use {index} or - to add one.");
            }

            default:
                throw new McpException($"{Path(segments, depth)} is a single value, not an object, so '{segments[depth]}' cannot be set inside it.");
        }
    }

    private static string Insert(byte[] bytes, Missing missing, IReadOnlyList<string> segments, JsonNode? node, string unit, string newLine)
    {
        // Build the value for the first missing name, nesting objects for any further missing segments.
        var value = node;
        for (var k = segments.Count - 1; k > missing.Depth; k--)
        {
            value = new JsonObject { [segments[k]] = value };
        }

        var name = JsonSerializer.Serialize(segments[missing.Depth], Compact);

        if (missing.LastValueEnd is { } lastValueEnd)
        {
            var indent = IndentOfLine(bytes, missing.LastPropertyStart!.Value);
            var property = $"{name}: {Format(value, indent, unit, newLine)}";
            var next = SkipTrivia(bytes, lastValueEnd);
            return next < bytes.Length && bytes[next] == (byte)','
                ? Splice(bytes, next + 1, next + 1, $"{newLine}{indent}{property},") // keep the file's trailing-comma style
                : Splice(bytes, lastValueEnd, lastValueEnd, $",{newLine}{indent}{property}");
        }

        // No properties yet: open the object up onto its own lines.
        var parentIndent = IndentOfLine(bytes, missing.ObjectStart);
        var childIndent = parentIndent + unit;
        var entry = $"{newLine}{childIndent}{name}: {Format(value, childIndent, unit, newLine)}{newLine}{parentIndent}";

        // An object holding only comments keeps them: insert after the last one, replacing only the whitespace before '}'.
        var contentEnd = missing.ObjectEnd;
        while (contentEnd > missing.ObjectStart + 1 && bytes[contentEnd - 1] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
        {
            contentEnd--;
        }

        return Splice(bytes, contentEnd, missing.ObjectEnd, entry);
    }

    private static string InsertItem(byte[] bytes, MissingItem item, JsonNode? node, string unit, string newLine)
    {
        if (item.LastValueEnd is { } lastValueEnd)
        {
            // Same line as the items when they share one ([1, 2] -> [1, 2, 3]), else a new line at their indent.
            var sameLine = !Encoding.UTF8.GetString(bytes, (int)item.ArrayStart, (int)(item.LastItemStart!.Value - item.ArrayStart)).Contains('\n', StringComparison.Ordinal);
            var indent = IndentOfLine(bytes, item.LastItemStart.Value);
            var value = Format(node, indent, unit, newLine);
            return Splice(bytes, lastValueEnd, lastValueEnd, sameLine ? $", {value}" : $",{newLine}{indent}{value}");
        }

        var parentIndent = IndentOfLine(bytes, item.ArrayStart);
        var childIndent = parentIndent + unit;
        var contentEnd = item.ArrayEnd;
        while (contentEnd > item.ArrayStart + 1 && bytes[contentEnd - 1] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
        {
            contentEnd--;
        }

        return Splice(bytes, contentEnd, item.ArrayEnd, $"{newLine}{childIndent}{Format(node, childIndent, unit, newLine)}{newLine}{parentIndent}");
    }

    /// <summary>Widens [start, end) to whole lines (indent and line break included) when nothing else shares those lines.</summary>
    private static (long Start, long End) WholeLines(byte[] bytes, long start, long end)
    {
        var lineStart = start;
        while (lineStart > 0 && bytes[lineStart - 1] is (byte)' ' or (byte)'\t')
        {
            lineStart--;
        }

        var lineEnd = end;
        while (lineEnd < bytes.Length && bytes[lineEnd] is (byte)' ' or (byte)'\t')
        {
            lineEnd++;
        }

        var startsLine = lineStart == 0 || bytes[lineStart - 1] == (byte)'\n';
        var breakLength = lineEnd < bytes.Length && bytes[lineEnd] == (byte)'\n' ? 1
            : lineEnd + 1 < bytes.Length && bytes[lineEnd] == (byte)'\r' && bytes[lineEnd + 1] == (byte)'\n' ? 2
            : lineEnd == bytes.Length ? 0 : -1;
        return startsLine && breakLength >= 0 ? (lineStart, lineEnd + breakLength) : (start, end);
    }

    /// <summary>The text with the given (non-overlapping) byte ranges taken out.</summary>
    private static string Cut(byte[] bytes, params (long Start, long End)[] ranges)
    {
        var builder = new StringBuilder();
        long position = 0;
        foreach (var (start, end) in ranges.OrderBy(r => r.Start))
        {
            builder.Append(Encoding.UTF8.GetString(bytes, (int)position, (int)(start - position)));
            position = end;
        }

        builder.Append(Encoding.UTF8.GetString(bytes, (int)position, (int)(bytes.Length - position)));
        return builder.ToString();
    }

    /// <summary>Follows the segments down a parsed document, matching keys case-insensitively; null when the path is not there.</summary>
    private static JsonNode? Navigate(JsonNode? node, IEnumerable<string> segments)
    {
        foreach (var segment in segments)
        {
            node = node switch
            {
                JsonObject obj => obj.FirstOrDefault(p => string.Equals(p.Key, segment, StringComparison.OrdinalIgnoreCase)).Value,
                JsonArray array when int.TryParse(segment, out var i) && i >= 0 && i < array.Count => array[i],
                _ => null,
            };
        }

        return node;
    }

    private static void Verify(string edited, IReadOnlyList<string> segments, JsonNode? expected)
    {
        JsonNode? current;
        try
        {
            current = JsonNode.Parse(edited, documentOptions: DocumentOptions);
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException($"The edit produced invalid JSON ({ex.Message}); nothing was written.", ex);
        }

        if (!JsonNode.DeepEquals(Navigate(current, segments), expected))
        {
            throw new InvalidOperationException("The edit did not produce the expected value; nothing was written.");
        }
    }

    private static (JsonNode? Node, bool AsString) ParseValue(string text)
    {
        try
        {
            return (JsonNode.Parse(text, documentOptions: DocumentOptions), false);
        }
        catch (JsonException)
        {
            // Not JSON (e.g. Debug without quotes): treat it as a string, and say so in the preview.
            return (JsonValue.Create(text), true);
        }
    }

    private static readonly JsonSerializerOptions Compact = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private static string Format(JsonNode? node, string lineIndent, string unit, string newLine)
    {
        if (node is not (JsonObject or JsonArray))
        {
            return node?.ToJsonString(Compact) ?? "null";
        }

        var indented = node.ToJsonString(new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            IndentCharacter = unit.StartsWith('\t') ? '\t' : ' ',
            IndentSize = unit.StartsWith('\t') ? 1 : Math.Max(1, unit.Length),
            NewLine = newLine,
        });

        // Child lines sit under the line the value starts on.
        return indented.Replace(newLine, newLine + lineIndent, StringComparison.Ordinal);
    }

    private static string Splice(byte[] bytes, long start, long end, string replacement)
    {
        var head = Encoding.UTF8.GetString(bytes, 0, (int)start);
        var tail = Encoding.UTF8.GetString(bytes, (int)end, bytes.Length - (int)end);
        return head + replacement + tail;
    }

    private static string IndentOfLine(byte[] bytes, long position)
    {
        var lineStart = (int)position;
        while (lineStart > 0 && bytes[lineStart - 1] != (byte)'\n')
        {
            lineStart--;
        }

        var end = lineStart;
        while (end < bytes.Length && (bytes[end] == (byte)' ' || bytes[end] == (byte)'\t'))
        {
            end++;
        }

        return Encoding.UTF8.GetString(bytes, lineStart, end - lineStart);
    }

    /// <summary>Skips whitespace and // or /* */ comments.</summary>
    private static long SkipTrivia(byte[] bytes, long position)
    {
        var i = (int)position;
        while (i < bytes.Length)
        {
            if (bytes[i] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
            {
                i++;
            }
            else if (bytes[i] == (byte)'/' && i + 1 < bytes.Length && bytes[i + 1] == (byte)'/')
            {
                while (i < bytes.Length && bytes[i] != (byte)'\n')
                {
                    i++;
                }
            }
            else if (bytes[i] == (byte)'/' && i + 1 < bytes.Length && bytes[i + 1] == (byte)'*')
            {
                i += 2;
                while (i + 1 < bytes.Length && !(bytes[i] == (byte)'*' && bytes[i + 1] == (byte)'/'))
                {
                    i++;
                }

                i += 2;
            }
            else
            {
                break;
            }
        }

        return i;
    }

    private static string DetectIndentUnit(string json)
    {
        foreach (var line in json.Split('\n'))
        {
            var trimmed = line.TrimStart(' ', '\t');
            if (trimmed.Length > 0 && trimmed.Length < line.Length && (trimmed[0] == '"' || trimmed[0] == '{' || trimmed[0] == '['))
            {
                var indent = line[..(line.Length - trimmed.Length)];
                return indent.StartsWith('\t') ? "\t" : new string(' ', Math.Min(indent.Length, 8));
            }
        }

        return "  ";
    }

    private static string Path(IReadOnlyList<string> segments, int depth) => depth == 0 ? "the root" : "/" + string.Join('/', segments.Take(depth));
}

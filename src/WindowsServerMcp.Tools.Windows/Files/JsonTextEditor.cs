using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Windows.Files;

public sealed record JsonEditResult(string Text, string? OldValue, string NewValue, bool Created, bool ValueTreatedAsString);

/// <summary>
/// Changes one value in a JSON (or JSON-with-comments) document by editing its text in place: the
/// reader finds the byte range of the value at a pointer and only those bytes are replaced, so
/// comments, property order, spacing and line endings elsewhere are untouched. New properties
/// (createMissing) are inserted with the indentation of their siblings.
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
        var segments = ParsePointer(key);
        var (node, asString) = ParseValue(newValueJson);
        var bytes = Encoding.UTF8.GetBytes(json);
        var newLine = TextFileCodec.DetectNewLine(json);
        var unit = DetectIndentUnit(json);

        Location location;
        try
        {
            var reader = new Utf8JsonReader(bytes, ReaderOptions);
            if (!reader.Read())
            {
                throw new McpException("The file is empty.");
            }

            location = Locate(ref reader, segments, 0);
        }
        catch (JsonException ex)
        {
            throw new McpException($"The file is not valid JSON (line {ex.LineNumber + 1}): {ex.Message}");
        }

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

            case Missing:
                throw new McpException($"'{key}' does not exist in the file. Pass createMissing=true to add it.");

            default:
                throw new InvalidOperationException();
        }

        Verify(edited, segments, node);
        return new JsonEditResult(edited, oldValue, node?.ToJsonString(Compact) ?? "null", created, asString);
    }

    private abstract record Location;

    private sealed record Found(long Start, long End) : Location;

    /// <param name="Depth">Index of the first segment that does not exist.</param>
    /// <param name="ObjectStart">Offset of the '{' of the deepest existing object.</param>
    /// <param name="ObjectEnd">Offset of its '}'.</param>
    private sealed record Missing(int Depth, long ObjectStart, long ObjectEnd, long? LastValueEnd, long? LastPropertyStart) : Location;

    private static Location Locate(ref Utf8JsonReader reader, IReadOnlyList<string> segments, int depth)
    {
        if (depth == segments.Count)
        {
            var start = reader.TokenStartIndex;
            if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
            {
                reader.Skip();
            }

            return new Found(start, reader.BytesConsumed);
        }

        switch (reader.TokenType)
        {
            case JsonTokenType.StartObject:
            {
                var objectStart = reader.TokenStartIndex;
                var caseInsensitive = default(Utf8JsonReader);
                var hasCaseInsensitive = false;
                long? lastValueEnd = null, lastPropertyStart = null;

                while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
                {
                    var propertyStart = reader.TokenStartIndex;
                    var name = reader.GetString();
                    if (string.Equals(name, segments[depth], StringComparison.Ordinal))
                    {
                        reader.Read();
                        return Locate(ref reader, segments, depth + 1);
                    }

                    if (!hasCaseInsensitive && string.Equals(name, segments[depth], StringComparison.OrdinalIgnoreCase))
                    {
                        caseInsensitive = reader; // copy of the reader state at this property
                        hasCaseInsensitive = true;
                    }

                    reader.Read();
                    if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                    {
                        reader.Skip();
                    }

                    lastValueEnd = reader.BytesConsumed;
                    lastPropertyStart = propertyStart;
                }

                if (hasCaseInsensitive)
                {
                    // .NET configuration keys are case-insensitive; fall back when there is no exact match.
                    caseInsensitive.Read();
                    return Locate(ref caseInsensitive, segments, depth + 1);
                }

                return new Missing(depth, objectStart, reader.TokenStartIndex, lastValueEnd, lastPropertyStart);
            }

            case JsonTokenType.StartArray:
            {
                if (!int.TryParse(segments[depth], out var wanted) || wanted < 0)
                {
                    throw new McpException($"'{segments[depth]}' is not an array index (the value at {Path(segments, depth)} is an array).");
                }

                var index = 0;
                while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
                {
                    if (index == wanted)
                    {
                        return Locate(ref reader, segments, depth + 1);
                    }

                    if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                    {
                        reader.Skip();
                    }

                    index++;
                }

                throw new McpException($"Index {wanted} is out of range: the array at {Path(segments, depth)} has {index} item(s).");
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

        foreach (var segment in segments)
        {
            current = current switch
            {
                JsonObject obj => obj.FirstOrDefault(p => p.Key == segment).Value
                                  ?? obj.FirstOrDefault(p => string.Equals(p.Key, segment, StringComparison.OrdinalIgnoreCase)).Value,
                JsonArray array when int.TryParse(segment, out var i) && i < array.Count => array[i],
                _ => null,
            };
        }

        if (!JsonNode.DeepEquals(current, expected))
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

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Core.Policy;

/// <summary>
/// Canonical form of tool arguments: object keys sorted ordinally at every depth. The hash
/// of this form is what an approval is bound to, so any change to the arguments voids it.
/// </summary>
public static class ToolArguments
{
    private const int MaxValueChars = 200;
    private const int MaxSummaryChars = 2000;

    public static string Canonicalize(IEnumerable<KeyValuePair<string, JsonElement>>? arguments)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            if (arguments is not null)
            {
                foreach (var (name, value) in arguments.OrderBy(a => a.Key, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(name);
                    WriteCanonical(writer, value);
                }
            }

            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    public static string Hash(IEnumerable<KeyValuePair<string, JsonElement>>? arguments) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Canonicalize(arguments))));

    /// <summary>Short, redacted, human-readable rendering for audit logs.</summary>
    public static string Summarize(IEnumerable<KeyValuePair<string, JsonElement>>? arguments)
    {
        if (arguments is null || !arguments.Any())
        {
            return string.Empty;
        }

        var builder = new StringBuilder();
        foreach (var (name, value) in arguments.OrderBy(a => a.Key, StringComparer.Ordinal))
        {
            if (builder.Length > 0)
            {
                builder.Append("; ");
            }

            var text = value.ValueKind == JsonValueKind.String ? value.GetString() ?? string.Empty : value.GetRawText();
            text = SecretRedactor.RedactValue(name, text);
            if (text.Length > MaxValueChars)
            {
                text = string.Concat(text.AsSpan(0, MaxValueChars), "…");
            }

            builder.Append(name).Append('=').Append(text);
            if (builder.Length > MaxSummaryChars)
            {
                builder.Length = MaxSummaryChars;
                builder.Append('…');
                break;
            }
        }

        return builder.ToString();
    }

    private static void WriteCanonical(Utf8JsonWriter writer, JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var property in element.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(property.Name);
                    WriteCanonical(writer, property.Value);
                }

                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    WriteCanonical(writer, item);
                }

                writer.WriteEndArray();
                break;
            default:
                element.WriteTo(writer);
                break;
        }
    }
}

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

    /// <summary>Arguments that name a thing (a setting path, a file) rather than hold a value, so their text is never a secret.</summary>
    private static readonly HashSet<string> NamingArguments = new(StringComparer.OrdinalIgnoreCase) { "key", "path", "name", "pattern", "filePattern", "site", "application", "log" };

    /// <summary>Arguments that carry the value for a <c>key</c>/<c>name</c> argument.</summary>
    private static readonly HashSet<string> ValueArguments = new(StringComparer.OrdinalIgnoreCase) { "value", "newValue", "newText" };

    /// <summary>
    /// Short, redacted, human-readable rendering for audit logs and approval records. Values are
    /// masked when their argument name looks secret, when they set a secret-looking key
    /// (key=Smtp:Password, value=…), and secrets inside text such as file content are masked too.
    /// </summary>
    public static string Summarize(IEnumerable<KeyValuePair<string, JsonElement>>? arguments)
    {
        if (arguments is null || !arguments.Any())
        {
            return string.Empty;
        }

        var setsSecret = SetsSecret(arguments);
        var builder = new StringBuilder();
        foreach (var (name, value) in arguments.OrderBy(a => a.Key, StringComparer.Ordinal))
        {
            if (builder.Length > 0)
            {
                builder.Append("; ");
            }

            var text = Render(name, value, setsSecret);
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

    /// <summary>Every argument on its own line, untruncated, with the same masking as <see cref="Summarize"/>: what an approver sees for a tool without a dry run.</summary>
    public static string Describe(IEnumerable<KeyValuePair<string, JsonElement>>? arguments)
    {
        if (arguments is null || !arguments.Any())
        {
            return string.Empty;
        }

        var setsSecret = SetsSecret(arguments);
        return string.Join("\n", arguments.OrderBy(a => a.Key, StringComparer.Ordinal).Select(a => $"{a.Key} = {Render(a.Key, a.Value, setsSecret)}"));
    }

    private static bool SetsSecret(IEnumerable<KeyValuePair<string, JsonElement>> arguments) =>
        arguments.Any(a => (a.Key.Equals("key", StringComparison.OrdinalIgnoreCase) || a.Key.Equals("name", StringComparison.OrdinalIgnoreCase))
                           && a.Value.ValueKind == JsonValueKind.String
                           && SecretRedactor.IsSecretName(LastSegment(a.Value.GetString())));

    private static string Render(string name, JsonElement value, bool setsSecret)
    {
        var text = value.ValueKind == JsonValueKind.String ? value.GetString() ?? string.Empty : value.GetRawText();
        return NamingArguments.Contains(name) ? text
            : SecretRedactor.IsSecretName(name) || (setsSecret && ValueArguments.Contains(name)) ? SecretRedactor.Mask
            : SecretRedactor.RedactText(text);
    }

    private static string? LastSegment(string? key) => key?.Split(':', '/').LastOrDefault(s => s.Length > 0);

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

using System.Text.RegularExpressions;

namespace WindowsServerMcp.Core.Security;

/// <summary>Masks secret-looking values in config, connection strings, file text and audit summaries.</summary>
public static partial class SecretRedactor
{
    public const string Mask = "***";

    /// <summary>True when a setting or argument name looks like it holds a secret.</summary>
    public static bool IsSecretName(string? name) => name is not null && SecretNamePattern().IsMatch(name);

    /// <summary>Masks password-like pairs inside a connection string; leaves the rest readable.</summary>
    public static string RedactConnectionString(string value) => ConnectionStringSecretPattern().Replace(value, m =>
        m.Groups["q"].Success ? $"{m.Groups["key"].Value}={m.Groups["q"].Value}{Mask}{m.Groups["q"].Value}" : $"{m.Groups["key"].Value}={Mask}");

    /// <summary>Masks the value when its name is secret-looking, otherwise masks embedded connection-string secrets.</summary>
    public static string RedactValue(string? name, string value) => IsSecretName(name) ? Mask : RedactConnectionString(value);

    /// <summary>
    /// Best-effort masking for arbitrary text (JSON, XML/.config, INI-style, logs): JSON string values
    /// and XML attributes whose key looks secret, <c>&lt;add key="…Password" value="…"/&gt;</c> entries,
    /// <c>Key=Value</c> lines with a secret key, and connection-string passwords.
    /// </summary>
    public static string RedactText(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        text = JsonStringProperty().Replace(text, m => IsSecretName(Unescape(m.Groups["key"].Value)) && m.Groups["value"].Length > 0
            ? $"{m.Groups["prefix"].Value}\"{Mask}\""
            : m.Value);
        text = XmlAddKeyValue().Replace(text, m => IsSecretName(m.Groups["key"].Value)
            ? $"{m.Groups["before"].Value}{m.Groups["q"].Value}{Mask}{m.Groups["q"].Value}"
            : m.Value);
        text = XmlSecretAttribute().Replace(text, m => $"{m.Groups["name"].Value}={m.Groups["q"].Value}{Mask}{m.Groups["q"].Value}");
        text = IniSecretLine().Replace(text, m => IsSecretName(m.Groups["key"].Value) ? $"{m.Groups["prefix"].Value}{Mask}" : m.Value);
        return RedactConnectionString(text);
    }

    private static string Unescape(string jsonKey) => jsonKey.Replace("\\\"", "\"", StringComparison.Ordinal);

    // Matches names such as Password, ClientSecret, ApiKey, SigningKey, AccessToken, ConnectionStrings:Default.
    [GeneratedRegex(@"(password|passwd|pwd|secret|token|connectionstring|connstr|credential|apikey|api_key|privatekey|private_key|sas)|key$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SecretNamePattern();

    // Keeps the value's quoting, so XML attributes stay well-formed: password="x" -> password="***".
    [GeneratedRegex(@"(?<key>\b(password|pwd|user password|accountkey|sharedaccesskey|sharedsecretvalue))\s*=\s*(?:(?<q>[""'])[^""']*\k<q>|[^;""'<\r\n]*)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ConnectionStringSecretPattern();

    // "Key": "value"  (string values only; numbers/bools are not secrets in practice)
    [GeneratedRegex(@"(?<prefix>""(?<key>(?:[^""\\]|\\.)*)""\s*:\s*)""(?<value>(?:[^""\\]|\\.)*)""", RegexOptions.CultureInvariant)]
    private static partial Regex JsonStringProperty();

    // <add key="SmtpPassword" value="..." />  (appSettings style)
    [GeneratedRegex(@"(?<before><add\s+[^>]*?key\s*=\s*(?<kq>[""'])(?<key>[^""']*)\k<kq>[^>]*?value\s*=\s*)(?<q>[""'])[^""']*\k<q>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex XmlAddKeyValue();

    // password="..." / clientSecret='...' attributes
    [GeneratedRegex(@"(?<name>\b[\w.:-]*(password|passwd|pwd|secret|apikey|token)[\w.:-]*)\s*=\s*(?<q>[""'])[^""']*\k<q>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex XmlSecretAttribute();

    // KEY=value / key: value lines (.env, .ini, YAML)
    [GeneratedRegex(@"^(?<prefix>[ \t]*(?<key>[A-Za-z_][\w.\-]*)[ \t]*[:=][ \t]*)(?!""|\{|\[)(?<value>\S[^\r\n]*)$", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex IniSecretLine();
}

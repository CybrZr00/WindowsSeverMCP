using System.Text.RegularExpressions;

namespace WindowsServerMcp.Core.Security;

/// <summary>Masks secret-looking values in config, connection strings and audit summaries.</summary>
public static partial class SecretRedactor
{
    public const string Mask = "***";

    /// <summary>True when a setting or argument name looks like it holds a secret.</summary>
    public static bool IsSecretName(string? name) => name is not null && SecretNamePattern().IsMatch(name);

    /// <summary>Masks password-like pairs inside a connection string; leaves the rest readable.</summary>
    public static string RedactConnectionString(string value) => ConnectionStringSecretPattern().Replace(value, m => $"{m.Groups["key"].Value}={Mask}");

    /// <summary>Masks the value when its name is secret-looking, otherwise masks embedded connection-string secrets.</summary>
    public static string RedactValue(string? name, string value) => IsSecretName(name) ? Mask : RedactConnectionString(value);

    // Matches names such as Password, ClientSecret, ApiKey, SigningKey, AccessToken, ConnectionStrings:Default.
    [GeneratedRegex(@"(password|passwd|pwd|secret|token|connectionstring|connstr|credential|apikey|api_key|privatekey|private_key|sas)|key$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SecretNamePattern();

    [GeneratedRegex(@"(?<key>\b(password|pwd|user password|accountkey|sharedaccesskey|sharedsecretvalue))\s*=\s*(""[^""]*""|'[^']*'|[^;]*)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ConnectionStringSecretPattern();
}

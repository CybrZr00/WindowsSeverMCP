using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Core.Secrets;

/// <summary>
/// Masks the values of every secret this server holds (DPAPI file, configuration, allowed
/// environment variables), plus password-looking patterns, in free text that comes back from tools
/// able to read almost anything (PowerShell output, for example).
/// </summary>
public sealed class KnownSecretScrubber(ISecretStore secrets)
{
    public string Scrub(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        foreach (var value in secrets.Names().Select(secrets.Find).OfType<string>().Where(v => v.Length >= 4).OrderByDescending(v => v.Length))
        {
            text = text.Replace(value, SecretRedactor.Mask, StringComparison.Ordinal);
        }

        return SecretRedactor.RedactText(text);
    }
}

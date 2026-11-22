using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace WindowsServerMcp.Core.Security;

/// <summary>
/// Device keys: <c>smcp_</c> + 32 random bytes (base64url). Only the SHA-256 hash is stored;
/// the key itself is shown once at pairing time.
/// </summary>
public static class DeviceKeys
{
    public const string Prefix = "smcp_";

    private const int RandomBytes = 32;

    /// <summary>Length of a generated key: prefix + 43 base64url characters.</summary>
    public static readonly int KeyLength = Prefix.Length + Base64Url.GetEncodedLength(RandomBytes);

    public static string Generate() => Prefix + Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(RandomBytes));

    /// <summary>Lower-case hex SHA-256 of the key, the form kept in storage and config.</summary>
    public static string Hash(string key) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)));

    /// <summary>Cheap shape check done before any hashing or lookups.</summary>
    public static bool LooksLikeKey(string? value)
    {
        if (value is null || value.Length != KeyLength || !value.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return false;
        }

        foreach (var c in value.AsSpan(Prefix.Length))
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_'))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Constant-time comparison of two hex hashes.</summary>
    public static bool HashEquals(string a, string b)
    {
        var left = Encoding.ASCII.GetBytes(a.ToLowerInvariant());
        var right = Encoding.ASCII.GetBytes(b.ToLowerInvariant());
        return CryptographicOperations.FixedTimeEquals(left, right);
    }

    /// <summary>Non-secret identifier shown in device lists and logs (e.g. <c>smcp_AbC123</c>).</summary>
    public static string DisplayPrefix(string key) => key.Length > Prefix.Length + 6 ? key[..(Prefix.Length + 6)] : key;
}

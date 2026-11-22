using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using WindowsServerMcp.Core.Hosting;

namespace WindowsServerMcp.Core.Secrets;

public static class SecretNames
{
    /// <summary>The STS client secret used for device pairing and admin sign-in.</summary>
    public const string StsClientSecret = "sts-client-secret";
}

/// <summary>Named secrets. Values never leave the server through MCP tools; only names do.</summary>
public interface ISecretStore
{
    string? Find(string name);

    IReadOnlyList<string> Names();
}

/// <summary>
/// <c>App_Data/secrets.json</c>, each value encrypted with machine-scope DPAPI. The installer
/// restricts App_Data to SYSTEM, Administrators and the service account, so machine scope lets
/// an administrator set a secret from their own session that the app pool account can read.
/// Each value is bound to its name (DPAPI entropy), so entries cannot be swapped.
/// </summary>
public sealed partial class DpapiSecretFile(string path)
{
    private const string EntropyPrefix = "WindowsServerMcp.Secrets.v1:";

    public string Path { get; } = path;

    public static bool IsValidName(string name) => NamePattern().IsMatch(name);

    public IReadOnlyList<string> Names() => Load().Select(kv => kv.Key).Order(StringComparer.Ordinal).ToList();

    public string? Get(string name)
    {
        var entries = Load();
        if (!entries.TryGetValue(name, out var cipher))
        {
            return null;
        }

        var plain = ProtectedData.Unprotect(Convert.FromBase64String(cipher), Entropy(name), DataProtectionScope.LocalMachine);
        return Encoding.UTF8.GetString(plain);
    }

    public void Set(string name, string value)
    {
        if (!IsValidName(name))
        {
            throw new ArgumentException("Secret names are 1-64 characters: lower-case letters, digits, '.', '_' or '-', starting with a letter or digit.", nameof(name));
        }

        var entries = Load();
        var cipher = ProtectedData.Protect(Encoding.UTF8.GetBytes(value), Entropy(name), DataProtectionScope.LocalMachine);
        entries[name] = Convert.ToBase64String(cipher);
        Save(entries);
    }

    public bool Remove(string name)
    {
        var entries = Load();
        if (!entries.Remove(name))
        {
            return false;
        }

        Save(entries);
        return true;
    }

    private Dictionary<string, string> Load()
    {
        if (!File.Exists(Path))
        {
            return new Dictionary<string, string>(StringComparer.Ordinal);
        }

        var root = JsonNode.Parse(File.ReadAllText(Path))?["secrets"]?.AsObject();
        return root?.ToDictionary(kv => kv.Key, kv => kv.Value!.GetValue<string>(), StringComparer.Ordinal)
            ?? new Dictionary<string, string>(StringComparer.Ordinal);
    }

    private void Save(Dictionary<string, string> entries)
    {
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)!);
        var json = new JsonObject
        {
            ["version"] = 1,
            ["secrets"] = new JsonObject(entries.OrderBy(e => e.Key, StringComparer.Ordinal).Select(e => KeyValuePair.Create(e.Key, (JsonNode?)e.Value))),
        };

        var temp = Path + ".tmp";
        File.WriteAllText(temp, json.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        File.Move(temp, Path, overwrite: true);
    }

    private static byte[] Entropy(string name) => Encoding.UTF8.GetBytes(EntropyPrefix + name);

    [GeneratedRegex("^[a-z0-9][a-z0-9._-]{0,63}$")]
    private static partial Regex NamePattern();
}

/// <summary>
/// Looks a secret up in the DPAPI file first, then in configuration under
/// <c>ServerMcp:Secrets:{name}</c> (user-secrets on a dev box), then in an environment variable of
/// the same name, but only for names listed in <c>ServerMcp:SecretsFromEnvironment</c>, so the
/// rest of the process environment is never exposed.
/// </summary>
public sealed class SecretStore(ServerMcpHostInfo host, IConfiguration configuration) : ISecretStore
{
    public const string FileName = "secrets.json";

    private readonly DpapiSecretFile _file = new(System.IO.Path.Combine(host.DataDirectory, FileName));

    public string? Find(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        try
        {
            if (DpapiSecretFile.IsValidName(name) && _file.Get(name) is { Length: > 0 } value)
            {
                return value;
            }
        }
        catch (CryptographicException)
        {
            // Encrypted on another machine (copied App_Data); fall through to configuration.
        }

        if (configuration[$"ServerMcp:Secrets:{name}"] is { Length: > 0 } configured)
        {
            return configured;
        }

        return EnvironmentNames().Contains(name) && Environment.GetEnvironmentVariable(name) is { Length: > 0 } fromEnvironment ? fromEnvironment : null;
    }

    public IReadOnlyList<string> Names()
    {
        var names = new SortedSet<string>(_file.Names(), StringComparer.Ordinal);
        foreach (var child in configuration.GetSection("ServerMcp:Secrets").GetChildren())
        {
            names.Add(child.Key);
        }

        foreach (var name in EnvironmentNames().Where(n => !string.IsNullOrEmpty(Environment.GetEnvironmentVariable(n))))
        {
            names.Add(name);
        }

        return names.ToList();
    }

    private HashSet<string> EnvironmentNames() =>
        configuration.GetSection("ServerMcp:SecretsFromEnvironment").GetChildren()
            .Select(c => c.Value)
            .OfType<string>()
            .Where(v => v.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
}

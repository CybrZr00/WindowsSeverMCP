using System.Collections;

namespace WindowsServerMcp.Tools.Iis;

/// <summary>An environment variable as the app's process sees it, and where it came from.</summary>
public sealed record ProcessVariable(string Value, string Source);

/// <param name="Name">The environment name ASP.NET Core will use (Production when nothing sets one).</param>
/// <param name="Source">Which variable, at which level, decided it.</param>
/// <param name="Variables">Every variable the process gets, after later levels override earlier ones.</param>
public sealed record AppEnvironment(string Name, string Source, IReadOnlyDictionary<string, ProcessVariable> Variables);

/// <summary>
/// Works out the environment an ASP.NET Core app in IIS runs as. The worker process starts with the machine
/// environment, IIS 10 adds the app pool's environmentVariables, and the ASP.NET Core Module then sets the
/// web.config &lt;aspNetCore&gt; variables, so each level overrides the one before. ASP.NET Core reads
/// DOTNET_ENVIRONMENT and then ASPNETCORE_ENVIRONMENT, so the latter wins wherever it is set.
/// </summary>
public static class AspNetCoreEnvironment
{
    public const string MachineSource = "machine environment variable";
    public const string PoolSource = "app pool environment variable";
    public const string WebConfigSource = "web.config environment variable";

    public static AppEnvironment Resolve(
        IReadOnlyDictionary<string, string> webConfig,
        IReadOnlyDictionary<string, string> pool,
        IReadOnlyDictionary<string, string> machine,
        string? poolName = null)
    {
        var merged = new Dictionary<string, ProcessVariable>(StringComparer.OrdinalIgnoreCase);
        foreach (var (level, source) in new[] { (machine, MachineSource), (pool, PoolSource), (webConfig, WebConfigSource) })
        {
            foreach (var (name, value) in level)
            {
                merged[name] = new ProcessVariable(value, source);
            }
        }

        foreach (var name in new[] { "ASPNETCORE_ENVIRONMENT", "DOTNET_ENVIRONMENT" })
        {
            if (merged.TryGetValue(name, out var variable) && !string.IsNullOrWhiteSpace(variable.Value))
            {
                var where = variable.Source == PoolSource && poolName is not null ? $"app pool '{poolName}' environment variable" : variable.Source;
                return new AppEnvironment(variable.Value.Trim(), $"{where} {name}", merged);
            }
        }

        return new AppEnvironment("Production", "default (ASPNETCORE_ENVIRONMENT is not set in web.config, the app pool or the machine environment)", merged);
    }

    /// <summary>The machine-level variables (HKLM), which is what a worker process starts with.</summary>
    public static IReadOnlyDictionary<string, string> MachineVariables()
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables(EnvironmentVariableTarget.Machine))
        {
            if (entry.Key is string name && entry.Value is string value)
            {
                result[name] = value;
            }
        }

        return result;
    }

    /// <summary>
    /// True when a process variable is configuration the app would see as a setting: hierarchical names
    /// (Logging__LogLevel__Default) or names matching a key from the JSON files. PATH, TEMP and the like are
    /// configuration keys too, but showing them would bury the settings that matter.
    /// </summary>
    public static bool IsSettingOverride(string name, ISet<string> jsonKeys) =>
        name.Contains("__", StringComparison.Ordinal) || jsonKeys.Contains(name);

    /// <summary>The configuration key an environment variable maps to.</summary>
    public static string ToConfigKey(string name) => name.Replace("__", ":", StringComparison.Ordinal);
}

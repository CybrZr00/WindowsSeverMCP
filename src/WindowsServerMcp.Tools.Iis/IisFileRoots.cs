using System.ComponentModel;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Core.Security;
using WindowsServerMcp.Tools.Windows.Files;

namespace WindowsServerMcp.Tools.Iis;

/// <summary>Every IIS site's physical paths (all applications and virtual directories) and log folders are file-tool roots.</summary>
public sealed class IisFileRootProvider(IisManager iis) : IFileRootProvider
{
    public IEnumerable<string> GetRoots()
    {
        if (!iis.IsInstalled)
        {
            return [];
        }

        return iis.Use(manager =>
        {
            var roots = new List<string>();
            foreach (var site in manager.Sites)
            {
                foreach (var application in site.Applications)
                {
                    roots.AddRange(application.VirtualDirectories
                        .Select(v => v.PhysicalPath)
                        .Where(p => !string.IsNullOrWhiteSpace(p))
                        .Select(Environment.ExpandEnvironmentVariables));
                }

                if (IisManager.LogSettings(manager, site).Directory is { } logs)
                {
                    roots.Add(logs);
                }
            }

            return roots;
        });
    }
}

public sealed record EffectiveSetting(string Key, string Value, string Source);

public sealed record EffectiveAppSettings(
    string Site,
    string Application,
    string? PhysicalPath,
    string Environment,
    string EnvironmentSource,
    IReadOnlyList<string> Sources,
    int Count,
    IReadOnlyList<EffectiveSetting> Settings,
    string Note);

internal enum SettingsFileChoice
{
    Base,
    Environment,
}

/// <param name="File">The appsettings file that was edited.</param>
/// <param name="Environment">The environment name used to pick appsettings.{Environment}.json.</param>
/// <param name="Changes">One line per key, secrets masked.</param>
/// <param name="Warnings">Anything that stops the change taking effect as written, e.g. an environment variable override.</param>
/// <param name="Recycle">What happened to the app pool when recycle was asked for.</param>
public sealed record AppSettingsChangeResult(
    string Site,
    string Application,
    string File,
    string Environment,
    FileChangeResult Write,
    IReadOnlyList<string> Changes,
    IReadOnlyList<string> Warnings,
    string? Recycle);

[McpServerToolType]
public sealed class IisAppSettingsTools(IisManager iis, FileAccessPolicy policy, JsonConfigEditor json, IOptionsMonitor<ServerMcpOptions> options)
{
    private const string BaseFile = "appsettings.json";

    private static readonly JsonDocumentOptions Lenient = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    [McpServerTool(Name = "appsettings_effective", Title = "Effective app settings", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("The settings an ASP.NET Core app in IIS actually runs with, as flat config keys (Logging:LogLevel:Default) with the source that won: appsettings.json, then appsettings.{Environment}.json, then environment variables (machine, then the app pool's, then web.config's). The environment name comes from ASPNETCORE_ENVIRONMENT/DOTNET_ENVIRONMENT at those same levels, else Production. Secrets are masked.")]
    [RiskTier(RiskTier.Read)]
    public EffectiveAppSettings Effective(
        [Description("IIS site name.")] string site,
        [Description("Application path within the site (default '/').")] string application = "/",
        [Description("Only keys starting with this prefix, e.g. ConnectionStrings or Logging.")] string? prefix = null,
        [Description("Override the environment name instead of working it out.")] string? environment = null)
    {
        var (detail, app, folder, processEnvironment) = ResolveApp(site, application);
        var (envName, envSource) = environment is { Length: > 0 } given ? (given, "the environment argument") : (processEnvironment.Name, processEnvironment.Source);

        var settings = new Dictionary<string, (string Value, string Source)>(StringComparer.OrdinalIgnoreCase);
        var sources = new List<string>();
        foreach (var name in new[] { "appsettings.json", $"appsettings.{envName}.json" })
        {
            var path = Path.Combine(folder, name);
            ResolvedPath resolved;
            try
            {
                resolved = policy.Resolve(path, FileIntent.Read);
            }
            catch (McpException)
            {
                continue;
            }

            if (!resolved.Exists)
            {
                continue;
            }

            var file = TextFileCodec.Read(resolved.RealPath, 10 * 1024 * 1024);
            JsonNode? root;
            try
            {
                root = JsonNode.Parse(file.Text, documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            }
            catch (JsonException ex)
            {
                throw new McpException($"{name} is not valid JSON: {ex.Message}");
            }

            sources.Add(resolved.Path);
            foreach (var (key, value) in Flatten(root, null))
            {
                settings[key] = (value, name);
            }
        }

        // Environment variables override the JSON files. Every web.config and app pool variable was set for the app,
        // so all of those are listed; machine variables only when they look like settings.
        var jsonKeys = new HashSet<string>(settings.Keys, StringComparer.OrdinalIgnoreCase);
        var levels = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (name, variable) in processEnvironment.Variables)
        {
            var key = AspNetCoreEnvironment.ToConfigKey(name);
            if (variable.Source != AspNetCoreEnvironment.MachineSource || AspNetCoreEnvironment.IsSettingOverride(name, jsonKeys) || jsonKeys.Contains(key))
            {
                var source = variable.Source == AspNetCoreEnvironment.PoolSource ? $"app pool '{app.AppPool}' environment variable" : variable.Source;
                settings[key] = (variable.Value, source);
                levels.Add(source);
            }
        }

        sources.AddRange(levels.Order(StringComparer.Ordinal));

        var list = settings
            .Where(s => prefix is null || s.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            .OrderBy(s => s.Key, StringComparer.OrdinalIgnoreCase)
            .Select(s => new EffectiveSetting(s.Key, SecretRedactor.RedactValue(s.Key.Split(':')[^1], s.Value.Value), s.Value.Source))
            .ToList();

        return new EffectiveAppSettings(detail.Site.Name, app.Path, app.PhysicalPath, envName, envSource, sources, list.Count, list,
            "Machine environment variables are listed only when they are hierarchical (A__B) or match a key from the JSON files. Command-line arguments, " +
            "user secrets, the pool identity's own user variables and anything the app adds in code are not shown.");
    }

    [McpServerTool(Name = "appsettings_set", Title = "Change a site's app settings", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Sets and removes settings of an ASP.NET Core app in IIS by config key, in the appsettings file that decides them, so the change takes effect. " +
                 "file=auto (default) edits the file that holds each key now (appsettings.{Environment}.json before appsettings.json); a new key goes where its " +
                 "parent section already is, else into appsettings.{Environment}.json if that exists, else appsettings.json. All keys in one call must land in one " +
                 "file. file=base or file=environment picks the file; environment creates appsettings.{Environment}.json if needed. Values are plain JSON: " +
                 "\"Debug\" is the string Debug, 25 a number, true a flag, {...} an object. Warns when an environment variable overrides a key. Comments and " +
                 "formatting are kept and a backup is taken. Many apps read settings only at startup: recycle=true recycles the app pool after writing (never " +
                 "the pool hosting this MCP). Needs the user's approval, which shows the diff.")]
    [RiskTier(RiskTier.Write)]
    [ApprovalPreview]
    public AppSettingsChangeResult Set(
        [Description("IIS site name.")] string site,
        [Description("Settings to set, config key -> JSON value, e.g. {\"Logging:LogLevel:Default\": \"Debug\", \"Smtp:Port\": 25}.")] Dictionary<string, JsonElement>? set = null,
        [Description("Config keys to remove, e.g. [\"Features:Beta\"].")] string[]? remove = null,
        [Description("Application path within the site (default '/').")] string application = "/",
        [Description("auto (default), base (appsettings.json) or environment (appsettings.{Environment}.json).")] string file = "auto",
        [Description("Recycle the app's pool after writing.")] bool recycle = false,
        [Description("Override the environment name instead of working it out.")] string? environment = null)
    {
        var (detail, app, folder, process) = ResolveApp(site, application);
        var envName = environment is { Length: > 0 } given ? given.Trim() : process.Name;
        if (envName.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
        {
            throw new McpException($"'{envName}' cannot be part of a file name.");
        }

        var envFile = $"appsettings.{envName}.json";
        var sets = JsonConfigEditor.ToNodes(set);
        var removes = remove ?? [];
        if (sets.Count + removes.Length == 0)
        {
            throw new McpException("Nothing to do: give at least one key to set or remove.");
        }

        var baseDoc = Load(folder, BaseFile);
        var envDoc = Load(folder, envFile);
        var mode = (file ?? "auto").Trim().ToLowerInvariant();
        var target = mode switch
        {
            "auto" or "" => Route(sets.Select(s => s.Key).ToList(), removes, baseDoc, envDoc),
            "base" => baseDoc,
            "environment" or "env" => envDoc,
            _ => throw new McpException($"file must be auto, base or environment, not '{file}'."),
        };
        var other = ReferenceEquals(target, baseDoc) ? envDoc : baseDoc;

        var resolved = policy.Resolve(Path.Combine(folder, target.Name), FileIntent.Write);
        var edit = json.Plan(resolved, sets, removes, create: ReferenceEquals(target, envDoc) && mode is "environment" or "env");

        var warnings = new List<string>();
        if (!envName.Equals(process.Name, StringComparison.OrdinalIgnoreCase))
        {
            warnings.Add($"The app runs as {process.Name} ({process.Source}), so {envFile} is not loaded.");
        }

        foreach (var key in sets.Select(s => s.Key).Concat(removes))
        {
            warnings.AddRange(Overrides(key, process, app.AppPool));
            var removing = removes.Contains(key);
            if (ReferenceEquals(target, baseDoc) && envDoc.Text is { } envText && JsonTextEditor.Contains(envText, key))
            {
                warnings.Add($"{envFile} also sets {key}, and its value wins over {BaseFile}.");
            }
            else if (removing && ReferenceEquals(target, envDoc) && baseDoc.Text is { } baseText && JsonTextEditor.Contains(baseText, key))
            {
                warnings.Add($"{key} falls back to the value in {BaseFile}.");
            }

            if (!removing && IsArrayItem(key) && other.Text is { } otherText && JsonTextEditor.Contains(otherText, Parent(key)))
            {
                warnings.Add($"{other.Name} also has {Parent(key)}; configuration merges arrays by index, so check the result with appsettings_effective.");
            }
        }

        var label = app.Path == "/" ? detail.Site.Name : detail.Site.Name + app.Path;
        var notes = recycle ? warnings.Append($"Then recycles app pool '{app.AppPool}'.") : warnings;
        var write = json.Write(edit, $"Change {edit.Changes.Count} setting(s) of {label} in {target.Name}", notes);
        if (ReferenceEquals(write, FileChangeResult.Previewed))
        {
            return null!;
        }

        string? recycled = null;
        if (recycle)
        {
            try
            {
                recycled = iis.RecycleAfterChange(app.AppPool);
            }
            catch (McpException ex)
            {
                recycled = $"The file was written, but the pool was not recycled: {ex.Message}";
            }
        }

        return new AppSettingsChangeResult(detail.Site.Name, app.Path, resolved.Path, envName, write,
            [.. edit.Changes.Select(JsonConfigEditor.Describe)], warnings, recycled);
    }

    private (IisSiteDetail Detail, IisApplicationInfo App, string Folder, AppEnvironment Process) ResolveApp(string site, string application)
    {
        var detail = iis.GetSite(site);
        var app = detail.Applications.FirstOrDefault(a => a.Path.Equals(application, StringComparison.OrdinalIgnoreCase))
            ?? throw new McpException($"Site '{site}' has no application '{application}'.");
        if (app.PhysicalPath is null)
        {
            throw new McpException($"Application '{application}' has no physical path.");
        }

        // The file policy keeps the MCP's own folder out of reach anyway; say so instead of "no appsettings files".
        if (iis.IsOwnPool(app.AppPool))
        {
            throw new McpException($"Refusing to use the settings of '{detail.Site.Name}': it hosts this MCP server. Its settings are edited on the server itself.");
        }

        var process = AspNetCoreEnvironment.Resolve(
            app.AspNetCore?.EnvironmentVariables ?? new Dictionary<string, string>(),
            iis.PoolEnvironmentVariables(app.AppPool),
            AspNetCoreEnvironment.MachineVariables(),
            app.AppPool);
        return (detail, app, app.PhysicalPath, process);
    }

    private sealed record SettingsFile(string Name, string? Text);

    /// <summary>The file's text, or null when it does not exist or the policy will not read it (a write to it then fails with the policy's reason).</summary>
    private SettingsFile Load(string folder, string name)
    {
        ResolvedPath resolved;
        try
        {
            resolved = policy.Resolve(Path.Combine(folder, name), FileIntent.Read);
        }
        catch (McpException)
        {
            return new SettingsFile(name, null);
        }

        if (!resolved.Exists || resolved.IsDirectory)
        {
            return new SettingsFile(name, null);
        }

        var text = TextFileCodec.Read(resolved.RealPath, options.CurrentValue.Files.MaxReadBytes).Text;
        try
        {
            using var check = JsonDocument.Parse(text, Lenient);
        }
        catch (JsonException ex)
        {
            throw new McpException($"{name} is not valid JSON ({ex.Message}). Fix it with fs_replace_text first.");
        }

        return new SettingsFile(name, text);
    }

    /// <summary>For file=auto: the one file that decides every key, or an error naming the split.</summary>
    internal static SettingsFileChoice Route(IReadOnlyList<string> sets, IReadOnlyList<string> removes, string baseName, string? baseText, string envName, string? envText)
    {
        if (baseText is null && envText is null)
        {
            throw new McpException($"Neither {baseName} nor {envName} exists. Pass file=environment to create {envName}.");
        }

        var chosen = new List<(string Key, bool Env)>();
        foreach (var key in sets)
        {
            if (envText is not null && JsonTextEditor.Contains(envText, key))
            {
                chosen.Add((key, true));
            }
            else if (baseText is not null && JsonTextEditor.Contains(baseText, key))
            {
                chosen.Add((key, false));
            }
            else
            {
                // A new key goes where most of its parent path already is, so related settings stay together
                // (and an array append lands in the file holding the array); a tie goes to the environment file.
                var envDepth = Depth(envText, key);
                var baseDepth = Depth(baseText, key);
                chosen.Add((key, envDepth >= 0 && envDepth >= baseDepth));
            }
        }

        foreach (var key in removes)
        {
            if (envText is not null && JsonTextEditor.Contains(envText, key))
            {
                chosen.Add((key, true));
            }
            else if (baseText is not null && JsonTextEditor.Contains(baseText, key))
            {
                chosen.Add((key, false));
            }
            else
            {
                throw new McpException($"'{key}' is not in {baseName} or {envName}, so there is nothing to remove.");
            }
        }

        var groups = chosen.GroupBy(c => c.Env).ToList();
        if (groups.Count > 1)
        {
            var split = string.Join("; ", groups.Select(g => $"{string.Join(", ", g.Select(c => c.Key))} in {(g.Key ? envName : baseName)}"));
            throw new McpException($"These keys are decided by different files: {split}. Call appsettings_set once per file, or pass file=base or file=environment.");
        }

        return groups[0].Key ? SettingsFileChoice.Environment : SettingsFileChoice.Base;
    }

    private static SettingsFile Route(IReadOnlyList<string> sets, IReadOnlyList<string> removes, SettingsFile baseDoc, SettingsFile envDoc) =>
        Route(sets, removes, baseDoc.Name, baseDoc.Text, envDoc.Name, envDoc.Text) == SettingsFileChoice.Environment ? envDoc : baseDoc;

    /// <summary>How many leading segments of the key the document already has (0: none; -1: no document).</summary>
    private static int Depth(string? text, string key)
    {
        if (text is null)
        {
            return -1;
        }

        var segments = JsonTextEditor.ParsePointer(key);
        for (var n = segments.Count - 1; n >= 1; n--)
        {
            if (JsonTextEditor.Contains(text, Pointer(segments.Take(n))))
            {
                return n;
            }
        }

        return 0;
    }

    /// <summary>Warnings for environment variables that override the key or something inside it.</summary>
    internal static IEnumerable<string> Overrides(string key, AppEnvironment process, string poolName)
    {
        var configKey = string.Join(':', JsonTextEditor.ParsePointer(key));
        foreach (var (name, variable) in process.Variables)
        {
            var variableKey = AspNetCoreEnvironment.ToConfigKey(name);
            if (variableKey.Equals(configKey, StringComparison.OrdinalIgnoreCase) || variableKey.StartsWith(configKey + ":", StringComparison.OrdinalIgnoreCase))
            {
                var where = variable.Source == AspNetCoreEnvironment.PoolSource ? $"app pool '{poolName}' environment variable" : variable.Source;
                yield return $"The {where} {name} overrides {variableKey}, so the file's value does not apply while it is set.";
            }
        }
    }

    private static bool IsArrayItem(string key) =>
        JsonTextEditor.ParsePointer(key)[^1] is var last && (last == "-" || last.All(char.IsAsciiDigit));

    private static string Parent(string key) => Pointer(JsonTextEditor.ParsePointer(key).SkipLast(1));

    private static string Pointer(IEnumerable<string> segments) =>
        "/" + string.Join('/', segments.Select(s => s.Replace("~", "~0", StringComparison.Ordinal).Replace("/", "~1", StringComparison.Ordinal)));

    /// <summary>Flattens JSON the way Microsoft.Extensions.Configuration does: objects by key, arrays by index.</summary>
    internal static IEnumerable<(string Key, string Value)> Flatten(JsonNode? node, string? prefix)
    {
        switch (node)
        {
            case JsonObject obj:
                foreach (var (name, child) in obj)
                {
                    foreach (var item in Flatten(child, prefix is null ? name : $"{prefix}:{name}"))
                    {
                        yield return item;
                    }
                }

                break;
            case JsonArray array:
                for (var i = 0; i < array.Count; i++)
                {
                    foreach (var item in Flatten(array[i], $"{prefix}:{i}"))
                    {
                        yield return item;
                    }
                }

                break;
            case JsonValue value when prefix is not null:
                yield return (prefix, value.GetValueKind() == JsonValueKind.String ? value.GetValue<string>() : value.ToJsonString());
                break;
            case null when prefix is not null:
                yield return (prefix, string.Empty);
                break;
        }
    }
}

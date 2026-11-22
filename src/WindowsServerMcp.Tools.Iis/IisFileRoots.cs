using System.ComponentModel;
using System.Text.Json;
using System.Text.Json.Nodes;
using ModelContextProtocol;
using ModelContextProtocol.Server;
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

[McpServerToolType]
public sealed class IisAppSettingsTools(IisManager iis, FileAccessPolicy policy)
{
    [McpServerTool(Name = "appsettings_effective", Title = "Effective app settings", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("The settings an ASP.NET Core app in IIS actually runs with, as flat config keys (Logging:LogLevel:Default) with the source that won: appsettings.json, then appsettings.{Environment}.json (environment from web.config, else Production), then web.config environment variables. Secrets are masked.")]
    [RiskTier(RiskTier.Read)]
    public EffectiveAppSettings Effective(
        [Description("IIS site name.")] string site,
        [Description("Application path within the site (default '/').")] string application = "/",
        [Description("Only keys starting with this prefix, e.g. ConnectionStrings or Logging.")] string? prefix = null,
        [Description("Override the environment name instead of reading it from web.config.")] string? environment = null)
    {
        var detail = iis.GetSite(site);
        var app = detail.Applications.FirstOrDefault(a => a.Path.Equals(application, StringComparison.OrdinalIgnoreCase))
            ?? throw new McpException($"Site '{site}' has no application '{application}'.");
        if (app.PhysicalPath is null)
        {
            throw new McpException($"Application '{application}' has no physical path.");
        }

        var variables = app.AspNetCore?.EnvironmentVariables ?? new Dictionary<string, string>();
        var (envName, envSource) = environment is { Length: > 0 } given ? (given, "the environment argument")
            : variables.TryGetValue("ASPNETCORE_ENVIRONMENT", out var aspnet) ? (aspnet, "web.config ASPNETCORE_ENVIRONMENT")
            : variables.TryGetValue("DOTNET_ENVIRONMENT", out var dotnet) ? (dotnet, "web.config DOTNET_ENVIRONMENT")
            : ("Production", "default (no ASPNETCORE_ENVIRONMENT in web.config)");

        var settings = new Dictionary<string, (string Value, string Source)>(StringComparer.OrdinalIgnoreCase);
        var sources = new List<string>();
        foreach (var name in new[] { "appsettings.json", $"appsettings.{envName}.json" })
        {
            var path = Path.Combine(app.PhysicalPath, name);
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

        foreach (var (name, value) in variables)
        {
            settings[name.Replace("__", ":", StringComparison.Ordinal)] = (value, "web.config environment variable");
        }

        if (variables.Count > 0)
        {
            sources.Add("web.config <aspNetCore><environmentVariables>");
        }

        var list = settings
            .Where(s => prefix is null || s.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            .OrderBy(s => s.Key, StringComparer.OrdinalIgnoreCase)
            .Select(s => new EffectiveSetting(s.Key, SecretRedactor.RedactValue(s.Key.Split(':')[^1], s.Value.Value), s.Value.Source))
            .ToList();

        return new EffectiveAppSettings(detail.Site.Name, app.Path, app.PhysicalPath, envName, envSource, sources, list.Count, list,
            "Machine-level environment variables, command-line arguments and user secrets can also override these; they are not shown.");
    }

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

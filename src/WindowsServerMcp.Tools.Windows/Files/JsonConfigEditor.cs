using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Tools.Windows.Files;

/// <summary>A planned multi-key edit of one JSON file, ready to preview and write.</summary>
public sealed record JsonFileEdit(ResolvedPath Target, TextFile? Before, string After, IReadOnlyList<JsonKeyChange> Changes);

/// <summary>
/// Several sets and removes on one JSON file, through the shared write path (diff, validation, preview,
/// precondition, backup, atomic write). Used by config_edit_json and appsettings_set.
/// </summary>
public sealed class JsonConfigEditor(FileTools files, IOptionsMonitor<ServerMcpOptions> options)
{
    /// <summary>Tool arguments arrive as JSON elements; "Debug" is the string Debug, 25 a number, null a null.</summary>
    public static IReadOnlyList<(string Key, JsonNode? Value)> ToNodes(IReadOnlyDictionary<string, JsonElement>? set) =>
        set is null
            ? []
            : [.. set.Select(kv => (kv.Key, kv.Value.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null ? null : JsonNode.Parse(kv.Value.GetRawText())))];

    /// <summary>Reads the file (or starts from {} when <paramref name="create"/> and it does not exist) and applies the edits in memory.</summary>
    public JsonFileEdit Plan(ResolvedPath target, IReadOnlyList<(string Key, JsonNode? Value)> set, IReadOnlyList<string> remove, bool create = false)
    {
        if (target.IsDirectory)
        {
            throw new McpException($"'{target.Path}' is a folder.");
        }

        if (!Path.GetExtension(target.RealPath).Equals(".json", StringComparison.OrdinalIgnoreCase))
        {
            throw new McpException("Only .json files can be edited this way; use fs_replace_text for web.config and other XML.");
        }

        if (!target.Exists && !create)
        {
            throw new McpException($"'{target.Path}' does not exist.");
        }

        var before = target.Exists ? TextFileCodec.Read(target.RealPath, options.CurrentValue.Files.MaxReadBytes) : null;
        var start = before?.Text ?? "{" + Environment.NewLine + "}" + Environment.NewLine;
        try
        {
            var (after, changes) = JsonTextEditor.Edit(start, set, remove, createMissing: true);
            return new JsonFileEdit(target, before, after, changes);
        }
        catch (InvalidOperationException ex)
        {
            throw new McpException(ex.Message);
        }
    }

    public FileChangeResult Write(JsonFileEdit edit, string title, IEnumerable<string>? notes = null)
    {
        var lines = edit.Changes.Select(Describe).Concat(notes ?? []).ToList();
        var encoding = edit.Before?.Encoding ?? new System.Text.UTF8Encoding(false);
        return files.Apply(edit.Target, edit.Before, edit.After, encoding, edit.Before?.HasBom ?? false, title, "written", string.Join("\n", lines));
    }

    /// <summary>One line per key for the approval, with secret values masked.</summary>
    public static string Describe(JsonKeyChange change)
    {
        var name = JsonTextEditor.ParsePointer(change.Key)[^1];
        string Show(string value) => SecretRedactor.IsSecretName(name) ? SecretRedactor.Mask : SecretRedactor.RedactConnectionString(value);

        if (change.Removed)
        {
            return $"{change.Key}: removed (was {Show(change.OldValue ?? "null")})";
        }

        var text = change.Created
            ? $"{change.Key}: (new) {Show(change.NewValue!)}"
            : $"{change.Key}: {Show(change.OldValue ?? "null")} -> {Show(change.NewValue!)}";
        return change.ValueTreatedAsString ? text + " (not JSON, so written as a string)" : text;
    }
}

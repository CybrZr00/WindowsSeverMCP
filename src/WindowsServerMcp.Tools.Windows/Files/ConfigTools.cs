using System.ComponentModel;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Tools.Windows.Files;

public sealed record ConfigContent(string Path, string Format, string Content, string? Note);

[McpServerToolType]
public sealed class ConfigTools(FileAccessPolicy policy, FileTools files, JsonConfigEditor json, IOptionsMonitor<ServerMcpOptions> options)
{
    private static readonly JsonSerializerOptions Pretty = new() { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    [McpServerTool(Name = "config_read", Title = "Read a config file", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Reads a configuration file with secrets masked by structure: JSON (appsettings.json) as a parsed tree, XML/.config (web.config) with password attributes, secret appSettings and connection-string passwords masked. Use fs_read for the raw text.")]
    [RiskTier(RiskTier.Read)]
    public ConfigContent Read([Description("Absolute path of the config file.")] string path)
    {
        var target = policy.Resolve(path, FileIntent.Read);
        if (!target.Exists || target.IsDirectory)
        {
            throw new McpException($"'{target.Path}' is not a file.");
        }

        var file = TextFileCodec.Read(target.RealPath, options.CurrentValue.Files.MaxReadBytes);
        switch (Path.GetExtension(target.RealPath).ToLowerInvariant())
        {
            case ".json":
                try
                {
                    var node = JsonNode.Parse(file.Text, documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
                    return new ConfigContent(target.Path, "json", MaskJson(node, null)?.ToJsonString(Pretty) ?? "null", "Comments are not shown here; fs_read shows the file as written.");
                }
                catch (JsonException ex)
                {
                    return new ConfigContent(target.Path, "text", SecretRedactor.RedactText(file.Text), $"Not valid JSON ({ex.Message}); shown as text.");
                }

            case ".config" or ".xml":
                try
                {
                    var document = XDocument.Parse(file.Text, LoadOptions.PreserveWhitespace);
                    MaskXml(document);
                    return new ConfigContent(target.Path, "xml", document.ToString(SaveOptions.DisableFormatting), null);
                }
                catch (XmlException ex)
                {
                    return new ConfigContent(target.Path, "text", SecretRedactor.RedactText(file.Text), $"Not valid XML ({ex.Message}); shown as text.");
                }

            default:
                return new ConfigContent(target.Path, "text", SecretRedactor.RedactText(file.Text), null);
        }
    }

    [McpServerTool(Name = "config_set_json_value", Title = "Change a JSON setting", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Changes one setting in a JSON config file such as appsettings.json, editing only that value's text so comments and formatting are kept. The key is a JSON pointer (/Logging/LogLevel/Default) or a config key (Logging:LogLevel:Default); value is JSON (\"Debug\", 5, true, {...}). A backup is taken. Needs the user's approval, which shows them the diff.")]
    [RiskTier(RiskTier.Write)]
    [ApprovalPreview]
    public FileChangeResult SetJsonValue(
        [Description("Absolute path of the .json file.")] string path,
        [Description("JSON pointer or config key, e.g. Logging:LogLevel:Default.")] string key,
        [Description("New value as JSON, e.g. \"Debug\" (with quotes), 30, true or {\"A\":1}.")] string value,
        [Description("Add the setting (and missing parent objects) if it does not exist.")] bool createMissing = false)
    {
        var target = policy.Resolve(path, FileIntent.Write);
        if (!target.Exists || target.IsDirectory)
        {
            throw new McpException($"'{target.Path}' does not exist.");
        }

        if (!Path.GetExtension(target.RealPath).Equals(".json", StringComparison.OrdinalIgnoreCase))
        {
            throw new McpException("config_set_json_value edits .json files; use fs_replace_text for web.config and other XML.");
        }

        var before = TextFileCodec.Read(target.RealPath, options.CurrentValue.Files.MaxReadBytes);
        JsonEditResult edit;
        try
        {
            edit = JsonTextEditor.SetValue(before.Text, key, value, createMissing);
        }
        catch (InvalidOperationException ex)
        {
            throw new McpException(ex.Message);
        }

        var secret = SecretRedactor.IsSecretName(JsonTextEditor.ParsePointer(key)[^1]);
        var oldShown = secret ? SecretRedactor.Mask : edit.OldValue ?? "(not set)";
        var newShown = secret ? SecretRedactor.Mask : edit.NewValue;
        var description = $"{key}: {oldShown} → {newShown}{(edit.Created ? " (new setting)" : string.Empty)}" +
                          (edit.ValueTreatedAsString ? " (the value was not JSON, so it is written as a string)" : string.Empty);

        return files.Apply(target, before, edit.Text, before.Encoding, before.HasBom, $"Set {key} in {target.Path}", "written", description);
    }

    [McpServerTool(Name = "config_edit_json", Title = "Change several JSON settings", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Sets and removes several settings in one JSON config file (appsettings.json, a Windows service's settings file) under one approval. Keys are config keys (Logging:LogLevel:Default) or JSON pointers. Values are plain JSON: \"Debug\" sets the string Debug, 25 a number, true a flag, {...} an object, null a null. Missing keys and parent objects are created; use - (or the next index) as the last part of a key to append to an array. Only the changed text is touched, so comments and formatting stay. A backup is taken. Needs the user's approval, which shows the diff. For an IIS site's appsettings, appsettings_set finds the right file for you.")]
    [RiskTier(RiskTier.Write)]
    [ApprovalPreview]
    public FileChangeResult EditJson(
        [Description("Absolute path of the .json file.")] string path,
        [Description("Settings to set, config key -> JSON value, e.g. {\"Logging:LogLevel:Default\": \"Debug\", \"Smtp:Port\": 25}.")] Dictionary<string, JsonElement>? set = null,
        [Description("Config keys to remove, e.g. [\"Features:Beta\"].")] string[]? remove = null)
    {
        var target = policy.Resolve(path, FileIntent.Write);
        var edit = json.Plan(target, JsonConfigEditor.ToNodes(set), remove ?? []);
        return json.Write(edit, $"Change {edit.Changes.Count} setting(s) in {target.Path}");
    }

    private static JsonNode? MaskJson(JsonNode? node, string? name)
    {
        switch (node)
        {
            case JsonObject obj:
                foreach (var property in obj.ToList())
                {
                    obj[property.Key] = MaskJson(property.Value?.DeepClone(), property.Key);
                }

                return obj;
            case JsonArray array:
                for (var i = 0; i < array.Count; i++)
                {
                    array[i] = MaskJson(array[i]?.DeepClone(), name);
                }

                return array;
            case JsonValue value when value.TryGetValue<string>(out var text):
                return JsonValue.Create(SecretRedactor.IsSecretName(name) && text.Length > 0 ? SecretRedactor.Mask : SecretRedactor.RedactConnectionString(text));
            default:
                return node;
        }
    }

    private static void MaskXml(XDocument document)
    {
        foreach (var element in document.Descendants())
        {
            foreach (var attribute in element.Attributes())
            {
                var local = attribute.Name.LocalName;
                if (local.Equals("connectionString", StringComparison.OrdinalIgnoreCase))
                {
                    attribute.Value = SecretRedactor.RedactConnectionString(attribute.Value);
                }
                else if (SecretRedactor.IsSecretName(local) && attribute.Value.Length > 0)
                {
                    attribute.Value = SecretRedactor.Mask;
                }
            }

            // <add key="SmtpPassword" value="..."/> and <add name="X" value="..."/>
            if (element.Attribute("value") is { } valueAttribute
                && (SecretRedactor.IsSecretName((string?)element.Attribute("key")) || SecretRedactor.IsSecretName((string?)element.Attribute("name"))))
            {
                valueAttribute.Value = SecretRedactor.Mask;
            }

            // <password>…</password>
            if (!element.HasElements && SecretRedactor.IsSecretName(element.Name.LocalName) && element.Value.Length > 0)
            {
                element.Value = SecretRedactor.Mask;
            }
        }
    }
}

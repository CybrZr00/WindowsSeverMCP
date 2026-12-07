using System.Xml;
using System.Xml.Linq;
using ModelContextProtocol;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Tools.Iis;

/// <summary>What iis_aspnetcore_set changes; null leaves a setting alone, and a null variable value removes it.</summary>
public sealed record AspNetCoreChanges(
    bool? StdoutLogEnabled = null,
    string? StdoutLogFile = null,
    string? HostingModel = null,
    IReadOnlyDictionary<string, string?>? EnvironmentVariables = null);

/// <summary>
/// Edits the &lt;aspNetCore&gt; element of a web.config. Only that element changes: the rest of the file,
/// including the XML declaration, comments and layout, is written back as it was.
/// </summary>
public static class AspNetCoreConfigEditor
{
    public static (string Text, IReadOnlyList<string> Changes) Apply(string text, AspNetCoreChanges changes)
    {
        XDocument document;
        try
        {
            document = XDocument.Parse(text, LoadOptions.PreserveWhitespace | LoadOptions.SetLineInfo);
        }
        catch (XmlException ex)
        {
            throw new McpException($"web.config is not valid XML (line {ex.LineNumber}): {ex.Message}");
        }

        var candidates = document.Descendants().Where(e => e.Name.LocalName == "aspNetCore").ToList();
        var element = candidates.Count switch
        {
            0 => throw new McpException("web.config has no <aspNetCore> element, so this is not an ASP.NET Core app hosted by the ASP.NET Core Module."),
            1 => candidates[0],
            _ => throw new McpException($"web.config has {candidates.Count} <aspNetCore> elements (one per <location>?); edit it with fs_replace_text instead."),
        };

        var newLine = text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var log = new List<string>();

        if (changes.StdoutLogEnabled is { } enabled)
        {
            SetAttribute(element, "stdoutLogEnabled", enabled ? "true" : "false", "false", log);
        }

        if (changes.StdoutLogFile is { } file)
        {
            if (string.IsNullOrWhiteSpace(file))
            {
                throw new McpException("stdoutLogFile cannot be empty; it is a path prefix such as .\\logs\\stdout.");
            }

            SetAttribute(element, "stdoutLogFile", file.Trim(), ".\\logs\\stdout", log);
        }

        if (changes.HostingModel is { } model)
        {
            var normalized = model.Trim().ToLowerInvariant().Replace("-", string.Empty, StringComparison.Ordinal) switch
            {
                "inprocess" => "inprocess",
                "outofprocess" => "outofprocess",
                _ => throw new McpException($"hostingModel must be inprocess or outofprocess, not '{model}'."),
            };
            SetAttribute(element, "hostingModel", normalized, "outofprocess", log);
        }

        if (changes.EnvironmentVariables is { Count: > 0 } variables)
        {
            SetVariables(element, variables, newLine, log);
        }

        if (log.Count == 0)
        {
            throw new McpException("Nothing to change: the <aspNetCore> element already has those settings.");
        }

        return (Splice(text, document.Root!, newLine), log);
    }

    private static void SetAttribute(XElement element, string name, string value, string defaultValue, List<string> log)
    {
        var current = element.Attributes().FirstOrDefault(a => a.Name.LocalName.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (current is not null && current.Value.Equals(value, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        log.Add($"{name}: {current?.Value ?? $"(not set, so {defaultValue})"} -> {value}");
        if (current is null)
        {
            element.SetAttributeValue(name, value);
        }
        else
        {
            current.Value = value;
        }
    }

    private static void SetVariables(XElement element, IReadOnlyDictionary<string, string?> variables, string newLine, List<string> log)
    {
        var container = element.Elements().FirstOrDefault(e => e.Name.LocalName == "environmentVariables");
        foreach (var (rawName, value) in variables)
        {
            var name = rawName.Trim();
            if (name.Length == 0 || name.Contains('=', StringComparison.Ordinal))
            {
                throw new McpException($"'{rawName}' is not a valid environment variable name.");
            }

            var existing = container?.Elements()
                .Where(e => e.Name.LocalName == "environmentVariable" && string.Equals((string?)e.Attribute("name"), name, StringComparison.OrdinalIgnoreCase))
                .ToList() ?? [];
            if (existing.Count > 1)
            {
                throw new McpException($"web.config sets {name} {existing.Count} times; fix that with fs_replace_text first.");
            }

            var current = existing.FirstOrDefault();
            if (value is null)
            {
                if (current is null)
                {
                    continue; // already absent
                }

                log.Add($"environment variable {name}: removed (was {SecretRedactor.RedactValue(name, (string?)current.Attribute("value") ?? string.Empty)})");
                RemoveWithIndent(current);
                continue;
            }

            if (current is not null)
            {
                var old = (string?)current.Attribute("value") ?? string.Empty;
                if (old == value)
                {
                    continue;
                }

                log.Add($"environment variable {name}: {SecretRedactor.RedactValue(name, old)} -> {SecretRedactor.RedactValue(name, value)}");
                current.SetAttributeValue("value", value);
                continue;
            }

            container ??= AddChild(element, new XElement(element.Name.Namespace + "environmentVariables"), newLine);
            AddChild(container, new XElement(element.Name.Namespace + "environmentVariable", new XAttribute("name", name), new XAttribute("value", value)), newLine);
            log.Add($"environment variable {name}: (new) {SecretRedactor.RedactValue(name, value)}");
        }
    }

    /// <summary>Adds a child on its own line, indented like its siblings (or one step in from the parent).</summary>
    private static XElement AddChild(XElement parent, XElement child, string newLine)
    {
        if (parent.Elements().LastOrDefault() is { } last)
        {
            last.AddAfterSelf(new XText(newLine + IndentOf(last)), child);
            return child;
        }

        var parentIndent = IndentOf(parent);
        var unit = DetectUnit(parent) ?? "  ";
        parent.RemoveNodes(); // only whitespace, since there are no child elements
        parent.Add(new XText(newLine + parentIndent + unit), child, new XText(newLine + parentIndent));
        return child;
    }

    private static void RemoveWithIndent(XElement element)
    {
        if (element.PreviousNode is XText { Value: var space } before && string.IsNullOrWhiteSpace(space))
        {
            before.Remove();
        }

        element.Remove();
    }

    private static string IndentOf(XElement element)
    {
        if (element.PreviousNode is XText text && string.IsNullOrWhiteSpace(text.Value))
        {
            var value = text.Value.Replace("\r", string.Empty, StringComparison.Ordinal);
            var newLine = value.LastIndexOf('\n');
            return newLine >= 0 ? value[(newLine + 1)..] : string.Empty;
        }

        return string.Empty;
    }

    /// <summary>The indent step used in this file: how much further in the parent's first child element sits than the parent.</summary>
    private static string? DetectUnit(XElement near)
    {
        foreach (var element in near.AncestorsAndSelf())
        {
            if (element.Elements().FirstOrDefault() is { } child)
            {
                var outer = IndentOf(element);
                var inner = IndentOf(child);
                if (inner.Length > outer.Length && inner.StartsWith(outer, StringComparison.Ordinal))
                {
                    return inner[outer.Length..];
                }
            }
        }

        return null;
    }

    /// <summary>Writes the root element back between the original prolog and epilog, so nothing outside it changes.</summary>
    private static string Splice(string original, XElement root, string newLine)
    {
        var settings = new XmlWriterSettings
        {
            OmitXmlDeclaration = true,
            Indent = false,
            NewLineHandling = NewLineHandling.Replace,
            NewLineChars = newLine,
            ConformanceLevel = ConformanceLevel.Fragment,
        };
        using var writer = new StringWriter();
        using (var xml = XmlWriter.Create(writer, settings))
        {
            root.WriteTo(xml);
        }

        var name = root.Name.LocalName;
        var start = StartOffset(original, root);
        var close = original.LastIndexOf("</" + name, StringComparison.Ordinal);
        var end = close < 0 ? -1 : original.IndexOf('>', close);
        if (start < 0 || end < 0 || end < start)
        {
            throw new McpException("Could not find the root element's position in web.config, so it was not changed.");
        }

        return original[..start] + writer + original[(end + 1)..];
    }

    private static int StartOffset(string text, XElement root)
    {
        if (root is not IXmlLineInfo info || !info.HasLineInfo())
        {
            return -1;
        }

        // Line info points at the element name, one character after '<'.
        var offset = 0;
        for (var line = 1; line < info.LineNumber; line++)
        {
            offset = text.IndexOf('\n', offset) + 1;
            if (offset == 0)
            {
                return -1;
            }
        }

        var start = offset + info.LinePosition - 2;
        return start >= 0 && string.CompareOrdinal(text, start, "<" + root.Name.LocalName, 0, root.Name.LocalName.Length + 1) == 0 ? start : -1;
    }
}

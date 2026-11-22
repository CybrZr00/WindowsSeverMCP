using System.Globalization;
using System.Text;

namespace WindowsServerMcp.Desktop.Protocol;

/// <summary>One UI Automation element, with whatever the agent needs to act on it later (<typeparamref name="T"/>).</summary>
public sealed class UiNode<T>(T handle)
{
    public T Handle { get; } = handle;

    public string ControlType { get; init; } = "Custom";

    public string? Name { get; init; }

    public string? AutomationId { get; init; }

    public int X { get; init; }

    public int Y { get; init; }

    public int Width { get; init; }

    public int Height { get; init; }

    public bool Enabled { get; init; } = true;

    public bool Offscreen { get; init; }

    public bool IsPassword { get; init; }

    public string? Value { get; init; }

    public bool? Toggled { get; init; }

    public bool? Selected { get; init; }

    public bool? Expanded { get; init; }

    public List<UiNode<T>> Children { get; } = [];
}

public sealed record UiTreeRendering<T>(string Text, int Nodes, bool Truncated, IReadOnlyDictionary<string, T> Refs);

/// <summary>
/// Renders an element tree as indented lines, each tagged with a ref (e12) that ui.click / ui.setValue
/// take. Password values are never rendered.
/// </summary>
public static class UiTreeRenderer
{
    private const int MaxText = 120;

    public static UiTreeRendering<T> Render<T>(UiNode<T> root, int maxNodes)
        where T : notnull
    {
        maxNodes = Math.Clamp(maxNodes, 1, 5000);
        var refs = new Dictionary<string, T>(StringComparer.Ordinal);
        var text = new StringBuilder();
        var count = 0;
        var truncated = false;

        void Walk(UiNode<T> node, int depth)
        {
            if (count >= maxNodes)
            {
                truncated = true;
                return;
            }

            var reference = "e" + (++count).ToString(CultureInfo.InvariantCulture);
            refs[reference] = node.Handle;
            text.Append(' ', depth * 2).Append(Describe(reference, node)).Append('\n');
            foreach (var child in node.Children)
            {
                Walk(child, depth + 1);
            }
        }

        Walk(root, 0);
        if (truncated)
        {
            text.Append("… (tree truncated; ask for a window or a smaller depth)\n");
        }

        return new UiTreeRendering<T>(text.ToString().TrimEnd('\n'), count, truncated, refs);
    }

    public static string Describe<T>(string reference, UiNode<T> node)
    {
        var line = new StringBuilder();
        line.Append('[').Append(reference).Append("] ").Append(node.ControlType);
        if (Clean(node.Name) is { Length: > 0 } name)
        {
            line.Append(" \"").Append(name).Append('"');
        }

        if (Clean(node.AutomationId) is { Length: > 0 } id && id != Clean(node.Name))
        {
            line.Append(" #").Append(id);
        }

        if (node.IsPassword)
        {
            line.Append(" (password)");
        }
        else if (node.Value is not null && Clean(node.Value) != Clean(node.Name))
        {
            line.Append(" value=\"").Append(Clean(node.Value)).Append('"');
        }

        if (node.Toggled is { } toggled)
        {
            line.Append(toggled ? " checked" : " unchecked");
        }

        if (node.Selected == true)
        {
            line.Append(" selected");
        }

        if (node.Expanded is { } expanded)
        {
            line.Append(expanded ? " expanded" : " collapsed");
        }

        if (!node.Enabled)
        {
            line.Append(" (disabled)");
        }

        if (node.Offscreen)
        {
            line.Append(" (offscreen)");
        }
        else if (node.Width > 0 && node.Height > 0)
        {
            line.Append(CultureInfo.InvariantCulture, $" ({node.X},{node.Y},{node.Width}x{node.Height})");
        }

        return line.ToString();
    }

    private static string Clean(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return string.Empty;
        }

        var collapsed = string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).Replace("\"", "'", StringComparison.Ordinal);
        return collapsed.Length > MaxText ? collapsed[..MaxText] + "…" : collapsed;
    }
}

using System.Text.Encodings.Web;
using System.Text.Json;
using ModelContextProtocol;

namespace WindowsServerMcp.Host;

/// <summary>
/// Tool result serialization. Results are read by a model, not rendered as HTML, so the
/// relaxed encoder keeps apostrophes and non-ASCII readable instead of ' escapes.
/// </summary>
internal static class ToolJson
{
    public static readonly JsonSerializerOptions Options = new(McpJsonUtilities.DefaultOptions)
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };
}

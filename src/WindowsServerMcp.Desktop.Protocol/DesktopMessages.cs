using System.Text.Json;
using System.Text.Json.Serialization;

namespace WindowsServerMcp.Desktop.Protocol;

/// <summary>
/// The desktop agent's named pipe: one per interactive session, <c>\\.\pipe\WindowsServerMcp.Desktop.{sessionId}</c>.
/// Messages are UTF-8 JSON, one per line (<see cref="DesktopFraming"/>).
/// </summary>
public static class DesktopPipe
{
    public const string Prefix = "WindowsServerMcp.Desktop.";

    /// <summary>Largest message either side accepts (a full-resolution screenshot is a few MB of base64).</summary>
    public const int MaxMessageBytes = 32 * 1024 * 1024;

    public static string NameFor(int sessionId) => Prefix + sessionId.ToString(System.Globalization.CultureInfo.InvariantCulture);
}

public static class DesktopMethods
{
    public const string Hello = "hello";
    public const string Screenshot = "screenshot";
    public const string WindowsList = "windows.list";
    public const string WindowFocus = "window.focus";
    public const string WindowState = "window.state";
    public const string UiTree = "ui.tree";
    public const string UiClick = "ui.click";
    public const string UiSetValue = "ui.setValue";
    public const string InputClick = "input.click";
    public const string InputType = "input.type";
    public const string InputKey = "input.key";
    public const string InputScroll = "input.scroll";
    public const string AppLaunch = "app.launch";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        Hello, Screenshot, WindowsList, WindowFocus, WindowState, UiTree, UiClick, UiSetValue, InputClick, InputType, InputKey, InputScroll, AppLaunch,
    };
}

public static class DesktopErrorCodes
{
    public const string Paused = "paused";
    public const string UnknownMethod = "unknown_method";
    public const string BadRequest = "bad_request";
    public const string NotFound = "not_found";
    public const string Failed = "failed";
}

/// <summary>A request from the MCP server. <see cref="Actor"/> names the paired device, for the notice shown at the desktop.</summary>
public sealed record DesktopRequest(long Id, string Method, JsonElement? Params = null, string? Actor = null);

public sealed record DesktopError(string Code, string Message);

public sealed record DesktopResponse(long Id, JsonElement? Result = null, DesktopError? Error = null);

public sealed record HelloResult(string Version, string User, int SessionId, bool Paused, bool Elevated, int ProcessId);

public sealed record ScreenshotParams(int MaxWidth = 1600, int Quality = 70);

public sealed record ScreenshotResult(
    string JpegBase64,
    int ImageWidth,
    int ImageHeight,
    int ScreenLeft,
    int ScreenTop,
    int ScreenWidth,
    int ScreenHeight,
    double Scale);

public sealed record WindowInfo(
    long Handle,
    string Title,
    string? ProcessName,
    int ProcessId,
    int X,
    int Y,
    int Width,
    int Height,
    bool Minimized,
    bool Foreground);

public sealed record WindowsListResult(IReadOnlyList<WindowInfo> Windows);

public sealed record WindowParams(long Handle);

public sealed record WindowStateParams(long Handle, string State);

public sealed record UiTreeParams(long? Handle = null, int Depth = 8, int MaxNodes = 400);

public sealed record UiTreeResult(string Window, string Text, int Nodes, bool Truncated);

public sealed record UiClickParams(string Ref, bool DoubleClick = false, bool RightClick = false);

public sealed record UiSetValueParams(string Ref, string Text);

public sealed record InputClickParams(int X, int Y, string Button = "left", bool DoubleClick = false);

public sealed record InputTypeParams(string Text);

public sealed record InputKeyParams(string Keys);

public sealed record InputScrollParams(int X, int Y, int Amount);

public sealed record AppLaunchParams(string Path, string? Arguments = null);

/// <summary>The outcome of an action: what the agent actually did (e.g. "Invoked Button \"OK\"").</summary>
public sealed record ActionResult(string Message, int? ProcessId = null);

public static class DesktopJson
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
    };

    public static JsonElement ToElement<T>(T value) => JsonSerializer.SerializeToElement(value, Options);

    public static T Read<T>(JsonElement? element)
        where T : class
    {
        if (element is not { ValueKind: not JsonValueKind.Null and not JsonValueKind.Undefined } value)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.BadRequest, $"Missing {typeof(T).Name}.");
        }

        try
        {
            return value.Deserialize<T>(Options) ?? throw new DesktopProtocolException(DesktopErrorCodes.BadRequest, $"Missing {typeof(T).Name}.");
        }
        catch (JsonException ex)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.BadRequest, $"Invalid {typeof(T).Name}: {ex.Message}");
        }
    }

    /// <summary>Parameters that are all optional: null or absent means the defaults.</summary>
    public static T ReadOrDefault<T>(JsonElement? element, T fallback)
        where T : class =>
        element is { ValueKind: JsonValueKind.Object } ? Read<T>(element) : fallback;
}

/// <summary>An error the agent reports back with a code (paused, not_found, …) rather than crashing the connection.</summary>
public sealed class DesktopProtocolException(string code, string message) : Exception(message)
{
    public string Code { get; } = code;
}

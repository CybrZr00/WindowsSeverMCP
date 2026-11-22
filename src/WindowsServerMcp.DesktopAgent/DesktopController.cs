using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;
using FlaUI.Core.Input;
using FlaUI.Core.WindowsAPI;
using FlaUI.UIA3;
using WindowsServerMcp.Desktop.Protocol;

namespace WindowsServerMcp.DesktopAgent;

/// <summary>
/// Carries out the MCP server's requests in this session: screenshots, windows, the UI Automation tree
/// and input. Requests arrive one at a time (the pipe serves one connection at a time), on thread-pool
/// (MTA) threads, which is where UI Automation is happiest.
/// </summary>
internal sealed class DesktopController : IDisposable
{
    private readonly AgentState _state;
    private readonly Lazy<UIA3Automation> _automation = new(() => new UIA3Automation());
    private IReadOnlyDictionary<string, AutomationElement> _refs = new Dictionary<string, AutomationElement>();
    private ScreenGeometry? _lastScreenshot;

    public DesktopController(AgentState state) => _state = state;

    public static int CurrentSessionId { get; } = Process.GetCurrentProcess().SessionId;

    private UIA3Automation Automation => _automation.Value;

    public JsonElement Handle(DesktopRequest request) => request.Method switch
    {
        DesktopMethods.Hello => DesktopJson.ToElement(Hello()),
        DesktopMethods.Screenshot => DesktopJson.ToElement(Screenshot(DesktopJson.ReadOrDefault(request.Params, new ScreenshotParams()))),
        DesktopMethods.WindowsList => DesktopJson.ToElement(new WindowsListResult(ListWindows())),
        DesktopMethods.WindowFocus => DesktopJson.ToElement(Focus(DesktopJson.Read<WindowParams>(request.Params))),
        DesktopMethods.WindowState => DesktopJson.ToElement(SetState(DesktopJson.Read<WindowStateParams>(request.Params))),
        DesktopMethods.UiTree => DesktopJson.ToElement(Tree(DesktopJson.ReadOrDefault(request.Params, new UiTreeParams()))),
        DesktopMethods.UiClick => DesktopJson.ToElement(UiClick(DesktopJson.Read<UiClickParams>(request.Params))),
        DesktopMethods.UiSetValue => DesktopJson.ToElement(UiSetValue(DesktopJson.Read<UiSetValueParams>(request.Params))),
        DesktopMethods.InputClick => DesktopJson.ToElement(InputClick(DesktopJson.Read<InputClickParams>(request.Params))),
        DesktopMethods.InputType => DesktopJson.ToElement(InputType(DesktopJson.Read<InputTypeParams>(request.Params))),
        DesktopMethods.InputKey => DesktopJson.ToElement(InputKey(DesktopJson.Read<InputKeyParams>(request.Params))),
        DesktopMethods.InputScroll => DesktopJson.ToElement(InputScroll(DesktopJson.Read<InputScrollParams>(request.Params))),
        DesktopMethods.AppLaunch => DesktopJson.ToElement(Launch(DesktopJson.Read<AppLaunchParams>(request.Params))),
        _ => throw new DesktopProtocolException(DesktopErrorCodes.UnknownMethod, $"Unknown method '{request.Method}'."),
    };

    public void Dispose()
    {
        if (_automation.IsValueCreated)
        {
            _automation.Value.Dispose();
        }
    }

    private HelloResult Hello()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var version = typeof(DesktopController).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0";
        return new HelloResult(version, identity.Name, CurrentSessionId, _state.Paused, AgentIdentity.IsElevated(identity), Environment.ProcessId);
    }

    private ScreenshotResult Screenshot(ScreenshotParams parameters)
    {
        var screen = SystemInformation.VirtualScreen;
        var geometry = ScreenGeometry.Fit(screen.Left, screen.Top, screen.Width, screen.Height, parameters.MaxWidth);
        using var full = new Bitmap(screen.Width, screen.Height, PixelFormat.Format24bppRgb);
        try
        {
            using var graphics = Graphics.FromImage(full);
            graphics.CopyFromScreen(screen.Left, screen.Top, 0, 0, screen.Size, CopyPixelOperation.SourceCopy);
        }
        catch (Win32Exception ex)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.Failed, $"Cannot capture the screen ({ex.Message}); the session may be locked, disconnected or showing a secure desktop.");
        }

        using var output = geometry.Scale > 1 ? Resize(full, geometry.ImageWidth, geometry.ImageHeight) : (Bitmap)full.Clone();
        using var jpeg = new MemoryStream();
        var encoder = ImageCodecInfo.GetImageEncoders().First(c => c.FormatID == ImageFormat.Jpeg.Guid);
        using var quality = new EncoderParameters(1);
        quality.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, (long)Math.Clamp(parameters.Quality, 20, 95));
        output.Save(jpeg, encoder, quality);

        _lastScreenshot = geometry;
        return new ScreenshotResult(Convert.ToBase64String(jpeg.ToArray()), geometry.ImageWidth, geometry.ImageHeight,
            geometry.ScreenLeft, geometry.ScreenTop, geometry.ScreenWidth, geometry.ScreenHeight, Math.Round(geometry.Scale, 4));
    }

    private static Bitmap Resize(Bitmap source, int width, int height)
    {
        var target = new Bitmap(width, height, PixelFormat.Format24bppRgb);
        using var graphics = Graphics.FromImage(target);
        graphics.InterpolationMode = InterpolationMode.HighQualityBicubic;
        graphics.PixelOffsetMode = PixelOffsetMode.HighQuality;
        graphics.DrawImage(source, 0, 0, width, height);
        return target;
    }

    private static List<WindowInfo> ListWindows()
    {
        var foreground = NativeMethods.GetForegroundWindow();
        var windows = new List<WindowInfo>();
        foreach (var hwnd in NativeMethods.AppWindows())
        {
            NativeMethods.GetWindowRect(hwnd, out var rect);
            NativeMethods.GetWindowThreadProcessId(hwnd, out var pid);
            string? processName = null;
            try
            {
                using var process = Process.GetProcessById((int)pid);
                processName = process.ProcessName;
            }
            catch (ArgumentException)
            {
                // exited
            }
            catch (InvalidOperationException)
            {
            }

            windows.Add(new WindowInfo(hwnd, NativeMethods.WindowText(hwnd), processName, (int)pid, rect.Left, rect.Top,
                rect.Right - rect.Left, rect.Bottom - rect.Top, NativeMethods.IsIconic(hwnd), hwnd == foreground));
        }

        return windows;
    }

    private static nint Window(long handle)
    {
        var hwnd = (nint)handle;
        if (handle == 0 || !NativeMethods.IsWindow(hwnd))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.NotFound, $"No window with handle {handle}; list them with windows.list.");
        }

        return hwnd;
    }

    private ActionResult Focus(WindowParams parameters)
    {
        var hwnd = Window(parameters.Handle);
        if (NativeMethods.IsIconic(hwnd))
        {
            NativeMethods.ShowWindow(hwnd, NativeMethods.SwRestore);
        }

        if (!NativeMethods.SetForegroundWindow(hwnd))
        {
            Automation.FromHandle(hwnd).Focus();
        }

        var title = NativeMethods.WindowText(hwnd);
        return new ActionResult(NativeMethods.GetForegroundWindow() == hwnd
            ? $"Focused \"{title}\"."
            : $"Asked Windows to focus \"{title}\", but another window kept the foreground (Windows limits focus changes).");
    }

    private static ActionResult SetState(WindowStateParams parameters)
    {
        var hwnd = Window(parameters.Handle);
        var command = parameters.State.ToLowerInvariant() switch
        {
            "minimize" or "minimise" => NativeMethods.SwMinimize,
            "maximize" or "maximise" => NativeMethods.SwMaximize,
            "restore" or "normal" => NativeMethods.SwRestore,
            _ => throw new DesktopProtocolException(DesktopErrorCodes.BadRequest, $"State '{parameters.State}' is not minimize, maximize or restore."),
        };
        NativeMethods.ShowWindow(hwnd, command);
        return new ActionResult($"{parameters.State} \"{NativeMethods.WindowText(hwnd)}\".");
    }

    private UiTreeResult Tree(UiTreeParams parameters)
    {
        var hwnd = parameters.Handle is { } handle ? Window(handle) : NativeMethods.GetForegroundWindow();
        if (hwnd == 0)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.NotFound, "No window has the foreground; pass a window handle from windows.list.");
        }

        var maxNodes = Math.Clamp(parameters.MaxNodes, 1, 2000);
        var maxDepth = Math.Clamp(parameters.Depth, 1, 30);
        var walker = Automation.TreeWalkerFactory.GetControlViewWalker();
        var visited = 0;

        UiNode<AutomationElement> Build(AutomationElement element, int depth)
        {
            visited++;
            var node = Describe(element);
            if (depth >= maxDepth)
            {
                return node;
            }

            var child = walker.GetFirstChild(element);
            while (child is not null && visited < maxNodes + 1)
            {
                node.Children.Add(Build(child, depth + 1));
                child = walker.GetNextSibling(child);
            }

            return node;
        }

        var root = Automation.FromHandle(hwnd);
        var rendering = UiTreeRenderer.Render(Build(root, 0), maxNodes);
        _refs = rendering.Refs;
        return new UiTreeResult(NativeMethods.WindowText(hwnd), rendering.Text, rendering.Nodes, rendering.Truncated || visited > maxNodes);
    }

    private static UiNode<AutomationElement> Describe(AutomationElement element)
    {
        var properties = element.Properties;
        var patterns = element.Patterns;
        var bounds = properties.BoundingRectangle.ValueOrDefault;
        var isPassword = properties.IsPassword.ValueOrDefault;
        string? value = null;
        if (!isPassword && patterns.Value.TryGetPattern(out var valuePattern))
        {
            value = valuePattern.Value.ValueOrDefault;
        }

        bool? toggled = patterns.Toggle.TryGetPattern(out var toggle) ? toggle.ToggleState.ValueOrDefault == ToggleState.On : null;
        bool? selected = patterns.SelectionItem.TryGetPattern(out var selection) ? selection.IsSelected.ValueOrDefault : null;
        bool? expanded = null;
        if (patterns.ExpandCollapse.TryGetPattern(out var expand))
        {
            var state = expand.ExpandCollapseState.ValueOrDefault;
            expanded = state == ExpandCollapseState.LeafNode ? null : state is ExpandCollapseState.Expanded or ExpandCollapseState.PartiallyExpanded;
        }

        return new UiNode<AutomationElement>(element)
        {
            ControlType = properties.ControlType.ValueOrDefault.ToString(),
            Name = properties.Name.ValueOrDefault,
            AutomationId = properties.AutomationId.ValueOrDefault,
            X = (int)bounds.X,
            Y = (int)bounds.Y,
            Width = (int)bounds.Width,
            Height = (int)bounds.Height,
            Enabled = properties.IsEnabled.ValueOrDefault,
            Offscreen = properties.IsOffscreen.ValueOrDefault,
            IsPassword = isPassword,
            Value = value,
            Toggled = toggled,
            Selected = selected == true ? true : null,
            Expanded = expanded,
        };
    }

    private AutomationElement Ref(string reference)
    {
        if (!_refs.TryGetValue(reference?.Trim() ?? string.Empty, out var element))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.NotFound, $"No element {reference} in the last ui.tree; take a new one.");
        }

        return element;
    }

    private ActionResult UiClick(UiClickParams parameters)
    {
        var element = Ref(parameters.Ref);
        var label = Label(element);
        try
        {
            if (!parameters.DoubleClick && !parameters.RightClick)
            {
                if (element.Patterns.Invoke.TryGetPattern(out var invoke))
                {
                    invoke.Invoke();
                    return new ActionResult($"Invoked {label}.");
                }

                if (element.Patterns.Toggle.TryGetPattern(out var toggle))
                {
                    toggle.Toggle();
                    return new ActionResult($"Toggled {label} (now {toggle.ToggleState.ValueOrDefault}).");
                }

                if (element.Patterns.SelectionItem.TryGetPattern(out var selection))
                {
                    selection.Select();
                    return new ActionResult($"Selected {label}.");
                }

                if (element.Patterns.ExpandCollapse.TryGetPattern(out var expand))
                {
                    if (expand.ExpandCollapseState.ValueOrDefault == ExpandCollapseState.Collapsed)
                    {
                        expand.Expand();
                        return new ActionResult($"Expanded {label}.");
                    }

                    expand.Collapse();
                    return new ActionResult($"Collapsed {label}.");
                }
            }
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException)
        {
            // fall through to a real click
        }

        var point = element.TryGetClickablePoint(out var clickable)
            ? clickable
            : element.Properties.BoundingRectangle.ValueOrDefault is var bounds && bounds.Width > 0 ? new Point((int)(bounds.X + bounds.Width / 2), (int)(bounds.Y + bounds.Height / 2))
            : throw new DesktopProtocolException(DesktopErrorCodes.Failed, $"{label} has no clickable point (offscreen or hidden).");
        if (parameters.RightClick)
        {
            Mouse.RightClick(point);
        }
        else if (parameters.DoubleClick)
        {
            Mouse.DoubleClick(point);
        }
        else
        {
            Mouse.Click(point);
        }

        return new ActionResult($"{(parameters.RightClick ? "Right-clicked" : parameters.DoubleClick ? "Double-clicked" : "Clicked")} {label} at ({point.X},{point.Y}).");
    }

    private ActionResult UiSetValue(UiSetValueParams parameters)
    {
        var element = Ref(parameters.Ref);
        if (!element.Patterns.Value.TryGetPattern(out var value) || value.IsReadOnly.ValueOrDefault)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.Failed, $"{Label(element)} has no editable value; click it and type instead.");
        }

        value.SetValue(parameters.Text);
        return new ActionResult($"Set the value of {Label(element)}.");
    }

    private ActionResult InputClick(InputClickParams parameters)
    {
        var geometry = _lastScreenshot ?? throw new DesktopProtocolException(DesktopErrorCodes.BadRequest, "Take a screenshot first: click coordinates are positions in the last screenshot.");
        var (x, y) = ToScreen(geometry, parameters.X, parameters.Y);
        var point = new Point(x, y);
        var button = parameters.Button.ToLowerInvariant() switch
        {
            "left" => MouseButton.Left,
            "right" => MouseButton.Right,
            "middle" => MouseButton.Middle,
            _ => throw new DesktopProtocolException(DesktopErrorCodes.BadRequest, $"Button '{parameters.Button}' is not left, right or middle."),
        };

        if (parameters.DoubleClick)
        {
            Mouse.DoubleClick(point, button);
        }
        else
        {
            Mouse.Click(point, button);
        }

        return new ActionResult($"{(parameters.DoubleClick ? "Double-clicked" : "Clicked")} {parameters.Button} at screen ({x},{y}).");
    }

    private static ActionResult InputType(InputTypeParams parameters)
    {
        if (string.IsNullOrEmpty(parameters.Text) || parameters.Text.Length > 10_000)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.BadRequest, "Type 1 to 10,000 characters at a time.");
        }

        Keyboard.Type(parameters.Text);
        return new ActionResult($"Typed {parameters.Text.Length} character(s).");
    }

    private static ActionResult InputKey(InputKeyParams parameters)
    {
        IReadOnlyList<KeyChord> chords;
        try
        {
            chords = KeyChords.Parse(parameters.Keys);
        }
        catch (FormatException ex)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.BadRequest, ex.Message);
        }

        foreach (var chord in chords)
        {
            var keys = chord.Modifiers.Append(chord.Key).Select(k => (VirtualKeyShort)k).ToArray();
            Keyboard.TypeSimultaneously(keys);
        }

        return new ActionResult($"Pressed {string.Join(", ", chords.Select(c => c.Text))}.");
    }

    private ActionResult InputScroll(InputScrollParams parameters)
    {
        var geometry = _lastScreenshot ?? throw new DesktopProtocolException(DesktopErrorCodes.BadRequest, "Take a screenshot first: scroll coordinates are positions in the last screenshot.");
        var (x, y) = ToScreen(geometry, parameters.X, parameters.Y);
        Mouse.MoveTo(new Point(x, y));
        Mouse.Scroll(Math.Clamp(parameters.Amount, -50, 50));
        return new ActionResult($"Scrolled {parameters.Amount} at screen ({x},{y}).");
    }

    private static ActionResult Launch(AppLaunchParams parameters)
    {
        if (string.IsNullOrWhiteSpace(parameters.Path))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.BadRequest, "Give a program path or name, e.g. notepad.exe or C:\\Tools\\app.exe.");
        }

        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = parameters.Path,
                Arguments = parameters.Arguments ?? string.Empty,
                UseShellExecute = true,
            });
            return new ActionResult($"Started {parameters.Path}.", process?.Id);
        }
        catch (Win32Exception ex)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.Failed, $"Could not start {parameters.Path}: {ex.Message}");
        }
    }

    private static (int X, int Y) ToScreen(ScreenGeometry geometry, int x, int y)
    {
        try
        {
            return geometry.ToScreen(x, y);
        }
        catch (ArgumentOutOfRangeException ex)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.BadRequest, ex.Message.Split(" (Parameter", 2)[0]);
        }
    }

    private static string Label(AutomationElement element)
    {
        var name = element.Properties.Name.ValueOrDefault;
        var type = element.Properties.ControlType.ValueOrDefault;
        return string.IsNullOrWhiteSpace(name) ? type.ToString() : $"{type} \"{name}\"";
    }
}

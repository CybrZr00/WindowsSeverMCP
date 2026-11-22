using System.Diagnostics;
using System.IO.Pipes;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Core.Storage;
using WindowsServerMcp.Desktop.Protocol;
using WindowsServerMcp.Tests;
using WindowsServerMcp.Tools.Desktop;
using Forms = System.Windows.Forms;

namespace WindowsServerMcp.IntegrationTests;

/// <summary>The built desktop agent, started in this session for a test, and a WinForms window to drive.</summary>
internal static class DesktopTestSupport
{
    public const string OptInVariable = "SMCP_DESKTOP_TESTS";

    public static bool OptedIn => Environment.GetEnvironmentVariable(OptInVariable) == "1";

    public static int Session { get; } = Process.GetCurrentProcess().SessionId;

    /// <summary>src\WindowsServerMcp.DesktopAgent\bin\{configuration}\net10.0-windows\WindowsServerMcp.DesktopAgent.exe, next to this test build.</summary>
    public static string AgentPath()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        var configuration = directory.Parent!.Name; // ...\bin\Debug\net10.0-windows\
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "WindowsServerMcp.slnx")))
        {
            directory = directory.Parent;
        }

        Assert.NotNull(directory);
        return Path.Combine(directory.FullName, "src", "WindowsServerMcp.DesktopAgent", "bin", configuration, "net10.0-windows", "WindowsServerMcp.DesktopAgent.exe");
    }

    public static DesktopAgentClient Client(string agentPath)
    {
        var options = new ServerMcpOptions();
        options.Desktop.AgentPath = agentPath;
        var host = new ServerMcpHostInfo(HostingMode.Console, null, null, Environment.ProcessId, "test", false, AppContext.BaseDirectory, Path.GetTempPath(), "1", DateTimeOffset.UtcNow);
        return new DesktopAgentClient(new StaticOptionsMonitor<ServerMcpOptions>(options), host);
    }
}

/// <summary>
/// Starts the agent with --allow-current-user (the test runs unelevated), tied to a placeholder process so
/// killing that placeholder makes the agent exit cleanly and remove its tray icon.
/// </summary>
internal sealed class RunningAgent : IAsyncDisposable
{
    private readonly Process _agent;
    private readonly Process _anchor;

    private RunningAgent(Process agent, Process anchor, string path, string log)
    {
        _agent = agent;
        _anchor = anchor;
        Path = path;
        Log = log;
    }

    public string Path { get; }

    public string Log { get; }

    public static async Task<RunningAgent> StartAsync(CancellationToken cancellationToken)
    {
        var path = DesktopTestSupport.AgentPath();
        Assert.True(File.Exists(path), $"Build the desktop agent first: {path}");
        var log = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"smcp-desktop-agent-{Guid.NewGuid():N}.log");
        var anchor = Process.Start(new ProcessStartInfo("cmd.exe", "/c ping -n 600 127.0.0.1 > nul") { CreateNoWindow = true, UseShellExecute = false })!;
        var agent = Process.Start(new ProcessStartInfo(path, $"--allow-current-user --log \"{log}\" --exit-with {anchor.Id}") { UseShellExecute = false })!;
        var running = new RunningAgent(agent, anchor, path, log);

        var client = DesktopTestSupport.Client(path);
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (true)
        {
            if (agent.HasExited)
            {
                var text = File.Exists(log) ? await File.ReadAllTextAsync(log, cancellationToken) : "(no log)";
                await running.DisposeAsync();
                if (agent.ExitCode == 3)
                {
                    Assert.Skip("The desktop agent only runs for members of Administrators.");
                }

                Assert.Fail($"The agent exited with {agent.ExitCode}: {text}");
            }

            try
            {
                await client.SendAsync<HelloResult>(DesktopTestSupport.Session, DesktopMethods.Hello, null, null, cancellationToken, TimeSpan.FromSeconds(1));
                return running;
            }
            catch (DesktopAgentException) when (DateTime.UtcNow < deadline)
            {
                // still starting
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            _anchor.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
            // already gone
        }

        using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            await _agent.WaitForExitAsync(wait.Token);
        }
        catch (OperationCanceledException)
        {
            _agent.Kill();
        }

        _agent.Dispose();
        _anchor.Dispose();
        try
        {
            File.Delete(Log);
        }
        catch (IOException)
        {
        }
    }
}

/// <summary>A small window shown without stealing focus, driven only through UI Automation patterns (no SendInput).</summary>
internal sealed class TestWindow : Forms.Form
{
    private readonly Forms.TextBox _box;
    private readonly Forms.Label _result;

    private TestWindow(string title)
    {
        Text = title;
        StartPosition = Forms.FormStartPosition.Manual;
        Location = new System.Drawing.Point(40, 40);
        ClientSize = new System.Drawing.Size(360, 120);
        _box = new Forms.TextBox { Name = "nameBox", AccessibleName = "Name box", Location = new System.Drawing.Point(10, 10), Width = 200 };
        var apply = new Forms.Button { Name = "applyButton", Text = "Apply", Location = new System.Drawing.Point(220, 8), Width = 100 };
        _result = new Forms.Label { Name = "resultLabel", Text = "Not applied", Location = new System.Drawing.Point(10, 50), AutoSize = true };
        apply.Click += (_, _) => _result.Text = "Applied: " + _box.Text;
        Controls.AddRange([_box, apply, _result]);
    }

    public long WindowHandle { get; private set; }

    protected override bool ShowWithoutActivation => true;

    public static Task<TestWindow> ShowAsync(string title)
    {
        var shown = new TaskCompletionSource<TestWindow>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            var window = new TestWindow(title);
            window.Shown += (_, _) =>
            {
                window.WindowHandle = window.Handle;
                shown.SetResult(window);
            };
            Forms.Application.Run(window);
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();
        return shown.Task;
    }

    public string BoxText => Invoke(() => _box.Text);

    public string ResultText => Invoke(() => _result.Text);

    public void CloseFromAnyThread() => BeginInvoke(Close);
}

public sealed partial class DesktopAgentTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static void RequireOptIn()
    {
        if (!DesktopTestSupport.OptedIn)
        {
            Assert.Skip($"Starts the desktop agent and shows a window in this session; set {DesktopTestSupport.OptInVariable}=1 to run.");
        }
    }

    [Fact]
    public async Task A_pipe_served_by_anything_but_the_agent_in_that_session_gets_nothing()
    {
        const int squattedSession = 9_999; // no such session: the pipe below is served from this process, in another one
        await using var squatter = new NamedPipeServerStream(DesktopPipe.NameFor(squattedSession), PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var accepted = squatter.WaitForConnectionAsync(Ct);

        var client = DesktopTestSupport.Client(@"C:\inetpub\WindowsServerMcp\DesktopAgent\WindowsServerMcp.DesktopAgent.exe");
        var refused = await Assert.ThrowsAsync<DesktopAgentException>(() =>
            client.SendAsync<ActionResult>(squattedSession, DesktopMethods.InputType, new InputTypeParams("secret"), "test", Ct));

        Assert.Equal(DesktopAgentException.Untrusted, refused.Code);
        Assert.Contains($"served by a process in session {DesktopTestSupport.Session}", refused.Message, StringComparison.Ordinal);
        await accepted;
        var buffer = new byte[16];
        Assert.Equal(0, await squatter.ReadAsync(buffer, Ct)); // the client hung up without sending a byte
    }

    [Fact]
    public async Task No_agent_means_unavailable_not_a_hang()
    {
        var client = DesktopTestSupport.Client(DesktopTestSupport.AgentPath());
        var missing = await Assert.ThrowsAsync<DesktopAgentException>(() =>
            client.SendAsync<HelloResult>(9_998, DesktopMethods.Hello, null, null, Ct, TimeSpan.FromMilliseconds(300)));
        Assert.Equal(DesktopAgentException.Unavailable, missing.Code);
    }

    [Fact]
    public async Task The_agent_reports_screen_windows_and_drives_ui_automation()
    {
        RequireOptIn();
        await using var agent = await RunningAgent.StartAsync(Ct);
        var client = DesktopTestSupport.Client(agent.Path);
        var session = DesktopTestSupport.Session;

        var hello = await client.SendAsync<HelloResult>(session, DesktopMethods.Hello, null, null, Ct);
        Assert.Equal(session, hello.SessionId);
        Assert.False(hello.Paused);
        Assert.Equal(Environment.UserName, hello.User.Split('\\')[^1], ignoreCase: true);

        var shot = await client.SendAsync<ScreenshotResult>(session, DesktopMethods.Screenshot, new ScreenshotParams(1280), "tests", Ct);
        Assert.InRange(shot.ImageWidth, 1, 1280);
        Assert.True(shot.ScreenWidth >= shot.ImageWidth && shot.ScreenHeight >= shot.ImageHeight);
        Assert.True(shot.Scale >= 1);
        var jpeg = Convert.FromBase64String(shot.JpegBase64);
        Assert.Equal(new byte[] { 0xFF, 0xD8 }, jpeg[..2]); // a JPEG (not looked at)

        var title = $"SMCP desktop test {Guid.NewGuid():N}";
        var window = await TestWindow.ShowAsync(title);
        try
        {
            var windows = await client.SendAsync<WindowsListResult>(session, DesktopMethods.WindowsList, null, "tests", Ct);
            Assert.Contains(windows.Windows, w => w.Title == title && w.Handle == window.WindowHandle);

            var tree = await client.SendAsync<UiTreeResult>(session, DesktopMethods.UiTree, new UiTreeParams(window.WindowHandle, 6, 100), "tests", Ct);
            Assert.Equal(title, tree.Window);
            var box = Ref(tree.Text, "Edit", "Name box");
            var apply = Ref(tree.Text, "Button", "Apply");

            var set = await client.SendAsync<ActionResult>(session, DesktopMethods.UiSetValue, new UiSetValueParams(box, "hello from mcp"), "tests", Ct);
            Assert.Contains("Set the value", set.Message, StringComparison.Ordinal);
            Assert.Equal("hello from mcp", window.BoxText);

            var clicked = await client.SendAsync<ActionResult>(session, DesktopMethods.UiClick, new UiClickParams(apply), "tests", Ct);
            Assert.StartsWith("Invoked Button \"Apply\"", clicked.Message, StringComparison.Ordinal);
            await WaitForAsync(() => window.ResultText == "Applied: hello from mcp");

            var stale = await Assert.ThrowsAsync<DesktopAgentException>(() =>
                client.SendAsync<ActionResult>(session, DesktopMethods.UiClick, new UiClickParams("e999"), "tests", Ct));
            Assert.Equal(DesktopErrorCodes.NotFound, stale.Code);

            var badKeys = await Assert.ThrowsAsync<DesktopAgentException>(() =>
                client.SendAsync<ActionResult>(session, DesktopMethods.InputKey, new InputKeyParams("ctrl+nope"), "tests", Ct));
            Assert.Equal(DesktopErrorCodes.BadRequest, badKeys.Code);
        }
        finally
        {
            window.CloseFromAnyThread();
        }
    }

    [Fact]
    public async Task Desktop_tools_need_an_approved_session_then_drive_the_desktop()
    {
        RequireOptIn();
        await using var agent = await RunningAgent.StartAsync(Ct);
        await using var factory = new DesktopFactory(agent.Path);
        await using var client = await factory.CreateMcpClientAsync();
        var session = DesktopTestSupport.Session;

        var sessions = Json(await Call(client, "desktop_sessions"));
        var mine = sessions.EnumerateArray().Single(s => s.GetProperty("session").GetInt32() == session);
        Assert.True(mine.GetProperty("agentRunning").GetBoolean());

        var refused = await Call(client, "desktop_screenshot");
        Assert.True(refused.IsError);
        Assert.Contains("desktop_session_start", Text(refused), StringComparison.Ordinal);

        var args = new Dictionary<string, object?> { ["session"] = session, ["purpose"] = "Integration test", ["minutes"] = 5 };
        var held = await Call(client, "desktop_session_start", args);
        Assert.StartsWith("NOT RUN YET: this is a Write action", Text(held), StringComparison.Ordinal);
        var record = factory.Approve(held);
        Assert.Contains($"session {session}", record.Title, StringComparison.Ordinal);
        Assert.Contains("Integration test", record.Summary, StringComparison.Ordinal);
        var granted = Json(await Call(client, "desktop_session_start", args));
        Assert.Equal(session, granted.GetProperty("session").GetInt32());

        var shot = await Call(client, "desktop_screenshot");
        Assert.True(shot.IsError != true, Text(shot));
        Assert.Equal("image/jpeg", shot.Content.OfType<ImageContentBlock>().Single().MimeType);
        Assert.Contains("Click coordinates are image pixels", Text(shot), StringComparison.Ordinal);

        var title = $"SMCP desktop tools test {Guid.NewGuid():N}";
        var window = await TestWindow.ShowAsync(title);
        try
        {
            var tree = Json(await Call(client, "desktop_ui_tree", new() { ["window"] = window.WindowHandle }));
            var text = tree.GetProperty("tree").GetString()!;
            Json(await Call(client, "desktop_ui_set_value", new() { ["element"] = Ref(text, "Edit", "Name box"), ["text"] = "via tools" }));
            Json(await Call(client, "desktop_ui_click", new() { ["element"] = Ref(text, "Button", "Apply") }));
            await WaitForAsync(() => window.ResultText == "Applied: via tools");
        }
        finally
        {
            window.CloseFromAnyThread();
        }

        Assert.Contains("Released", Text(await Call(client, "desktop_session_end")), StringComparison.Ordinal);
        Assert.True((await Call(client, "desktop_windows")).IsError);
    }

    private static string Ref(string tree, string controlType, string name)
    {
        var match = Regex.Match(tree, $@"\[(e\d+)\] {controlType} ""{Regex.Escape(name)}""");
        Assert.True(match.Success, $"No {controlType} \"{name}\" in:\n{tree}");
        return match.Groups[1].Value;
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for the window to update.");
            await Task.Delay(50, Ct);
        }
    }

    private static string Text(CallToolResult result) => string.Concat(result.Content.OfType<TextContentBlock>().Select(t => t.Text));

    private static JsonElement Json(CallToolResult result)
    {
        Assert.True(result.IsError != true, Text(result));
        return JsonDocument.Parse(Text(result)).RootElement;
    }

    private static Task<CallToolResult> Call(McpClient client, string tool, Dictionary<string, object?>? args = null) =>
        client.CallToolAsync(tool, args ?? [], cancellationToken: Ct).AsTask();

    /// <summary>The host pointed at the agent build that is running in this session.</summary>
    private sealed partial class DesktopFactory(string agentPath) : ServerMcpFactory
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            Settings["ServerMcp:Desktop:AgentPath"] = agentPath;
            base.ConfigureWebHost(builder);
        }

        public ApprovalRecord Approve(CallToolResult held)
        {
            var match = ApprovalIdPattern().Match(Text(held));
            Assert.True(match.Success, $"No approvalId in: {Text(held)}");
            var store = Services.GetRequiredService<ApprovalStore>();
            Assert.True(store.TryDecide(match.Groups[1].Value, ApprovalStatus.Approved, DateTimeOffset.UtcNow, "sub-1", "Tester", "mfa", DateTimeOffset.UtcNow.AddMinutes(10)));
            return store.Get(match.Groups[1].Value)!;
        }

        [GeneratedRegex("approvalId \"([^\"]+)\"")]
        private static partial Regex ApprovalIdPattern();
    }
}

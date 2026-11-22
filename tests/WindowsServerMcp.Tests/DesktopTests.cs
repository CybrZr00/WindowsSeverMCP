using System.Diagnostics;
using System.IO.Pipelines;
using System.Text;
using ModelContextProtocol;
using WindowsServerMcp.Desktop.Protocol;
using WindowsServerMcp.Tools.Desktop;

namespace WindowsServerMcp.Tests;

public sealed class ScreenGeometryTests
{
    [Fact]
    public void A_4k_screen_is_scaled_to_fit_and_clicks_map_back()
    {
        var geometry = ScreenGeometry.Fit(0, 0, 3840, 2160, 1600);

        Assert.Equal(2.4, geometry.Scale, 6);
        Assert.Equal((1600, 900), (geometry.ImageWidth, geometry.ImageHeight));
        Assert.Equal((1, 1), geometry.ToScreen(0, 0));
        Assert.Equal((1921, 1081), geometry.ToScreen(800, 450));
        Assert.Equal((3838, 2158), geometry.ToScreen(1599, 899)); // stays on the screen
    }

    [Fact]
    public void Monitors_left_of_the_primary_give_negative_screen_coordinates()
    {
        var geometry = ScreenGeometry.Fit(-1920, 0, 3840, 1080, 1920);

        Assert.Equal(2.0, geometry.Scale, 6);
        Assert.Equal((-1919, 1), geometry.ToScreen(0, 0));
        Assert.Equal((1, 541), geometry.ToScreen(960, 270));
    }

    [Fact]
    public void Small_screens_are_never_enlarged()
    {
        var geometry = ScreenGeometry.Fit(0, 0, 1280, 720, 1600);

        Assert.Equal(1.0, geometry.Scale, 6);
        Assert.Equal((1280, 720), (geometry.ImageWidth, geometry.ImageHeight));
        Assert.Equal((10, 20), geometry.ToScreen(10, 20));
    }

    [Theory]
    [InlineData(-1, 0)]
    [InlineData(0, -1)]
    [InlineData(1600, 0)]
    [InlineData(0, 900)]
    public void Points_outside_the_screenshot_are_refused(int x, int y) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => ScreenGeometry.Fit(0, 0, 3840, 2160, 1600).ToScreen(x, y));

    [Fact]
    public void A_screen_without_size_is_reported() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => ScreenGeometry.Fit(0, 0, 0, 0, 1600));
}

public sealed class KeyChordTests
{
    [Theory]
    [InlineData("ctrl+s", new ushort[] { KeyChords.Control }, 0x53)]
    [InlineData("Ctrl+Shift+Esc", new ushort[] { KeyChords.Control, KeyChords.Shift }, 0x1B)]
    [InlineData("alt+f4", new ushort[] { KeyChords.Alt }, 0x73)]
    [InlineData("enter", new ushort[0], 0x0D)]
    [InlineData("win+r", new ushort[] { KeyChords.Windows }, 0x52)]
    [InlineData("win", new ushort[0], KeyChords.Windows)]
    [InlineData("ctrl++", new ushort[] { KeyChords.Control }, 0xBB)]
    [InlineData("+", new ushort[0], 0xBB)]
    [InlineData("shift+tab", new ushort[] { KeyChords.Shift }, 0x09)]
    [InlineData("f12", new ushort[0], 0x7B)]
    [InlineData("pagedown", new ushort[0], 0x22)]
    [InlineData("ctrl+ctrl+7", new ushort[] { KeyChords.Control }, 0x37)]
    public void Chords_parse_to_virtual_keys(string text, ushort[] modifiers, int key)
    {
        var chord = Assert.Single(KeyChords.Parse(text));
        Assert.Equal(modifiers, chord.Modifiers);
        Assert.Equal((ushort)key, chord.Key);
    }

    [Fact]
    public void Sequences_split_on_commas_and_spaces()
    {
        var chords = KeyChords.Parse("ctrl+a, delete tab");
        Assert.Equal(["ctrl+a", "delete", "tab"], chords.Select(c => c.Text));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("ctrl+foo")]
    [InlineData("hyper+a")]
    [InlineData("ctrl+")]
    [InlineData("é")]
    public void Unknown_keys_are_refused(string text) => Assert.Throws<FormatException>(() => KeyChords.Parse(text));

    [Fact]
    public void Long_sequences_are_refused() =>
        Assert.Throws<FormatException>(() => KeyChords.Parse(string.Join(",", Enumerable.Repeat("tab", 51))));
}

public sealed class DesktopFramingTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Messages_round_trip_including_newlines_inside_strings()
    {
        var pipe = new Pipe();
        var writer = new DesktopFraming(pipe.Writer.AsStream());
        var reader = new DesktopFraming(pipe.Reader.AsStream());

        await writer.WriteAsync(new DesktopRequest(1, DesktopMethods.InputType, DesktopJson.ToElement(new InputTypeParams("line one\nline two")), "MarkPC, Mark"), Ct);
        await writer.WriteAsync(new DesktopResponse(1, DesktopJson.ToElement(new ActionResult("Typed 17 character(s)."))), Ct);

        var request = await reader.ReadAsync<DesktopRequest>(Ct);
        Assert.NotNull(request);
        Assert.Equal(DesktopMethods.InputType, request.Method);
        Assert.Equal("MarkPC, Mark", request.Actor);
        Assert.Equal("line one\nline two", DesktopJson.Read<InputTypeParams>(request.Params).Text);

        var response = await reader.ReadAsync<DesktopResponse>(Ct);
        Assert.Equal("Typed 17 character(s).", DesktopJson.Read<ActionResult>(response!.Result).Message);
    }

    [Fact]
    public async Task A_clean_close_between_messages_is_the_end()
    {
        var stream = new MemoryStream(Encoding.UTF8.GetBytes("{\"id\":7,\"method\":\"hello\"}\n"));
        var reader = new DesktopFraming(stream);

        Assert.Equal(7, (await reader.ReadAsync<DesktopRequest>(Ct))!.Id);
        Assert.Null(await reader.ReadAsync<DesktopRequest>(Ct));
    }

    [Fact]
    public async Task A_close_in_the_middle_of_a_message_is_an_error()
    {
        var reader = new DesktopFraming(new MemoryStream(Encoding.UTF8.GetBytes("{\"id\":7,\"meth")));
        await Assert.ThrowsAsync<EndOfStreamException>(() => reader.ReadAsync<DesktopRequest>(Ct));
    }

    [Fact]
    public async Task Oversized_and_malformed_messages_are_refused()
    {
        var huge = new DesktopFraming(new MemoryStream(Encoding.UTF8.GetBytes(new string('x', 5000) + "\n")), maxMessageBytes: 1024);
        await Assert.ThrowsAsync<InvalidDataException>(() => huge.ReadAsync<DesktopRequest>(Ct));

        var malformed = new DesktopFraming(new MemoryStream(Encoding.UTF8.GetBytes("not json\n")));
        await Assert.ThrowsAsync<InvalidDataException>(() => malformed.ReadAsync<DesktopRequest>(Ct));

        var writer = new DesktopFraming(new MemoryStream(), maxMessageBytes: 64);
        await Assert.ThrowsAsync<InvalidDataException>(() => writer.WriteAsync(new InputTypeParams(new string('y', 200)), Ct));
    }

    [Fact]
    public void Missing_or_invalid_parameters_are_bad_requests()
    {
        var missing = Assert.Throws<DesktopProtocolException>(() => DesktopJson.Read<InputKeyParams>(null));
        Assert.Equal(DesktopErrorCodes.BadRequest, missing.Code);

        var wrongType = Assert.Throws<DesktopProtocolException>(() => DesktopJson.Read<WindowParams>(DesktopJson.ToElement(new { handle = "abc" })));
        Assert.Equal(DesktopErrorCodes.BadRequest, wrongType.Code);

        Assert.Equal(1600, DesktopJson.ReadOrDefault(null, new ScreenshotParams()).MaxWidth);
    }
}

public sealed class UiTreeRendererTests
{
    private static UiNode<string> Window()
    {
        var root = new UiNode<string>("window") { ControlType = "Window", Name = "Settings", X = 10, Y = 20, Width = 400, Height = 300 };
        var pane = new UiNode<string>("pane") { ControlType = "Pane", X = 10, Y = 50, Width = 400, Height = 200 };
        pane.Children.Add(new UiNode<string>("name") { ControlType = "Edit", Name = "Name", AutomationId = "nameBox", Value = "web01", X = 20, Y = 60, Width = 200, Height = 24 });
        pane.Children.Add(new UiNode<string>("password") { ControlType = "Edit", Name = "Password", IsPassword = true, Value = "hunter2", X = 20, Y = 90, Width = 200, Height = 24 });
        pane.Children.Add(new UiNode<string>("check") { ControlType = "CheckBox", Name = "Enabled", Toggled = true, X = 20, Y = 120, Width = 80, Height = 20 });
        pane.Children.Add(new UiNode<string>("ok") { ControlType = "Button", Name = "OK", Enabled = false, X = 300, Y = 220, Width = 80, Height = 24 });
        pane.Children.Add(new UiNode<string>("hidden") { ControlType = "Button", Name = "Advanced \"settings\"\n…", Offscreen = true });
        root.Children.Add(pane);
        return root;
    }

    [Fact]
    public void Elements_get_refs_states_and_rectangles_but_never_password_values()
    {
        var rendering = UiTreeRenderer.Render(Window(), 100);

        Assert.Equal(7, rendering.Nodes);
        Assert.False(rendering.Truncated);
        var lines = rendering.Text.Split('\n');
        Assert.Equal("[e1] Window \"Settings\" (10,20,400x300)", lines[0]);
        Assert.Equal("  [e2] Pane (10,50,400x200)", lines[1]);
        Assert.Equal("    [e3] Edit \"Name\" #nameBox value=\"web01\" (20,60,200x24)", lines[2]);
        Assert.Equal("    [e4] Edit \"Password\" (password) (20,90,200x24)", lines[3]);
        Assert.Equal("    [e5] CheckBox \"Enabled\" checked (20,120,80x20)", lines[4]);
        Assert.Equal("    [e6] Button \"OK\" (disabled) (300,220,80x24)", lines[5]);
        Assert.Equal("    [e7] Button \"Advanced 'settings' …\" (offscreen)", lines[6]);
        Assert.DoesNotContain("hunter2", rendering.Text, StringComparison.Ordinal);
        Assert.Equal("password", rendering.Refs["e4"]);
        Assert.Equal("ok", rendering.Refs["e6"]);
    }

    [Fact]
    public void Large_trees_are_truncated_with_a_note()
    {
        var rendering = UiTreeRenderer.Render(Window(), 3);

        Assert.Equal(3, rendering.Nodes);
        Assert.True(rendering.Truncated);
        Assert.EndsWith("(tree truncated; ask for a window or a smaller depth)", rendering.Text, StringComparison.Ordinal);
        Assert.Equal(3, rendering.Refs.Count);
    }
}

public sealed class DesktopGrantTests
{
    [Fact]
    public void Control_needs_a_grant_and_ends_when_it_expires()
    {
        var time = new ManualTime(DateTimeOffset.Parse("2026-11-22T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture));
        var grants = new DesktopGrants(time);

        var none = Assert.Throws<McpException>(() => grants.Require("dev-1", null));
        Assert.Contains("desktop_session_start", none.Message, StringComparison.Ordinal);
        Assert.Throws<McpException>(() => grants.Require("dev-1", 2));

        grants.Grant("dev-1", 2, TimeSpan.FromMinutes(30));
        Assert.Equal(2, grants.Require("dev-1", null));
        Assert.Equal(2, grants.Require("dev-1", 2));
        Assert.Throws<McpException>(() => grants.Require("dev-1", 3)); // another session
        Assert.Throws<McpException>(() => grants.Require("dev-2", 2)); // another device

        time.Advance(TimeSpan.FromMinutes(31));
        Assert.Null(grants.Expiry("dev-1", 2));
        Assert.Throws<McpException>(() => grants.Require("dev-1", null));
    }

    [Fact]
    public void Several_sessions_must_be_named_and_can_be_released()
    {
        var grants = new DesktopGrants(new ManualTime(DateTimeOffset.UtcNow));
        grants.Grant("dev-1", 2, TimeSpan.FromMinutes(10));
        grants.Grant("dev-1", 5, TimeSpan.FromMinutes(10));

        var ambiguous = Assert.Throws<McpException>(() => grants.Require("dev-1", null));
        Assert.Contains("2, 5", ambiguous.Message, StringComparison.Ordinal);

        Assert.True(grants.Revoke("dev-1", 5));
        Assert.False(grants.Revoke("dev-1", 5));
        Assert.Equal(2, grants.Require("dev-1", null));
    }

    [Fact]
    public void Control_ends_when_someone_else_takes_over_the_session_id()
    {
        var grants = new DesktopGrants(new ManualTime(DateTimeOffset.UtcNow));
        grants.Grant("dev-1", 3, TimeSpan.FromMinutes(30), @"WEB01\mark");

        Assert.Equal(3, grants.Require("dev-1", 3, _ => @"web01\MARK")); // same person, any case
        var taken = Assert.Throws<McpException>(() => grants.Require("dev-1", 3, _ => @"WEB01\alice"));
        Assert.Contains("now belongs to WEB01\\alice", taken.Message, StringComparison.Ordinal);
        Assert.Null(grants.Expiry("dev-1", 3)); // the grant is gone, not just refused once
        Assert.Throws<McpException>(() => grants.Require("dev-1", 3, _ => @"WEB01\mark"));
    }
}

public sealed class DesktopAgentVerificationTests
{
    [Fact]
    public void Only_the_agent_executable_in_the_claimed_session_is_trusted()
    {
        using var self = Process.GetCurrentProcess();
        var path = Environment.ProcessPath!;

        Assert.Null(DesktopAgentClient.VerifyServer(self.Id, self.SessionId, path));

        var otherProgram = DesktopAgentClient.VerifyServer(self.Id, self.SessionId, @"C:\inetpub\WindowsServerMcp\DesktopAgent\WindowsServerMcp.DesktopAgent.exe");
        Assert.Contains("not the desktop agent", otherProgram, StringComparison.Ordinal);

        var otherSession = DesktopAgentClient.VerifyServer(self.Id, self.SessionId + 1000, path);
        Assert.Contains($"served by a process in session {self.SessionId}", otherSession, StringComparison.Ordinal);
    }

    [Fact]
    public void Pipe_names_are_per_session() => Assert.Equal("WindowsServerMcp.Desktop.3", DesktopPipe.NameFor(3));
}

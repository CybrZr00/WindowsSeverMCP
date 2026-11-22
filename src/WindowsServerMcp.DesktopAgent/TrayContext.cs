namespace WindowsServerMcp.DesktopAgent;

/// <summary>
/// The tray icon: tells the person at the desktop the agent is there (and when it is being driven), and
/// lets them pause control or exit.
/// </summary>
internal sealed class TrayContext : ApplicationContext
{
    private const string Title = "Windows Server MCP";
    private static readonly TimeSpan ControlledFor = TimeSpan.FromMinutes(2);

    private readonly AgentState _state;
    private readonly NotifyIcon _icon;
    private readonly ToolStripMenuItem _pause;
    private readonly ToolStripMenuItem _resume;
    private readonly System.Windows.Forms.Timer _timer;
    private readonly SynchronizationContext _ui;

    public TrayContext(AgentState state)
    {
        _state = state;
        _pause = new ToolStripMenuItem("Pause control", null, (_, _) => SetPaused(true));
        _resume = new ToolStripMenuItem("Resume control", null, (_, _) => SetPaused(false)) { Visible = false };
        var menu = new ContextMenuStrip();
        menu.Items.Add(new ToolStripMenuItem(Title) { Enabled = false });
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_pause);
        menu.Items.Add(_resume);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(new ToolStripMenuItem("Exit desktop agent", null, (_, _) => ExitThread()));
        _ui = SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext(); // installed by the first control

        _icon = new NotifyIcon { Icon = SystemIcons.Shield, ContextMenuStrip = menu, Visible = true };
        _timer = new System.Windows.Forms.Timer { Interval = 15_000 };
        _timer.Tick += (_, _) => Refresh();
        _timer.Start();
        Refresh();
    }

    /// <summary>Called from the pipe thread when commands start (again): shows a balloon on the UI thread.</summary>
    public void NotifyControlStarted(string actor) => _ui.Post(_ =>
    {
        _icon.ShowBalloonTip(5000, Title, $"Windows Server MCP is controlling this desktop ({actor}). Right-click the shield icon to pause.", ToolTipIcon.Info);
        Refresh();
    }, null);

    /// <summary>Exits from any thread.</summary>
    public void Shutdown() => _ui.Post(_ => ExitThread(), null);

    protected override void ExitThreadCore()
    {
        _timer.Stop();
        _icon.Visible = false;
        base.ExitThreadCore();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _timer.Dispose();
            _icon.Dispose();
        }

        base.Dispose(disposing);
    }

    private void SetPaused(bool paused)
    {
        _state.Paused = paused;
        AgentLog.Info(paused ? "Control paused by the person at the desktop" : "Control resumed");
        Refresh();
    }

    private void Refresh()
    {
        _pause.Visible = !_state.Paused;
        _resume.Visible = _state.Paused;
        var status = _state.Paused ? "paused"
            : DateTimeOffset.UtcNow - _state.LastCommand < ControlledFor ? $"in use by {_state.LastActor}"
            : "idle";
        var text = $"{Title} desktop agent: {status}";
        _icon.Text = text.Length > 127 ? text[..127] : text;
    }
}

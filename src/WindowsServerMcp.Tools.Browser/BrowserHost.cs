using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Playwright;
using ModelContextProtocol;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Tools.Browser;

/// <summary>
/// A per-process marker in the server browser's User-Agent. The host refuses every request that
/// carries it, so the browser can never reach this MCP server, whatever name or proxy it goes through.
/// </summary>
public sealed class BrowserIdentity
{
    public string Marker { get; } = "WindowsServerMcpBrowser/" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();

    public bool IsOwnBrowser(string? userAgent) => userAgent is not null && userAgent.Contains(Marker, StringComparison.Ordinal);
}

/// <summary>One device's browser: an isolated context (cookies, storage) and its current page.</summary>
public sealed class BrowserSession : IAsyncDisposable
{
    internal BrowserSession(IBrowserContext context, IPage page)
    {
        Context = context;
        Page = page;
    }

    public IBrowserContext Context { get; }

    public IPage Page { get; internal set; }

    public DateTimeOffset LastUsed { get; internal set; }

    internal bool Closed { get; set; }

    /// <summary>Serialises actions for this device.</summary>
    internal SemaphoreSlim Lock { get; } = new(1, 1);

    /// <summary>Values typed by browser_fill_secret; scrubbed from everything returned to the agent.</summary>
    internal ConcurrentDictionary<string, byte> FilledSecrets { get; } = new(StringComparer.Ordinal);

    internal ConcurrentQueue<string> Notes { get; } = new();

    internal string? LastBlocked { get; set; }

    internal bool AcceptNextDialog { get; set; }

    /// <summary>Removes every value typed by browser_fill_secret (raw, URL- and HTML-encoded) and connection-string passwords.</summary>
    public string Scrub(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        foreach (var secret in FilledSecrets.Keys.Where(s => s.Length >= 3).OrderByDescending(s => s.Length))
        {
            foreach (var form in new[] { secret, Uri.EscapeDataString(secret), WebUtility.UrlEncode(secret), WebUtility.HtmlEncode(secret) }.Distinct())
            {
                text = text.Replace(form, SecretRedactor.Mask, StringComparison.OrdinalIgnoreCase);
            }
        }

        return SecretRedactor.RedactConnectionString(text);
    }

    public async ValueTask DisposeAsync()
    {
        Closed = true;
        try
        {
            await Context.CloseAsync();
        }
        catch (PlaywrightException)
        {
            // already gone
        }
    }
}

public sealed record PageSnapshot(string Title, string Url, string Text, bool Truncated);

/// <summary>
/// Owns the headless browser process (installed Edge by default) and one isolated context per
/// paired device, closed after Browser:IdleMinutes. Every request a page makes goes through
/// <see cref="BrowserUrlPolicy"/>. Also holds the time-limited session grants that let a device click
/// and type (granted by an approved browser_session_start); when a grant ends the device's browser
/// is closed, so cookies from a sign-in never outlive the approval.
/// </summary>
public sealed partial class BrowserHost : IAsyncDisposable
{
    private const string MaskScript =
        "() => Array.from(document.querySelectorAll('input:not([type=password]),textarea')).map((e, i) => { e.setAttribute('data-smcp-i', String(i)); return e.value || ''; })";

    private static readonly Lazy<string> SnapshotScript = new(() =>
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("WindowsServerMcp.Tools.Browser.Snapshot.js")!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    });

    private readonly IOptionsMonitor<ServerMcpOptions> _options;
    private readonly ServerMcpHostInfo _hostInfo;
    private readonly BrowserUrlPolicy _policy;
    private readonly BrowserIdentity _identity;
    private readonly TimeProvider _time;
    private readonly ILogger<BrowserHost> _logger;
    private readonly SemaphoreSlim _launch = new(1, 1);
    private readonly ConcurrentDictionary<string, BrowserSession> _sessions = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _grants = new(StringComparer.Ordinal);
    private readonly ITimer _sweeper;
    private IPlaywright? _playwright;
    private IBrowser? _browser;

    public BrowserHost(IOptionsMonitor<ServerMcpOptions> options, ServerMcpHostInfo hostInfo, BrowserUrlPolicy policy, BrowserIdentity identity, TimeProvider time, ILogger<BrowserHost> logger)
    {
        _options = options;
        _hostInfo = hostInfo;
        _policy = policy;
        _identity = identity;
        _time = time;
        _logger = logger;
        _sweeper = time.CreateTimer(_ => _ = SweepAsync(), null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
    }

    public BrowserUrlPolicy Policy => _policy;

    /// <summary>Where 'browser install' puts Playwright's Chromium when Browser:BrowsersPath is not set.</summary>
    public static string DefaultBrowsersPath(string dataDirectory) => Path.Combine(dataDirectory, "browsers");

    private BrowserOptions Settings => _options.CurrentValue.Browser;

    /// <summary>Runs <paramref name="action"/> on the device's session, one action at a time.</summary>
    public async Task<T> UseAsync<T>(string deviceId, Func<BrowserSession, Task<T>> action, CancellationToken cancellationToken)
    {
        if (!Settings.Enabled)
        {
            throw new McpException("The server-side browser is switched off (ServerMcp:Browser:Enabled).");
        }

        var session = await GetSessionAsync(deviceId, cancellationToken);
        await session.Lock.WaitAsync(cancellationToken);
        try
        {
            if (session.Page.IsClosed)
            {
                // The page (e.g. a popup) was closed: carry on in another tab of the same context.
                session.Page = session.Context.Pages.LastOrDefault(p => !p.IsClosed) ?? await session.Context.NewPageAsync();
                Attach(session, session.Page);
            }

            session.LastUsed = _time.GetUtcNow();
            session.LastBlocked = null;
            session.Notes.Clear();
            return await action(session);
        }
        catch (PlaywrightException ex)
        {
            throw new McpException(Describe(ex, session));
        }
        catch (TimeoutException ex)
        {
            throw new McpException(session.Scrub($"The browser timed out: {FirstLine(ex.Message)}"));
        }
        finally
        {
            session.Lock.Release();
        }
    }

    public async Task<bool> CloseAsync(string deviceId)
    {
        _grants.TryRemove(deviceId, out _);
        if (!_sessions.TryRemove(deviceId, out var session))
        {
            return false;
        }

        await session.DisposeAsync();
        return true;
    }

    public BrowserSession? Find(string deviceId) => _sessions.TryGetValue(deviceId, out var session) && !session.Closed ? session : null;

    public DateTimeOffset Grant(string deviceId, TimeSpan duration)
    {
        var until = _time.GetUtcNow() + duration;
        _grants[deviceId] = until;
        return until;
    }

    public DateTimeOffset? GrantExpiry(string deviceId) =>
        _grants.TryGetValue(deviceId, out var until) && until > _time.GetUtcNow() ? until : null;

    /// <summary>Clicking and typing need an approved session unless Browser:RequireApprovedSession is off.</summary>
    public void EnsureMayInteract(string deviceId)
    {
        if (Settings.RequireApprovedSession && GrantExpiry(deviceId) is null)
        {
            throw new McpException("Clicking and typing in the server browser needs an approved browser session. Call browser_session_start with a short purpose " +
                                   $"(the user approves it once, for up to {Settings.MaxSessionMinutes} minutes). Reading pages does not need one.");
        }
    }

    public static async Task<PageSnapshot> SnapshotAsync(BrowserSession session, int maxChars = 25_000)
    {
        var result = await session.Page.EvaluateAsync<JsonElement>(SnapshotScript.Value, Math.Clamp(maxChars, 1_000, 200_000));
        return new PageSnapshot(
            session.Scrub(result.GetProperty("title").GetString() ?? string.Empty),
            session.Scrub(result.GetProperty("url").GetString() ?? session.Page.Url),
            session.Scrub(result.GetProperty("text").GetString() ?? string.Empty),
            result.GetProperty("truncated").GetBoolean());
    }

    /// <summary>The element a snapshot ref (e12) points at, or an error telling the agent to take a new snapshot.</summary>
    public static async Task<ILocator> RefAsync(BrowserSession session, string reference)
    {
        reference = reference?.Trim() ?? string.Empty;
        if (!RefPattern().IsMatch(reference))
        {
            throw new McpException($"'{reference}' is not an element ref. Refs look like e12; take a browser_snapshot to get them.");
        }

        var locator = session.Page.Locator($"[data-smcp-ref=\"{reference}\"]");
        if (await locator.CountAsync() == 0)
        {
            throw new McpException($"Element {reference} is no longer on the page (it changed since the last snapshot). Take a new browser_snapshot.");
        }

        return locator.First;
    }

    /// <summary>Text boxes currently holding a value typed by browser_fill_secret, to black out in screenshots.</summary>
    public static async Task<IReadOnlyList<ILocator>> SecretFieldsAsync(BrowserSession session)
    {
        if (session.FilledSecrets.IsEmpty)
        {
            return [];
        }

        var values = await session.Page.EvaluateAsync<string[]>(MaskScript);
        var secrets = session.FilledSecrets.Keys.ToList();
        return values
            .Select((value, index) => (value, index))
            .Where(v => v.value.Length > 0 && secrets.Any(s => v.value.Contains(s, StringComparison.Ordinal)))
            .Select(v => session.Page.Locator($"[data-smcp-i=\"{v.index}\"]"))
            .ToList();
    }

    /// <summary>Waits briefly for the page to settle after an action (navigation, XHR).</summary>
    public static async Task SettleAsync(IPage page)
    {
        try
        {
            await page.WaitForLoadStateAsync(LoadState.DOMContentLoaded, new PageWaitForLoadStateOptions { Timeout = 10_000 });
            await page.WaitForLoadStateAsync(LoadState.NetworkIdle, new PageWaitForLoadStateOptions { Timeout = 2_500 });
        }
        catch (TimeoutException)
        {
            // Long-polling pages never go idle; carry on with what has loaded.
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _sweeper.DisposeAsync();
        foreach (var id in _sessions.Keys.ToList())
        {
            await CloseAsync(id);
        }

        try
        {
            if (_browser is not null)
            {
                await _browser.CloseAsync();
            }
        }
        catch (PlaywrightException)
        {
            // already exited
        }

        _playwright?.Dispose();
        _launch.Dispose();
    }

    private async Task<BrowserSession> GetSessionAsync(string deviceId, CancellationToken cancellationToken)
    {
        if (_sessions.TryGetValue(deviceId, out var existing) && !existing.Closed)
        {
            return existing;
        }

        var browser = await LaunchAsync(cancellationToken);
        var context = await browser.NewContextAsync(new BrowserNewContextOptions
        {
            AcceptDownloads = false,
            IgnoreHTTPSErrors = Settings.IgnoreCertificateErrors,
            ViewportSize = new ViewportSize { Width = 1280, Height = 900 },
            ServiceWorkers = ServiceWorkerPolicy.Block, // so every request is routed through the policy
            Locale = "en-GB",
            UserAgent = UserAgentFor(browser),
        });
        context.SetDefaultTimeout(15_000);
        context.SetDefaultNavigationTimeout(30_000);

        BrowserSession? session = null;
        await context.RouteAsync("**/*", async route =>
        {
            var request = route.Request;
            var decision = Uri.TryCreate(request.Url, UriKind.Absolute, out var uri)
                ? await _policy.DecideAsync(uri, request.IsNavigationRequest)
                : UrlDecision.Block("Not an absolute URL.");
            if (decision.Allowed)
            {
                await route.ContinueAsync();
                return;
            }

            if (session is not null && request.IsNavigationRequest)
            {
                session.LastBlocked = $"{uri?.GetLeftPart(UriPartial.Path) ?? request.Url}: {decision.Reason}";
                session.Notes.Enqueue("Blocked " + session.LastBlocked);
            }

            LogBlocked(_logger, uri?.GetLeftPart(UriPartial.Path) ?? "(invalid url)", decision.Reason ?? "blocked");
            await route.AbortAsync("blockedbyclient");
        });

        var page = await context.NewPageAsync();
        session = new BrowserSession(context, page) { LastUsed = _time.GetUtcNow() };
        Attach(session, page);
        context.Page += (_, popup) =>
        {
            // A link that opens a new window: follow it in the session.
            session.Page = popup;
            Attach(session, popup);
            session.Notes.Enqueue("A new window opened; the session now shows it.");
        };
        context.Close += (_, _) => session.Closed = true;

        if (_sessions.TryGetValue(deviceId, out var stale))
        {
            await stale.DisposeAsync();
        }

        _sessions[deviceId] = session;
        return session;
    }

    private static void Attach(BrowserSession session, IPage page)
    {
        page.Dialog += async (_, dialog) =>
        {
            var accept = session.AcceptNextDialog;
            session.AcceptNextDialog = false;
            session.Notes.Enqueue($"A {dialog.Type} dialog said \"{session.Scrub(dialog.Message)}\" and was {(accept ? "accepted" : "dismissed")}.");
            try
            {
                if (accept)
                {
                    await dialog.AcceptAsync();
                }
                else
                {
                    await dialog.DismissAsync();
                }
            }
            catch (PlaywrightException)
            {
                // the page went away with its dialog
            }
        };
    }

    private string UserAgentFor(IBrowser browser)
    {
        var version = browser.Version;
        var edge = Settings.Channel.StartsWith("msedge", StringComparison.OrdinalIgnoreCase) ? $" Edg/{version}" : string.Empty;
        return $"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version} Safari/537.36{edge} {_identity.Marker}";
    }

    private async Task<IBrowser> LaunchAsync(CancellationToken cancellationToken)
    {
        if (_browser is { IsConnected: true })
        {
            return _browser;
        }

        await _launch.WaitAsync(cancellationToken);
        try
        {
            if (_browser is { IsConnected: true })
            {
                return _browser;
            }

            var browsers = string.IsNullOrWhiteSpace(Settings.BrowsersPath)
                ? DefaultBrowsersPath(_hostInfo.DataDirectory)
                : Environment.ExpandEnvironmentVariables(Settings.BrowsersPath);
            if (Directory.Exists(browsers))
            {
                // Shared by every account the server runs as (the app pool has no profile of its own to install into).
                Environment.SetEnvironmentVariable("PLAYWRIGHT_BROWSERS_PATH", browsers);
            }

            _playwright ??= await Playwright.CreateAsync();
            var channel = Settings.Channel.Equals("chromium", StringComparison.OrdinalIgnoreCase) ? null : Settings.Channel;
            try
            {
                _browser = await _playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions { Headless = true, Channel = channel });
            }
            catch (PlaywrightException ex)
            {
                throw new McpException($"Could not start the browser ({channel ?? "Playwright Chromium"}): {FirstLine(ex.Message)} " +
                                       "Install Microsoft Edge, or run 'WindowsServerMcp.Host.exe browser install' and set ServerMcp:Browser:Channel to chromium.");
            }

            LogLaunched(_logger, channel ?? "chromium", _browser.Version);
            return _browser;
        }
        finally
        {
            _launch.Release();
        }
    }

    private async Task SweepAsync()
    {
        try
        {
            var idle = TimeSpan.FromMinutes(Math.Clamp(Settings.IdleMinutes, 1, 240));
            var now = _time.GetUtcNow();
            foreach (var (id, until) in _grants)
            {
                if (until <= now && _grants.TryRemove(new KeyValuePair<string, DateTimeOffset>(id, until)))
                {
                    // The approved window is over: drop the session and anything it signed in to.
                    LogGrantEnded(_logger, id);
                    await CloseAsync(id);
                }
            }

            foreach (var (id, session) in _sessions)
            {
                if (session.Closed || (now - session.LastUsed > idle && session.Lock.CurrentCount == 1))
                {
                    LogClosedIdle(_logger, id);
                    await CloseAsync(id);
                }
            }
        }
        catch (Exception ex)
        {
            LogSweepFailed(_logger, ex);
        }
    }

    private static string Describe(PlaywrightException ex, BrowserSession session)
    {
        if (ex.Message.Contains("ERR_BLOCKED_BY_CLIENT", StringComparison.Ordinal) && session.LastBlocked is { } blocked)
        {
            return $"Blocked: {blocked}";
        }

        return session.Scrub($"The browser reported: {FirstLine(ex.Message)}");
    }

    private static string FirstLine(string message) => message.Split('\n', 2)[0].Trim();

    [System.Text.RegularExpressions.GeneratedRegex("^e[0-9]{1,6}$")]
    private static partial System.Text.RegularExpressions.Regex RefPattern();

    [LoggerMessage(Level = LogLevel.Information, Message = "Browser blocked {Url}: {Reason}")]
    private static partial void LogBlocked(ILogger logger, string url, string reason);

    [LoggerMessage(Level = LogLevel.Information, Message = "Started the server browser ({Channel} {Version})")]
    private static partial void LogLaunched(ILogger logger, string channel, string version);

    [LoggerMessage(Level = LogLevel.Information, Message = "Closed idle browser session for {Device}")]
    private static partial void LogClosedIdle(ILogger logger, string device);

    [LoggerMessage(Level = LogLevel.Information, Message = "Browser session approval for {Device} ended; its browser was closed")]
    private static partial void LogGrantEnded(ILogger logger, string device);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Browser idle sweep failed")]
    private static partial void LogSweepFailed(ILogger logger, Exception exception);
}

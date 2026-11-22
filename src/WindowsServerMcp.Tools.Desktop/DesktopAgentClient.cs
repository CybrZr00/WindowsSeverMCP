using System.IO.Pipes;
using System.Security.Principal;
using Microsoft.Extensions.Options;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Desktop.Protocol;

namespace WindowsServerMcp.Tools.Desktop;

/// <summary>A failure talking to a desktop agent, with a code: unavailable, untrusted, timeout, or one the agent sent (paused, not_found, …).</summary>
public sealed class DesktopAgentException(string code, string message) : Exception(message)
{
    public const string Unavailable = "unavailable";
    public const string Untrusted = "untrusted";
    public const string Timeout = "timeout";

    public string Code { get; } = code;
}

/// <summary>
/// Talks to the desktop agent in a session. Before anything is sent, the process serving the pipe must be
/// the configured agent executable running in that very session, so a process that grabbed the pipe name
/// first (another user's, or anything else) never receives a command or a typed character. The client
/// also only allows the agent to identify it, never to impersonate the MCP's account.
/// </summary>
public sealed class DesktopAgentClient(IOptionsMonitor<ServerMcpOptions> options, ServerMcpHostInfo host)
{
    private long _nextId;

    private DesktopOptions Settings => options.CurrentValue.Desktop;

    public string AgentPath => Path.GetFullPath(string.IsNullOrWhiteSpace(Settings.AgentPath)
        ? Path.Combine(host.ContentRoot, "DesktopAgent", "WindowsServerMcp.DesktopAgent.exe")
        : Environment.ExpandEnvironmentVariables(Settings.AgentPath));

    public async Task<T> SendAsync<T>(int sessionId, string method, object? parameters, string? actor, CancellationToken cancellationToken, TimeSpan? connectTimeout = null)
        where T : class
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(Settings.RequestTimeoutSeconds, 2, 600)));
        await using var pipe = new NamedPipeClientStream(".", DesktopPipe.NameFor(sessionId), PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        try
        {
            await pipe.ConnectAsync(connectTimeout ?? TimeSpan.FromSeconds(5), timeout.Token);
        }
        catch (TimeoutException)
        {
            throw new DesktopAgentException(DesktopAgentException.Unavailable, $"No desktop agent is running in session {sessionId}. It starts when an administrator signs in (scheduled task 'WindowsServerMcp Desktop Agent').");
        }
        catch (UnauthorizedAccessException)
        {
            throw new DesktopAgentException(DesktopAgentException.Unavailable, $"The desktop agent in session {sessionId} refused the connection (pipe permissions).");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new DesktopAgentException(DesktopAgentException.Timeout, $"Timed out connecting to the desktop agent in session {sessionId}.");
        }

        if (VerifyServer(DesktopNative.ServerProcessId(pipe.SafePipeHandle), sessionId, AgentPath) is { } problem)
        {
            throw new DesktopAgentException(DesktopAgentException.Untrusted, problem);
        }

        var framing = new DesktopFraming(pipe);
        var id = Interlocked.Increment(ref _nextId);
        try
        {
            var payload = parameters is null ? (System.Text.Json.JsonElement?)null : DesktopJson.ToElement(parameters);
            await framing.WriteAsync(new DesktopRequest(id, method, payload, actor), timeout.Token);
            var response = await framing.ReadAsync<DesktopResponse>(timeout.Token)
                ?? throw new DesktopAgentException(DesktopAgentException.Unavailable, $"The desktop agent in session {sessionId} closed the connection.");
            if (response.Id != id)
            {
                throw new DesktopAgentException(DesktopAgentException.Untrusted, "The desktop agent answered a different request.");
            }

            if (response.Error is { } error)
            {
                throw new DesktopAgentException(error.Code, error.Message);
            }

            return DesktopJson.Read<T>(response.Result);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new DesktopAgentException(DesktopAgentException.Timeout, $"The desktop agent in session {sessionId} did not answer {method} in time.");
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException)
        {
            throw new DesktopAgentException(DesktopAgentException.Unavailable, $"Lost the connection to the desktop agent in session {sessionId}: {ex.Message}");
        }
        catch (DesktopProtocolException ex)
        {
            throw new DesktopAgentException(ex.Code, ex.Message);
        }
    }

    /// <summary>Null when the pipe's server process is the agent executable running in <paramref name="sessionId"/>; otherwise why not.</summary>
    internal static string? VerifyServer(int processId, int sessionId, string expectedPath)
    {
        var session = DesktopNative.SessionOf(processId);
        if (session != sessionId)
        {
            return $"The pipe for session {sessionId} is served by a process in session {session?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "?"}; refusing to talk to it.";
        }

        var image = DesktopNative.ImagePath(processId);
        if (image is null || !string.Equals(Path.GetFullPath(image), Path.GetFullPath(expectedPath), StringComparison.OrdinalIgnoreCase))
        {
            return $"The pipe for session {sessionId} is served by {image ?? "an unknown program"}, not the desktop agent ({expectedPath}); refusing to talk to it.";
        }

        return null;
    }
}

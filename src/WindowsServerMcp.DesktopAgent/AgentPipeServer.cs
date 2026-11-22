using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using WindowsServerMcp.Desktop.Protocol;

namespace WindowsServerMcp.DesktopAgent;

/// <summary>
/// The agent's named pipe. A single instance (so nothing else can add instances to the name) that serves
/// one connection at a time; its DACL lets in SYSTEM and Administrators (the MCP's app pool account),
/// plus any users named on the command line, and denies network logons.
/// </summary>
internal sealed class AgentPipeServer : IDisposable
{
    private static readonly TimeSpan IdleNotice = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan ReadTimeout = TimeSpan.FromSeconds(120);

    private readonly NamedPipeServerStream _pipe;
    private readonly DesktopController _controller;
    private readonly AgentState _state;
    private readonly Action<string> _notifyControlStarted;
    private readonly CancellationTokenSource _stop = new();
    private Task? _loop;

    /// <summary>Creates the pipe now, so a name that is already taken fails before the tray icon appears.</summary>
    public AgentPipeServer(int sessionId, AgentOptions options, DesktopController controller, AgentState state, Action<string> notifyControlStarted)
    {
        _controller = controller;
        _state = state;
        _notifyControlStarted = notifyControlStarted;
        Name = DesktopPipe.NameFor(sessionId);
        _pipe = NamedPipeServerStreamAcl.Create(Name, PipeDirection.InOut, maxNumberOfServerInstances: 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 0, 0, Security(options.AllowedUsers));
    }

    public string Name { get; }

    public static PipeSecurity Security(IEnumerable<SecurityIdentifier> extraUsers)
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        foreach (var user in extraUsers)
        {
            security.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        }

        return security;
    }

    public void Start(Action<Exception> onFatal) => _loop = Task.Run(async () =>
    {
        try
        {
            await ServeAsync(_stop.Token);
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested)
        {
            // shutting down
        }
        catch (Exception ex)
        {
            AgentLog.Error($"Pipe server stopped: {ex}");
            onFatal(ex);
        }
    });

    public void Dispose()
    {
        _stop.Cancel();
        try
        {
            _loop?.Wait(TimeSpan.FromSeconds(3));
        }
        catch (AggregateException)
        {
            // already logged
        }

        _pipe.Dispose();
        _stop.Dispose();
    }

    private async Task ServeAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            await _pipe.WaitForConnectionAsync(cancellationToken);
            try
            {
                await HandleConnectionAsync(cancellationToken);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or EndOfStreamException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
                AgentLog.Info($"Connection ended: {ex.Message}");
            }
            finally
            {
                // Always: after the client hangs up the pipe is "broken" (IsConnected is false) and must still be
                // disconnected before it can accept the next client.
                try
                {
                    _pipe.Disconnect();
                }
                catch (InvalidOperationException)
                {
                    // never connected
                }
            }
        }
    }

    private async Task HandleConnectionAsync(CancellationToken cancellationToken)
    {
        var framing = new DesktopFraming(_pipe);
        while (!cancellationToken.IsCancellationRequested)
        {
            using var idle = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            idle.CancelAfter(ReadTimeout);
            var request = await framing.ReadAsync<DesktopRequest>(idle.Token);
            if (request is null)
            {
                return; // client closed
            }

            var response = Dispatch(request);
            await framing.WriteAsync(response, cancellationToken);
        }
    }

    private DesktopResponse Dispatch(DesktopRequest request)
    {
        try
        {
            if (request.Method != DesktopMethods.Hello)
            {
                if (_state.Paused)
                {
                    throw new DesktopProtocolException(DesktopErrorCodes.Paused, "Paused by the person at the desktop.");
                }

                var now = DateTimeOffset.UtcNow;
                var actor = string.IsNullOrWhiteSpace(request.Actor) ? "an MCP client" : request.Actor.Trim();
                if (now - _state.LastCommand > IdleNotice || actor != _state.LastActor)
                {
                    _notifyControlStarted(actor);
                }

                _state.LastCommand = now;
                _state.LastActor = actor;
                AgentLog.Info($"{request.Method} by {actor}");
            }

            return new DesktopResponse(request.Id, _controller.Handle(request));
        }
        catch (DesktopProtocolException ex)
        {
            return new DesktopResponse(request.Id, Error: new DesktopError(ex.Code, ex.Message));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AgentLog.Error($"{request.Method} failed: {ex}");
            return new DesktopResponse(request.Id, Error: new DesktopError(DesktopErrorCodes.Failed, $"{ex.GetType().Name}: {ex.Message}"));
        }
    }
}

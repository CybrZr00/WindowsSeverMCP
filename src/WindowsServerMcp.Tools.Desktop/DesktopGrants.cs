using System.Collections.Concurrent;
using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Desktop;

/// <summary>
/// Which paired device may see and drive which desktop session, for which signed-in user, and until when.
/// Granted only by an approved desktop_session_start; held in memory, so a restart drops every grant.
/// </summary>
public sealed class DesktopGrants(TimeProvider time)
{
    private readonly ConcurrentDictionary<(string Device, int Session), (DateTimeOffset Until, string? User)> _grants = new();

    public DateTimeOffset Grant(string deviceId, int sessionId, TimeSpan duration, string? user = null)
    {
        var until = time.GetUtcNow() + duration;
        _grants[(deviceId, sessionId)] = (until, user);
        return until;
    }

    public DateTimeOffset? Expiry(string deviceId, int sessionId) =>
        _grants.TryGetValue((deviceId, sessionId), out var grant) && grant.Until > time.GetUtcNow() ? grant.Until : null;

    public bool Revoke(string deviceId, int sessionId) => _grants.TryRemove((deviceId, sessionId), out _);

    /// <summary>Sessions this device currently controls.</summary>
    public IReadOnlyList<int> SessionsFor(string deviceId)
    {
        var now = time.GetUtcNow();
        return _grants.Where(g => g.Key.Device == deviceId && g.Value.Until > now).Select(g => g.Key.Session).Order().ToList();
    }

    /// <summary>
    /// The session a call is about: the one named, or the only one this device controls. Refuses without
    /// an active grant, and ends the grant when <paramref name="currentUserOf"/> shows that someone other than
    /// the approved user now holds that session id (they signed out and another person signed in).
    /// </summary>
    public int Require(string deviceId, int? sessionId, Func<int, string?>? currentUserOf = null)
    {
        int target;
        if (sessionId is { } explicitSession)
        {
            target = Expiry(deviceId, explicitSession) is not null
                ? explicitSession
                : throw new McpException($"Desktop session {explicitSession} is not under your control. Call desktop_session_start with the session and a purpose (the user approves it); desktop_sessions lists sessions.");
        }
        else
        {
            target = SessionsFor(deviceId) switch
            {
                [var only] => only,
                [] => throw new McpException("No desktop session is under your control. Call desktop_sessions, then desktop_session_start with a session and a purpose (the user approves it)."),
                var several => throw new McpException($"You control several desktop sessions ({string.Join(", ", several)}); pass session."),
            };
        }

        if (currentUserOf is not null && _grants.TryGetValue((deviceId, target), out var grant) && grant.User is { } approved)
        {
            var current = currentUserOf(target);
            if (!string.Equals(current, approved, StringComparison.OrdinalIgnoreCase))
            {
                Revoke(deviceId, target);
                throw new McpException($"Session {target} was approved for {approved} but now belongs to {current ?? "nobody"}, so control has ended. Ask again with desktop_session_start.");
            }
        }

        return target;
    }
}

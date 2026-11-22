using System.Security.Claims;
using System.Security.Principal;

namespace WindowsServerMcp.DesktopAgent;

/// <summary>Command line: <c>[--allow-user &lt;sid&gt;]... [--allow-current-user] [--log &lt;path&gt;] [--exit-with &lt;pid&gt;]</c>.</summary>
internal sealed record AgentOptions(IReadOnlyList<SecurityIdentifier> AllowedUsers, string LogPath, int? ExitWithProcessId)
{
    public static AgentOptions Parse(string[] args)
    {
        var allowed = new List<SecurityIdentifier>();
        string? log = null;
        int? exitWith = null;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i].ToLowerInvariant())
            {
                case "--allow-user" when i + 1 < args.Length:
                    allowed.Add(new SecurityIdentifier(args[++i])); // throws on a malformed SID
                    break;
                case "--allow-current-user":
                    allowed.Add(WindowsIdentity.GetCurrent().User!);
                    break;
                case "--log" when i + 1 < args.Length:
                    log = Path.GetFullPath(args[++i]);
                    break;
                case "--exit-with" when i + 1 < args.Length:
                    exitWith = int.Parse(args[++i], System.Globalization.CultureInfo.InvariantCulture);
                    break;
                default:
                    throw new ArgumentException($"Unknown argument '{args[i]}'. Usage: [--allow-user <sid>]... [--allow-current-user] [--log <path>] [--exit-with <pid>]");
            }
        }

        log ??= Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WindowsServerMcp", "desktop-agent.log");
        return new AgentOptions(allowed, log, exitWith);
    }
}

/// <summary>A small log in %LOCALAPPDATA%: one file, rolled to .old at 1 MB.</summary>
internal static class AgentLog
{
    private const long MaxBytes = 1024 * 1024;
    private static readonly Lock Gate = new();
    private static string? _path;

    public static void Init(string path)
    {
        _path = path;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
    }

    public static void Info(string message) => Write("INF", message);

    public static void Error(string message) => Write("ERR", message);

    private static void Write(string level, string message)
    {
        if (_path is null)
        {
            return;
        }

        lock (Gate)
        {
            try
            {
                var file = new FileInfo(_path);
                if (file.Exists && file.Length > MaxBytes)
                {
                    File.Move(_path, _path + ".old", overwrite: true);
                }

                File.AppendAllText(_path, $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff zzz} {level} {message}{Environment.NewLine}");
            }
            catch (IOException)
            {
                // logging must never take the agent down
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}

/// <summary>What the person at the desktop and the MCP server share: whether control is paused, and who acted last.</summary>
internal sealed class AgentState
{
    private long _lastCommandTicks;

    public volatile bool Paused;

    public string? LastActor { get; set; }

    public DateTimeOffset LastCommand
    {
        get => new(Interlocked.Read(ref _lastCommandTicks), TimeSpan.Zero);
        set => Interlocked.Exchange(ref _lastCommandTicks, value.UtcTicks);
    }
}

internal static class AgentIdentity
{
    private const string AdministratorsSid = "S-1-5-32-544";

    /// <summary>
    /// Member of local Administrators, counting the deny-only group in a UAC-filtered token, so an admin
    /// who has not elevated still qualifies.
    /// </summary>
    public static bool IsAdministratorsMember(WindowsIdentity identity) =>
        identity.Groups?.Any(g => g.Value == AdministratorsSid) == true
        || identity.Claims.Any(c => c.Type == ClaimTypes.DenyOnlySid && c.Value == AdministratorsSid);

    public static bool IsElevated(WindowsIdentity identity) => new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
}

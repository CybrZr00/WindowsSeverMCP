using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Windows.Services;

public enum ServiceAccountKind
{
    LocalSystem,
    LocalService,
    NetworkService,
    Virtual,
    Managed,
    User,
}

/// <param name="Name">The account as the SCM stores it, e.g. NT AUTHORITY\NetworkService.</param>
public sealed record ServiceAccount(string Name, ServiceAccountKind Kind)
{
    /// <summary>Only ordinary user accounts have a password the SCM needs.</summary>
    public bool NeedsPassword => Kind == ServiceAccountKind.User;

    /// <summary>
    /// The password argument for ChangeServiceConfig and CreateService: an empty string for the built-in accounts,
    /// NULL for virtual and managed accounts (the API requires it), and the stored secret for user accounts.
    /// </summary>
    public string? PasswordArgument(string? secret) => Kind switch
    {
        ServiceAccountKind.LocalSystem or ServiceAccountKind.LocalService or ServiceAccountKind.NetworkService => string.Empty,
        ServiceAccountKind.Virtual or ServiceAccountKind.Managed => null,
        _ => secret ?? throw new McpException($"{Name} is a user account, so it needs passwordSecret."),
    };
}

/// <summary>The checks behind the service configuration tools, kept apart from the SCM so they can be tested.</summary>
public static class ServiceConfigRules
{
    private static readonly HashSet<string> CriticalProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Registry", "Memory Compression", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso",
    };

    public static ServiceAccount ParseAccount(string? account)
    {
        var text = account?.Trim() ?? string.Empty;
        if (text.Length == 0)
        {
            throw new McpException("account cannot be empty.");
        }

        if (text.Any(char.IsControl))
        {
            throw new McpException("account cannot contain control characters.");
        }

        switch (text.ToLowerInvariant())
        {
            case "localsystem" or "system" or ".\\localsystem" or "nt authority\\system":
                return new ServiceAccount("LocalSystem", ServiceAccountKind.LocalSystem);
            case "localservice" or "local service" or "nt authority\\localservice" or "nt authority\\local service":
                return new ServiceAccount("NT AUTHORITY\\LocalService", ServiceAccountKind.LocalService);
            case "networkservice" or "network service" or "nt authority\\networkservice" or "nt authority\\network service":
                return new ServiceAccount("NT AUTHORITY\\NetworkService", ServiceAccountKind.NetworkService);
        }

        const string virtualPrefix = "NT SERVICE\\";
        if (text.StartsWith(virtualPrefix, StringComparison.OrdinalIgnoreCase))
        {
            var service = text[virtualPrefix.Length..].Trim();
            return service.Length > 0 && !service.Contains('\\', StringComparison.Ordinal)
                ? new ServiceAccount(virtualPrefix + service, ServiceAccountKind.Virtual)
                : throw new McpException($"'{text}' is not a virtual account; use NT SERVICE\\<service name>.");
        }

        var separator = text.IndexOf('\\', StringComparison.Ordinal);
        var at = text.IndexOf('@', StringComparison.Ordinal);
        var valid = (separator > 0 && separator < text.Length - 1 && text.IndexOf('\\', separator + 1) < 0)
                    || (separator < 0 && at > 0 && at < text.Length - 1);
        if (!valid)
        {
            throw new McpException($"'{text}' is not an account this tool understands. Use LocalSystem, LocalService, NetworkService, NT SERVICE\\<name>, " +
                                   "DOMAIN\\gmsa$ for a managed account, or DOMAIN\\user, .\\user or user@domain.");
        }

        return new ServiceAccount(text, text.EndsWith('$') ? ServiceAccountKind.Managed : ServiceAccountKind.User);
    }

    /// <summary>For the tier resolver: never throws, so an unreadable account is left for the tool to refuse.</summary>
    public static bool IsLocalSystem(string? account)
    {
        try
        {
            return ParseAccount(account).Kind == ServiceAccountKind.LocalSystem;
        }
        catch (McpException)
        {
            return false;
        }
    }

    /// <summary>True when two account names are the same account as the SCM sees it (LocalSystem has several spellings).</summary>
    public static bool SameAccount(string? current, ServiceAccount wanted)
    {
        try
        {
            return string.Equals(ParseAccount(string.IsNullOrWhiteSpace(current) ? "LocalSystem" : current).Name, wanted.Name, StringComparison.OrdinalIgnoreCase);
        }
        catch (McpException)
        {
            return false;
        }
    }

    /// <summary>
    /// The program a service command line starts, as a full path with environment variables expanded: the quoted part
    /// when it is quoted, otherwise up to the first ".exe" followed by a space (how CreateProcess reads it), otherwise
    /// up to the first space.
    /// </summary>
    public static string ExecutableOf(string binaryPath)
    {
        var text = binaryPath.Trim();
        string exe;
        if (text.StartsWith('"'))
        {
            var end = text.IndexOf('"', 1);
            exe = end < 0 ? text[1..] : text[1..end];
        }
        else
        {
            var at = text.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            while (at >= 0 && at + 4 < text.Length && !char.IsWhiteSpace(text[at + 4]))
            {
                at = text.IndexOf(".exe", at + 4, StringComparison.OrdinalIgnoreCase);
            }

            var space = text.IndexOf(' ', StringComparison.Ordinal);
            exe = at >= 0 ? text[..(at + 4)] : space >= 0 ? text[..space] : text;
        }

        if (exe.StartsWith("\\??\\", StringComparison.Ordinal))
        {
            exe = exe[4..];
        }

        if (exe.StartsWith("\\SystemRoot\\", StringComparison.OrdinalIgnoreCase))
        {
            exe = "%SystemRoot%\\" + exe["\\SystemRoot\\".Length..];
        }

        return Environment.ExpandEnvironmentVariables(exe);
    }

    /// <summary>
    /// Checks a command line given for a service. An unquoted executable path with a space in it is refused: Windows
    /// would try C:\Program.exe first, the classic unquoted service path hole.
    /// </summary>
    public static (string BinaryPath, string Executable) CheckBinaryPath(string? binaryPath)
    {
        var text = binaryPath?.Trim() ?? string.Empty;
        if (text.Length == 0)
        {
            throw new McpException("binaryPath cannot be empty.");
        }

        if (text.Any(char.IsControl))
        {
            throw new McpException("binaryPath cannot contain line breaks or other control characters.");
        }

        if (text.StartsWith('"') && text.IndexOf('"', 1) < 0)
        {
            throw new McpException("binaryPath opens a quote but never closes it.");
        }

        var exe = ExecutableOf(text);
        if (!text.StartsWith('"') && exe.Contains(' ', StringComparison.Ordinal))
        {
            throw new McpException($"Quote the program path: '{exe}' has a space in it, and unquoted Windows would try to run '{exe[..exe.IndexOf(' ', StringComparison.Ordinal)]}' first. " +
                                   "For example: \"C:\\Program Files\\App\\App.exe\" --service.");
        }

        if (!Path.IsPathFullyQualified(exe))
        {
            throw new McpException($"The program must be a full path such as C:\\Services\\App\\App.exe, not '{exe}'.");
        }

        return (text, exe);
    }

    public static bool IsUnderDirectory(string path, string directory)
    {
        try
        {
            var full = Path.GetFullPath(path);
            var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory)) + Path.DirectorySeparatorChar;
            return full.StartsWith(root, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    /// <summary>A service name the SCM accepts: 1-256 characters, no slashes or control characters.</summary>
    public static string CheckServiceName(string? name)
    {
        var text = name?.Trim() ?? string.Empty;
        if (text.Length is 0 or > 256)
        {
            throw new McpException("A service name must be 1-256 characters.");
        }

        if (text.IndexOfAny(['/', '\\']) >= 0 || text.Any(char.IsControl))
        {
            throw new McpException($"'{text}' cannot be a service name: no / or \\ or control characters.");
        }

        return text;
    }

    public static string CheckDisplayName(string displayName)
    {
        var text = displayName.Trim();
        return text.Length is > 0 and <= 256 && !text.Any(char.IsControl)
            ? text
            : throw new McpException("A display name must be 1-256 characters with no control characters.");
    }

    /// <summary>
    /// Recovery actions as "restart", "restart:120", "run-command:0" or "none": the action, then an optional delay in
    /// seconds (default 60, or 0 for none). Reboot actions are refused: they need the shutdown privilege and would let
    /// a crash loop reboot the server.
    /// </summary>
    public static IReadOnlyList<FailureAction> ParseRecoveryActions(IReadOnlyList<string> actions)
    {
        if (actions.Count > 3)
        {
            throw new McpException("Give at most three actions: first failure, second failure, and later failures.");
        }

        var list = new List<FailureAction>(actions.Count);
        foreach (var raw in actions)
        {
            var parts = (raw ?? string.Empty).Split(':', 2);
            var type = ActionType(parts[0]) ?? throw new McpException(
                $"Unknown recovery action '{raw}'. Use none, restart or run-command, optionally with a delay in seconds, e.g. restart:60.");
            if (type == RecoveryActionType.Reboot)
            {
                throw new McpException("Reboot actions are refused: a crash loop would keep restarting the server. Set one in services.msc if you really mean it.");
            }

            var delay = type == RecoveryActionType.None ? 0 : 60;
            if (parts.Length == 2 && (!int.TryParse(parts[1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out delay) || delay > 86_400))
            {
                throw new McpException($"'{raw}': the delay must be a whole number of seconds from 0 to 86400.");
            }

            list.Add(new FailureAction(type, TimeSpan.FromSeconds(delay)));
        }

        return list;
    }

    /// <summary>For the tier resolver: anything other than a plain none or restart counts, so unreadable input escalates.</summary>
    public static bool MayRunCommand(string? action) =>
        ActionType((action ?? string.Empty).Split(':', 2)[0]) is not (RecoveryActionType.None or RecoveryActionType.Restart);

    /// <summary>The recovery settings as (setting, value) pairs, in a fixed order, for before/after previews.</summary>
    public static IReadOnlyList<(string Setting, string Value)> DescribeRecovery(FailureActionsConfig config) =>
    [
        ("actions", config.Actions.Count == 0 ? "(none)" : string.Join("; ", config.Actions.Select(DescribeAction))),
        ("reset fail count after", config.ResetPeriod is { } reset ? Seconds(reset) : "never"),
        ("command", config.Command ?? "(none)"),
        ("on non-crash failures", config.OnNonCrashFailures ? "yes" : "no"),
    ];

    public static string DescribeAction(FailureAction action) =>
        action.Type == RecoveryActionType.None
            ? RecoveryOptions.Describe(action.Type)
            : $"{RecoveryOptions.Describe(action.Type)} after {Seconds(action.Delay)}";

    /// <summary>Trimmed, de-duplicated dependency names; group names keep their + prefix.</summary>
    public static IReadOnlyList<string> NormalizeDependencies(IEnumerable<string> dependencies)
    {
        var list = new List<string>();
        foreach (var raw in dependencies)
        {
            var name = raw?.Trim() ?? string.Empty;
            if (name.Length == 0 || name == "+" || name.Any(char.IsControl))
            {
                throw new McpException($"'{raw}' is not a service or group name.");
            }

            if (!list.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                list.Add(name);
            }
        }

        return list;
    }

    public static bool IsCriticalProcess(string processName) =>
        CriticalProcesses.Contains(processName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? processName[..^4] : processName);

    public static string Fingerprint(IEnumerable<string?> values) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\n", values.Select(v => v ?? "(null)")))));

    public static string Fingerprint(ServiceConfig config) => Fingerprint(
    [
        config.DisplayName,
        config.Description,
        config.Account,
        config.BinaryPath,
        string.Join("|", config.Dependencies),
        config.ServiceType.ToString(CultureInfo.InvariantCulture),
        config.StartType.ToString(CultureInfo.InvariantCulture),
    ]);

    private static RecoveryActionType? ActionType(string text) => text.Trim().ToLowerInvariant() switch
    {
        "none" or "no-action" or "take-no-action" => RecoveryActionType.None,
        "restart" or "restart-service" => RecoveryActionType.Restart,
        "run-command" or "run-program" or "run" or "command" => RecoveryActionType.RunCommand,
        "reboot" or "restart-computer" or "reboot-computer" => RecoveryActionType.Reboot,
        _ => null,
    };

    private static string Seconds(TimeSpan span) =>
        span.TotalSeconds switch
        {
            var s when s >= 86_400 && s % 86_400 == 0 => $"{s / 86_400:0} day(s)",
            var s when s >= 60 && s % 60 == 0 => $"{s / 60:0} min",
            var s => $"{s:0} s",
        };
}

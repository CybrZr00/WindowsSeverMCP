using System.ComponentModel;
using System.Diagnostics;
using System.ServiceProcess;
using System.Text.Json;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Core.Secrets;

namespace WindowsServerMcp.Tools.Windows.Services;

/// <param name="Changes">One line per setting, before -> after (passwords never appear, only the secret's name).</param>
public sealed record ServiceConfigResult(string Name, string DisplayName, IReadOnlyList<string> Changes, IReadOnlyList<string> Warnings, string Message);

/// <param name="AlsoEnded">Other services that shared the killed process.</param>
public sealed record ServiceKillResult(string Name, string DisplayName, int ProcessId, string ProcessName, IReadOnlyList<string> AlsoEnded, string Status, string Message);

/// <summary>Pointing a service at another program, or running it as LocalSystem, needs the Destructive approval.</summary>
public sealed class ServiceConfigTierResolver : IToolTierResolver
{
    public RiskTier? Resolve(IReadOnlyDictionary<string, JsonElement> arguments) =>
        (arguments.TryGetValue("binaryPath", out var path) && path.ValueKind == JsonValueKind.String)
        || (arguments.TryGetValue("account", out var account) && account.ValueKind == JsonValueKind.String && ServiceConfigRules.IsLocalSystem(account.GetString()))
            ? RiskTier.Destructive
            : RiskTier.Write;
}

/// <summary>A recovery command runs as the service's account every time it fails, so adding one needs the Destructive approval.</summary>
public sealed class ServiceRecoveryTierResolver : IToolTierResolver
{
    public RiskTier? Resolve(IReadOnlyDictionary<string, JsonElement> arguments)
    {
        if (arguments.TryGetValue("command", out var command) && command.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(command.GetString()))
        {
            return RiskTier.Destructive;
        }

        return arguments.TryGetValue("actions", out var actions) && actions.ValueKind == JsonValueKind.Array
               && actions.EnumerateArray().Any(a => a.ValueKind != JsonValueKind.String || ServiceConfigRules.MayRunCommand(a.GetString()))
            ? RiskTier.Destructive
            : RiskTier.Write;
    }
}

[McpServerToolType]
public sealed class ServiceConfigTools(
    WindowsServiceManager services,
    ServiceGuard guard,
    ToolActionContext action,
    ISecretStore secrets,
    ServerMcpHostInfo host)
{
    private const uint Stopped = 1;

    [McpServerTool(Name = "service_set_config", Title = "Change a service's configuration", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Changes a Windows service's display name, description, logon account, program (binaryPath) or dependencies; pass only what should change. " +
                 "The account is LocalSystem, LocalService, NetworkService, NT SERVICE\\<name>, a managed account (DOMAIN\\name$), or a user account " +
                 "(DOMAIN\\user, .\\user) with passwordSecret: the name of a secret an administrator stored with 'WindowsServerMcp.Host.exe secrets set <name>' " +
                 "(never a password itself). Give passwordSecret alone to update a user account's password after a reset. A new binaryPath or LocalSystem " +
                 "needs the Destructive approval. Protected services (including whatever hosts this MCP) keep their account, program and dependencies; " +
                 "drivers are refused, and so are account or program changes to shared (svchost) services. " +
                 "A running service keeps its old account and program until it restarts. Start type is service_set_start_type; recovery is service_set_recovery.")]
    [RiskTier(RiskTier.Write)]
    [DynamicTier(typeof(ServiceConfigTierResolver))]
    [ApprovalPreview]
    public ServiceConfigResult SetConfig(
        [Description("Service name or display name.")] string name,
        [Description("New display name (up to 256 characters).")] string? displayName = null,
        [Description("New description; an empty string clears it.")] string? description = null,
        [Description("Logon account, e.g. NT AUTHORITY\\NetworkService, NT SERVICE\\MyApp or DOMAIN\\svc-app.")] string? account = null,
        [Description("For a user account: name of the stored secret holding its password (secrets_list shows names).")] string? passwordSecret = null,
        [Description("Command line the service runs; quote the program if its path has spaces, e.g. \"C:\\Program Files\\App\\App.exe\" --service.")] string? binaryPath = null,
        [Description("Services (or +groups) that must be running first; [] removes every dependency.")] string[]? dependencies = null)
    {
        var (serviceName, _, _) = services.Resolve(name);
        var config = ServiceControlManager.QueryConfig(serviceName);
        RefuseDriver(config);

        var changes = new List<string>();
        var warnings = new List<string>();
        string? newDisplayName = null, newDescription = null, newBinaryPath = null, newAccount = null, newPassword = null;
        IReadOnlyList<string>? newDependencies = null;

        if (displayName is not null)
        {
            var text = ServiceConfigRules.CheckDisplayName(displayName);
            if (!text.Equals(config.DisplayName, StringComparison.Ordinal))
            {
                newDisplayName = text;
                changes.Add($"display name: {config.DisplayName} -> {text}");
            }
        }

        if (description is not null)
        {
            var text = description.Trim();
            if (!text.Equals(config.Description ?? string.Empty, StringComparison.Ordinal))
            {
                newDescription = text;
                changes.Add($"description: {Show(config.Description)} -> {Show(text)}");
            }
        }

        if (account is not null || passwordSecret is not null)
        {
            guard.EnsureMayChange("change the account of", [serviceName]);
            RefuseShared(config, "change its account");
            var current = config.Account ?? "LocalSystem";
            var target = ServiceConfigRules.ParseAccount(account ?? current);
            var (secretName, password) = Password(passwordSecret, target);
            var sameAccount = ServiceConfigRules.SameAccount(current, target);
            if (!sameAccount || password is not null)
            {
                newAccount = target.Name;
                newPassword = target.PasswordArgument(password);
                var from = secretName is null ? string.Empty : $" (password from secret '{secretName}')";
                changes.Add(sameAccount ? $"password for {target.Name}: from secret '{secretName}'" : $"account: {current} -> {target.Name}{from}");
                warnings.AddRange(AccountWarnings(target, serviceName));
            }
        }

        if (binaryPath is not null)
        {
            guard.EnsureMayChange("change the program of", [serviceName]);
            RefuseShared(config, "change its program");
            var (path, exe) = ServiceConfigRules.CheckBinaryPath(binaryPath);
            RequireFile(exe);
            if (!path.Equals(config.BinaryPath, StringComparison.Ordinal))
            {
                newBinaryPath = path;
                changes.Add($"binary path: {config.BinaryPath} -> {path}");
            }
        }

        if (dependencies is not null)
        {
            // A dependency on a disabled or missing service would stop a protected service starting at the next boot.
            guard.EnsureMayChange("change the dependencies of", [serviceName]);
            var wanted = ResolveDependencies(dependencies, serviceName);
            if (!wanted.SequenceEqual(config.Dependencies, StringComparer.OrdinalIgnoreCase))
            {
                newDependencies = wanted;
                changes.Add($"dependencies: {List(config.Dependencies)} -> {List(wanted)}");
            }
        }

        if (changes.Count == 0)
        {
            throw new McpException($"Nothing to change: '{config.DisplayName}' already has those settings.");
        }

        if ((newAccount ?? newBinaryPath) is not null || newDependencies is not null)
        {
            if (ServiceControlManager.QueryStatus(serviceName).State != Stopped)
            {
                warnings.Add("The service is running: the new account, program or dependencies apply when it next starts (service_restart).");
            }
        }

        var fingerprint = ServiceConfigRules.Fingerprint(config);
        if (action.TryPreview(new ActionPreview(
                $"Change service {config.DisplayName}",
                string.Join("\n", changes.Concat(warnings.Select(w => "Warning: " + w))),
                $"{config.DisplayName} ({serviceName}) runs {config.BinaryPath} as {config.Account ?? "LocalSystem"}.",
                fingerprint)))
        {
            return null!;
        }

        action.EnsurePrecondition(ServiceConfigRules.Fingerprint(ServiceControlManager.QueryConfig(serviceName)));
        if (newBinaryPath is not null || newDependencies is not null || newAccount is not null || newDisplayName is not null)
        {
            ServiceControlManager.ChangeConfig(serviceName, newBinaryPath, newDependencies, newAccount, newPassword, newDisplayName);
        }

        if (newDescription is not null)
        {
            ServiceControlManager.SetDescription(serviceName, newDescription);
        }

        var shown = newDisplayName ?? config.DisplayName;
        return new ServiceConfigResult(serviceName, shown, changes, warnings, $"Changed {changes.Count} setting(s) on '{shown}'.");
    }

    [McpServerTool(Name = "service_set_recovery", Title = "Change a service's recovery actions", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Sets what Windows does when a service fails (the Recovery tab in services.msc); pass only what should change. actions holds up to three " +
                 "entries for the first, second and later failures, each none, restart or run-command with an optional delay in seconds, e.g. " +
                 "[\"restart:60\", \"restart:300\", \"none\"]; [] removes them all. A run-command action or a new command needs the Destructive approval, " +
                 "since the command runs as the service's account. Reboot actions are refused. Needs the user's approval, which shows the settings before and after.")]
    [RiskTier(RiskTier.Write)]
    [DynamicTier(typeof(ServiceRecoveryTierResolver))]
    [ApprovalPreview]
    public ServiceConfigResult SetRecovery(
        [Description("Service name or display name.")] string name,
        [Description("Up to three actions, e.g. [\"restart:60\", \"restart:120\", \"none\"]; the last one repeats for later failures.")] string[]? actions = null,
        [Description("Seconds without a failure before the count starts again at the first action (86400 = one day); -1 never resets.")] int? resetFailCountAfterSeconds = null,
        [Description("Command line for run-command actions; an empty string clears it.")] string? command = null,
        [Description("Also act when the service stops itself with an error, not only when its process dies.")] bool? onNonCrashFailures = null)
    {
        var (serviceName, displayName, _) = services.Resolve(name);
        RefuseDriver(ServiceControlManager.QueryConfig(serviceName));
        var current = ServiceControlManager.QueryFailureActions(serviceName);

        var wanted = current;
        if (actions is not null)
        {
            wanted = wanted with { Actions = ServiceConfigRules.ParseRecoveryActions(actions) };
        }

        if (resetFailCountAfterSeconds is { } reset)
        {
            wanted = wanted with { ResetPeriod = reset < 0 ? null : TimeSpan.FromSeconds(reset) };
        }

        if (command is not null)
        {
            var text = command.Trim();
            if (text.Any(char.IsControl))
            {
                throw new McpException("command cannot contain line breaks or other control characters.");
            }

            wanted = wanted with { Command = text.Length == 0 ? null : text };
        }

        if (onNonCrashFailures is { } flag)
        {
            wanted = wanted with { OnNonCrashFailures = flag };
        }

        if (wanted.Actions.Any(a => a.Type == RecoveryActionType.Reboot))
        {
            throw new McpException($"'{displayName}' has a reboot-the-computer recovery action, which this tool cannot write back. Pass actions to replace it, or change it in services.msc.");
        }

        var runsCommand = wanted.Actions.Any(a => a.Type == RecoveryActionType.RunCommand);
        if (runsCommand && wanted.Command is null)
        {
            throw new McpException("A run-command action needs command: the full command line to run.");
        }

        if (runsCommand || !string.IsNullOrWhiteSpace(command))
        {
            guard.EnsureMayChange("set a recovery command on", [serviceName]);
        }

        var before = ServiceConfigRules.DescribeRecovery(current);
        var after = ServiceConfigRules.DescribeRecovery(wanted);
        var changes = before.Zip(after)
            .Where(p => !p.First.Value.Equals(p.Second.Value, StringComparison.Ordinal))
            .Select(p => $"{p.First.Setting}: {p.First.Value} -> {p.Second.Value}")
            .ToList();
        if (changes.Count == 0)
        {
            throw new McpException($"Nothing to change: '{displayName}' already has those recovery settings.");
        }

        var warnings = new List<string>();
        if (wanted.Actions.Any(a => a.Type == RecoveryActionType.Restart && a.Delay < TimeSpan.FromSeconds(5)))
        {
            warnings.Add("A restart with almost no delay can keep a crashing service in a tight loop.");
        }

        if (runsCommand)
        {
            warnings.Add($"The command runs as the service's account every time the service fails: {wanted.Command}");
        }

        var fingerprint = ServiceConfigRules.Fingerprint(before.Select(b => $"{b.Setting}={b.Value}"));
        if (action.TryPreview(new ActionPreview(
                $"Change recovery for {displayName}",
                string.Join("\n", changes.Concat(warnings.Select(w => "Warning: " + w))),
                $"{displayName} ({serviceName})",
                fingerprint)))
        {
            return null!;
        }

        action.EnsurePrecondition(ServiceConfigRules.Fingerprint(
            ServiceConfigRules.DescribeRecovery(ServiceControlManager.QueryFailureActions(serviceName)).Select(b => $"{b.Setting}={b.Value}")));
        ServiceControlManager.SetFailureActions(serviceName, wanted);
        return new ServiceConfigResult(serviceName, displayName, changes, warnings, $"Changed the recovery settings of '{displayName}'.");
    }

    [McpServerTool(Name = "service_kill", Title = "Kill a hung service's process", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false)]
    [Description("Ends the process of a service that is stuck starting or stopping, or ignores stop requests; try service_stop first. The Service Control " +
                 "Manager sees this as a crash, so the service's recovery actions run. If the process also hosts other services (svchost groups) they end " +
                 "too: the call is refused unless includeSharedProcess is true, and the approval lists them. Refuses protected services, system-critical " +
                 "processes and this MCP's own process. Needs the user's approval.")]
    [RiskTier(RiskTier.Write)]
    [ApprovalPreview]
    public ServiceKillResult Kill(
        [Description("Service name or display name.")] string name,
        [Description("Also end the other services that share its process.")] bool includeSharedProcess = false)
    {
        var (serviceName, displayName, _) = services.Resolve(name);
        var status = ServiceControlManager.QueryStatus(serviceName);
        var state = StateName(status.State);
        if (status.ProcessId == 0)
        {
            throw new McpException($"'{displayName}' has no process to kill (it is {state}).");
        }

        if (status.RunsInSystemProcess)
        {
            throw new McpException($"Refusing to kill '{displayName}': it runs inside a system process that Windows needs.");
        }

        var pid = status.ProcessId;
        if (pid == host.ProcessId || pid == Environment.ProcessId)
        {
            throw new McpException($"Refusing to kill '{displayName}': PID {pid} is this MCP server's own process.");
        }

        var (processName, started) = Identify(pid)
            ?? throw new McpException($"PID {pid} of '{displayName}' has already exited.");
        if (ServiceConfigRules.IsCriticalProcess(processName))
        {
            throw new McpException($"Refusing to kill {processName} (PID {pid}): ending it crashes or restarts Windows.");
        }

        var sharing = services.ListRows()
            .Where(r => r.ProcessId == pid && !r.Name.Equals(serviceName, StringComparison.OrdinalIgnoreCase))
            .Select(r => r.Name)
            .ToList();
        guard.EnsureMayChange("kill the process of", new[] { serviceName }.Concat(sharing));
        if (sharing.Count > 0 && !includeSharedProcess)
        {
            throw new McpException($"PID {pid} ({processName}.exe) also hosts {string.Join(", ", sharing)}. Killing it ends all of them; " +
                                   "call again with includeSharedProcess=true if that is intended.");
        }

        var precondition = $"{pid}|{processName}|{started:O}";
        var summary = $"{displayName} ({serviceName}) is {state}. End {processName}.exe, PID {pid}, started {started:yyyy-MM-dd HH:mm:ss}." +
                      (sharing.Count > 0 ? $"\nAlso ends: {string.Join(", ", sharing)}." : string.Empty) +
                      "\nWindows treats this as a crash and runs the recovery actions.";
        if (action.TryPreview(new ActionPreview($"Kill {processName}.exe (PID {pid}) for {displayName}", summary, null, precondition)))
        {
            return null!;
        }

        var now = ServiceControlManager.QueryStatus(serviceName);
        var currentPrecondition = now.ProcessId == pid && Identify(pid) is { } again ? $"{pid}|{again.Name}|{again.Started:O}" : $"{now.ProcessId}|gone";
        action.EnsurePrecondition(currentPrecondition);

        try
        {
            using var process = Process.GetProcessById(pid);
            process.Kill(entireProcessTree: false);
            process.WaitForExit(10_000);
        }
        catch (ArgumentException)
        {
            // it exited between the check and the kill: the outcome is the same
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException)
        {
            throw new McpException($"Could not kill {processName}.exe (PID {pid}): {ex.Message}");
        }

        // Give the SCM a moment to notice; a restart recovery action may already have started a new process.
        var clock = Stopwatch.StartNew();
        var after = ServiceControlManager.QueryStatus(serviceName);
        while (after.State != Stopped && after.ProcessId == pid && clock.Elapsed < TimeSpan.FromSeconds(15))
        {
            Thread.Sleep(250);
            after = ServiceControlManager.QueryStatus(serviceName);
        }

        var outcome = after.ProcessId != 0 && after.ProcessId != pid
            ? $" A recovery action has already started it again as PID {after.ProcessId}."
            : string.Empty;
        return new ServiceKillResult(serviceName, displayName, pid, processName, sharing, StateName(after.State),
            $"Killed {processName}.exe (PID {pid}). '{displayName}' is now {StateName(after.State)}.{outcome}");
    }

    [McpServerTool(Name = "service_create", Title = "Create a service", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false)]
    [Description("Registers a new Windows service, in its own process, for a program that is already on disk (a .NET worker, for example). The account " +
                 "defaults to LocalSystem as with sc.exe; prefer NT SERVICE\\<name> or a dedicated account, with passwordSecret naming a stored secret " +
                 "(never a password). The service is not started: use service_start, and service_set_recovery for restart-on-failure. Needs the Destructive approval.")]
    [RiskTier(RiskTier.Destructive)]
    [ApprovalPreview]
    public ServiceConfigResult Create(
        [Description("Service name (no / or \\).")] string name,
        [Description("Command line to run; quote the program if its path has spaces.")] string binaryPath,
        [Description("Display name (default: the service name).")] string? displayName = null,
        [Description("Description.")] string? description = null,
        [Description("automatic, automatic-delayed, manual (default) or disabled.")] string startType = "manual",
        [Description("Logon account (default LocalSystem), e.g. NT SERVICE\\<name>, NT AUTHORITY\\NetworkService or DOMAIN\\svc-app.")] string? account = null,
        [Description("For a user account: name of the stored secret holding its password.")] string? passwordSecret = null,
        [Description("Services (or +groups) that must be running first.")] string[]? dependencies = null)
    {
        var serviceName = ServiceConfigRules.CheckServiceName(name);
        var display = string.IsNullOrWhiteSpace(displayName) ? serviceName : ServiceConfigRules.CheckDisplayName(displayName);
        if (ServiceControlManager.Exists(serviceName))
        {
            throw new McpException($"A service named '{serviceName}' already exists. service_set_config changes it.");
        }

        RefuseNameClash(serviceName, display);
        var choice = ServiceStartTypes.Parse(startType);
        var (path, exe) = ServiceConfigRules.CheckBinaryPath(binaryPath);
        RequireFile(exe);
        var target = ServiceConfigRules.ParseAccount(account ?? "LocalSystem");
        var (secretName, password) = Password(passwordSecret, target);
        var wantedDependencies = ResolveDependencies(dependencies ?? [], serviceName);
        var text = description?.Trim();

        var lines = new List<string>
        {
            $"name: {serviceName}",
            $"display name: {display}",
            $"binary path: {path}",
            $"start type: {ServiceStartTypes.Label(choice)}",
            $"account: {target.Name}" + (secretName is null ? string.Empty : $" (password from secret '{secretName}')"),
            $"dependencies: {List(wantedDependencies)}",
        };
        if (!string.IsNullOrEmpty(text))
        {
            lines.Add($"description: {text}");
        }

        var warnings = AccountWarnings(target, serviceName).ToList();
        if (ServiceConfigRules.IsUnderDirectory(exe, Environment.GetFolderPath(Environment.SpecialFolder.Windows)))
        {
            warnings.Add($"{exe} is part of Windows. Make sure a new service really should run it.");
        }

        if (action.TryPreview(new ActionPreview(
                $"Create service {serviceName}",
                string.Join("\n", lines.Concat(warnings.Select(w => "Warning: " + w))),
                "The service is created stopped.",
                "absent")))
        {
            return null!;
        }

        action.EnsurePrecondition(ServiceControlManager.Exists(serviceName) ? "present" : "absent");
        ServiceControlManager.Create(serviceName, display, path, ServiceControlManager.NativeStartType(choice), wantedDependencies, target.Name, target.PasswordArgument(password));

        try
        {
            if (!string.IsNullOrEmpty(text))
            {
                ServiceControlManager.SetDescription(serviceName, text);
            }

            if (choice == ServiceStartChoice.AutomaticDelayed)
            {
                ServiceControlManager.SetDelayedAutoStart(serviceName, true);
            }
        }
        catch (McpException ex)
        {
            throw new McpException($"Created '{serviceName}', but finishing its setup failed: {ex.Message}");
        }

        return new ServiceConfigResult(serviceName, display, lines, warnings, $"Created service '{serviceName}' (stopped). Start it with service_start.");
    }

    [McpServerTool(Name = "service_delete", Title = "Delete a service", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false)]
    [Description("Removes a stopped Windows service from the Service Control Manager; the program's files stay where they are. Refuses running services, " +
                 "services that others depend on, protected services, drivers, shared (svchost) services and anything whose program is under the Windows " +
                 "folder. The approval shows the full configuration, so the service can be recreated with service_create. Needs the Destructive approval.")]
    [RiskTier(RiskTier.Destructive)]
    [ApprovalPreview]
    public ServiceConfigResult Delete([Description("Service name or display name.")] string name)
    {
        var (serviceName, displayName, _) = services.Resolve(name);
        guard.EnsureMayChange("delete", [serviceName]);
        var config = ServiceControlManager.QueryConfig(serviceName);
        RefuseDriver(config);
        RefuseShared(config, "delete it");
        var exe = ServiceConfigRules.ExecutableOf(config.BinaryPath);
        if (ServiceConfigRules.IsUnderDirectory(exe, Environment.GetFolderPath(Environment.SpecialFolder.Windows)))
        {
            throw new McpException($"Refusing to delete '{displayName}': its program {exe} is part of Windows.");
        }

        var state = ServiceControlManager.QueryStatus(serviceName).State;
        if (state != Stopped)
        {
            throw new McpException($"'{displayName}' is {StateName(state)}. Stop it with service_stop first.");
        }

        var dependents = AllDependents(serviceName);
        if (dependents.Count > 0)
        {
            throw new McpException($"Refusing to delete '{displayName}': these services depend on it: {string.Join(", ", dependents)}. Remove the dependency with service_set_config first.");
        }

        var lines = new List<string>
        {
            $"name: {serviceName}",
            $"display name: {config.DisplayName}",
            $"binary path: {config.BinaryPath}",
            $"start type: {services.CurrentStartType(serviceName).Label}",
            $"account: {config.Account ?? "LocalSystem"}",
            $"dependencies: {List(config.Dependencies)}",
            $"description: {Show(config.Description)}",
        };
        try
        {
            lines.AddRange(ServiceConfigRules.DescribeRecovery(ServiceControlManager.QueryFailureActions(serviceName)).Select(r => $"recovery {r.Setting}: {r.Value}"));
        }
        catch (McpException)
        {
            // the recovery settings are a nice-to-have in the record
        }

        var fingerprint = ServiceConfigRules.Fingerprint(config);
        if (action.TryPreview(new ActionPreview(
                $"Delete service {displayName}",
                "Removes this service (the program's files stay):\n" + string.Join("\n", lines),
                null,
                fingerprint)))
        {
            return null!;
        }

        action.EnsurePrecondition(ServiceConfigRules.Fingerprint(ServiceControlManager.QueryConfig(serviceName)));
        if (ServiceControlManager.QueryStatus(serviceName).State != Stopped)
        {
            throw new McpException($"'{displayName}' was started after you approved this, so it was not deleted. Stop it and call again.");
        }

        ServiceControlManager.Delete(serviceName);
        var message = ServiceControlManager.Exists(serviceName)
            ? $"Marked '{displayName}' for deletion. It disappears once every program holding it open (services.msc, Event Viewer) lets go, or at the next restart."
            : $"Deleted service '{displayName}'.";
        return new ServiceConfigResult(serviceName, displayName, lines, [], message);
    }

    /// <summary>The stored secret for a user account; (null, null) for accounts without a password.</summary>
    private (string? Name, string? Password) Password(string? passwordSecret, ServiceAccount target)
    {
        if (!target.NeedsPassword)
        {
            return passwordSecret is null
                ? (null, null)
                : throw new McpException($"{target.Name} has no password; leave passwordSecret out.");
        }

        if (string.IsNullOrWhiteSpace(passwordSecret))
        {
            throw new McpException($"{target.Name} is a user account, so it needs passwordSecret: the name of a secret an administrator stored with " +
                                   "'WindowsServerMcp.Host.exe secrets set <name>'. Passwords are never passed to tools.");
        }

        var secretName = passwordSecret.Trim();
        if (secretName.Equals(SecretNames.StsClientSecret, StringComparison.OrdinalIgnoreCase))
        {
            throw new McpException($"'{secretName}' is this MCP's own sign-in secret and cannot be used as an account password.");
        }

        var password = secrets.Find(secretName)
            ?? throw new McpException($"There is no secret named '{secretName}' on this server. secrets_list shows the names; an administrator adds one with 'WindowsServerMcp.Host.exe secrets set {secretName}'.");
        return (secretName, password);
    }

    private static IEnumerable<string> AccountWarnings(ServiceAccount target, string serviceName)
    {
        switch (target.Kind)
        {
            case ServiceAccountKind.LocalSystem:
                yield return "LocalSystem has full control of this server; a less privileged account is safer when the program allows it.";
                break;
            case ServiceAccountKind.User or ServiceAccountKind.Managed:
                yield return "The account needs the 'Log on as a service' right (services.msc grants it, this tool does not); without it the service fails to start with error 1069.";
                break;
            case ServiceAccountKind.Virtual when !target.Name.EndsWith("\\" + serviceName, StringComparison.OrdinalIgnoreCase):
                yield return $"A virtual account is normally NT SERVICE\\{serviceName}; Windows only creates it for the service of that name.";
                break;
        }
    }

    private List<string> ResolveDependencies(IEnumerable<string> dependencies, string serviceName)
    {
        var list = new List<string>();
        foreach (var dependency in ServiceConfigRules.NormalizeDependencies(dependencies))
        {
            if (dependency.StartsWith('+'))
            {
                list.Add(dependency);
                continue;
            }

            var resolved = services.Resolve(dependency).Name;
            if (resolved.Equals(serviceName, StringComparison.OrdinalIgnoreCase))
            {
                throw new McpException("A service cannot depend on itself.");
            }

            if (!list.Contains(resolved, StringComparer.OrdinalIgnoreCase))
            {
                list.Add(resolved);
            }
        }

        return list;
    }

    private static void RefuseNameClash(string serviceName, string displayName)
    {
        foreach (var existing in ServiceController.GetServices())
        {
            using (existing)
            {
                if (existing.DisplayName.Equals(displayName, StringComparison.OrdinalIgnoreCase)
                    || existing.ServiceName.Equals(displayName, StringComparison.OrdinalIgnoreCase)
                    || existing.DisplayName.Equals(serviceName, StringComparison.OrdinalIgnoreCase))
                {
                    throw new McpException($"'{existing.ServiceName}' ({existing.DisplayName}) already uses that name. Service and display names must be unique.");
                }
            }
        }
    }

    private static List<string> AllDependents(string serviceName)
    {
        using var controller = WindowsServiceManager.Open(serviceName);
        try
        {
            var names = new List<string>();
            foreach (var dependent in controller.DependentServices)
            {
                using (dependent)
                {
                    names.Add(dependent.ServiceName);
                }
            }

            return names;
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            throw new McpException($"Could not list the services that depend on '{serviceName}': {ex.Message}");
        }
    }

    private static (string Name, DateTime Started)? Identify(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            DateTime started;
            try
            {
                started = process.StartTime;
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException)
            {
                started = DateTime.MinValue;
            }

            return (process.ProcessName, started);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static void RefuseDriver(ServiceConfig config)
    {
        if (config.IsDriver)
        {
            throw new McpException($"'{config.Name}' is a driver; the service tools never change drivers.");
        }
    }

    private static void RefuseShared(ServiceConfig config, string verb)
    {
        if (config.IsSharedProcess)
        {
            throw new McpException($"'{config.Name}' shares a process with other services (svchost), so this tool will not {verb}. Do that from the console if you really mean to.");
        }
    }

    private static void RequireFile(string exe)
    {
        if (!File.Exists(exe))
        {
            throw new McpException($"'{exe}' does not exist on this server. Deploy the program first.");
        }
    }

    private static string StateName(uint state) =>
        state is >= 1 and <= 7 ? ((ServiceControllerStatus)state).ToString() : $"in state {state}";

    private static string Show(string? value) => string.IsNullOrEmpty(value) ? "(none)" : value;

    private static string List(IReadOnlyList<string> values) => values.Count == 0 ? "(none)" : string.Join(", ", values);
}

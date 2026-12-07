using System.ComponentModel;
using System.Diagnostics;
using System.Management;
using System.ServiceProcess;
using Microsoft.Win32;
using ModelContextProtocol;
using WindowsServerMcp.Tools.Windows.EventLogs;

namespace WindowsServerMcp.Tools.Windows.Services;

/// <summary>Internal view of a service, with the flags server_health needs.</summary>
internal sealed record ServiceRow(
    string Name,
    string DisplayName,
    string State,
    string StartMode,
    bool Delayed,
    bool Trigger,
    string? Account,
    int? ProcessId)
{
    public bool IsAutomatic => StartMode.Equals("Auto", StringComparison.OrdinalIgnoreCase);

    public string StartType => (StartMode.ToLowerInvariant(), Delayed, Trigger) switch
    {
        ("auto", true, true) => "Automatic (Delayed Start, Trigger Start)",
        ("auto", true, false) => "Automatic (Delayed Start)",
        ("auto", false, true) => "Automatic (Trigger Start)",
        ("auto", false, false) => "Automatic",
        ("manual", _, true) => "Manual (Trigger Start)",
        ("manual", _, false) => "Manual",
        _ => StartMode,
    };

    public ServiceSummary ToSummary() => new(Name, DisplayName, State, StartType, Account, ProcessId);
}

/// <summary>Service queries via WMI and the registry, control via ServiceController.</summary>
public sealed class WindowsServiceManager(EventLogService events)
{
    private static readonly int[] ScmEventIds = [7000, 7001, 7009, 7011, 7022, 7023, 7024, 7031, 7034, 7036, 7040, 7043];

    internal IReadOnlyList<ServiceRow> ListRows()
    {
        var rows = new List<ServiceRow>();
        using var searcher = new ManagementObjectSearcher("SELECT Name, DisplayName, State, StartMode, StartName, ProcessId FROM Win32_Service");
        using var collection = searcher.Get();
        foreach (var item in collection.Cast<ManagementObject>())
        {
            using (item)
            {
                var name = (string)item["Name"];
                var (delayed, trigger) = ReadStartFlags(name);
                var pid = Convert.ToInt32(item["ProcessId"] ?? 0);
                rows.Add(new ServiceRow(
                    name,
                    item["DisplayName"] as string ?? name,
                    item["State"] as string ?? "Unknown",
                    item["StartMode"] as string ?? "Unknown",
                    delayed,
                    trigger,
                    item["StartName"] as string,
                    pid == 0 ? null : pid));
            }
        }

        return rows.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public IReadOnlyList<ServiceSummary> List() => ListRows().Select(r => r.ToSummary()).ToList();

    /// <summary>Canonical service name plus every running service that depends on it (directly or not).</summary>
    public (string Name, string DisplayName, IReadOnlyList<string> RunningDependents) Resolve(string nameOrDisplayName)
    {
        using var controller = Open(nameOrDisplayName);
        return (controller.ServiceName, controller.DisplayName, RunningDependents(controller));
    }

    public ServiceDetail Get(string nameOrDisplayName)
    {
        using var controller = Open(nameOrDisplayName);
        var name = controller.ServiceName;
        var displayName = controller.DisplayName;

        using var searcher = new ManagementObjectSearcher($"SELECT * FROM Win32_Service WHERE Name = '{WmiEscape(name)}'");
        using var collection = searcher.Get();
        using var item = collection.Cast<ManagementObject>().FirstOrDefault()
            ?? throw new McpException($"Service '{name}' was not found in WMI.");

        var (delayed, trigger) = ReadStartFlags(name);
        var row = new ServiceRow(name, displayName, item["State"] as string ?? "Unknown", item["StartMode"] as string ?? "Unknown",
            delayed, trigger, item["StartName"] as string, Convert.ToInt32(item["ProcessId"] ?? 0) is var pid and not 0 ? pid : null);

        IReadOnlyList<ServiceEvent> recent;
        try
        {
            recent = RecentEvents(displayName, TimeSpan.FromDays(7), 20);
        }
        catch (McpException ex)
        {
            recent = [new ServiceEvent(DateTimeOffset.Now, 0, "Unavailable", ex.Message)];
        }

        return new ServiceDetail(
            Name: name,
            DisplayName: displayName,
            Status: row.State,
            StartType: row.StartType,
            Account: row.Account,
            ProcessId: row.ProcessId,
            BinaryPath: item["PathName"] as string,
            Description: item["Description"] as string,
            ExitCode: Convert.ToInt32(item["ExitCode"] ?? 0),
            ServiceSpecificExitCode: Convert.ToInt32(item["ServiceSpecificExitCode"] ?? 0),
            CanStop: SafeGet(() => controller.CanStop),
            DependsOn: SafeGet(() => controller.ServicesDependedOn.Select(Dependency).ToList()) ?? [],
            Dependents: SafeGet(() => controller.DependentServices.Select(Dependency).ToList()) ?? [],
            Recovery: ReadRecovery(name),
            RecentEvents: recent);
    }

    public ServiceControlResult Start(string nameOrDisplayName, TimeSpan timeout)
    {
        using var controller = Open(nameOrDisplayName);
        var previous = controller.Status;
        if (previous == ServiceControllerStatus.Running)
        {
            return Result(controller, previous, [], "Already running.");
        }

        if (controller.StartType == ServiceStartMode.Disabled)
        {
            throw new McpException($"'{controller.DisplayName}' is disabled. Change its start type before starting it.");
        }

        Control(controller, () => controller.Start());
        Wait(controller, ServiceControllerStatus.Running, timeout);
        return Result(controller, previous, [], $"Started '{controller.DisplayName}'.");
    }

    public ServiceControlResult Stop(string nameOrDisplayName, bool stopDependents, TimeSpan timeout)
    {
        using var controller = Open(nameOrDisplayName);
        var previous = controller.Status;
        if (previous == ServiceControllerStatus.Stopped)
        {
            return Result(controller, previous, [], "Already stopped.");
        }

        if (!controller.CanStop)
        {
            throw new McpException($"'{controller.DisplayName}' does not accept stop requests right now (status {previous}).");
        }

        var runningDependents = RunningDependents(controller);
        if (runningDependents.Count > 0 && !stopDependents)
        {
            throw new McpException(
                $"Stopping '{controller.DisplayName}' would also stop these running services: {string.Join(", ", runningDependents)}. " +
                "Call again with stopDependents=true if that is intended.");
        }

        Control(controller, () => controller.Stop(stopDependentServices: stopDependents));
        Wait(controller, ServiceControllerStatus.Stopped, timeout);
        return Result(controller, previous, runningDependents, $"Stopped '{controller.DisplayName}'.");
    }

    public ServiceControlResult Restart(string nameOrDisplayName, bool stopDependents, TimeSpan timeout)
    {
        using var controller = Open(nameOrDisplayName);
        var previous = controller.Status;
        var runningDependents = RunningDependents(controller);

        if (previous != ServiceControllerStatus.Stopped)
        {
            Stop(controller.ServiceName, stopDependents, timeout);
        }

        Start(controller.ServiceName, timeout);

        var restarted = new List<string>();
        foreach (var dependent in runningDependents)
        {
            try
            {
                Start(dependent, timeout);
                restarted.Add(dependent);
            }
            catch (McpException)
            {
                // Reported below by omission; the main service restart succeeded.
            }
        }

        controller.Refresh();
        var message = runningDependents.Count == 0
            ? $"Restarted '{controller.DisplayName}'."
            : $"Restarted '{controller.DisplayName}' and restarted dependents: {string.Join(", ", restarted)}" +
              (restarted.Count < runningDependents.Count ? $" (failed to restart: {string.Join(", ", runningDependents.Except(restarted))})" : string.Empty);
        return Result(controller, previous, runningDependents, message);
    }

    /// <summary>The service's start type as shown to people (with delayed/trigger flags) and as a settable choice (null for drivers).</summary>
    public (string Label, ServiceStartChoice? Choice) CurrentStartType(string serviceName)
    {
        var row = ListRowFor(serviceName) ?? throw new McpException($"Service '{serviceName}' was not found in WMI.");
        return (row.StartType, ServiceStartTypes.FromWmi(row.StartMode, row.Delayed));
    }

    public ServiceControlResult SetStartType(string nameOrDisplayName, ServiceStartChoice startType)
    {
        using var controller = Open(nameOrDisplayName);
        var scValue = startType switch
        {
            ServiceStartChoice.Automatic => "auto",
            ServiceStartChoice.AutomaticDelayed => "delayed-auto",
            ServiceStartChoice.Manual => "demand",
            _ => "disabled",
        };

        var before = ListRowFor(controller.ServiceName)?.StartType ?? controller.StartType.ToString();
        var (exitCode, output) = RunSc("config", controller.ServiceName, "start=", scValue);
        if (exitCode != 0)
        {
            throw new McpException($"sc.exe config failed ({exitCode}): {output.Trim()}");
        }

        var after = ListRowFor(controller.ServiceName)?.StartType ?? scValue;
        return new ServiceControlResult(controller.ServiceName, controller.DisplayName, before, after, [], $"Start type changed from {before} to {after}.");
    }

    internal IReadOnlyList<ServiceEvent> RecentEvents(string displayName, TimeSpan window, int max)
    {
        var xpath = EventLogXPath.Build(
            levels: null,
            since: window,
            provider: "Service Control Manager",
            eventIds: ScmEventIds,
            eventData: new Dictionary<string, string> { ["param1"] = displayName });

        return events.Query("System", xpath, contains: null, max: max).Events
            .Select(e => new ServiceEvent(e.Time ?? DateTimeOffset.MinValue, e.EventId, e.Level, e.Message))
            .ToList();
    }

    internal static ServiceController Open(string nameOrDisplayName)
    {
        if (string.IsNullOrWhiteSpace(nameOrDisplayName))
        {
            throw new McpException("A service name is required.");
        }

        var controller = new ServiceController(nameOrDisplayName.Trim());
        try
        {
            _ = controller.ServiceName; // forces the lookup; accepts the service name or display name
            return controller;
        }
        catch (InvalidOperationException)
        {
            controller.Dispose();
            throw new McpException($"No service named '{nameOrDisplayName}' (service name or display name). Use services_list to find it.");
        }
    }

    private ServiceRow? ListRowFor(string name)
    {
        using var searcher = new ManagementObjectSearcher($"SELECT Name, DisplayName, State, StartMode, StartName, ProcessId FROM Win32_Service WHERE Name = '{WmiEscape(name)}'");
        using var collection = searcher.Get();
        using var item = collection.Cast<ManagementObject>().FirstOrDefault();
        if (item is null)
        {
            return null;
        }

        var (delayed, trigger) = ReadStartFlags(name);
        return new ServiceRow(name, item["DisplayName"] as string ?? name, item["State"] as string ?? "Unknown", item["StartMode"] as string ?? "Unknown",
            delayed, trigger, item["StartName"] as string, null);
    }

    private static List<string> RunningDependents(ServiceController controller) =>
        SafeGet(() => controller.DependentServices.Where(d => d.Status != ServiceControllerStatus.Stopped).Select(d => d.ServiceName).ToList()) ?? [];

    private static void Control(ServiceController controller, Action action)
    {
        try
        {
            action();
        }
        catch (InvalidOperationException ex) when (ex.InnerException is Win32Exception { NativeErrorCode: 5 })
        {
            throw new McpException($"Access denied controlling '{controller.DisplayName}'. The MCP process must run as an administrator.");
        }
        catch (InvalidOperationException ex)
        {
            throw new McpException($"Could not control '{controller.DisplayName}': {ex.InnerException?.Message ?? ex.Message}");
        }
    }

    private static void Wait(ServiceController controller, ServiceControllerStatus status, TimeSpan timeout)
    {
        try
        {
            controller.WaitForStatus(status, timeout);
        }
        catch (System.ServiceProcess.TimeoutException)
        {
            controller.Refresh();
            throw new McpException($"'{controller.DisplayName}' did not reach {status} within {timeout.TotalSeconds:0} s (now {controller.Status}). Check service_get for recent events.");
        }
    }

    private static ServiceControlResult Result(ServiceController controller, ServiceControllerStatus previous, IReadOnlyList<string> affected, string message)
    {
        controller.Refresh();
        return new ServiceControlResult(controller.ServiceName, controller.DisplayName, previous.ToString(), controller.Status.ToString(), affected, message);
    }

    private static ServiceDependency Dependency(ServiceController controller)
    {
        using (controller)
        {
            return new ServiceDependency(controller.ServiceName, controller.DisplayName, SafeGet(() => controller.Status.ToString()) ?? "Unknown");
        }
    }

    private static (bool Delayed, bool Trigger) ReadStartFlags(string name)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}");
            if (key is null)
            {
                return (false, false);
            }

            var delayed = key.GetValue("DelayedAutostart") is int d && d == 1;
            using var triggers = key.OpenSubKey("TriggerInfo");
            return (delayed, triggers is not null);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            return (false, false);
        }
    }

    private static RecoveryOptions? ReadRecovery(string name)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}");
            return RecoveryParser.Parse(key?.GetValue("FailureActions") as byte[]);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            return null;
        }
    }

    private static (int ExitCode, string Output) RunSc(params string[] arguments)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"))
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var argument in arguments)
        {
            info.ArgumentList.Add(argument);
        }

        using var process = Process.Start(info) ?? throw new McpException("Could not start sc.exe.");
        var output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
        if (!process.WaitForExit(30_000))
        {
            process.Kill();
            throw new McpException("sc.exe did not finish within 30 s.");
        }

        return (process.ExitCode, output);
    }

    internal static string WmiEscape(string value) => value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("'", "\\'", StringComparison.Ordinal);

    private static T? SafeGet<T>(Func<T> read)
    {
        try
        {
            return read();
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            return default;
        }
    }
}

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

        // Exit codes are DWORDs: HRESULT-style values above 0x7FFFFFFF overflow an int.
        var exitCode = item["ExitCode"] is uint e ? e : 0u;
        var specificExitCode = item["ServiceSpecificExitCode"] is uint se ? se : 0u;

        IReadOnlyList<ServiceEvent> recent;
        try
        {
            recent = RecentEvents(name, displayName, TimeSpan.FromDays(7), 20);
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
            ExitCode: exitCode,
            ServiceSpecificExitCode: specificExitCode,
            ExitCodeMeaning: DescribeExitCode(exitCode, specificExitCode),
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
        var clock = Stopwatch.StartNew();
        switch (previous)
        {
            case ServiceControllerStatus.Running:
                return Result(controller, previous, [], "Already running.");

            case ServiceControllerStatus.StartPending or ServiceControllerStatus.ContinuePending:
                WaitUntilRunning(controller, timeout);
                return Result(controller, previous, [], $"'{controller.DisplayName}' was already starting; it is now running.");

            case ServiceControllerStatus.Paused or ServiceControllerStatus.PausePending:
                Wait(controller, ServiceControllerStatus.Paused, timeout);
                Control(controller, controller.Continue);
                Wait(controller, ServiceControllerStatus.Running, Remaining(timeout, clock));
                return Result(controller, previous, [], $"Resumed '{controller.DisplayName}' (it was paused).");

            case ServiceControllerStatus.StopPending:
                Wait(controller, ServiceControllerStatus.Stopped, timeout);
                break;
        }

        if (controller.StartType == ServiceStartMode.Disabled)
        {
            throw new McpException($"'{controller.DisplayName}' is disabled. Change its start type before starting it.");
        }

        Control(controller, () => controller.Start());
        WaitUntilRunning(controller, Remaining(timeout, clock));
        return Result(controller, previous, [], $"Started '{controller.DisplayName}'.");
    }

    public ServiceControlResult Stop(string nameOrDisplayName, bool stopDependents, TimeSpan timeout)
    {
        using var controller = Open(nameOrDisplayName);
        var previous = controller.Status;
        switch (previous)
        {
            case ServiceControllerStatus.Stopped:
                return Result(controller, previous, [], "Already stopped.");

            case ServiceControllerStatus.StopPending:
                Wait(controller, ServiceControllerStatus.Stopped, timeout);
                return Result(controller, previous, [], $"'{controller.DisplayName}' was already stopping; it has now stopped.");

            case ServiceControllerStatus.StartPending or ServiceControllerStatus.ContinuePending or ServiceControllerStatus.PausePending:
                // A service in a pending state rejects control requests; let it settle first.
                Settle(controller, timeout);
                if (controller.Status == ServiceControllerStatus.Stopped)
                {
                    return Result(controller, previous, [], $"'{controller.DisplayName}' stopped by itself while starting.");
                }

                break;
        }

        if (!controller.CanStop)
        {
            throw new McpException($"'{controller.DisplayName}' does not accept stop requests right now (status {controller.Status}).");
        }

        var runningDependents = RunningDependents(controller);
        if (runningDependents.Count > 0 && !stopDependents)
        {
            throw new McpException(
                $"Stopping '{controller.DisplayName}' would also stop these running services: {string.Join(", ", runningDependents)}. " +
                "Call again with stopDependents=true if that is intended.");
        }

        // Stop dependents ourselves, in the order the SCM gives (reverse start order), each with the caller's
        // timeout. ServiceController.Stop(true) waits a fixed 30 s per dependent and lets a TimeoutException escape.
        var stopped = new List<string>();
        try
        {
            foreach (var dependent in SafeGet(() => controller.DependentServices) ?? [])
            {
                using (dependent)
                {
                    if (StopOne(dependent, timeout))
                    {
                        stopped.Add(dependent.ServiceName);
                    }
                }
            }

            StopOne(controller, timeout);
        }
        catch (McpException ex) when (stopped.Count > 0)
        {
            throw new McpException($"{ex.Message} These dependents were already stopped: {string.Join(", ", stopped)}.");
        }

        return Result(controller, previous, stopped, $"Stopped '{controller.DisplayName}'.");
    }

    public ServiceControlResult Restart(string nameOrDisplayName, bool stopDependents, TimeSpan timeout)
    {
        using var controller = Open(nameOrDisplayName);
        var previous = controller.Status;
        var runningDependents = RunningDependents(controller);

        McpException? failure = null;
        try
        {
            if (previous != ServiceControllerStatus.Stopped)
            {
                Stop(controller.ServiceName, stopDependents, timeout);
            }

            Start(controller.ServiceName, timeout);
        }
        catch (McpException ex)
        {
            failure = ex;
        }

        // Whatever happened above, bring back the dependents that were running, in start order.
        var restarted = new List<string>();
        var leftStopped = new List<string>();
        foreach (var dependent in Enumerable.Reverse(runningDependents))
        {
            try
            {
                if (Start(dependent, timeout).PreviousStatus != nameof(ServiceControllerStatus.Running))
                {
                    restarted.Add(dependent);
                }
            }
            catch (McpException)
            {
                leftStopped.Add(dependent);
            }
        }

        var dependentNote = (restarted.Count > 0 ? $" Restarted dependents: {string.Join(", ", restarted)}." : string.Empty)
                            + (leftStopped.Count > 0 ? $" Dependents that did not start again: {string.Join(", ", leftStopped)}." : string.Empty);
        if (failure is not null)
        {
            throw new McpException(failure.Message + dependentNote);
        }

        if (leftStopped.Count > 0)
        {
            throw new McpException($"Restarted '{controller.DisplayName}', but not all of its dependents came back.{dependentNote}");
        }

        return Result(controller, previous, runningDependents, $"Restarted '{controller.DisplayName}'.{dependentNote}");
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
        var before = ListRowFor(controller.ServiceName)?.StartType ?? controller.StartType.ToString();
        ServiceControlManager.SetStartType(controller.ServiceName, startType);
        var after = ListRowFor(controller.ServiceName)?.StartType ?? ServiceStartTypes.Label(startType);
        return new ServiceControlResult(controller.ServiceName, controller.DisplayName, before, after, [], $"Start type changed from {before} to {after}.");
    }

    internal static string? DescribeExitCode(uint exitCode, uint serviceSpecificExitCode) => exitCode switch
    {
        0 => null,
        1066 => $"The service reported its own error code {serviceSpecificExitCode} (0x{serviceSpecificExitCode:X8}).",
        _ => $"0x{exitCode:X8}: {new Win32Exception(unchecked((int)exitCode)).Message}",
    };

    internal IReadOnlyList<ServiceEvent> RecentEvents(string serviceName, string displayName, TimeSpan window, int max)
    {
        var xpath = EventLogXPath.Build(
            levels: null,
            since: window,
            provider: "Service Control Manager",
            eventIds: ScmEventIds,
            predicate: EventLogXPath.ScmServicePredicate(serviceName, displayName));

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

    /// <summary>Stops one service (never its dependents). False if it was already stopped.</summary>
    private static bool StopOne(ServiceController controller, TimeSpan timeout)
    {
        controller.Refresh();
        if (controller.Status == ServiceControllerStatus.Stopped)
        {
            return false;
        }

        if (controller.Status != ServiceControllerStatus.StopPending)
        {
            Control(controller, () => controller.Stop(stopDependentServices: false));
        }

        Wait(controller, ServiceControllerStatus.Stopped, timeout);
        return true;
    }

    /// <summary>
    /// Waits for Running, but fails as soon as the service falls back to Stopped (a crash during start)
    /// instead of sitting out the whole timeout, and says why using the exit code and SCM events.
    /// </summary>
    private void WaitUntilRunning(ServiceController controller, TimeSpan timeout)
    {
        var clock = Stopwatch.StartNew();
        while (true)
        {
            controller.Refresh();
            switch (controller.Status)
            {
                case ServiceControllerStatus.Running:
                    return;
                case ServiceControllerStatus.Stopped:
                    throw new McpException($"'{controller.DisplayName}' stopped again while starting.{WhyStopped(controller)}");
            }

            if (clock.Elapsed >= timeout)
            {
                throw new McpException($"'{controller.DisplayName}' did not reach Running within {timeout.TotalSeconds:0} s (now {controller.Status}). Check service_get for recent events.");
            }

            Thread.Sleep(250);
        }
    }

    private string WhyStopped(ServiceController controller)
    {
        var why = new List<string>();
        try
        {
            var status = ServiceControlManager.QueryStatus(controller.ServiceName);
            if (DescribeExitCode(status.Win32ExitCode, status.ServiceSpecificExitCode) is { } meaning)
            {
                why.Add($" Exit code {meaning}");
            }
        }
        catch (McpException)
        {
            // the events below are still worth showing
        }

        try
        {
            var recent = RecentEvents(controller.ServiceName, controller.DisplayName, TimeSpan.FromMinutes(5), 3)
                .Where(e => e.Level is "Error" or "Warning")
                .Select(e => $" [{e.Time:HH:mm:ss} {e.EventId}] {e.Message}");
            why.AddRange(recent);
        }
        catch (McpException)
        {
            // no event log access
        }

        return why.Count == 0 ? " Check service_get and the Application event log for the reason." : string.Concat(why);
    }

    /// <summary>Waits until the service leaves any pending state.</summary>
    private static void Settle(ServiceController controller, TimeSpan timeout)
    {
        var clock = Stopwatch.StartNew();
        while (controller.Status is ServiceControllerStatus.StartPending or ServiceControllerStatus.StopPending
                   or ServiceControllerStatus.ContinuePending or ServiceControllerStatus.PausePending)
        {
            if (clock.Elapsed >= timeout)
            {
                throw new McpException($"'{controller.DisplayName}' is still {controller.Status} after {timeout.TotalSeconds:0} s. If it is hung, service_kill can end its process.");
            }

            Thread.Sleep(250);
            controller.Refresh();
        }
    }

    private static TimeSpan Remaining(TimeSpan timeout, Stopwatch clock) =>
        timeout - clock.Elapsed is { } left && left > TimeSpan.FromSeconds(5) ? left : TimeSpan.FromSeconds(5);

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
            return RecoveryOptions.From(ServiceControlManager.QueryFailureActions(name));
        }
        catch (McpException)
        {
            return null;
        }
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

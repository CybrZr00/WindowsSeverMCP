using System.ComponentModel;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Policy;

namespace WindowsServerMcp.Tools.Windows.Services;

public sealed record ServiceListResult(int Count, int Total, IReadOnlyList<ServiceSummary> Services);

[McpServerToolType]
public sealed class ServiceTools(WindowsServiceManager services, ServiceGuard guard, ToolActionContext action, IOptionsMonitor<ServerMcpOptions> options)
{
    [McpServerTool(Name = "services_list", Title = "List services", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Windows services with status, start type (including delayed and trigger start), account and PID. Filter by status, start type or name. Set problemsOnly to list only automatic services that are not running (the same check server_health makes, so services in ServerMcp:Health:IgnoredStoppedServices are left out).")]
    [RiskTier(RiskTier.Read)]
    public ServiceListResult List(
        [Description("running, stopped or all (default).")] string status = "all",
        [Description("automatic, manual, disabled or all (default).")] string startType = "all",
        [Description("Only services whose name or display name contains this text.")] string? nameContains = null,
        [Description("Only automatic services that are not running (ignores trigger-start services).")] bool problemsOnly = false)
    {
        var rows = services.ListRows();
        IEnumerable<ServiceRow> filtered = rows;

        if (problemsOnly)
        {
            var ignored = new NamePatterns(options.CurrentValue.Health.IgnoredStoppedServices);
            filtered = filtered.Where(r => r.IsAutomatic && !r.Trigger && !ignored.Matches(r.Name) && !r.State.Equals("Running", StringComparison.OrdinalIgnoreCase));
        }

        filtered = status.Trim().ToLowerInvariant() switch
        {
            "running" => filtered.Where(r => r.State.Equals("Running", StringComparison.OrdinalIgnoreCase)),
            "stopped" => filtered.Where(r => r.State.Equals("Stopped", StringComparison.OrdinalIgnoreCase)),
            _ => filtered,
        };

        filtered = startType.Trim().ToLowerInvariant() switch
        {
            "automatic" or "auto" => filtered.Where(r => r.IsAutomatic),
            "manual" => filtered.Where(r => r.StartMode.Equals("Manual", StringComparison.OrdinalIgnoreCase)),
            "disabled" => filtered.Where(r => r.StartMode.Equals("Disabled", StringComparison.OrdinalIgnoreCase)),
            _ => filtered,
        };

        if (!string.IsNullOrWhiteSpace(nameContains))
        {
            filtered = filtered.Where(r => r.Name.Contains(nameContains, StringComparison.OrdinalIgnoreCase)
                || r.DisplayName.Contains(nameContains, StringComparison.OrdinalIgnoreCase));
        }

        var list = filtered.Select(r => r.ToSummary()).ToList();
        return new ServiceListResult(list.Count, rows.Count, list);
    }

    [McpServerTool(Name = "service_get", Title = "Service details", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Everything about one service: status, start type, account, binary path, PID, exit codes, dependencies and dependents, recovery actions, and its Service Control Manager events from the last 7 days (crashes, failed starts, state changes).")]
    [RiskTier(RiskTier.Read)]
    public ServiceDetail Get([Description("Service name or display name.")] string name) => services.Get(name);

    [McpServerTool(Name = "service_start", Title = "Start a service", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Starts a service and waits until it is running. A service that is already starting is waited for, a paused one is resumed, and one that crashes while starting fails straight away with its exit code and recent SCM events. Audited.")]
    [RiskTier(RiskTier.Operate)]
    public ServiceControlResult Start(
        [Description("Service name or display name.")] string name,
        [Description("Seconds to wait for Running (5-120, default 30).")] int timeoutSeconds = 30) =>
        services.Start(name, Timeout(timeoutSeconds));

    [McpServerTool(Name = "service_stop", Title = "Stop a service", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Stops a service and waits until it has stopped. Refuses protected services (including whatever hosts this MCP). If other running services depend on it, it refuses unless stopDependents is true. Audited.")]
    [RiskTier(RiskTier.Operate)]
    public ServiceControlResult Stop(
        [Description("Service name or display name.")] string name,
        [Description("Also stop running services that depend on this one.")] bool stopDependents = false,
        [Description("Seconds to wait for Stopped (5-120, default 30).")] int timeoutSeconds = 30)
    {
        var (serviceName, _, dependents) = services.Resolve(name);
        guard.EnsureMayStop(serviceName, stopDependents ? dependents : []);
        return services.Stop(serviceName, stopDependents, Timeout(timeoutSeconds));
    }

    [McpServerTool(Name = "service_restart", Title = "Restart a service", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false)]
    [Description("Stops then starts a service, restarting any dependents that were running. Refuses protected services. If other running services depend on it, it refuses unless stopDependents is true. Audited.")]
    [RiskTier(RiskTier.Operate)]
    public ServiceControlResult Restart(
        [Description("Service name or display name.")] string name,
        [Description("Also stop (and afterwards restart) running services that depend on this one.")] bool stopDependents = false,
        [Description("Seconds to wait for each transition (5-120, default 60).")] int timeoutSeconds = 60)
    {
        var (serviceName, _, dependents) = services.Resolve(name);
        guard.EnsureMayStop(serviceName, stopDependents ? dependents : []);
        return services.Restart(serviceName, stopDependents, Timeout(timeoutSeconds));
    }

    [McpServerTool(Name = "service_set_start_type", Title = "Change a service's start type", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Changes a service's start type (automatic, automatic-delayed, manual, disabled). This is a persisted change, so it needs the user's approval; the approval shows the current and new start type. Refuses to make protected services manual or disabled, and never changes driver (boot/system) start types.")]
    [RiskTier(RiskTier.Write)]
    [ApprovalPreview]
    public ServiceControlResult SetStartType(
        [Description("Service name or display name.")] string name,
        [Description("automatic, automatic-delayed, manual or disabled.")] string startType)
    {
        // Normalise first: the guard must see "demand" and "manual" as the same thing.
        var target = ServiceStartTypes.Parse(startType);
        var (serviceName, displayName, _) = services.Resolve(name);
        if (ServiceStartTypes.StopsAutoStart(target))
        {
            guard.EnsureMayChange("turn off automatic start for", [serviceName]);
        }

        var (currentLabel, current) = services.CurrentStartType(serviceName);
        if (current is null)
        {
            throw new McpException($"'{displayName}' starts as {currentLabel} (a driver start type). Change it from the console if you really mean to.");
        }

        if (current == target)
        {
            throw new McpException($"'{displayName}' is already {currentLabel}. No change made.");
        }

        if (action.TryPreview(new ActionPreview(
                $"Set {displayName} to {ServiceStartTypes.Label(target)}",
                $"{displayName} ({serviceName}): start type {currentLabel} -> {ServiceStartTypes.Label(target)}.",
                null,
                currentLabel)))
        {
            return null!;
        }

        action.EnsurePrecondition(services.CurrentStartType(serviceName).Label);
        return services.SetStartType(serviceName, target);
    }

    private static TimeSpan Timeout(int seconds) => TimeSpan.FromSeconds(Math.Clamp(seconds, 5, 120));
}

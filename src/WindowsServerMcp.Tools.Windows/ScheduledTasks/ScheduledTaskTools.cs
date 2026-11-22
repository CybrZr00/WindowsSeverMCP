using System.ComponentModel;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Policy;

namespace WindowsServerMcp.Tools.Windows.ScheduledTasks;

[McpServerToolType]
public sealed class ScheduledTaskTools(ScheduledTaskService tasks, ToolActionContext action)
{
    [McpServerTool(Name = "scheduled_tasks_list", Title = "Scheduled tasks", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Scheduled tasks with state, last run time and result (decoded, with failures flagged), next run, account and actions. Windows' own tasks under \\Microsoft are left out unless includeMicrosoft is true. Use failedOnly to find tasks whose last run failed.")]
    [RiskTier(RiskTier.Read)]
    public IReadOnlyList<ScheduledTaskSummary> List(
        [Description("Folder to start from, e.g. \\MyCompany (default: all).")] string? folder = null,
        [Description("Only tasks whose path contains this text.")] string? name = null,
        [Description("Ready, Running, Disabled or Queued.")] string? state = null,
        [Description("Only tasks whose last run failed.")] bool failedOnly = false,
        [Description("Include Windows' own tasks under \\Microsoft.")] bool includeMicrosoft = false,
        [Description("Maximum tasks (default 200).")] int limit = 200) =>
        tasks.List(folder, includeMicrosoft, name, state, failedOnly, Math.Clamp(limit, 1, 2000));

    [McpServerTool(Name = "scheduled_task_get", Title = "Scheduled task details", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("One scheduled task in full: triggers (schedule, repetition), actions, account and run level, time limit and last result. For its run history, use eventlog_query on Microsoft-Windows-TaskScheduler/Operational.")]
    [RiskTier(RiskTier.Read)]
    public ScheduledTaskDetail Get([Description("Full task path, e.g. \\Backups\\Nightly.")] string path) => tasks.Get(path);

    [McpServerTool(Name = "scheduled_task_run", Title = "Run a scheduled task now", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false)]
    [Description("Starts a scheduled task now, as it is configured (its own account and actions), and returns its state.")]
    [RiskTier(RiskTier.Operate)]
    public ScheduledTaskSummary Run([Description("Full task path.")] string path) => tasks.Run(path);

    [McpServerTool(Name = "scheduled_task_stop", Title = "Stop a running scheduled task", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Stops a running instance of a scheduled task.")]
    [RiskTier(RiskTier.Operate)]
    public ScheduledTaskSummary Stop([Description("Full task path.")] string path) => tasks.Stop(path);

    [McpServerTool(Name = "scheduled_task_set_enabled", Title = "Enable or disable a scheduled task", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Enables or disables a scheduled task. Needs the user's approval.")]
    [RiskTier(RiskTier.Write)]
    [ApprovalPreview]
    public ScheduledTaskSummary SetEnabled([Description("Full task path.")] string path, [Description("true to enable, false to disable.")] bool enabled)
    {
        var current = tasks.Current(path);
        if (current.Enabled == enabled)
        {
            throw new McpException($"{current.Path} is already {(enabled ? "enabled" : "disabled")}.");
        }

        if (action.TryPreview(new ActionPreview(
                $"{(enabled ? "Enable" : "Disable")} scheduled task {current.Path}",
                $"{(enabled ? "Enable" : "Disable")} {current.Path} (runs as {current.RunAs ?? "unknown"}: {current.Actions ?? "no actions"}). " +
                $"Last run {current.LastRun?.ToString("yyyy-MM-dd HH:mm") ?? "never"}: {current.LastResult}; next run {current.NextRun?.ToString("yyyy-MM-dd HH:mm") ?? "none"}.",
                Precondition: current.Enabled ? "enabled" : "disabled")))
        {
            return null!;
        }

        action.EnsurePrecondition(current.Enabled ? "enabled" : "disabled");
        return tasks.SetEnabled(current.Path, enabled);
    }
}

using System.Runtime.InteropServices;
using ModelContextProtocol;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Tools.Windows.ScheduledTasks;

public sealed record ScheduledTaskSummary(
    string Path,
    string State,
    bool Enabled,
    DateTime? LastRun,
    string LastResult,
    bool LastRunFailed,
    DateTime? NextRun,
    int MissedRuns,
    string? RunAs,
    string? Actions);

public sealed record ScheduledTaskTrigger(string Type, bool Enabled, string? Start, string? Repetition, string? Detail);

public sealed record ScheduledTaskDetail(
    ScheduledTaskSummary Task,
    string? Description,
    string? Author,
    string RunLevel,
    string LogonType,
    IReadOnlyList<string> Actions,
    IReadOnlyList<ScheduledTaskTrigger> Triggers,
    string? ExecutionTimeLimit,
    bool StartWhenAvailable,
    string MultipleInstances);

/// <summary>The Task Scheduler (Schedule.Service COM API), read and driven by task path.</summary>
public sealed class ScheduledTaskService
{
    private static readonly DateTime NeverRun = new(1899, 12, 30);

    public IReadOnlyList<ScheduledTaskSummary> List(string? folder, bool includeMicrosoft, string? nameFilter, string? state, bool failedOnly, int limit)
    {
        var results = new List<ScheduledTaskSummary>();
        WithService(service =>
        {
            dynamic root;
            try
            {
                root = service.GetFolder(string.IsNullOrWhiteSpace(folder) ? "\\" : folder);
            }
            catch (Exception ex) when (ex is COMException or FileNotFoundException or DirectoryNotFoundException)
            {
                throw new McpException($"No Task Scheduler folder '{folder}'.");
            }

            Walk((object)root, includeMicrosoft, task =>
            {
                var summary = Summarize(task);
                if ((nameFilter is null || summary.Path.Contains(nameFilter, StringComparison.OrdinalIgnoreCase))
                    && (state is null || summary.State.Equals(state, StringComparison.OrdinalIgnoreCase))
                    && (!failedOnly || summary.LastRunFailed))
                {
                    results.Add(summary);
                }

                return results.Count < limit;
            });
        });

        return results;
    }

    public ScheduledTaskDetail Get(string path)
    {
        ScheduledTaskDetail? detail = null;
        WithTask(path, task =>
        {
            dynamic definition = task.Definition;
            dynamic settings = definition.Settings;
            dynamic principal = definition.Principal;
            var triggers = new List<ScheduledTaskTrigger>();
            foreach (dynamic trigger in definition.Triggers)
            {
                triggers.Add(DescribeTrigger((object)trigger));
            }

            detail = new ScheduledTaskDetail(
                Summarize((object)task),
                Clean((string?)definition.RegistrationInfo.Description),
                (string?)definition.RegistrationInfo.Author,
                (int)principal.RunLevel == 1 ? "Highest" : "Limited",
                LogonType((int)principal.LogonType),
                ActionList((object)definition),
                triggers,
                FormatDuration((string?)settings.ExecutionTimeLimit),
                (bool)settings.StartWhenAvailable,
                ((int)settings.MultipleInstances) switch { 0 => "Parallel", 1 => "Queue", 2 => "IgnoreNew", 3 => "StopExisting", _ => "Unknown" });
        });

        return detail!;
    }

    public ScheduledTaskSummary Current(string path)
    {
        ScheduledTaskSummary? summary = null;
        WithTask(path, task => summary = Summarize((object)task));
        return summary!;
    }

    public ScheduledTaskSummary Run(string path)
    {
        WithTask(path, task =>
        {
            if (!(bool)task.Enabled)
            {
                throw new McpException($"{path} is disabled; enable it first (scheduled_task_set_enabled).");
            }

            task.Run(null);
        });
        Thread.Sleep(500);
        return Current(path);
    }

    public ScheduledTaskSummary Stop(string path)
    {
        WithTask(path, task => task.Stop(0));
        return Current(path);
    }

    public ScheduledTaskSummary SetEnabled(string path, bool enabled)
    {
        WithTask(path, task => task.Enabled = enabled);
        return Current(path);
    }

    internal static string DescribeResult(int code, DateTime? lastRun) => (uint)code switch
    {
        _ when lastRun is null => "Has not run yet",
        0 => "Success",
        0x41300 => "Ready",
        0x41301 => "Running",
        0x41302 => "Disabled",
        0x41303 => "Has not run yet",
        0x41304 => "No more runs scheduled",
        0x41306 => "Terminated (stopped, or ran past its time limit)",
        0x41325 => "Queued",
        0x8004130F => "Failed: no account information could be found (stored credentials are missing or out of date)",
        0x800710E0 => "Failed: the operator or administrator refused the request (e.g. the user was not logged on)",
        0x80070002 => "Failed: file not found",
        0x80070005 => "Failed: access denied",
        0x8007010B => "Failed: the directory name is invalid",
        0xC000013A => "Failed: the application was terminated (Ctrl+C)",
        var other when other < 0x10000 => $"Failed: exit code {other}",
        var other => $"Failed: 0x{other:X8}",
    };

    internal static bool IsFailure(int code, DateTime? lastRun) =>
        lastRun is not null && (uint)code is not (0 or 0x41300 or 0x41301 or 0x41303 or 0x41325 or 0x41304);

    private static void Walk(object folderObject, bool includeMicrosoft, Func<object, bool> visit)
    {
        dynamic folder = folderObject;
        string path = folder.Path;
        if (!includeMicrosoft && path.StartsWith("\\Microsoft", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        foreach (dynamic task in folder.GetTasks(1)) // 1 = include hidden tasks
        {
            if (!visit((object)task))
            {
                return;
            }
        }

        foreach (dynamic child in folder.GetFolders(0))
        {
            Walk((object)child, includeMicrosoft, visit);
        }
    }

    private static ScheduledTaskSummary Summarize(object taskObject)
    {
        dynamic task = taskObject;
        DateTime? lastRun = Time((DateTime)task.LastRunTime);
        DateTime? nextRun = Time((DateTime)task.NextRunTime);
        int result = task.LastTaskResult;
        string? runAs = null;
        string? actions = null;
        try
        {
            dynamic definition = task.Definition;
            runAs = (string?)definition.Principal.UserId ?? (string?)definition.Principal.GroupId;
            actions = string.Join("; ", ActionList((object)definition));
        }
        catch (COMException)
        {
            // Some system tasks refuse to show their definition to non-SYSTEM callers.
        }

        return new ScheduledTaskSummary(
            (string)task.Path,
            ((int)task.State) switch { 1 => "Disabled", 2 => "Queued", 3 => "Ready", 4 => "Running", _ => "Unknown" },
            (bool)task.Enabled,
            lastRun,
            DescribeResult(result, lastRun),
            IsFailure(result, lastRun),
            nextRun,
            (int)task.NumberOfMissedRuns,
            runAs,
            actions);
    }

    private static List<string> ActionList(object definitionObject)
    {
        dynamic definition = definitionObject;
        var list = new List<string>();
        foreach (dynamic action in definition.Actions)
        {
            list.Add((int)action.Type switch
            {
                0 => SecretRedactor.RedactText($"{action.Path} {action.Arguments}".Trim()),
                5 => $"COM handler {action.ClassId}",
                6 => "Send e-mail (deprecated)",
                7 => "Show message (deprecated)",
                _ => "Unknown action",
            });
        }

        return list;
    }

    private static ScheduledTaskTrigger DescribeTrigger(object triggerObject)
    {
        dynamic trigger = triggerObject;
        int type = trigger.Type;
        string? repetition = null;
        try
        {
            string? interval = trigger.Repetition.Interval;
            if (!string.IsNullOrEmpty(interval))
            {
                var duration = FormatDuration((string?)trigger.Repetition.Duration);
                repetition = $"every {FormatDuration(interval)}{(duration is null ? " indefinitely" : $" for {duration}")}";
            }
        }
        catch (COMException)
        {
            // trigger without repetition
        }

        string? detail = type switch
        {
            2 => $"every {(int)trigger.DaysInterval} day(s)",
            3 => $"every {(int)trigger.WeeksInterval} week(s) on {Weekdays((int)trigger.DaysOfWeek)}",
            9 => trigger.UserId is string user && user.Length > 0 ? $"at logon of {user}" : "at logon of any user",
            0 => "on an event",
            _ => null,
        };

        return new ScheduledTaskTrigger(
            type switch { 0 => "Event", 1 => "Once", 2 => "Daily", 3 => "Weekly", 4 => "Monthly", 5 => "MonthlyDayOfWeek", 6 => "Idle", 7 => "Registration", 8 => "Boot", 9 => "Logon", 11 => "SessionStateChange", _ => $"Type {type}" },
            (bool)trigger.Enabled,
            (string?)trigger.StartBoundary,
            repetition,
            detail);
    }

    private static string Weekdays(int mask)
    {
        string[] names = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        return string.Join(",", names.Where((_, i) => (mask & (1 << i)) != 0));
    }

    private static string LogonType(int value) => value switch
    {
        1 => "Password",
        2 => "S4U (no password stored)",
        3 => "Interactive (only when the user is logged on)",
        4 => "Group",
        5 => "Service account",
        6 => "Interactive or password",
        _ => "None",
    };

    /// <summary>ISO 8601 durations from Task Scheduler (PT1H30M) in words; PT0S/empty means none.</summary>
    internal static string? FormatDuration(string? iso)
    {
        if (string.IsNullOrWhiteSpace(iso) || iso is "PT0S")
        {
            return null;
        }

        try
        {
            var span = System.Xml.XmlConvert.ToTimeSpan(iso);
            return span.TotalDays >= 1 && span.TotalDays == Math.Floor(span.TotalDays) ? $"{span.TotalDays:0} day(s)"
                : span.TotalHours >= 1 ? $"{span.TotalHours:0.##} h"
                : span.TotalMinutes >= 1 ? $"{span.TotalMinutes:0.##} min"
                : $"{span.TotalSeconds:0} s";
        }
        catch (FormatException)
        {
            return iso;
        }
    }

    private static DateTime? Time(DateTime value) => value <= NeverRun.AddDays(1) ? null : value;

    private static string? Clean(string? text) => string.IsNullOrWhiteSpace(text) ? null : text.Trim();

    private static void WithTask(string path, Action<dynamic> action)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new McpException("Give the task's full path, e.g. \\MyTasks\\Nightly backup (see scheduled_tasks_list).");
        }

        var normalized = path.StartsWith('\\') ? path : "\\" + path;
        WithService(service =>
        {
            var split = normalized.LastIndexOf('\\');
            var folderPath = split <= 0 ? "\\" : normalized[..split];
            dynamic task;
            try
            {
                task = service.GetFolder(folderPath).GetTask(normalized[(split + 1)..]);
            }
            catch (Exception ex) when (ex is COMException or FileNotFoundException or DirectoryNotFoundException)
            {
                throw new McpException($"No scheduled task '{normalized}'. Use scheduled_tasks_list to find its path.");
            }

            action(task);
        });
    }

    private static void WithService(Action<dynamic> action)
    {
        dynamic service = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", throwOnError: true)!)!;
        try
        {
            service.Connect();
            action(service);
        }
        catch (UnauthorizedAccessException)
        {
            throw new McpException("Access denied by the Task Scheduler: the server needs to run as an administrator for this.");
        }
        catch (COMException ex) when ((uint)ex.HResult == 0x80070005)
        {
            throw new McpException("Access denied by the Task Scheduler: the server needs to run as an administrator for this.");
        }
        finally
        {
            Marshal.FinalReleaseComObject(service);
        }
    }
}

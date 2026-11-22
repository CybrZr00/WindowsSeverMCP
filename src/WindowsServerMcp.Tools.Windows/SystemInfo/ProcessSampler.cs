using System.Diagnostics;
using System.Management;
using System.Text.RegularExpressions;

namespace WindowsServerMcp.Tools.Windows.SystemInfo;

public sealed record ProcessInfo(
    int Id,
    string Name,
    double? CpuPercent,
    double WorkingSetMb,
    double PrivateMb,
    int SessionId,
    DateTimeOffset? Started,
    string? AppPool);

/// <summary>Top processes by CPU or memory, with the IIS app pool named for each w3wp.exe.</summary>
public static partial class ProcessSampler
{
    private const double Mb = 1024d * 1024;

    public static async Task<IReadOnlyList<ProcessInfo>> TopAsync(string sortBy, int top, CancellationToken cancellationToken)
    {
        var interval = TimeSpan.FromMilliseconds(500);
        var processes = Process.GetProcesses();
        try
        {
            var first = processes.ToDictionary(p => p.Id, TryCpuTime);
            var stopwatch = Stopwatch.StartNew();
            await Task.Delay(interval, cancellationToken);
            var elapsed = stopwatch.Elapsed;
            var appPools = ReadW3wpAppPools();

            var rows = new List<ProcessInfo>(processes.Length);
            foreach (var process in processes)
            {
                try
                {
                    process.Refresh();
                    double? cpu = null;
                    if (first[process.Id] is { } before && TryCpuTime(process) is { } after)
                    {
                        cpu = Math.Round(100d * (after - before).TotalMilliseconds / (elapsed.TotalMilliseconds * Environment.ProcessorCount), 1);
                    }

                    rows.Add(new ProcessInfo(
                        Id: process.Id,
                        Name: process.ProcessName,
                        CpuPercent: cpu,
                        WorkingSetMb: Math.Round(process.WorkingSet64 / Mb, 1),
                        PrivateMb: Math.Round(process.PrivateMemorySize64 / Mb, 1),
                        SessionId: process.SessionId,
                        Started: TryStart(process),
                        AppPool: appPools.GetValueOrDefault(process.Id)));
                }
                catch (InvalidOperationException)
                {
                    // exited between samples
                }
            }

            IEnumerable<ProcessInfo> ordered = sortBy.Equals("memory", StringComparison.OrdinalIgnoreCase)
                ? rows.OrderByDescending(r => r.PrivateMb)
                : rows.OrderByDescending(r => r.CpuPercent ?? -1).ThenByDescending(r => r.PrivateMb);

            return ordered.Where(r => r.Id != 0).Take(Math.Clamp(top, 1, 100)).ToList();
        }
        finally
        {
            foreach (var process in processes)
            {
                process.Dispose();
            }
        }
    }

    /// <summary>Maps w3wp.exe PIDs to the app pool named by their <c>-ap "Pool"</c> argument.</summary>
    public static Dictionary<int, string> ReadW3wpAppPools()
    {
        var result = new Dictionary<int, string>();
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT ProcessId, CommandLine FROM Win32_Process WHERE Name = 'w3wp.exe'");
            using var collection = searcher.Get();
            foreach (var item in collection.Cast<ManagementObject>())
            {
                using (item)
                {
                    if (item["CommandLine"] is string commandLine && ParseAppPool(commandLine) is { } pool)
                    {
                        result[Convert.ToInt32(item["ProcessId"])] = pool;
                    }
                }
            }
        }
        catch (ManagementException)
        {
            // WMI unavailable: app pool names are a nicety, not required.
        }

        return result;
    }

    public static string? ParseAppPool(string commandLine)
    {
        var match = AppPoolArgument().Match(commandLine);
        return match.Success ? match.Groups["pool"].Value : null;
    }

    private static TimeSpan? TryCpuTime(Process process)
    {
        try
        {
            return process.TotalProcessorTime;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException)
        {
            return null; // protected or exited process
        }
    }

    private static DateTimeOffset? TryStart(Process process)
    {
        try
        {
            return process.StartTime;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException)
        {
            return null;
        }
    }

    [GeneratedRegex("""-ap\s+"(?<pool>[^"]+)"|-ap\s+(?<pool>\S+)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AppPoolArgument();
}

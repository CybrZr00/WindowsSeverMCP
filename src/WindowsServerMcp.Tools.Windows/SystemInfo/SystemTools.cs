using System.ComponentModel;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Core.Network;
using WindowsServerMcp.Core.Policy;

namespace WindowsServerMcp.Tools.Windows.SystemInfo;

[McpServerToolType]
public sealed class SystemTools(ServerMcpHostInfo host, IpAllowList allowList)
{
    [McpServerTool(Name = "server_info", Title = "Server info", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Identity of this server and of the MCP process: machine name, domain, OS edition and build, uptime, time zone, how the MCP is hosted (IIS app pool, Windows service), which account it runs as, whether that account is elevated, and the effective client IP allow list.")]
    [RiskTier(RiskTier.Read)]
    public ServerInfo GetServerInfo()
    {
        var (product, displayVersion, build) = OsInfo.Read();
        var domain = IPGlobalProperties.GetIPGlobalProperties().DomainName;

        return new ServerInfo(
            MachineName: Environment.MachineName,
            Domain: string.IsNullOrEmpty(domain) ? null : domain,
            OperatingSystem: product,
            OsDisplayVersion: displayVersion,
            OsBuild: build,
            Architecture: RuntimeInformation.OSArchitecture.ToString(),
            ProcessorCount: Environment.ProcessorCount,
            Uptime: FormatUptime(TimeSpan.FromMilliseconds(Environment.TickCount64)),
            LocalTime: DateTimeOffset.Now,
            TimeZone: TimeZoneInfo.Local.DisplayName,
            Mcp: new McpProcessInfo(
                Version: host.Version,
                Runtime: RuntimeInformation.FrameworkDescription,
                HostingMode: host.Mode.ToString(),
                AppPool: host.AppPoolName,
                ServiceName: host.ServiceName,
                ProcessId: host.ProcessId,
                RunsAs: host.ProcessIdentity,
                IsElevated: host.IsElevated,
                ContentRoot: host.ContentRoot,
                StartedUtc: host.StartedUtc),
            AllowedClientNetworks: allowList.Entries.Select(e => e.ToString()).ToList());
    }

    [McpServerTool(Name = "system_resources", Title = "CPU, memory, disks", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Current CPU usage (sampled over 0.5 s), physical memory and commit, every fixed disk with free space, uptime, last boot time, and whether a reboot is pending (with the reasons).")]
    [RiskTier(RiskTier.Read)]
    public Task<SystemResourcesSnapshot> GetSystemResources(SystemResources resources, CancellationToken cancellationToken) =>
        resources.SnapshotAsync(cancellationToken);

    [McpServerTool(Name = "processes_top", Title = "Top processes", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("The busiest processes, sampled over 0.5 s: CPU %, working set and private memory, session and start time. IIS worker processes (w3wp) are labelled with their app pool.")]
    [RiskTier(RiskTier.Read)]
    public Task<IReadOnlyList<ProcessInfo>> GetTopProcesses(
        [Description("Sort by 'cpu' (default) or 'memory'.")] string sortBy = "cpu",
        [Description("How many processes to return (1-100).")] int top = 15,
        CancellationToken cancellationToken = default) =>
        ProcessSampler.TopAsync(sortBy, top, cancellationToken);

    internal static string FormatUptime(TimeSpan uptime) =>
        uptime.TotalDays >= 1 ? $"{(int)uptime.TotalDays}d {uptime.Hours}h {uptime.Minutes}m" : $"{uptime.Hours}h {uptime.Minutes}m";
}

public sealed record ServerInfo(
    string MachineName,
    string? Domain,
    string OperatingSystem,
    string? OsDisplayVersion,
    string OsBuild,
    string Architecture,
    int ProcessorCount,
    string Uptime,
    DateTimeOffset LocalTime,
    string TimeZone,
    McpProcessInfo Mcp,
    IReadOnlyList<string> AllowedClientNetworks);

public sealed record McpProcessInfo(
    string Version,
    string Runtime,
    string HostingMode,
    string? AppPool,
    string? ServiceName,
    int ProcessId,
    string RunsAs,
    bool IsElevated,
    string ContentRoot,
    DateTimeOffset StartedUtc);

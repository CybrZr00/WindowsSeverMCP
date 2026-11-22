namespace WindowsServerMcp.Core.Hosting;

public enum HostingMode
{
    Console,
    Iis,
    WindowsService,
}

/// <summary>Facts about the running MCP process, used by server_info and the self-protection guards.</summary>
public sealed record ServerMcpHostInfo(
    HostingMode Mode,
    string? AppPoolName,
    string? ServiceName,
    int ProcessId,
    string ProcessIdentity,
    bool IsElevated,
    string ContentRoot,
    string DataDirectory,
    string Version,
    DateTimeOffset StartedUtc);

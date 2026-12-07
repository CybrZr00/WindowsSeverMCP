using Microsoft.Extensions.Options;
using ModelContextProtocol;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;

namespace WindowsServerMcp.Tools.Windows.Services;

/// <summary>
/// Refuses to stop, restart or disable services this server must keep running: the configured
/// ProtectedServices, plus whatever hosts the MCP itself (W3SVC and WAS under IIS, or the MCP's
/// own Windows service). Removing an entry from configuration cannot unprotect the host.
/// </summary>
public sealed class ServiceGuard(IOptionsMonitor<ServerMcpOptions> options, ServerMcpHostInfo host)
{
    public IReadOnlyCollection<string> ProtectedNames()
    {
        var names = new HashSet<string>(options.CurrentValue.Policy.ProtectedServices, StringComparer.OrdinalIgnoreCase);
        switch (host.Mode)
        {
            case HostingMode.Iis:
                names.Add("W3SVC");
                names.Add("WAS");
                break;
            case HostingMode.WindowsService when host.ServiceName is not null:
                names.Add(host.ServiceName);
                break;
        }

        return names;
    }

    public void EnsureMayStop(string serviceName, IEnumerable<string> alsoAffected) =>
        EnsureMay("stop", new[] { serviceName }.Concat(alsoAffected));

    /// <summary>
    /// For changes that alter what a service runs or how (account, binary, recovery commands, kill, delete).
    /// <paramref name="verb"/> completes "Refusing to ...", e.g. "change the account of".
    /// </summary>
    public void EnsureMayChange(string verb, IEnumerable<string> services) => EnsureMay(verb, services);

    private void EnsureMay(string verb, IEnumerable<string> services)
    {
        var protectedNames = ProtectedNames();
        var hit = services.FirstOrDefault(protectedNames.Contains);
        if (hit is not null)
        {
            var why = IsHost(hit) ? "it hosts this MCP server" : "it is listed in ServerMcp:Policy:ProtectedServices";
            throw new McpException($"Refusing to {verb} '{hit}': {why}. Do this from the console or RDP instead.");
        }
    }

    private bool IsHost(string name) =>
        (host.Mode == HostingMode.Iis && (name.Equals("W3SVC", StringComparison.OrdinalIgnoreCase) || name.Equals("WAS", StringComparison.OrdinalIgnoreCase)))
        || (host.Mode == HostingMode.WindowsService && name.Equals(host.ServiceName, StringComparison.OrdinalIgnoreCase));
}

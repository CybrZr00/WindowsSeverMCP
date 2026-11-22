using System.ComponentModel;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Policy;

namespace WindowsServerMcp.Tools.Windows.Firewall;

[McpServerToolType]
public sealed class FirewallTools(FirewallService firewall, ToolActionContext actionContext)
{
    [McpServerTool(Name = "firewall_status", Title = "Firewall status", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Windows Defender Firewall per profile (Domain, Private, Public): on/off, which is active, default inbound/outbound action, block-all; plus rule counts.")]
    [RiskTier(RiskTier.Read)]
    public FirewallStatus Status() => firewall.Status();

    [McpServerTool(Name = "firewall_rules_list", Title = "Firewall rules", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Firewall rules, filtered by name or group text, direction, enabled, action, program or a local port (matches ranges and lists). Shows protocol, ports, addresses, program/service and profiles.")]
    [RiskTier(RiskTier.Read)]
    public IReadOnlyList<FirewallRule> List(
        [Description("Text in the rule name or group.")] string? name = null,
        [Description("In or Out.")] string? direction = null,
        [Description("Only enabled (true) or disabled (false) rules.")] bool? enabled = null,
        [Description("Allow or Block.")] string? action = null,
        [Description("Rules covering this local port, e.g. 443.")] string? port = null,
        [Description("Text in the program path.")] string? program = null,
        [Description("Maximum rules (default 200).")] int limit = 200) =>
        firewall.List(name, direction, enabled, port, program, action, Math.Clamp(limit, 1, 2000));

    [McpServerTool(Name = "firewall_rule_set_enabled", Title = "Enable or disable a firewall rule", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Enables or disables every firewall rule with this exact name (names are not unique; the approval shows how many). Needs the user's approval.")]
    [RiskTier(RiskTier.Write)]
    [ApprovalPreview]
    public string SetEnabled([Description("Exact rule name.")] string name, [Description("true to enable, false to disable.")] bool enabled)
    {
        var rules = firewall.Named(name);
        if (rules.Count == 0)
        {
            throw new McpException($"No firewall rule named '{name}'. Use firewall_rules_list to find it.");
        }

        var changing = rules.Where(r => r.Enabled != enabled).ToList();
        if (changing.Count == 0)
        {
            throw new McpException($"Every rule named '{name}' is already {(enabled ? "enabled" : "disabled")}.");
        }

        var fingerprint = $"{rules.Count}:{changing.Count}";
        if (actionContext.TryPreview(new ActionPreview(
                $"{(enabled ? "Enable" : "Disable")} firewall rule '{name}'",
                $"{(enabled ? "Enable" : "Disable")} {changing.Count} rule(s) named '{name}'.",
                string.Join("\n", changing.Select(Describe)),
                fingerprint)))
        {
            return null!;
        }

        actionContext.EnsurePrecondition($"{firewall.Named(name).Count}:{firewall.Named(name).Count(r => r.Enabled != enabled)}");
        var count = firewall.SetEnabled(name, enabled);
        return $"{(enabled ? "Enabled" : "Disabled")} {count} rule(s) named '{name}'.";
    }

    [McpServerTool(Name = "firewall_rule_add", Title = "Add a firewall rule", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false)]
    [Description("Adds a firewall rule (grouped under 'Windows Server MCP'). Inbound allow rules must name ports or a program, and should limit remoteAddresses (e.g. LocalSubnet or a CIDR). Needs the user's approval.")]
    [RiskTier(RiskTier.Write)]
    [ApprovalPreview]
    public string Add(
        [Description("Rule name (must not already exist).")] string name,
        [Description("In or Out.")] string direction,
        [Description("Allow or Block.")] string action,
        [Description("TCP, UDP, ICMPv4 or Any.")] string protocol = "TCP",
        [Description("Local port(s): 8080, 8000-8010 or 80,443.")] string? localPorts = null,
        [Description("Remote addresses: LocalSubnet, 10.0.0.0/8, 203.0.113.5, … (default any).")] string? remoteAddresses = null,
        [Description("Full path of the program the rule applies to.")] string? program = null,
        [Description("Domain, Private, Public or All (comma-separated, default all).")] string? profiles = null,
        [Description("Why the rule exists.")] string? description = null)
    {
        var spec = FirewallService.Normalize(name, direction, action, protocol, localPorts, remoteAddresses, program, profiles, description);
        if (firewall.Named(spec.Name).Count > 0)
        {
            throw new McpException($"A firewall rule named '{spec.Name}' already exists; pick another name or use firewall_rule_set_enabled.");
        }

        var risky = spec.Direction == "In" && spec.Action == "Allow" && spec.RemoteAddresses is null ? " WARNING: open to any remote address." : string.Empty;
        if (actionContext.TryPreview(new ActionPreview(
                $"Add firewall rule '{spec.Name}'",
                $"{spec.Action} {spec.Direction.ToLowerInvariant()}bound {spec.Protocol}{(spec.LocalPorts is null ? string.Empty : " port " + spec.LocalPorts)} " +
                $"from {spec.RemoteAddresses ?? "any address"}{(spec.Program is null ? string.Empty : " for " + spec.Program)}, profiles {spec.Profiles}.{risky}",
                spec.Description,
                "absent")))
        {
            return null!;
        }

        actionContext.EnsurePrecondition(firewall.Named(spec.Name).Count == 0 ? "absent" : "present");
        firewall.Add(spec);
        return $"Added firewall rule '{spec.Name}'.";
    }

    [McpServerTool(Name = "firewall_rule_remove", Title = "Remove a firewall rule", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false)]
    [Description("Deletes every firewall rule with this exact name. Prefer firewall_rule_set_enabled (reversible). Needs the user's approval.")]
    [RiskTier(RiskTier.Destructive)]
    [ApprovalPreview]
    public string Remove([Description("Exact rule name.")] string name)
    {
        var rules = firewall.Named(name);
        if (rules.Count == 0)
        {
            throw new McpException($"No firewall rule named '{name}'.");
        }

        if (actionContext.TryPreview(new ActionPreview($"Delete firewall rule '{name}'", $"Delete {rules.Count} rule(s) named '{name}'. This cannot be undone.",
                string.Join("\n", rules.Select(Describe)), rules.Count.ToString())))
        {
            return null!;
        }

        actionContext.EnsurePrecondition(firewall.Named(name).Count.ToString());
        return $"Removed {firewall.Remove(name)} rule(s) named '{name}'.";
    }

    private static string Describe(FirewallRule r) =>
        $"{(r.Enabled ? "enabled" : "disabled")} {r.Direction} {r.Action} {r.Protocol} ports={r.LocalPorts ?? "any"} remote={r.RemoteAddresses ?? "any"} " +
        $"program={r.Program ?? "any"} profiles={r.Profiles}{(r.Group is null ? string.Empty : " group=" + r.Group)}";
}

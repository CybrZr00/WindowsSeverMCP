using System.Collections;
using System.Reflection;
using System.Runtime.InteropServices;
using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Windows.Firewall;

public sealed record FirewallProfile(string Name, bool Active, bool Enabled, string DefaultInbound, string DefaultOutbound, bool BlockAllInbound, bool Notifications);

public sealed record FirewallStatus(IReadOnlyList<FirewallProfile> Profiles, int Rules, int EnabledInboundAllowRules);

public sealed record FirewallRule(
    string Name,
    string? Group,
    bool Enabled,
    string Direction,
    string Action,
    string Protocol,
    string? LocalPorts,
    string? RemotePorts,
    string? LocalAddresses,
    string? RemoteAddresses,
    string? Program,
    string? Service,
    string Profiles,
    string? Description);

public sealed record NewFirewallRule(
    string Name,
    string Direction,
    string Action,
    string Protocol,
    string? LocalPorts,
    string? RemoteAddresses,
    string? Program,
    string Profiles,
    string? Description);

/// <summary>Windows Defender Firewall through its COM API (HNetCfg.FwPolicy2).</summary>
public sealed class FirewallService
{
    private const int ProfileDomain = 1;
    private const int ProfilePrivate = 2;
    private const int ProfilePublic = 4;
    private const int ProfileAll = 0x7FFFFFFF;

    public FirewallStatus Status()
    {
        return WithPolicy(policy =>
        {
            var active = (int)Get(policy, "CurrentProfileTypes")!;
            var profiles = new[] { (ProfileDomain, "Domain"), (ProfilePrivate, "Private"), (ProfilePublic, "Public") }
                .Select(p => new FirewallProfile(
                    p.Item2,
                    (active & p.Item1) != 0,
                    (bool)Get(policy, "FirewallEnabled", p.Item1)!,
                    ActionName((int)Get(policy, "DefaultInboundAction", p.Item1)!),
                    ActionName((int)Get(policy, "DefaultOutboundAction", p.Item1)!),
                    (bool)Get(policy, "BlockAllInboundTraffic", p.Item1)!,
                    !(bool)Get(policy, "NotificationsDisabled", p.Item1)!))
                .ToList();

            var rules = Rules(policy).ToList();
            var inboundAllow = rules.Count(r => r.Enabled && r.Direction == "In" && r.Action == "Allow");
            return new FirewallStatus(profiles, rules.Count, inboundAllow);
        });
    }

    public IReadOnlyList<FirewallRule> List(string? name, string? direction, bool? enabled, string? port, string? program, string? action, int limit) =>
        WithPolicy(policy => Rules(policy)
            .Where(r => name is null || r.Name.Contains(name, StringComparison.OrdinalIgnoreCase) || (r.Group?.Contains(name, StringComparison.OrdinalIgnoreCase) ?? false))
            .Where(r => direction is null || r.Direction.Equals(direction.Length >= 2 ? direction[..2] : direction, StringComparison.OrdinalIgnoreCase) || r.Direction.Equals(direction, StringComparison.OrdinalIgnoreCase))
            .Where(r => enabled is null || r.Enabled == enabled)
            .Where(r => action is null || r.Action.Equals(action, StringComparison.OrdinalIgnoreCase))
            .Where(r => program is null || (r.Program?.Contains(program, StringComparison.OrdinalIgnoreCase) ?? false))
            .Where(r => port is null || PortMatches(r.LocalPorts, port))
            .OrderBy(r => r.Direction).ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
            .Take(limit)
            .ToList());

    public IReadOnlyList<FirewallRule> Named(string name) =>
        WithPolicy(policy => Rules(policy).Where(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList());

    /// <summary>Enables or disables every rule with this exact name (rule names are not unique).</summary>
    public int SetEnabled(string name, bool enabled) => WithPolicy(policy =>
    {
        var count = 0;
        foreach (var rule in RawRules(policy).Where(r => string.Equals((string?)Get(r, "Name"), name, StringComparison.OrdinalIgnoreCase)))
        {
            Set(rule, "Enabled", enabled);
            count++;
        }

        return count;
    });

    public void Add(NewFirewallRule spec) => WithPolicy(policy =>
    {
        var rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!)!;
        Set(rule, "Name", spec.Name);
        if (spec.Description is not null)
        {
            Set(rule, "Description", spec.Description);
        }

        Set(rule, "Direction", spec.Direction == "In" ? 1 : 2);
        Set(rule, "Action", spec.Action == "Allow" ? 1 : 0);
        Set(rule, "Protocol", ProtocolNumber(spec.Protocol));
        if (spec.LocalPorts is not null)
        {
            Set(rule, "LocalPorts", spec.LocalPorts);
        }

        if (spec.RemoteAddresses is not null)
        {
            Set(rule, "RemoteAddresses", spec.RemoteAddresses);
        }

        if (spec.Program is not null)
        {
            Set(rule, "ApplicationName", spec.Program);
        }

        Set(rule, "Profiles", ProfileMask(spec.Profiles));
        Set(rule, "Grouping", "Windows Server MCP");
        Set(rule, "Enabled", true);
        Call(Get(policy, "Rules")!, "Add", rule);
        return 0;
    });

    /// <summary>Removes every rule with this exact name.</summary>
    public int Remove(string name) => WithPolicy(policy =>
    {
        var rules = Get(policy, "Rules")!;
        var count = RawRules(policy).Count(r => string.Equals((string?)Get(r, "Name"), name, StringComparison.OrdinalIgnoreCase));
        for (var i = 0; i < count; i++)
        {
            Call(rules, "Remove", name); // removes one rule with the name per call
        }

        return count;
    });

    /// <summary>Validates and normalises an add request; throws an agent-readable error on bad input.</summary>
    public static NewFirewallRule Normalize(string name, string direction, string action, string protocol, string? localPorts, string? remoteAddresses, string? program, string? profiles, string? description)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Contains('|', StringComparison.Ordinal))
        {
            throw new McpException("Give the rule a name (no '|').");
        }

        var dir = direction.Trim().ToLowerInvariant() switch
        {
            "in" or "inbound" => "In",
            "out" or "outbound" => "Out",
            _ => throw new McpException("direction must be In or Out."),
        };
        var act = action.Trim().ToLowerInvariant() switch
        {
            "allow" => "Allow",
            "block" => "Block",
            _ => throw new McpException("action must be Allow or Block."),
        };
        var proto = protocol.Trim().ToUpperInvariant() switch
        {
            "TCP" => "TCP",
            "UDP" => "UDP",
            "ANY" or "" => "Any",
            "ICMPV4" => "ICMPv4",
            _ => throw new McpException("protocol must be TCP, UDP, ICMPv4 or Any."),
        };
        if (localPorts is not null && proto is "Any" or "ICMPv4")
        {
            throw new McpException("Ports need protocol TCP or UDP.");
        }

        if (localPorts is not null && !System.Text.RegularExpressions.Regex.IsMatch(localPorts, @"^\s*\d{1,5}(\s*-\s*\d{1,5})?(\s*,\s*\d{1,5}(\s*-\s*\d{1,5})?)*\s*$"))
        {
            throw new McpException("localPorts is a port, range or list, e.g. 8080 or 8000-8010,9000.");
        }

        if (dir == "In" && act == "Allow" && localPorts is null && program is null)
        {
            throw new McpException("An inbound allow rule needs localPorts or a program: a rule allowing everything is refused.");
        }

        return new NewFirewallRule(name.Trim(), dir, act, proto, localPorts?.Replace(" ", string.Empty, StringComparison.Ordinal),
            string.IsNullOrWhiteSpace(remoteAddresses) ? null : remoteAddresses.Trim(), string.IsNullOrWhiteSpace(program) ? null : program.Trim(),
            string.IsNullOrWhiteSpace(profiles) ? "Domain,Private,Public" : profiles, string.IsNullOrWhiteSpace(description) ? null : description.Trim());
    }

    internal static bool PortMatches(string? ports, string port)
    {
        if (ports is null || !int.TryParse(port, out var wanted))
        {
            return string.Equals(ports, port, StringComparison.OrdinalIgnoreCase);
        }

        foreach (var part in ports.Split(','))
        {
            var bounds = part.Split('-');
            if (bounds.Length == 1 && int.TryParse(bounds[0], out var single) && single == wanted)
            {
                return true;
            }

            if (bounds.Length == 2 && int.TryParse(bounds[0], out var low) && int.TryParse(bounds[1], out var high) && wanted >= low && wanted <= high)
            {
                return true;
            }
        }

        return false;
    }

    private static IEnumerable<FirewallRule> Rules(object policy) => RawRules(policy).Select(Describe);

    private static IEnumerable<object> RawRules(object policy)
    {
        foreach (var rule in (IEnumerable)Get(policy, "Rules")!)
        {
            yield return rule;
        }
    }

    private static FirewallRule Describe(object rule) => new(
        (string?)Get(rule, "Name") ?? "(unnamed)",
        Resolve((string?)Get(rule, "Grouping")),
        (bool)Get(rule, "Enabled")!,
        (int)Get(rule, "Direction")! == 1 ? "In" : "Out",
        (int)Get(rule, "Action")! == 1 ? "Allow" : "Block",
        ProtocolName((int)Get(rule, "Protocol")!),
        Blank((string?)Get(rule, "LocalPorts")),
        Blank((string?)Get(rule, "RemotePorts")),
        Blank((string?)Get(rule, "LocalAddresses")),
        Blank((string?)Get(rule, "RemoteAddresses")),
        Blank((string?)Get(rule, "ApplicationName")),
        Blank((string?)Get(rule, "ServiceName")),
        ProfileNames((int)Get(rule, "Profiles")!),
        Resolve((string?)Get(rule, "Description")));

    private static string? Blank(string? value) => string.IsNullOrEmpty(value) || value == "*" ? null : value;

    /// <summary>Built-in rules carry "@firewallapi.dll,-28502"-style resource names; keep them short.</summary>
    private static string? Resolve(string? value) => string.IsNullOrEmpty(value) ? null : value.StartsWith('@') ? null : value;

    private static string ActionName(int action) => action == 1 ? "Allow" : "Block";

    private static string ProtocolName(int protocol) => protocol switch { 6 => "TCP", 17 => "UDP", 1 => "ICMPv4", 58 => "ICMPv6", 256 => "Any", _ => protocol.ToString() };

    private static int ProtocolNumber(string protocol) => protocol switch { "TCP" => 6, "UDP" => 17, "ICMPv4" => 1, _ => 256 };

    private static string ProfileNames(int mask) =>
        mask == ProfileAll || (mask & 7) == 7 ? "All" : string.Join(",", new[] { (ProfileDomain, "Domain"), (ProfilePrivate, "Private"), (ProfilePublic, "Public") }.Where(p => (mask & p.Item1) != 0).Select(p => p.Item2));

    internal static int ProfileMask(string profiles)
    {
        var mask = 0;
        foreach (var part in profiles.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            mask |= part.ToLowerInvariant() switch
            {
                "domain" => ProfileDomain,
                "private" => ProfilePrivate,
                "public" => ProfilePublic,
                "all" or "any" => 7,
                _ => throw new McpException($"Unknown firewall profile '{part}' (Domain, Private, Public or All)."),
            };
        }

        return mask == 7 ? ProfileAll : mask;
    }

    private static T WithPolicy<T>(Func<object, T> action)
    {
        var policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!)!;
        try
        {
            return action(policy);
        }
        catch (TargetInvocationException ex) when (ex.InnerException is UnauthorizedAccessException or COMException { HResult: unchecked((int)0x80070005) })
        {
            throw new McpException("Access denied by Windows Firewall: changing rules needs the server to run as an administrator.");
        }
        finally
        {
            Marshal.FinalReleaseComObject(policy);
        }
    }

    private static object? Get(object target, string name, params object?[] args) =>
        target.GetType().InvokeMember(name, BindingFlags.GetProperty, null, target, args);

    private static void Set(object target, string name, object? value) =>
        target.GetType().InvokeMember(name, BindingFlags.SetProperty, null, target, [value]);

    private static object? Call(object target, string name, params object?[] args) =>
        target.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, target, args);
}

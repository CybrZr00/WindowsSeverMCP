using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Configuration;

namespace WindowsServerMcp.Core.Policy;

public enum PolicyVerdict
{
    Allow,
    RequiresApproval,
    Block,
}

public sealed record PolicyDecision(PolicyVerdict Verdict, string? Reason)
{
    public static readonly PolicyDecision Allowed = new(PolicyVerdict.Allow, null);
}

/// <summary>Pure policy rules: which tier a tool is, and whether it may run right now.</summary>
public static class ToolPolicy
{
    /// <summary>
    /// Tier resolution order: configured override, then <see cref="RiskTierAttribute"/>, then the
    /// MCP read-only annotation. Anything else is treated as Destructive (fail closed).
    /// </summary>
    public static RiskTier ResolveTier(
        string toolName,
        IMcpServerPrimitive? primitive,
        PolicyOptions options,
        IEnumerable<KeyValuePair<string, System.Text.Json.JsonElement>>? arguments = null,
        IServiceProvider? services = null)
    {
        var tier = BaseTier(toolName, primitive, options);

        if (primitive?.Metadata.OfType<DynamicTierAttribute>().FirstOrDefault() is { } dynamic)
        {
            RiskTier? resolved;
            try
            {
                var resolver = (services?.GetService(dynamic.ResolverType) as IToolTierResolver)
                               ?? (IToolTierResolver)Activator.CreateInstance(dynamic.ResolverType)!;
                resolved = resolver.Resolve(arguments?.ToDictionary(a => a.Key, a => a.Value) ?? new Dictionary<string, System.Text.Json.JsonElement>());
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                resolved = null;
            }

            var dynamicTier = resolved ?? RiskTier.Destructive;
            if (dynamicTier > tier)
            {
                tier = dynamicTier;
            }
        }

        // Argument-driven escalation (e.g. revealSecrets=true) applies even on top of an override.
        if (primitive is not null && arguments is not null)
        {
            foreach (var escalation in primitive.Metadata.OfType<EscalateTierAttribute>())
            {
                var flagged = arguments.Any(a => string.Equals(a.Key, escalation.Argument, StringComparison.OrdinalIgnoreCase)
                                                 && a.Value.ValueKind == System.Text.Json.JsonValueKind.True);
                if (flagged && escalation.Tier > tier)
                {
                    tier = escalation.Tier;
                }
            }
        }

        return tier;
    }

    private static RiskTier BaseTier(string toolName, IMcpServerPrimitive? primitive, PolicyOptions options)
    {
        if (options.TierOverrides.TryGetValue(toolName, out var overridden))
        {
            return overridden;
        }

        if (primitive is not null)
        {
            // Method-level attributes come last in Metadata, so the last match wins.
            var declared = primitive.Metadata.OfType<RiskTierAttribute>().LastOrDefault();
            if (declared is not null)
            {
                return declared.Tier;
            }

            if (primitive is McpServerTool tool && tool.ProtocolTool.Annotations?.ReadOnlyHint == true)
            {
                return RiskTier.Read;
            }
        }

        return RiskTier.Destructive;
    }

    public static PolicyDecision Evaluate(string toolName, RiskTier tier, PolicyOptions options)
    {
        if (options.DisabledTools.Contains(toolName, StringComparer.OrdinalIgnoreCase))
        {
            return new PolicyDecision(PolicyVerdict.Block, $"The tool '{toolName}' is disabled on this server (ServerMcp:Policy:DisabledTools).");
        }

        if (options.ReadOnlyMode && tier > RiskTier.Read)
        {
            return new PolicyDecision(PolicyVerdict.Block, $"This server is in read-only mode (ServerMcp:Policy:ReadOnlyMode); '{toolName}' is a {tier} action.");
        }

        if (options.ApprovalRequiredTiers.Contains(tier))
        {
            return new PolicyDecision(PolicyVerdict.RequiresApproval, $"'{toolName}' is a {tier} action and needs your approval.");
        }

        return PolicyDecision.Allowed;
    }
}

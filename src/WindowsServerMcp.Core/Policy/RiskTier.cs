namespace WindowsServerMcp.Core.Policy;

/// <summary>How much a tool can change on the server. Drives approval and the read-only kill switch.</summary>
public enum RiskTier
{
    /// <summary>Reads state only.</summary>
    Read = 0,

    /// <summary>Changes runtime state that recovers on its own (restart a service, recycle an app pool). Audited.</summary>
    Operate = 1,

    /// <summary>Changes persisted state (config files, SQL rows, start types). Needs approval by default.</summary>
    Write = 2,

    /// <summary>Removes data or runs arbitrary code. Needs approval by default.</summary>
    Destructive = 3,
}

/// <summary>Declares the risk tier of an MCP tool method. Tools without it are treated as Destructive.</summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false, Inherited = false)]
public sealed class RiskTierAttribute(RiskTier tier) : Attribute
{
    public RiskTier Tier { get; } = tier;
}

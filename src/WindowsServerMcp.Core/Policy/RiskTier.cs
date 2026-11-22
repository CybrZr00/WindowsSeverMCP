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

/// <summary>Works out a tool's tier from its arguments (e.g. the SQL a statement contains). Null means "cannot tell": Destructive.</summary>
public interface IToolTierResolver
{
    RiskTier? Resolve(IReadOnlyDictionary<string, System.Text.Json.JsonElement> arguments);
}

/// <summary>
/// Names an <see cref="IToolTierResolver"/> (resolved from DI) whose answer can raise, never lower,
/// the declared tier. A resolver that throws or returns null makes the call Destructive.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false, Inherited = false)]
public sealed class DynamicTierAttribute(Type resolverType) : Attribute
{
    public Type ResolverType { get; } = resolverType;
}

/// <summary>
/// Raises a tool's tier when a boolean argument is true, e.g. <c>fs_read</c> with
/// <c>revealSecrets=true</c> becomes a Write-tier call that needs approval.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = true, Inherited = false)]
public sealed class EscalateTierAttribute(string argument, RiskTier tier) : Attribute
{
    public string Argument { get; } = argument;

    public RiskTier Tier { get; } = tier;
}

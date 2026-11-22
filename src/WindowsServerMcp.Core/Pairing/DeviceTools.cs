using System.ComponentModel;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Core.Security;
using WindowsServerMcp.Core.Storage;

namespace WindowsServerMcp.Core.Pairing;

public sealed record DeviceView(
    string Id,
    string Name,
    string KeyPrefix,
    string Owner,
    DateTimeOffset Paired,
    string PairedFromIp,
    DateTimeOffset Expires,
    DateTimeOffset? LastUsed,
    string? LastIp,
    DateTimeOffset? LastRevalidated,
    bool Active,
    DateTimeOffset? Revoked,
    string? RevokedReason,
    bool IsThisDevice)
{
    public static DeviceView From(DeviceRecord d, string? currentDeviceId, DateTimeOffset now) => new(
        d.Id, d.Name, d.KeyPrefix + "…", d.OwnerName, d.CreatedUtc.ToLocalTime(), d.PairedFromIp, d.ExpiresUtc.ToLocalTime(),
        d.LastUsedUtc?.ToLocalTime(), d.LastIp, d.RevalidatedUtc?.ToLocalTime(), d.IsActive(now), d.RevokedUtc?.ToLocalTime(), d.RevokedReason,
        d.Id == currentDeviceId);
}

[McpServerToolType]
public sealed class DeviceTools(DeviceStore devices, TimeProvider time)
{
    [McpServerTool(Name = "devices_list", Title = "Paired devices", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Machines paired with this server: name, owner, where and when they paired, last use and IP, key expiry, when the STS grant was last re-checked, and revocation. The calling device is flagged. Keys themselves are never shown. Revoke devices at /devices on this server.")]
    [RiskTier(RiskTier.Read)]
    public IReadOnlyList<DeviceView> List(
        RequestContextUser user,
        [Description("Include revoked devices.")] bool includeRevoked = false)
    {
        var now = time.GetUtcNow();
        return devices.List(includeRevoked).Select(d => DeviceView.From(d, user.DeviceId, now)).ToList();
    }
}

/// <summary>The authenticated caller of the current MCP request, resolved from the request's principal.</summary>
public sealed class RequestContextUser(Microsoft.AspNetCore.Http.IHttpContextAccessor accessor)
{
    public string? DeviceId => accessor.HttpContext?.User.DeviceId();
}

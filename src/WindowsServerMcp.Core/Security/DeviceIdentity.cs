using System.Net;
using System.Security.Claims;

namespace WindowsServerMcp.Core.Security;

/// <summary>Claim types put on the principal of an authenticated MCP request.</summary>
public static class ServerMcpClaimTypes
{
    public const string DeviceId = "device_id";
    public const string DeviceName = "device_name";
    public const string Subject = "sub";
    public const string Name = "name";
    public const string Role = "role";
    public const string ClientIp = "client_ip";
}

/// <summary>Who a valid key belongs to.</summary>
public sealed record DeviceIdentity(
    string DeviceId,
    string DeviceName,
    string OwnerSubject,
    string OwnerName,
    IReadOnlyList<string> Roles);

public sealed record DeviceKeyValidationResult(DeviceIdentity? Identity, string? FailureReason)
{
    public bool Succeeded => Identity is not null;

    public static DeviceKeyValidationResult Success(DeviceIdentity identity) => new(identity, null);

    public static DeviceKeyValidationResult Fail(string reason) => new(null, reason);
}

/// <summary>
/// Resolves a presented device key to an identity. Phase 0 ships the loopback-only dev key
/// validator; pairing replaces it with the device store.
/// </summary>
public interface IDeviceKeyValidator
{
    ValueTask<DeviceKeyValidationResult> ValidateAsync(string key, IPAddress? remoteIp, CancellationToken cancellationToken);
}

public static class ClaimsPrincipalExtensions
{
    public static string? DeviceId(this ClaimsPrincipal? principal) => principal?.FindFirstValue(ServerMcpClaimTypes.DeviceId);

    public static string? DeviceName(this ClaimsPrincipal? principal) => principal?.FindFirstValue(ServerMcpClaimTypes.DeviceName);

    public static string? OwnerName(this ClaimsPrincipal? principal) => principal?.FindFirstValue(ServerMcpClaimTypes.Name);

    public static string? ClientIp(this ClaimsPrincipal? principal) => principal?.FindFirstValue(ServerMcpClaimTypes.ClientIp);
}

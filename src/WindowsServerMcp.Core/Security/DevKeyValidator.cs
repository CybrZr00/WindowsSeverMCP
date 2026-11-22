using System.Net;
using Microsoft.Extensions.Options;
using WindowsServerMcp.Core.Configuration;

namespace WindowsServerMcp.Core.Security;

/// <summary>
/// Interim validator: accepts keys whose hash is listed in <c>ServerMcp:Auth:DevKeyHashes</c>,
/// and only from loopback. This lets the server be exercised locally before pairing exists,
/// without exposing anything to the network.
/// </summary>
public sealed class DevKeyValidator(IOptionsMonitor<ServerMcpOptions> options) : IDeviceKeyValidator
{
    /// <summary>Owner subject of development keys (there is no STS user behind them).</summary>
    public const string DevSubject = "dev";

    public ValueTask<DeviceKeyValidationResult> ValidateAsync(string key, IPAddress? remoteIp, CancellationToken cancellationToken)
    {
        if (remoteIp is null || !IPAddress.IsLoopback(remoteIp))
        {
            return ValueTask.FromResult(DeviceKeyValidationResult.Fail("Development keys are only accepted from loopback."));
        }

        var hash = DeviceKeys.Hash(key);
        var matched = false;
        foreach (var configured in options.CurrentValue.Auth.DevKeyHashes)
        {
            // Compare against every entry so timing does not reveal which one matched.
            matched |= configured.Length == hash.Length && DeviceKeys.HashEquals(configured, hash);
        }

        if (!matched)
        {
            return ValueTask.FromResult(DeviceKeyValidationResult.Fail("Unknown key."));
        }

        var identity = new DeviceIdentity(
            DeviceId: "dev-" + hash[..8],
            DeviceName: "development key",
            OwnerSubject: DevSubject,
            OwnerName: Environment.UserName,
            Roles: [options.CurrentValue.Auth.RequiredRole]);

        return ValueTask.FromResult(DeviceKeyValidationResult.Success(identity));
    }
}

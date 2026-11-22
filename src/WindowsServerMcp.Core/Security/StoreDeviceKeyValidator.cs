using System.Net;
using Microsoft.Extensions.Options;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Storage;

namespace WindowsServerMcp.Core.Security;

/// <summary>
/// Validates keys against the paired-device store on every request (no caching, so a revocation
/// takes effect immediately), sliding the expiry on use. Keys not in the store fall through to the
/// loopback-only development keys.
/// </summary>
public sealed class StoreDeviceKeyValidator(
    DeviceStore devices,
    DevKeyValidator devKeys,
    IOptionsMonitor<ServerMcpOptions> options,
    TimeProvider time) : IDeviceKeyValidator
{
    private static readonly TimeSpan TouchThrottle = TimeSpan.FromMinutes(5);

    public ValueTask<DeviceKeyValidationResult> ValidateAsync(string key, IPAddress? remoteIp, CancellationToken cancellationToken)
    {
        var device = devices.FindByKeyHash(DeviceKeys.Hash(key));
        if (device is null)
        {
            return devKeys.ValidateAsync(key, remoteIp, cancellationToken);
        }

        var now = time.GetUtcNow();
        if (device.RevokedUtc is not null)
        {
            return ValueTask.FromResult(DeviceKeyValidationResult.Fail($"Device '{device.Name}' was revoked: {device.RevokedReason}"));
        }

        if (device.ExpiresUtc <= now)
        {
            return ValueTask.FromResult(DeviceKeyValidationResult.Fail($"The key for '{device.Name}' expired on {device.ExpiresUtc:d}. Pair the device again."));
        }

        var lifetime = TimeSpan.FromDays(Math.Clamp(options.CurrentValue.Pairing.KeyLifetimeDays, 1, 3650));
        devices.Touch(device.Id, remoteIp?.ToString(), now, now + lifetime, TouchThrottle);

        return ValueTask.FromResult(DeviceKeyValidationResult.Success(
            new DeviceIdentity(device.Id, device.Name, device.OwnerSubject, device.OwnerName, device.Roles)));
    }
}

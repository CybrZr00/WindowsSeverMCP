using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using WindowsServerMcp.Core.Audit;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Storage;
using WindowsServerMcp.Core.Sts;

namespace WindowsServerMcp.Core.Pairing;

public sealed record RevalidationOutcome(int Checked, int Revoked, int Deferred);

/// <summary>
/// Re-checks each device's STS grant once per <c>RevalidationHours</c>: redeems the stored refresh
/// token, confirms the same user still holds the required role, and stores the rotated token.
/// A definite refusal (invalid_grant, role removed) revokes the device; network trouble only defers.
/// </summary>
public sealed partial class DeviceRevalidationService(
    DeviceStore devices,
    PairingStore pairings,
    IStsClient sts,
    IDataProtectionProvider dataProtection,
    IOptionsMonitor<ServerMcpOptions> options,
    TimeProvider time,
    SecurityEventLog securityLog,
    ILogger<DeviceRevalidationService> logger) : BackgroundService
{
    private static readonly TimeSpan Period = TimeSpan.FromHours(1);
    private static readonly TimeSpan Lease = TimeSpan.FromMinutes(5);

    private readonly IDataProtector _refreshProtector = dataProtection.CreateProtector(PairingService.RefreshTokenPurpose);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(TimeSpan.FromMinutes(1), time, stoppingToken);
            using var timer = new PeriodicTimer(Period, time);
            do
            {
                try
                {
                    var outcome = await RevalidateDueAsync(stoppingToken);
                    if (outcome.Checked > 0)
                    {
                        LogRound(logger, outcome.Checked, outcome.Revoked, outcome.Deferred);
                    }

                    pairings.Purge(time.GetUtcNow().AddDays(-1));
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    LogRoundFailed(logger, ex);
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // shutting down
        }
    }

    public async Task<RevalidationOutcome> RevalidateDueAsync(CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow();
        var hours = Math.Clamp(options.CurrentValue.Pairing.RevalidationHours, 1, 24 * 30);
        var requiredRole = options.CurrentValue.Auth.RequiredRole;
        int checkedCount = 0, revoked = 0, deferred = 0;

        foreach (var device in devices.DueForRevalidation(now.AddHours(-hours)))
        {
            if (!devices.TryLeaseRevalidation(device.Id, now, now + Lease))
            {
                continue; // another worker process has it
            }

            checkedCount++;
            try
            {
                string refreshToken;
                try
                {
                    refreshToken = _refreshProtector.Unprotect(device.ProtectedRefreshToken!);
                }
                catch (CryptographicException)
                {
                    revoked += Revoke(device, "Its stored refresh token can no longer be decrypted (data protection keys lost). Pair the device again.");
                    continue;
                }

                var refreshed = await sts.RefreshAsync(refreshToken, cancellationToken);
                if (!refreshed.Succeeded)
                {
                    if (refreshed.Error == "invalid_grant")
                    {
                        revoked += Revoke(device, "The STS refused its refresh token (invalid_grant): the account may be disabled, the grant revoked, or the refresh token expired. Pair the device again.");
                    }
                    else
                    {
                        deferred++;
                        devices.ReleaseRevalidation(device.Id);
                        LogDeferred(logger, device.Name, refreshed.Error ?? "unknown");
                    }

                    continue;
                }

                var identity = await sts.ResolveIdentityAsync(refreshed.Tokens!, cancellationToken);
                if (identity.Subject != device.OwnerSubject)
                {
                    revoked += Revoke(device, "The STS returned a different user for its grant.");
                    continue;
                }

                if (!identity.Roles.Contains(requiredRole, StringComparer.OrdinalIgnoreCase))
                {
                    revoked += Revoke(device, $"{identity.Name} no longer has the '{requiredRole}' role at the STS.");
                    continue;
                }

                // Refresh tokens are usually one-time use: always keep the newest.
                var newest = refreshed.Tokens!.RefreshToken ?? refreshToken;
                devices.CompleteRevalidation(device.Id, _refreshProtector.Protect(newest), identity.Roles, now);
            }
            catch (StsException ex)
            {
                deferred++;
                devices.ReleaseRevalidation(device.Id);
                LogDeferred(logger, device.Name, ex.Message);
            }
        }

        return new RevalidationOutcome(checkedCount, revoked, deferred);
    }

    private int Revoke(DeviceRecord device, string reason)
    {
        if (!devices.Revoke(device.Id, reason, time.GetUtcNow()))
        {
            return 0;
        }

        securityLog.Write(SecurityEventLog.RevalidationRevoked, $"Device '{device.Name}' ({device.Id}) owned by {device.OwnerName} was revoked: {reason}", warning: true);
        return 1;
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Device revalidation: {Checked} checked, {Revoked} revoked, {Deferred} deferred")]
    private static partial void LogRound(ILogger logger, int @checked, int revoked, int deferred);

    [LoggerMessage(Level = LogLevel.Error, Message = "Device revalidation round failed")]
    private static partial void LogRoundFailed(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Could not revalidate device {Device} yet: {Reason}")]
    private static partial void LogDeferred(ILogger logger, string device, string reason);
}

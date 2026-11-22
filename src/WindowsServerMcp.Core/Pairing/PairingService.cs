using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using WindowsServerMcp.Core.Audit;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Network;
using WindowsServerMcp.Core.Security;
using WindowsServerMcp.Core.Storage;
using WindowsServerMcp.Core.Sts;

namespace WindowsServerMcp.Core.Pairing;

public sealed record PairingStartResult(
    string PairingId,
    string DeviceName,
    string UserCode,
    string VerificationUri,
    string? VerificationUriComplete,
    int ExpiresInSeconds,
    int IntervalSeconds);

public sealed record PairingPollResult(
    PairingStatus Status,
    string? Message,
    int RetryAfterSeconds,
    string? DeviceId,
    string? DeviceName,
    string? OwnerName,
    string? Key,
    bool KeyAlreadyDelivered);

/// <summary>A pairing request the caller got wrong (bad name, unknown id, wrong machine, pairing disabled).</summary>
public sealed class PairingException(int statusCode, string message) : Exception(message)
{
    public int StatusCode { get; } = statusCode;
}

/// <summary>
/// Device-flow pairing. This server is the STS client: it starts the device authorization, polls
/// the token endpoint whenever the pairing machine polls it (never faster than the STS interval),
/// checks the approver's role, and then issues a device key that is handed over exactly once.
/// </summary>
public sealed partial class PairingService(
    IStsClient sts,
    PairingStore pairings,
    DeviceStore devices,
    IDataProtectionProvider dataProtection,
    IOptionsMonitor<ServerMcpOptions> options,
    TimeProvider time,
    SecurityEventLog securityLog,
    ILogger<PairingService> logger)
{
    public const string PairingPurpose = "WindowsServerMcp.Pairing.v1";
    public const string RefreshTokenPurpose = "WindowsServerMcp.RefreshToken.v1";

    private readonly IDataProtector _pairingProtector = dataProtection.CreateProtector(PairingPurpose);
    private readonly IDataProtector _refreshProtector = dataProtection.CreateProtector(RefreshTokenPurpose);

    public static bool IsValidDeviceName(string? name) => name is not null && DeviceNamePattern().IsMatch(name);

    public async Task<PairingStartResult> StartAsync(string deviceName, IPAddress? remoteIp, CancellationToken cancellationToken)
    {
        if (!options.CurrentValue.Pairing.Enabled)
        {
            throw new PairingException(403, "Pairing new devices is switched off on this server (ServerMcp:Pairing:Enabled).");
        }

        deviceName = deviceName?.Trim() ?? string.Empty;
        if (!IsValidDeviceName(deviceName))
        {
            throw new PairingException(400, "Device names are 1-64 characters: letters, digits, spaces and . _ - ( ).");
        }

        if (remoteIp is null)
        {
            throw new PairingException(400, "The client address is unknown.");
        }

        var authorization = await sts.StartDeviceAuthorizationAsync(cancellationToken);
        var now = time.GetUtcNow();
        var session = new PairingSession(
            Id: Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(18)),
            DeviceName: deviceName,
            RequestedFromIp: IpAllowList.Normalize(remoteIp).ToString(),
            ProtectedDeviceCode: _pairingProtector.Protect(authorization.DeviceCode),
            UserCode: authorization.UserCode,
            VerificationUri: authorization.VerificationUri,
            VerificationUriComplete: authorization.VerificationUriComplete,
            IntervalSeconds: authorization.IntervalSeconds,
            CreatedUtc: now,
            ExpiresUtc: now.AddSeconds(authorization.ExpiresInSeconds),
            NextPollUtc: now.AddSeconds(authorization.IntervalSeconds),
            Status: PairingStatus.Pending,
            Failure: null,
            DeviceId: null,
            KeyDelivered: false);

        pairings.Purge(now.AddDays(-1));
        pairings.Add(session);
        LogStarted(logger, deviceName, session.RequestedFromIp, authorization.UserCode);

        return new PairingStartResult(session.Id, deviceName, authorization.UserCode, authorization.VerificationUri,
            authorization.VerificationUriComplete, authorization.ExpiresInSeconds, authorization.IntervalSeconds);
    }

    public async Task<PairingPollResult> PollAsync(string pairingId, IPAddress? remoteIp, CancellationToken cancellationToken)
    {
        var session = pairings.Get(pairingId) ?? throw new PairingException(404, "Unknown or expired pairing request.");
        if (remoteIp is null || IpAllowList.Normalize(remoteIp).ToString() != session.RequestedFromIp)
        {
            // The key only ever goes to the machine that asked for it.
            throw new PairingException(403, "This pairing request belongs to another machine.");
        }

        var now = time.GetUtcNow();
        switch (session.Status)
        {
            case PairingStatus.Completed:
                return Delivered(session);
            case PairingStatus.Denied or PairingStatus.Expired or PairingStatus.Failed:
                return Result(session.Status, session.Failure);
        }

        if (now >= session.ExpiresUtc)
        {
            pairings.Finish(session.Id, PairingStatus.Expired, "The code expired before it was approved. Start again.");
            return Result(PairingStatus.Expired, "The code expired before it was approved. Start again.");
        }

        var interval = TimeSpan.FromSeconds(session.IntervalSeconds);
        if (!pairings.TryClaimPoll(session.Id, now, interval))
        {
            return Pending(session.NextPollUtc - now);
        }

        var deviceCode = _pairingProtector.Unprotect(session.ProtectedDeviceCode);
        var poll = await sts.PollDeviceTokenAsync(deviceCode, cancellationToken);

        if (!poll.Succeeded)
        {
            switch (poll.Error)
            {
                case "authorization_pending":
                    return Pending(interval);
                case "slow_down":
                    var slower = interval + TimeSpan.FromSeconds(5);
                    pairings.TryClaimPoll(session.Id, now + interval, slower); // push the next poll out
                    return Pending(slower);
                case "access_denied":
                    return Refuse(session, PairingStatus.Denied, "The request was declined at the STS.");
                case "expired_token":
                    pairings.Finish(session.Id, PairingStatus.Expired, "The code expired before it was approved. Start again.");
                    return Result(PairingStatus.Expired, "The code expired before it was approved. Start again.");
                default:
                    var failure = $"The STS returned '{poll.Error}'{(poll.ErrorDescription is { } d ? $": {d}" : string.Empty)}.";
                    pairings.Finish(session.Id, PairingStatus.Failed, failure);
                    return Result(PairingStatus.Failed, failure);
            }
        }

        var tokens = poll.Tokens!;
        StsIdentity identity;
        try
        {
            identity = await sts.ResolveIdentityAsync(tokens, cancellationToken);
        }
        catch (StsException ex)
        {
            pairings.Finish(session.Id, PairingStatus.Failed, ex.Message);
            return Result(PairingStatus.Failed, ex.Message);
        }

        var requiredRole = options.CurrentValue.Auth.RequiredRole;
        if (!identity.Roles.Contains(requiredRole, StringComparer.OrdinalIgnoreCase))
        {
            if (tokens.RefreshToken is { } unwanted)
            {
                await sts.RevokeRefreshTokenAsync(unwanted, cancellationToken);
            }

            return Refuse(session, PairingStatus.Denied, $"{identity.Name} does not have the '{requiredRole}' role at the STS, so this server will not pair with them.");
        }

        if (tokens.RefreshToken is null)
        {
            return Refuse(session, PairingStatus.Failed,
                "The STS issued no refresh token, so this server could not re-check the account later. Allow offline access (the offline_access scope) for the client.");
        }

        var key = DeviceKeys.Generate();
        var lifetime = TimeSpan.FromDays(Math.Clamp(options.CurrentValue.Pairing.KeyLifetimeDays, 1, 3650));
        var device = new DeviceRecord(
            Id: "dev-" + RandomNumberGenerator.GetHexString(12, lowercase: true),
            Name: session.DeviceName,
            KeyHash: DeviceKeys.Hash(key),
            KeyPrefix: DeviceKeys.DisplayPrefix(key),
            OwnerSubject: identity.Subject,
            OwnerName: identity.Name,
            Roles: identity.Roles,
            CreatedUtc: now,
            ExpiresUtc: now + lifetime,
            LastUsedUtc: null,
            LastIp: null,
            PairedFromIp: session.RequestedFromIp,
            RevokedUtc: null,
            RevokedReason: null,
            ProtectedRefreshToken: _refreshProtector.Protect(tokens.RefreshToken),
            RevalidatedUtc: now);

        devices.Add(device);
        pairings.Complete(session.Id, device.Id, _pairingProtector.Protect(key));
        securityLog.Write(SecurityEventLog.DevicePaired,
            $"Device '{device.Name}' ({device.Id}, key {device.KeyPrefix}…) paired by {identity.Name} ({identity.Subject}) from {session.RequestedFromIp}.", warning: false);

        return Delivered(pairings.Get(session.Id)!);
    }

    private PairingPollResult Delivered(PairingSession session)
    {
        var device = session.DeviceId is null ? null : devices.Get(session.DeviceId);
        var protectedKey = pairings.TakeKey(session.Id);
        if (protectedKey is null)
        {
            return new PairingPollResult(PairingStatus.Completed, "Paired. The key was already handed over and is not shown again.", 0,
                device?.Id, device?.Name, device?.OwnerName, null, KeyAlreadyDelivered: true);
        }

        return new PairingPollResult(PairingStatus.Completed, "Paired. Copy the key now: it is shown only once.", 0,
            device?.Id, device?.Name, device?.OwnerName, _pairingProtector.Unprotect(protectedKey), KeyAlreadyDelivered: false);
    }

    private PairingPollResult Refuse(PairingSession session, PairingStatus status, string reason)
    {
        pairings.Finish(session.Id, status, reason);
        securityLog.Write(SecurityEventLog.PairingRefused, $"Pairing of '{session.DeviceName}' from {session.RequestedFromIp} refused: {reason}", warning: true);
        return Result(status, reason);
    }

    private static PairingPollResult Pending(TimeSpan retryAfter) =>
        new(PairingStatus.Pending, "Waiting for approval at the STS.", Math.Max(1, (int)Math.Ceiling(retryAfter.TotalSeconds)), null, null, null, null, false);

    private static PairingPollResult Result(PairingStatus status, string? message) => new(status, message, 0, null, null, null, null, false);

    [GeneratedRegex(@"^[\p{L}\p{N} ._()\-]{1,64}$")]
    private static partial Regex DeviceNamePattern();

    [LoggerMessage(Level = LogLevel.Information, Message = "Pairing started for '{DeviceName}' from {RemoteIp}; user code {UserCode}")]
    private static partial void LogStarted(ILogger logger, string deviceName, string remoteIp, string userCode);
}

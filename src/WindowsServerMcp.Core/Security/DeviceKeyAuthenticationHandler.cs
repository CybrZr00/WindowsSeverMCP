using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace WindowsServerMcp.Core.Security;

public static class DeviceKeyDefaults
{
    public const string AuthenticationScheme = "DeviceKey";
}

/// <summary>
/// Authenticates <c>Authorization: Bearer smcp_…</c>. Challenges are a plain 401 without
/// <c>resource_metadata</c>, and the server publishes no OAuth discovery: Claude Code stops
/// sending configured headers once it sees OAuth discovery on a server.
/// </summary>
public sealed class DeviceKeyAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IDeviceKeyValidator validator)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var header = Request.Headers.Authorization.ToString();
        if (string.IsNullOrEmpty(header))
        {
            return AuthenticateResult.NoResult();
        }

        const string bearer = "Bearer ";
        if (!header.StartsWith(bearer, StringComparison.OrdinalIgnoreCase))
        {
            return AuthenticateResult.NoResult();
        }

        var key = header[bearer.Length..].Trim();
        if (!DeviceKeys.LooksLikeKey(key))
        {
            return AuthenticateResult.Fail("Malformed device key.");
        }

        var remoteIp = Context.Connection.RemoteIpAddress;
        var result = await validator.ValidateAsync(key, remoteIp, Context.RequestAborted);
        if (!result.Succeeded)
        {
            return AuthenticateResult.Fail(result.FailureReason ?? "Invalid device key.");
        }

        var identity = result.Identity!;
        var claims = new List<Claim>
        {
            new(ServerMcpClaimTypes.DeviceId, identity.DeviceId),
            new(ServerMcpClaimTypes.DeviceName, identity.DeviceName),
            new(ServerMcpClaimTypes.Subject, identity.OwnerSubject),
            new(ServerMcpClaimTypes.Name, identity.OwnerName),
        };
        claims.AddRange(identity.Roles.Select(r => new Claim(ServerMcpClaimTypes.Role, r)));
        if (remoteIp is not null)
        {
            claims.Add(new Claim(ServerMcpClaimTypes.ClientIp, remoteIp.ToString()));
        }

        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            claims,
            DeviceKeyDefaults.AuthenticationScheme,
            ServerMcpClaimTypes.Name,
            ServerMcpClaimTypes.Role));

        return AuthenticateResult.Success(new AuthenticationTicket(principal, DeviceKeyDefaults.AuthenticationScheme));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = 401;
        Response.Headers.WWWAuthenticate = "Bearer realm=\"WindowsServerMcp\"";
        return Task.CompletedTask;
    }
}

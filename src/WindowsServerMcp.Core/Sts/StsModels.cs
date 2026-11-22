namespace WindowsServerMcp.Core.Sts;

public sealed record DeviceAuthorization(
    string DeviceCode,
    string UserCode,
    string VerificationUri,
    string? VerificationUriComplete,
    int ExpiresInSeconds,
    int IntervalSeconds);

public sealed record StsTokens(string AccessToken, string? IdToken, string? RefreshToken, int ExpiresInSeconds);

/// <summary>A token endpoint answer: tokens, or an OAuth error code such as authorization_pending.</summary>
public sealed record StsTokenResult(StsTokens? Tokens, string? Error, string? ErrorDescription)
{
    public bool Succeeded => Tokens is not null;

    public static StsTokenResult Success(StsTokens tokens) => new(tokens, null, null);

    public static StsTokenResult Failure(string error, string? description = null) => new(null, error, description);
}

/// <summary>The validated user behind a token set.</summary>
public sealed record StsIdentity(string Subject, string Name, IReadOnlyList<string> Roles, IReadOnlyList<string> AuthenticationMethods);

/// <summary>The STS is unreachable, misconfigured, or rejected the client itself.</summary>
public sealed class StsException : Exception
{
    public StsException(string message)
        : base(message)
    {
    }

    public StsException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    public StsException()
    {
    }
}

/// <summary>OAuth device-flow and refresh operations against the STS (abstracted for tests).</summary>
public interface IStsClient
{
    Task<DeviceAuthorization> StartDeviceAuthorizationAsync(CancellationToken cancellationToken);

    Task<StsTokenResult> PollDeviceTokenAsync(string deviceCode, CancellationToken cancellationToken);

    Task<StsTokenResult> RefreshAsync(string refreshToken, CancellationToken cancellationToken);

    /// <summary>Validates the id_token (when present) and fills in roles from userinfo when the token has none.</summary>
    Task<StsIdentity> ResolveIdentityAsync(StsTokens tokens, CancellationToken cancellationToken);

    /// <summary>Best effort: revokes a refresh token at the STS.</summary>
    Task RevokeRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken);
}

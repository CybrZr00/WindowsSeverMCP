using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Secrets;

namespace WindowsServerMcp.Core.Sts;

/// <summary>
/// Talks to the OpenID Connect provider: discovery and signing keys (cached by IdentityModel),
/// device authorization, token polling, refresh, userinfo and revocation. Client authentication
/// is client_secret_post.
/// </summary>
public sealed partial class StsClient : IStsClient
{
    private readonly HttpClient _http;
    private readonly IOptionsMonitor<ServerMcpOptions> _options;
    private readonly ISecretStore _secrets;
    private readonly ILogger<StsClient> _logger;
    private readonly Lock _gate = new();
    private ConfigurationManager<OpenIdConnectConfiguration>? _configuration;
    private string? _configuredAuthority;

    public StsClient(HttpClient http, IOptionsMonitor<ServerMcpOptions> options, ISecretStore secrets, ILogger<StsClient> logger)
    {
        _http = http;
        _options = options;
        _secrets = secrets;
        _logger = logger;
    }

    private StsOptions Sts => _options.CurrentValue.Sts;

    /// <summary>The client secret from configuration, else the encrypted secret store.</summary>
    public static string? ResolveClientSecret(StsOptions sts, ISecretStore secrets) =>
        !string.IsNullOrWhiteSpace(sts.ClientSecret) ? sts.ClientSecret : secrets.Find(SecretNames.StsClientSecret);

    public async Task<DeviceAuthorization> StartDeviceAuthorizationAsync(CancellationToken cancellationToken)
    {
        var configuration = await GetConfigurationAsync(cancellationToken);
        var endpoint = configuration.DeviceAuthorizationEndpoint
            ?? throw new StsException("The STS does not advertise a device_authorization_endpoint.");

        using var response = await PostAsync(endpoint, [new("scope", Sts.Scope)], cancellationToken);
        using var json = await ReadJsonAsync(response, cancellationToken);
        var root = json.RootElement;

        if (!response.IsSuccessStatusCode || root.TryGetProperty("error", out _))
        {
            var error = String(root, "error") ?? $"HTTP {(int)response.StatusCode}";
            throw new StsException($"The STS refused the device authorization request: {error} {String(root, "error_description")}".Trim()
                + Hint(error));
        }

        return new DeviceAuthorization(
            DeviceCode: String(root, "device_code") ?? throw new StsException("Device authorization response had no device_code."),
            UserCode: String(root, "user_code") ?? throw new StsException("Device authorization response had no user_code."),
            VerificationUri: String(root, "verification_uri") ?? String(root, "verification_url") ?? throw new StsException("Device authorization response had no verification_uri."),
            VerificationUriComplete: String(root, "verification_uri_complete"),
            ExpiresInSeconds: Int(root, "expires_in") ?? 300,
            IntervalSeconds: Math.Max(1, Int(root, "interval") ?? 5));
    }

    public Task<StsTokenResult> PollDeviceTokenAsync(string deviceCode, CancellationToken cancellationToken) =>
        TokenRequestAsync(
        [
            new("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            new("device_code", deviceCode),
        ], cancellationToken);

    public Task<StsTokenResult> RefreshAsync(string refreshToken, CancellationToken cancellationToken) =>
        TokenRequestAsync(
        [
            new("grant_type", "refresh_token"),
            new("refresh_token", refreshToken),
        ], cancellationToken);

    public async Task<StsIdentity> ResolveIdentityAsync(StsTokens tokens, CancellationToken cancellationToken)
    {
        var configuration = await GetConfigurationAsync(cancellationToken);
        ClaimsIdentity? idToken = null;
        if (!string.IsNullOrEmpty(tokens.IdToken))
        {
            idToken = await ValidateIdTokenAsync(tokens.IdToken, configuration, cancellationToken);
        }

        var claims = idToken?.Claims.ToList() ?? [];
        string? Claim(string type) => claims.FirstOrDefault(c => c.Type == type)?.Value;
        var roles = claims.Where(c => c.Type == Sts.RoleClaimType).Select(c => c.Value).ToList();
        var amr = claims.Where(c => c.Type == "amr").Select(c => c.Value).ToList();
        var subject = Claim("sub");
        var name = Claim("name") ?? Claim("preferred_username") ?? Claim("email");

        // Roles are often only released through userinfo; ask when the id_token carries none.
        if (roles.Count == 0 || subject is null)
        {
            var userInfo = await GetUserInfoAsync(configuration, tokens.AccessToken, cancellationToken);
            var userInfoSubject = String(userInfo, "sub");
            if (subject is not null && userInfoSubject is not null && userInfoSubject != subject)
            {
                throw new StsException("userinfo returned a different subject than the id_token.");
            }

            subject ??= userInfoSubject;
            name ??= String(userInfo, "name") ?? String(userInfo, "preferred_username") ?? String(userInfo, "email");
            if (userInfo.TryGetProperty(Sts.RoleClaimType, out var roleValue))
            {
                roles.AddRange(roleValue.ValueKind == JsonValueKind.Array
                    ? roleValue.EnumerateArray().Select(r => r.GetString()).OfType<string>()
                    : roleValue.GetString() is { } single ? [single] : []);
            }
        }

        if (subject is null)
        {
            throw new StsException("The STS did not identify the user (no sub claim).");
        }

        return new StsIdentity(subject, name ?? subject, roles.Distinct(StringComparer.Ordinal).ToList(), amr);
    }

    public async Task RevokeRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken)
    {
        try
        {
            var configuration = await GetConfigurationAsync(cancellationToken);
            if (configuration.RevocationEndpoint is not { Length: > 0 } endpoint)
            {
                return;
            }

            using var response = await PostAsync(endpoint, [new("token", refreshToken), new("token_type_hint", "refresh_token")], cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                LogRevokeFailed(_logger, (int)response.StatusCode);
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or StsException or TaskCanceledException)
        {
            LogRevokeError(_logger, ex);
        }
    }

    private async Task<StsTokenResult> TokenRequestAsync(List<KeyValuePair<string, string>> form, CancellationToken cancellationToken)
    {
        var configuration = await GetConfigurationAsync(cancellationToken);
        using var response = await PostAsync(configuration.TokenEndpoint, form, cancellationToken);
        using var json = await ReadJsonAsync(response, cancellationToken);
        var root = json.RootElement;

        if (String(root, "access_token") is { } accessToken && response.IsSuccessStatusCode)
        {
            return StsTokenResult.Success(new StsTokens(accessToken, String(root, "id_token"), String(root, "refresh_token"), Int(root, "expires_in") ?? 3600));
        }

        var error = String(root, "error") ?? $"http_{(int)response.StatusCode}";
        if (error is "invalid_client" or "unauthorized_client")
        {
            throw new StsException($"The STS rejected this server's client credentials ({error}). {Hint(error)}".Trim());
        }

        return StsTokenResult.Failure(error, String(root, "error_description"));
    }

    private async Task<HttpResponseMessage> PostAsync(string endpoint, List<KeyValuePair<string, string>> form, CancellationToken cancellationToken)
    {
        var secret = ResolveClientSecret(Sts, _secrets)
            ?? throw new StsException($"No STS client secret is configured. Run 'WindowsServerMcp.Host.exe secrets set {SecretNames.StsClientSecret}' on this server.");

        form.Add(new("client_id", Sts.ClientId));
        form.Add(new("client_secret", secret));
        using var content = new FormUrlEncodedContent(form);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint) { Content = content };
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            return await _http.SendAsync(request, cancellationToken);
        }
        catch (HttpRequestException ex)
        {
            throw new StsException($"Could not reach the STS at {new Uri(endpoint).GetLeftPart(UriPartial.Authority)}: {ex.Message}", ex);
        }
    }

    private async Task<JsonElement> GetUserInfoAsync(OpenIdConnectConfiguration configuration, string accessToken, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(configuration.UserInfoEndpoint))
        {
            throw new StsException("The STS has no userinfo endpoint, and the id_token carried no roles.");
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, configuration.UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        using var response = await _http.SendAsync(request, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            throw new StsException($"userinfo failed with HTTP {(int)response.StatusCode}.");
        }

        using var json = await ReadJsonAsync(response, cancellationToken);
        return json.RootElement.Clone();
    }

    private async Task<ClaimsIdentity> ValidateIdTokenAsync(string idToken, OpenIdConnectConfiguration configuration, CancellationToken cancellationToken)
    {
        var handler = new JsonWebTokenHandler { MapInboundClaims = false };
        var parameters = new TokenValidationParameters
        {
            ValidIssuer = configuration.Issuer,
            ValidAudience = Sts.ClientId,
            IssuerSigningKeys = configuration.SigningKeys,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromMinutes(2),
            NameClaimType = "name",
            RoleClaimType = Sts.RoleClaimType,
        };

        var result = await handler.ValidateTokenAsync(idToken, parameters);
        if (!result.IsValid && result.Exception is SecurityTokenSignatureKeyNotFoundException)
        {
            // Keys rolled over: refresh discovery once and retry.
            Manager().RequestRefresh();
            parameters.IssuerSigningKeys = (await GetConfigurationAsync(cancellationToken)).SigningKeys;
            result = await handler.ValidateTokenAsync(idToken, parameters);
        }

        if (!result.IsValid)
        {
            throw new StsException($"The id_token from the STS failed validation: {result.Exception?.Message}", result.Exception ?? new SecurityTokenException());
        }

        return result.ClaimsIdentity;
    }

    private async Task<OpenIdConnectConfiguration> GetConfigurationAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await Manager().GetConfigurationAsync(cancellationToken);
        }
        catch (InvalidOperationException ex)
        {
            throw new StsException($"Could not load OpenID discovery from {Sts.Authority}: {ex.InnerException?.Message ?? ex.Message}", ex);
        }
    }

    private ConfigurationManager<OpenIdConnectConfiguration> Manager()
    {
        var authority = Sts.Authority.TrimEnd('/');
        if (string.IsNullOrEmpty(authority))
        {
            throw new StsException("ServerMcp:Sts:Authority is not configured.");
        }

        lock (_gate)
        {
            if (_configuration is null || _configuredAuthority != authority)
            {
                _configuration = new ConfigurationManager<OpenIdConnectConfiguration>(
                    $"{authority}/.well-known/openid-configuration",
                    new OpenIdConnectConfigurationRetriever(),
                    new HttpDocumentRetriever(_http) { RequireHttps = authority.StartsWith("https://", StringComparison.OrdinalIgnoreCase) });
                _configuredAuthority = authority;
            }

            return _configuration;
        }
    }

    private static async Task<JsonDocument> ReadJsonAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var text = await response.Content.ReadAsStringAsync(cancellationToken);
        try
        {
            return JsonDocument.Parse(string.IsNullOrWhiteSpace(text) ? "{}" : text);
        }
        catch (JsonException)
        {
            throw new StsException($"The STS answered HTTP {(int)response.StatusCode} with a non-JSON body.");
        }
    }

    private static string Hint(string error) => error switch
    {
        "invalid_client" => " Check ServerMcp:Sts:ClientId and the client secret.",
        "unauthorized_client" => " The STS client must allow the device_code grant (and refresh tokens / offline access).",
        "invalid_scope" => " The STS client must allow the scopes in ServerMcp:Sts:Scope (openid profile roles offline_access).",
        _ => string.Empty,
    };

    private static string? String(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static int? Int(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.TryGetInt32(out var number) ? number : null;

    [LoggerMessage(Level = LogLevel.Warning, Message = "Refresh token revocation returned HTTP {Status}")]
    private static partial void LogRevokeFailed(ILogger logger, int status);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Refresh token revocation failed")]
    private static partial void LogRevokeError(ILogger logger, Exception exception);
}

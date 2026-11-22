using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Options;
using WindowsServerMcp.Core;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Secrets;
using WindowsServerMcp.Core.Sts;

namespace WindowsServerMcp.Host;

/// <summary>
/// Browser sign-in for people (the /devices page now, approvals in Phase 4): authorization code
/// with PKCE against the STS into a short-lived cookie. Every sign-in forces a fresh login so the
/// STS's own 2FA runs: <c>prompt=login</c> at the STS, then this server rejects an id_token whose
/// <c>auth_time</c> is older than <see cref="FreshSignInWindow"/>.
/// </summary>
/// <remarks>
/// Not <c>max_age=0</c>: IdentityServer4 removes <c>prompt=login</c> after the login but keeps
/// re-checking <c>max_age</c>, and since the login always finishes at least a second after it
/// started, <c>max_age=0</c> sends the user back to the login page forever.
/// </remarks>
internal static class AdminClaims
{
    public const string AuthTime = "smcp_auth_time";
    public const string Amr = "smcp_amr";
}

internal static partial class AdminAuthentication
{
    public const string CookieScheme = "AdminCookie";
    public const string OidcScheme = "Sts";

    public static readonly TimeSpan FreshSignInWindow = TimeSpan.FromMinutes(5);

    /// <summary>True when the id_token's auth_time (Unix seconds) is within the window. Missing or garbled is never fresh.</summary>
    public static bool IsFreshSignIn(string? authTime, DateTimeOffset now, TimeSpan window) =>
        long.TryParse(authTime, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var seconds)
        && DateTimeOffset.FromUnixTimeSeconds(seconds) is var signedIn
        && signedIn >= now - window
        && signedIn <= now + TimeSpan.FromMinutes(2); // tolerate small clock skew, not the future

    public static IServiceCollection AddAdminAuthentication(this IServiceCollection services, IConfiguration configuration)
    {
        var requiredRole = configuration[$"{ServerMcpOptions.SectionName}:Auth:RequiredRole"] is { Length: > 0 } role ? role : new AuthOptions().RequiredRole;

        services.AddAuthentication()
            .AddCookie(CookieScheme, options =>
            {
                options.Cookie.Name = "smcp-admin";
                options.Cookie.HttpOnly = true;
                options.Cookie.SameSite = SameSiteMode.Lax;
                options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
                options.ExpireTimeSpan = TimeSpan.FromMinutes(30);
                options.SlidingExpiration = false;
                options.ForwardChallenge = OidcScheme;
                options.AccessDeniedPath = "/denied";
            })
            .AddOpenIdConnect(OidcScheme, options =>
            {
                options.SignInScheme = CookieScheme;
                options.ResponseType = "code";
                options.ResponseMode = "query";
                options.UsePkce = true;
                options.CallbackPath = "/signin-oidc";
                options.Scope.Clear();
                options.Scope.Add("openid");
                options.Scope.Add("profile");
                options.Scope.Add("roles");
                options.GetClaimsFromUserInfoEndpoint = true;
                options.MapInboundClaims = false;
                options.SaveTokens = false;
                options.TokenValidationParameters.NameClaimType = "name";
                options.TokenValidationParameters.RoleClaimType = "role";
                options.ClaimActions.MapJsonKey("role", "role");
                options.ClaimActions.MapJsonKey("amr", "amr");
                // Query response mode returns via a top-level GET, so Lax is enough and works on plain-HTTP dev hosts.
                options.CorrelationCookie.SameSite = SameSiteMode.Lax;
                options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
                options.NonceCookie.SameSite = SameSiteMode.Lax;
                options.NonceCookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
                options.Events.OnRedirectToIdentityProvider = context =>
                {
                    context.ProtocolMessage.Prompt = "login";
                    return Task.CompletedTask;
                };
                options.Events.OnTokenValidated = context =>
                {
                    var time = context.HttpContext.RequestServices.GetRequiredService<TimeProvider>();
                    var authTime = context.Principal?.FindFirst("auth_time")?.Value;
                    if (!IsFreshSignIn(authTime, time.GetUtcNow(), FreshSignInWindow))
                    {
                        var failure = new AuthenticationFailureException("The STS did not report a fresh sign-in (auth_time is missing or older than 5 minutes).");
                        failure.Data["error"] = "stale_login";
                        context.Fail(failure);
                        return Task.CompletedTask;
                    }

                    // Keep auth_time and amr under our own names: approvals check them at decision time,
                    // and the handler's claim actions may drop or remap the standard ones.
                    var identity = (ClaimsIdentity)context.Principal!.Identity!;
                    identity.AddClaim(new Claim(AdminClaims.AuthTime, authTime!));
                    var amr = context.Principal.FindAll("amr").Select(c => c.Value).ToList();
                    foreach (var method in amr)
                    {
                        identity.AddClaim(new Claim(AdminClaims.Amr, method));
                    }

                    var logger = context.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(AdminAuthentication));
                    // The id_token may carry only sub; name arrives later from userinfo.
                    var who = context.Principal.FindFirst("name")?.Value ?? context.Principal.FindFirst("preferred_username")?.Value ?? context.Principal.FindFirst("sub")?.Value ?? "(unknown)";
                    LogSignedIn(logger, who, amr.Count == 0 ? "(none)" : string.Join(",", amr));
                    return Task.CompletedTask;
                };
                options.Events.OnRemoteFailure = context =>
                {
                    var logger = context.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(AdminAuthentication));
                    LogSignInFailed(logger, context.Failure);
                    var code = context.Failure?.Data["error"] as string;
                    context.Response.Redirect($"{context.Request.PathBase}/signin-error?error={Uri.EscapeDataString(code ?? "signin_failed")}");
                    context.HandleResponse();
                    return Task.CompletedTask;
                };
            });

        services.AddSingleton<IConfigureOptions<OpenIdConnectOptions>, ConfigureStsOpenIdConnect>();

        services.AddAuthorizationBuilder()
            .AddPolicy(McpPolicies.Admin, policy => policy
                .AddAuthenticationSchemes(CookieScheme)
                .RequireAuthenticatedUser()
                .RequireAssertion(context => context.User.Claims.Any(c => c.Type == "role" && string.Equals(c.Value, requiredRole, StringComparison.OrdinalIgnoreCase))));

        return services;
    }

    /// <summary>Seconds-since-epoch of the STS login, and the authentication methods it reported.</summary>
    public static DateTimeOffset? SignedInAt(ClaimsPrincipal user) =>
        long.TryParse(user.FindFirst(AdminClaims.AuthTime)?.Value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;

    public static IReadOnlyList<string> AuthenticationMethods(ClaimsPrincipal user) => user.FindAll(AdminClaims.Amr).Select(c => c.Value).ToList();

    [LoggerMessage(Level = LogLevel.Warning, Message = "Admin sign-in through the STS failed")]
    private static partial void LogSignInFailed(ILogger logger, Exception? exception);

    [LoggerMessage(Level = LogLevel.Information, Message = "Admin sign-in for {Name}; the STS reported authentication methods (amr): {Amr}")]
    private static partial void LogSignedIn(ILogger logger, string name, string amr);

    /// <summary>Authority, client id and secret come from ServerMcp:Sts and the secret store at run time.</summary>
    private sealed class ConfigureStsOpenIdConnect(IOptions<ServerMcpOptions> options, ISecretStore secrets) : IConfigureNamedOptions<OpenIdConnectOptions>
    {
        public void Configure(string? name, OpenIdConnectOptions oidc)
        {
            if (name != OidcScheme)
            {
                return;
            }

            var sts = options.Value.Sts;
            if (!string.IsNullOrEmpty(sts.Authority))
            {
                oidc.Authority = sts.Authority;
                oidc.RequireHttpsMetadata = sts.Authority.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
            }

            oidc.ClientId = sts.ClientId;
            oidc.ClientSecret = StsClient.ResolveClientSecret(sts, secrets);
        }

        public void Configure(OpenIdConnectOptions options) => Configure(Options.DefaultName, options);
    }
}

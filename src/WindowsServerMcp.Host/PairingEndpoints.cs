using System.Text.Json.Nodes;
using System.Threading.RateLimiting;
using WindowsServerMcp.Core.Pairing;
using WindowsServerMcp.Core.Storage;
using WindowsServerMcp.Core.Sts;

namespace WindowsServerMcp.Host;

public sealed record PairStartRequest(string? DeviceName);

/// <summary>
/// JSON API used by the /pair page and by Pair-WindowsServerMcp.ps1. It needs no key (that is
/// what it hands out), but the IP allow list still applies, starts are rate limited per client,
/// the body must be JSON (so a cross-site form cannot drive it), and only the machine that
/// started a pairing can collect its key.
/// </summary>
internal static class PairingEndpoints
{
    public const string RateLimitPolicy = "pairing";

    public static IServiceCollection AddPairingRateLimits(this IServiceCollection services) =>
        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.AddPolicy(RateLimitPolicy, context => RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(10), QueueLimit = 0 }));
        });

    public static IEndpointRouteBuilder MapPairingApi(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/pair").AllowAnonymous().AddEndpointFilter(async (context, next) =>
        {
            context.HttpContext.Response.Headers.CacheControl = "no-store";
            try
            {
                return await next(context);
            }
            catch (PairingException ex)
            {
                return Results.Json(new { error = ex.Message }, statusCode: ex.StatusCode);
            }
            catch (StsException ex)
            {
                return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status502BadGateway);
            }
        });

        group.MapPost("/start", async (PairStartRequest request, HttpContext context, PairingService pairing, CancellationToken cancellationToken) =>
            {
                var started = await pairing.StartAsync(request.DeviceName ?? string.Empty, context.Connection.RemoteIpAddress, cancellationToken);
                return Results.Json(new
                {
                    pairingId = started.PairingId,
                    deviceName = started.DeviceName,
                    userCode = started.UserCode,
                    verificationUri = started.VerificationUri,
                    verificationUriComplete = started.VerificationUriComplete,
                    expiresIn = started.ExpiresInSeconds,
                    interval = started.IntervalSeconds,
                    statusUrl = $"{BaseUrl(context)}/pair/status/{started.PairingId}",
                });
            })
            .RequireRateLimiting(RateLimitPolicy);

        group.MapGet("/status/{pairingId}", async (string pairingId, HttpContext context, PairingService pairing, CancellationToken cancellationToken) =>
        {
            var result = await pairing.PollAsync(pairingId, context.Connection.RemoteIpAddress, cancellationToken);
            var body = new JsonObject
            {
                ["status"] = result.Status.ToString().ToLowerInvariant(),
                ["message"] = result.Message,
                ["retryAfter"] = result.RetryAfterSeconds,
            };

            if (result.Status == PairingStatus.Completed)
            {
                body["deviceId"] = result.DeviceId;
                body["deviceName"] = result.DeviceName;
                body["owner"] = result.OwnerName;
                body["keyAlreadyDelivered"] = result.KeyAlreadyDelivered;
                var mcpUrl = $"{BaseUrl(context)}/mcp";
                var serverName = Environment.MachineName.ToLowerInvariant();
                body["mcpUrl"] = mcpUrl;
                body["serverName"] = serverName;
                if (result.Key is { } key)
                {
                    body["key"] = key;
                    body["claudeCommand"] = $"claude mcp add --transport http --scope user {serverName} {mcpUrl} --header \"Authorization: Bearer {key}\"";
                    body["mcpJson"] = new JsonObject
                    {
                        ["mcpServers"] = new JsonObject
                        {
                            [serverName] = new JsonObject
                            {
                                ["type"] = "http",
                                ["url"] = mcpUrl,
                                ["headers"] = new JsonObject { ["Authorization"] = $"Bearer {key}" },
                            },
                        },
                    };
                }
            }

            return Results.Json(body);
        });

        return app;
    }

    private static string BaseUrl(HttpContext context) => $"{context.Request.Scheme}://{context.Request.Host}{context.Request.PathBase}";
}

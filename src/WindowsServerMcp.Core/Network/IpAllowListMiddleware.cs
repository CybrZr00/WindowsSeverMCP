using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace WindowsServerMcp.Core.Network;

/// <summary>
/// First middleware in the pipeline: anything not on the allow list gets a bare 403 before
/// authentication, MCP, pairing or approval pages see the request.
/// </summary>
public sealed partial class IpAllowListMiddleware(RequestDelegate next, IpAllowList allowList, ILogger<IpAllowListMiddleware> logger)
{
    public async Task InvokeAsync(HttpContext context)
    {
        var remote = context.Connection.RemoteIpAddress;
        if (!allowList.IsAllowed(remote))
        {
            LogBlocked(logger, remote?.ToString() ?? "(unknown)", context.Request.Path);
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            context.Response.ContentType = "text/plain";
            await context.Response.WriteAsync("Forbidden", context.RequestAborted);
            return;
        }

        await next(context);
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Blocked request from {RemoteIp} to {Path}: address is not on the allow list")]
    private static partial void LogBlocked(ILogger logger, string remoteIp, PathString path);
}

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Net.Http.Headers;

namespace WindowsServerMcp.Tools.Browser;

/// <summary>DI registration for the server-side browser; also the marker type for tool discovery.</summary>
public static class BrowserToolsRegistration
{
    public static IServiceCollection AddBrowserTools(this IServiceCollection services)
    {
        services.AddSingleton<BrowserIdentity>();
        services.AddSingleton<SelfHostDetector>();
        services.AddSingleton<BrowserUrlPolicy>();
        services.AddSingleton<BrowserHost>();
        return services;
    }

    /// <summary>
    /// Refuses every request made by this process's own browser (recognised by its User-Agent
    /// marker), so it cannot reach the approval, pairing or MCP endpoints by any host name.
    /// </summary>
    public static IApplicationBuilder UseBrowserLoopGuard(this IApplicationBuilder app)
    {
        var identity = app.ApplicationServices.GetRequiredService<BrowserIdentity>();
        return app.Use(async (context, next) =>
        {
            if (identity.IsOwnBrowser(context.Request.Headers[HeaderNames.UserAgent]))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsync("This server's own browser may not use this server.");
                return;
            }

            await next();
        });
    }
}

/// <summary>Installs Playwright's Chromium for servers without Edge (Channel "chromium").</summary>
public static class BrowserInstaller
{
    public static int Install(string? browsersPath)
    {
        if (!string.IsNullOrWhiteSpace(browsersPath))
        {
            var path = Environment.ExpandEnvironmentVariables(browsersPath);
            Directory.CreateDirectory(path);
            Environment.SetEnvironmentVariable("PLAYWRIGHT_BROWSERS_PATH", path);
            Console.WriteLine($"Installing Chromium into {path}");
        }

        return Microsoft.Playwright.Program.Main(["install", "chromium"]);
    }
}

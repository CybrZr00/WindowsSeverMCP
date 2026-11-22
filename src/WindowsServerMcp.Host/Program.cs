using System.Net;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Options;
using ModelContextProtocol.AspNetCore;
using ModelContextProtocol.Protocol;
using Serilog;
using WindowsServerMcp.Core;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Network;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Host;
using WindowsServerMcp.Tools.Iis;
using WindowsServerMcp.Tools.Windows;

if (CliCommands.TryRun(args, out var exitCode))
{
    return exitCode;
}

var isWindowsService = WindowsServiceHelpers.IsWindowsService();
var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    // A service starts in System32; anchor config, logs and data to the install folder instead.
    ContentRootPath = isWindowsService ? AppContext.BaseDirectory : null,
});

builder.Host.UseWindowsService(o => o.ServiceName = HostInfoFactory.ServiceName);

var hostInfo = HostInfoFactory.Create(builder.Environment, builder.Configuration, isWindowsService);
Directory.CreateDirectory(Path.Combine(hostInfo.DataDirectory, "logs"));
builder.Services.AddSingleton(hostInfo);

builder.Host.UseSerilog((context, services, logger) => SerilogSetup.Configure(logger, context.Configuration, hostInfo));

builder.Services.AddServerMcpCore(builder.Configuration);
builder.Services.AddWindowsTools();
builder.Services.AddIisTools();

builder.Services
    .AddMcpServer(options =>
    {
        options.ServerInfo = new Implementation
        {
            Name = "windows-server-mcp",
            Title = $"Windows Server MCP ({Environment.MachineName})",
            Version = hostInfo.Version,
        };
        options.ServerInstructions = ServerInstructions.For(Environment.MachineName);
    })
    // Stateless: survives app pool recycles and needs no sticky sessions. Approvals are out of
    // band, so nothing needs server-to-client requests (elicitation, sampling).
    .WithHttpTransport(o => o.SessionMode = HttpServerSessionMode.Stateless)
    .WithRequestFilters(filters => filters.AddCallToolFilter(ToolGateway.Wrap))
    .WithToolsFromAssembly(typeof(WindowsToolsRegistration).Assembly, ToolJson.Options)
    .WithToolsFromAssembly(typeof(IisToolsRegistration).Assembly, ToolJson.Options);

var app = builder.Build();

var networkOptions = app.Services.GetRequiredService<IOptions<ServerMcpOptions>>().Value.Network;
if (networkOptions.KnownProxies.Count > 0)
{
    // Only trust X-Forwarded-For from explicitly configured proxies.
    var forwarded = new ForwardedHeadersOptions { ForwardedHeaders = ForwardedHeaders.XForwardedFor, ForwardLimit = 1 };
    forwarded.KnownProxies.Clear();
    forwarded.KnownIPNetworks.Clear();
    foreach (var proxy in networkOptions.KnownProxies)
    {
        forwarded.KnownProxies.Add(IPAddress.Parse(proxy));
    }

    app.UseForwardedHeaders(forwarded);
}

app.UseMiddleware<IpAllowListMiddleware>();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/healthz", (HttpContext context) =>
        context.Connection.RemoteIpAddress is { } ip && IPAddress.IsLoopback(ip) ? Results.Text("ok") : Results.NotFound())
    .AllowAnonymous();

app.MapMcp("/mcp").RequireAuthorization(McpPolicies.Mcp);

StartupLog.Write(app.Services, hostInfo);

app.Run();
return 0;

/// <summary>Entry point; partial so WebApplicationFactory can reference it.</summary>
public partial class Program;

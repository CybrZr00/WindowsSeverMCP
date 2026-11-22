using System.Collections.Concurrent;
using System.ComponentModel;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModelContextProtocol.Client;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Audit;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.IntegrationTests;

/// <summary>
/// The real Host pipeline on TestServer. The client address is taken from the
/// <c>X-Test-Remote-Ip</c> header (loopback when absent), so allow-list behaviour can be tested.
/// </summary>
public class ServerMcpFactory : WebApplicationFactory<Program>
{
    public const string RemoteIpHeader = "X-Test-Remote-Ip";

    public static readonly string DevKey = DeviceKeys.Generate();

    private readonly string _dataDirectory = Path.Combine(Path.GetTempPath(), "WindowsServerMcpTests", Guid.NewGuid().ToString("N"));

    public CapturingAuditSink Audit { get; } = new();

    /// <summary>Extra settings applied on top of the defaults below.</summary>
    public Dictionary<string, string?> Settings { get; } = [];

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");

        var settings = new Dictionary<string, string?>
        {
            ["ServerMcp:Storage:DataDirectory"] = _dataDirectory,
            ["ServerMcp:Auth:DevKeyHashes:0"] = DeviceKeys.Hash(DevKey),
            ["ServerMcp:Network:AllowPrivateLocalSubnets"] = "false",
            ["ServerMcp:Network:AllowedRanges:0"] = "203.0.113.0/24",
        };
        foreach (var (key, value) in Settings)
        {
            settings[key] = value;
        }

        foreach (var (key, value) in settings)
        {
            builder.UseSetting(key, value);
        }

        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<IStartupFilter, TestRemoteIpStartupFilter>();
            services.AddSingleton<IAuditSink>(Audit);
            services.AddMcpServer().WithTools<TestTools>();
        });
    }

    public HttpClient CreateHttpClient(string? remoteIp = null, string? bearer = null)
    {
        var client = CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        if (remoteIp is not null)
        {
            client.DefaultRequestHeaders.Add(RemoteIpHeader, remoteIp);
        }

        if (bearer is not null)
        {
            client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", bearer);
        }

        return client;
    }

    public async Task<McpClient> CreateMcpClientAsync(string? remoteIp = null, string? key = null)
    {
        var http = CreateHttpClient(remoteIp, key ?? DevKey);
        var transport = new HttpClientTransport(
            new HttpClientTransportOptions
            {
                Endpoint = new Uri(http.BaseAddress!, "mcp"),
                TransportMode = HttpTransportMode.StreamableHttp,
            },
            http,
            NullLoggerFactory.Instance,
            ownsHttpClient: true);

        return await McpClient.CreateAsync(transport, cancellationToken: TestContext.Current.CancellationToken);
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        try
        {
            if (Directory.Exists(_dataDirectory))
            {
                Directory.Delete(_dataDirectory, recursive: true);
            }
        }
        catch (IOException)
        {
            // Serilog may still hold the file for a moment; temp cleanup is best effort.
        }
    }

    private sealed class TestRemoteIpStartupFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use(async (context, nextMiddleware) =>
            {
                context.Connection.RemoteIpAddress = context.Request.Headers.TryGetValue(RemoteIpHeader, out var value)
                    ? IPAddress.Parse(value.ToString())
                    : IPAddress.Loopback;
                await nextMiddleware();
            });
            next(app);
        };
    }
}

public sealed class CapturingAuditSink : IAuditSink
{
    public ConcurrentQueue<AuditEntry> Entries { get; } = new();

    public ValueTask WriteAsync(AuditEntry entry, CancellationToken cancellationToken)
    {
        Entries.Enqueue(entry);
        return ValueTask.CompletedTask;
    }
}

/// <summary>One tool per tier, plus edge cases, registered only in tests.</summary>
[McpServerToolType]
public sealed class TestTools
{
    [McpServerTool(Name = "test_read", ReadOnly = true), Description("test")]
    [RiskTier(RiskTier.Read)]
    public static string Read(string? password = null) => "read ok";

    [McpServerTool(Name = "test_operate"), Description("test")]
    [RiskTier(RiskTier.Operate)]
    public static string Operate() => "operate ok";

    [McpServerTool(Name = "test_write"), Description("test")]
    [RiskTier(RiskTier.Write)]
    public static string Write() => "write ok";

    [McpServerTool(Name = "test_untiered"), Description("test")]
    public static string Untiered() => "untiered ok";

    /// <summary>A Write tool with no dry-run support: it must never run before approval.</summary>
    private static int _countingRuns;

    public static int CountingRuns => Volatile.Read(ref _countingRuns);

    [McpServerTool(Name = "test_write_counting"), Description("test")]
    [RiskTier(RiskTier.Write)]
    public static string WriteCounting(string label)
    {
        Interlocked.Increment(ref _countingRuns);
        return $"ran {label}";
    }

    [McpServerTool(Name = "test_throws", ReadOnly = true), Description("test")]
    [RiskTier(RiskTier.Read)]
    public static string Throws() => throw new InvalidOperationException("boom Password=hunter2");
}

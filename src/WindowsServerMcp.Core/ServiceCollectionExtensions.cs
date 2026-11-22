using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Audit;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Core.Network;
using WindowsServerMcp.Core.Pairing;
using WindowsServerMcp.Core.Secrets;
using WindowsServerMcp.Core.Security;
using WindowsServerMcp.Core.Storage;
using WindowsServerMcp.Core.Sts;

namespace WindowsServerMcp.Core;

public static class ServiceCollectionExtensions
{
    /// <summary>Options, IP allow list, device-key authentication, pairing, secrets, storage and audit.</summary>
    public static IServiceCollection AddServerMcpCore(this IServiceCollection services, IConfiguration configuration, ServerMcpHostInfo host)
    {
        services.AddOptions<ServerMcpOptions>()
            .Bind(configuration.GetSection(ServerMcpOptions.SectionName))
            .PostConfigure(ServerMcpOptionsDefaults.Apply)
            .Validate(o => o.Network.AllowedRanges.All(r => IpAllowList.TryParseRange(r, out _)), "ServerMcp:Network:AllowedRanges contains an invalid CIDR.")
            .Validate(o => o.Auth.DevKeyHashes.All(h => h.Length == 64 && h.All(Uri.IsHexDigit)), "ServerMcp:Auth:DevKeyHashes must be 64-character SHA-256 hex strings.")
            .Validate(o => string.IsNullOrEmpty(o.Sts.Authority) || Uri.TryCreate(o.Sts.Authority, UriKind.Absolute, out _), "ServerMcp:Sts:Authority must be an absolute URL.")
            .ValidateOnStart();

        services.TryAddSingleton(TimeProvider.System);
        services.AddHttpContextAccessor();

        // Network
        services.TryAddSingleton<ILocalSubnetSource, NetworkInterfaceSubnetSource>();
        services.TryAddSingleton(sp => IpAllowList.Build(
            sp.GetRequiredService<IOptions<ServerMcpOptions>>().Value.Network,
            sp.GetRequiredService<ILocalSubnetSource>()));

        // Secrets, data protection (pairing state and refresh tokens) and storage
        services.TryAddSingleton<ISecretStore, SecretStore>();
        services.TryAddSingleton<KnownSecretScrubber>();
        services.AddDataProtection()
            .SetApplicationName("WindowsServerMcp")
            .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(host.DataDirectory, "keys")))
            .ProtectKeysWithDpapi(protectToLocalMachine: true);
        services.TryAddSingleton<ServerMcpDatabase>();
        services.TryAddSingleton<DeviceStore>();
        services.TryAddSingleton<PairingStore>();

        // STS and pairing
        services.TryAddSingleton<IStsClient>(sp => new StsClient(
            new HttpClient(new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(15) }) { Timeout = TimeSpan.FromSeconds(30) },
            sp.GetRequiredService<IOptionsMonitor<ServerMcpOptions>>(),
            sp.GetRequiredService<ISecretStore>(),
            sp.GetRequiredService<ILogger<StsClient>>()));
        services.TryAddSingleton<PairingService>();
        services.TryAddSingleton<DeviceRevalidationService>();
        services.AddHostedService(sp => sp.GetRequiredService<DeviceRevalidationService>());
        services.TryAddSingleton<RequestContextUser>();

        // Approvals for Write/Destructive calls
        services.TryAddSingleton<ApprovalStore>();
        services.TryAddSingleton<ApprovalService>();
        services.TryAddSingleton<IApprovalGate>(sp => sp.GetRequiredService<ApprovalService>());
        services.TryAddScoped<ToolActionContext>();

        // Authentication: paired device keys, falling back to loopback-only dev keys
        services.TryAddSingleton<DevKeyValidator>();
        services.TryAddSingleton<IDeviceKeyValidator, StoreDeviceKeyValidator>();
        services.AddSingleton<IAuditSink, LoggingAuditSink>();
        services.TryAddSingleton<SecurityEventLog>();

        services.AddAuthentication(DeviceKeyDefaults.AuthenticationScheme)
            .AddScheme<AuthenticationSchemeOptions, DeviceKeyAuthenticationHandler>(DeviceKeyDefaults.AuthenticationScheme, _ => { });

        services.AddAuthorizationBuilder()
            .AddPolicy(McpPolicies.Mcp, policy => policy
                .AddAuthenticationSchemes(DeviceKeyDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireClaim(ServerMcpClaimTypes.DeviceId));

        return services;
    }
}

public static class McpPolicies
{
    public const string Mcp = "mcp";

    /// <summary>A person signed in through the STS (fresh login) with the required role: /devices and, later, approvals.</summary>
    public const string Admin = "admin";
}

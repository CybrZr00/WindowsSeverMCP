using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using WindowsServerMcp.Core.Audit;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Network;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Core;

public static class ServiceCollectionExtensions
{
    /// <summary>Options, IP allow list, device-key authentication and audit.</summary>
    public static IServiceCollection AddServerMcpCore(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<ServerMcpOptions>()
            .Bind(configuration.GetSection(ServerMcpOptions.SectionName))
            .PostConfigure(ServerMcpOptionsDefaults.Apply)
            .Validate(o => o.Network.AllowedRanges.All(r => IpAllowList.TryParseRange(r, out _)), "ServerMcp:Network:AllowedRanges contains an invalid CIDR.")
            .Validate(o => o.Auth.DevKeyHashes.All(h => h.Length == 64 && h.All(Uri.IsHexDigit)), "ServerMcp:Auth:DevKeyHashes must be 64-character SHA-256 hex strings.")
            .ValidateOnStart();

        services.TryAddSingleton<ILocalSubnetSource, NetworkInterfaceSubnetSource>();
        services.TryAddSingleton(sp => IpAllowList.Build(
            sp.GetRequiredService<IOptions<ServerMcpOptions>>().Value.Network,
            sp.GetRequiredService<ILocalSubnetSource>()));

        services.TryAddSingleton<IDeviceKeyValidator, DevKeyValidator>();
        services.AddSingleton<IAuditSink, LoggingAuditSink>();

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
}

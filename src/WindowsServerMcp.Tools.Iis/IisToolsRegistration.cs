using Microsoft.Extensions.DependencyInjection;
using WindowsServerMcp.Core.Health;
using WindowsServerMcp.Tools.Iis.Logs;

namespace WindowsServerMcp.Tools.Iis;

/// <summary>DI registration for the IIS tool set; also the marker type for tool discovery.</summary>
public static class IisToolsRegistration
{
    public static IServiceCollection AddIisTools(this IServiceCollection services)
    {
        services.AddSingleton<IisManager>();
        services.AddSingleton<IisLogReader>();
        services.AddSingleton<AppPoolTierResolver>(); // iis_app_pool_set: identity LocalSystem is Destructive
        services.AddSingleton<IHealthContributor, IisHealthContributor>();
        services.AddSingleton<WindowsServerMcp.Core.Configuration.IFileRootProvider, IisFileRootProvider>();
        return services;
    }
}

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace WindowsServerMcp.Tools.Desktop;

/// <summary>DI registration for desktop automation; also the marker type for tool discovery.</summary>
public static class DesktopToolsRegistration
{
    public static IServiceCollection AddDesktopTools(this IServiceCollection services)
    {
        services.TryAddSingleton(TimeProvider.System);
        services.AddHttpContextAccessor();
        services.AddSingleton<DesktopAgentClient>();
        services.AddSingleton<DesktopGrants>();
        return services;
    }
}

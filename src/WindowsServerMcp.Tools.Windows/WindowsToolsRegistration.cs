using Microsoft.Extensions.DependencyInjection;
using WindowsServerMcp.Core.Health;
using WindowsServerMcp.Tools.Windows.EventLogs;
using WindowsServerMcp.Tools.Windows.Health;
using WindowsServerMcp.Tools.Windows.Services;
using WindowsServerMcp.Tools.Windows.SystemInfo;

namespace WindowsServerMcp.Tools.Windows;

/// <summary>DI registration for the Windows tool set; also the marker type for tool discovery.</summary>
public static class WindowsToolsRegistration
{
    public static IServiceCollection AddWindowsTools(this IServiceCollection services)
    {
        services.AddSingleton<SystemResources>();
        services.AddSingleton<EventLogService>();
        services.AddSingleton<WindowsServiceManager>();
        services.AddSingleton<ServiceGuard>();
        services.AddSingleton<ServiceConfigTierResolver>();
        services.AddSingleton<ServiceRecoveryTierResolver>();
        services.AddSingleton<Certificates.CertificateStoreReader>();
        services.AddSingleton<Files.FileAccessPolicy>();
        services.AddSingleton<Files.BackupStore>();
        services.AddScoped<Files.FileTools>(); // also used by ConfigTools for the shared write path
        services.AddScoped<Files.JsonConfigEditor>(); // multi-key JSON edits: config_edit_json and appsettings_set
        services.AddSingleton<PowerShell.PowerShellRunner>();
        services.AddSingleton<ScheduledTasks.ScheduledTaskService>();
        services.AddSingleton<Firewall.FirewallService>();
        services.AddSingleton<Updates.WindowsUpdateService>();
        services.AddSingleton<Software.InstalledSoftware>();
        services.AddSingleton<Network.NetworkDiagnostics>();

        services.AddSingleton<IHealthContributor, SystemHealthContributor>();
        services.AddSingleton<IHealthContributor, ServicesHealthContributor>();
        services.AddSingleton<IHealthContributor, EventLogHealthContributor>();
        services.AddSingleton<IHealthContributor, ScheduledTaskHealthContributor>();
        services.AddSingleton<IHealthContributor, WindowsUpdateHealthContributor>();
        return services;
    }
}

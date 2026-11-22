using System.Reflection;
using System.Security.Principal;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;

namespace WindowsServerMcp.Host;

internal static class HostInfoFactory
{
    public const string ServiceName = "WindowsServerMcp";

    public static ServerMcpHostInfo Create(IWebHostEnvironment environment, IConfiguration configuration, bool isWindowsService)
    {
        // IIS sets APP_POOL_ID in every worker process.
        var appPool = Environment.GetEnvironmentVariable("APP_POOL_ID");
        var mode = isWindowsService ? HostingMode.WindowsService
            : !string.IsNullOrEmpty(appPool) ? HostingMode.Iis
            : HostingMode.Console;

        using var identity = WindowsIdentity.GetCurrent();
        var elevated = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);

        var dataDirectory = configuration[$"{ServerMcpOptions.SectionName}:Storage:DataDirectory"];
        if (string.IsNullOrWhiteSpace(dataDirectory))
        {
            dataDirectory = "App_Data";
        }

        if (!Path.IsPathRooted(dataDirectory))
        {
            dataDirectory = Path.GetFullPath(Path.Combine(environment.ContentRootPath, dataDirectory));
        }

        var version = typeof(HostInfoFactory).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";
        var plus = version.IndexOf('+', StringComparison.Ordinal);
        if (plus > 0 && version.Length > plus + 8)
        {
            version = version[..(plus + 8)]; // keep a short commit hash
        }

        return new ServerMcpHostInfo(
            Mode: mode,
            AppPoolName: string.IsNullOrEmpty(appPool) ? null : appPool,
            ServiceName: isWindowsService ? ServiceName : null,
            ProcessId: Environment.ProcessId,
            ProcessIdentity: identity.Name,
            IsElevated: elevated,
            ContentRoot: environment.ContentRootPath,
            DataDirectory: dataDirectory,
            Version: version,
            StartedUtc: DateTimeOffset.UtcNow);
    }
}

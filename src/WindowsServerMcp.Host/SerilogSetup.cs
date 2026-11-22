using Serilog;
using Serilog.Filters;
using WindowsServerMcp.Core.Audit;
using WindowsServerMcp.Core.Hosting;

namespace WindowsServerMcp.Host;

internal static class SerilogSetup
{
    /// <summary>
    /// Console, an application log and a separate audit log under the data directory. Paths are
    /// built in code from the data directory because the working directory differs between IIS,
    /// a Windows service and a console run.
    /// </summary>
    public static void Configure(LoggerConfiguration logger, IConfiguration configuration, ServerMcpHostInfo host)
    {
        var logs = Path.Combine(host.DataDirectory, "logs");

        logger
            .ReadFrom.Configuration(configuration) // minimum levels and overrides from the "Serilog" section
            .Enrich.FromLogContext()
            .WriteTo.Console()
            .WriteTo.Logger(app => app
                .Filter.ByExcluding(Matching.FromSource(LoggingAuditSink.Category))
                .WriteTo.File(Path.Combine(logs, "servermcp-.log"), rollingInterval: RollingInterval.Day, retainedFileCountLimit: 30, shared: true))
            .WriteTo.Logger(audit => audit
                .Filter.ByIncludingOnly(Matching.FromSource(LoggingAuditSink.Category))
                .WriteTo.File(Path.Combine(logs, "audit-.log"), rollingInterval: RollingInterval.Day, retainedFileCountLimit: 400, shared: true));
    }
}

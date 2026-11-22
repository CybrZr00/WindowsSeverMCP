using Microsoft.Extensions.Options;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Core.Network;

namespace WindowsServerMcp.Host;

internal static partial class StartupLog
{
    public static void Write(IServiceProvider services, ServerMcpHostInfo host)
    {
        var logger = services.GetRequiredService<ILoggerFactory>().CreateLogger("WindowsServerMcp.Startup");
        var allowList = services.GetRequiredService<IpAllowList>();
        var options = services.GetRequiredService<IOptions<ServerMcpOptions>>().Value;

        LogStarted(logger, host.Version, host.Mode, host.ProcessIdentity, host.IsElevated, host.DataDirectory);
        foreach (var entry in allowList.Entries)
        {
            LogAllowed(logger, entry.Network.ToString(), entry.Source);
        }

        if (options.Auth.DevKeyHashes.Count > 0)
        {
            LogDevKeys(logger, options.Auth.DevKeyHashes.Count);
        }

        if (!host.IsElevated)
        {
            LogNotElevated(logger);
        }

        var secrets = services.GetRequiredService<WindowsServerMcp.Core.Secrets.ISecretStore>();
        if (string.IsNullOrEmpty(options.Sts.Authority))
        {
            LogPairingUnconfigured(logger, "ServerMcp:Sts:Authority is empty");
        }
        else if (WindowsServerMcp.Core.Sts.StsClient.ResolveClientSecret(options.Sts, secrets) is null)
        {
            LogPairingUnconfigured(logger, $"no client secret; run 'WindowsServerMcp.Host.exe secrets set {WindowsServerMcp.Core.Secrets.SecretNames.StsClientSecret}'");
        }
        else
        {
            LogPairing(logger, options.Sts.Authority, options.Sts.ClientId, options.Pairing.Enabled);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Pairing and admin sign-in are not configured: {Reason}")]
    private static partial void LogPairingUnconfigured(ILogger logger, string reason);

    [LoggerMessage(Level = LogLevel.Information, Message = "STS {Authority} as client {ClientId}; new pairings enabled={Enabled}")]
    private static partial void LogPairing(ILogger logger, string authority, string clientId, bool enabled);

    [LoggerMessage(Level = LogLevel.Information, Message = "Windows Server MCP {Version} started ({Mode}) as {Identity}, elevated={Elevated}, data={DataDirectory}")]
    private static partial void LogStarted(ILogger logger, string version, HostingMode mode, string identity, bool elevated, string dataDirectory);

    [LoggerMessage(Level = LogLevel.Information, Message = "Allowed client network {Network} ({Source})")]
    private static partial void LogAllowed(ILogger logger, string network, string source);

    [LoggerMessage(Level = LogLevel.Warning, Message = "{Count} development key(s) configured; they work from loopback only")]
    private static partial void LogDevKeys(ILogger logger, int count);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Not running elevated: service control, Security log and IIS configuration tools will fail with access denied")]
    private static partial void LogNotElevated(ILogger logger);
}

using WindowsServerMcp.Core.Policy;

namespace WindowsServerMcp.Core.Configuration;

/// <summary>
/// List defaults, applied only when configuration leaves a list empty. The configuration
/// binder appends to pre-populated lists instead of replacing them, so a configured list
/// always <em>replaces</em> these defaults rather than adding to them.
/// </summary>
public static class ServerMcpOptionsDefaults
{
    public static readonly IReadOnlyList<RiskTier> ApprovalRequiredTiers = [RiskTier.Write, RiskTier.Destructive];

    public static readonly IReadOnlyList<string> ProtectedServices =
        ["W3SVC", "WAS", "RpcSs", "WinRM", "EventLog", "TermService", "Dnscache", "LanmanServer", "Netlogon", "NTDS"];

    /// <summary>
    /// Automatic services that routinely sit stopped (trigger-start, updaters, on-demand). A trailing
    /// <c>*</c> is a prefix match, for services whose names carry a version number.
    /// </summary>
    public static readonly IReadOnlyList<string> IgnoredStoppedServices =
    [
        "gupdate*", "edgeupdate*", "MicrosoftEdgeElevationService", "GoogleUpdaterService*", "GoogleUpdaterInternalService*",
        "MapsBroker", "RemoteRegistry", "sppsvc", "TrustedInstaller", "WbioSrvc", "tiledatamodelsvc", "CDPSvc", "BITS",
        "wuauserv", "UsoSvc", "WaaSMedicSvc", "clr_optimization_*", "ShellHWDetection", "Spooler", "DoSvc", "InstallService",
    ];

    public static readonly IReadOnlyList<string> AllowedRoots = [@"%SystemDrive%\inetpub"];

    /// <summary>Private keys and key containers: never read or written by the file tools.</summary>
    public static readonly IReadOnlyList<string> DeniedPatterns = ["*.pfx", "*.p12", "*.key", "*.pem", "*.snk", "*.pvk", "*.kdbx"];

    public static void Apply(ServerMcpOptions options)
    {
        if (options.Files.AllowedRoots.Count == 0)
        {
            options.Files.AllowedRoots.AddRange(AllowedRoots);
        }

        if (options.Files.DeniedPatterns.Count == 0)
        {
            options.Files.DeniedPatterns.AddRange(DeniedPatterns);
        }

        if (options.Policy.ApprovalRequiredTiers.Count == 0)
        {
            options.Policy.ApprovalRequiredTiers.AddRange(ApprovalRequiredTiers);
        }

        if (options.Policy.ProtectedServices.Count == 0)
        {
            options.Policy.ProtectedServices.AddRange(ProtectedServices);
        }

        if (options.Health.IgnoredStoppedServices.Count == 0)
        {
            options.Health.IgnoredStoppedServices.AddRange(IgnoredStoppedServices.Distinct(StringComparer.OrdinalIgnoreCase));
        }
    }
}

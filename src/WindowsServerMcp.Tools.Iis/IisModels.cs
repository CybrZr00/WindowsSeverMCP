using WindowsServerMcp.Tools.Windows.Certificates;

namespace WindowsServerMcp.Tools.Iis;

public sealed record IisBindingInfo(
    string Protocol,
    string BindingInformation,
    string? Host,
    int? Port,
    string? IpAddress,
    string? SslFlags,
    CertificateInfo? Certificate,
    string? CertificateNote);

public sealed record IisSiteSummary(
    long Id,
    string Name,
    string State,
    bool AutoStart,
    string? PhysicalPath,
    string? AppPool,
    IReadOnlyList<IisBindingInfo> Bindings,
    int ApplicationCount,
    bool IsThisMcp);

public sealed record IisVirtualDirectoryInfo(string Path, string? PhysicalPath);

public sealed record AspNetCoreInfo(
    string? HostingModel,
    string? ProcessPath,
    string? Arguments,
    bool StdoutLogEnabled,
    string? StdoutLogFile,
    IReadOnlyDictionary<string, string> EnvironmentVariables);

public sealed record IisApplicationInfo(
    string Path,
    string AppPool,
    string? AppPoolState,
    string? PhysicalPath,
    IReadOnlyList<IisVirtualDirectoryInfo> VirtualDirectories,
    AspNetCoreInfo? AspNetCore);

public sealed record IisSiteDetail(
    IisSiteSummary Site,
    string? LogDirectory,
    string LogFormat,
    bool LoggingEnabled,
    IReadOnlyList<IisApplicationInfo> Applications);

public sealed record RapidFailInfo(bool Enabled, long MaxCrashes, string Interval);

public sealed record IisRequestInfo(string Verb, string Url, string? Host, string ClientIp, long ElapsedMs, string? Module, string Stage);

public sealed record IisWorkerProcessInfo(int ProcessId, string AppPool, string State, IReadOnlyList<IisRequestInfo>? Requests);

public sealed record IisAppPoolInfo(
    string Name,
    string State,
    string Runtime,
    string Pipeline,
    string Identity,
    string StartMode,
    bool AutoStart,
    bool Enable32Bit,
    string IdleTimeout,
    string IdleTimeoutAction,
    string PeriodicRestart,
    IReadOnlyList<string> RecycleAt,
    string PrivateMemoryLimit,
    long QueueLength,
    bool LoadUserProfile,
    IReadOnlyDictionary<string, string> EnvironmentVariables,
    RapidFailInfo RapidFail,
    IReadOnlyList<IisWorkerProcessInfo> WorkerProcesses,
    IReadOnlyList<string> Applications,
    bool IsThisMcp);

public sealed record IisControlResult(string Name, string PreviousState, string State, string Message);

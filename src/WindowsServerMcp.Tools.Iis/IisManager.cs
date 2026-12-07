using System.Runtime.InteropServices;
using System.Xml.Linq;
using Microsoft.Web.Administration;
using Microsoft.Win32;
using ModelContextProtocol;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Core.Security;
using WindowsServerMcp.Tools.Windows.Certificates;

namespace WindowsServerMcp.Tools.Iis;

/// <summary>
/// IIS inventory and control through Microsoft.Web.Administration. A fresh ServerManager is
/// opened per call (it caches configuration), and COM/access errors become readable messages.
/// </summary>
public sealed class IisManager(ServerMcpHostInfo host, CertificateStoreReader certificates)
{
    private const int AccessDenied = unchecked((int)0x80070005);
    private const int ServiceNotStarted = unchecked((int)0x80070426);

    /// <summary>The InetStp key exists whenever the Web Server role is installed, and is readable without elevation.</summary>
    public bool IsInstalled
    {
        get
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\InetStp");
            return key?.GetValue("MajorVersion") is not null;
        }
    }

    public string? Version
    {
        get
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\InetStp");
            return key?.GetValue("VersionString") as string;
        }
    }

    /// <summary>The app pool this MCP runs in, when hosted by IIS.</summary>
    public string? OwnAppPool => host.Mode == HostingMode.Iis ? host.AppPoolName : null;

    public T Use<T>(Func<ServerManager, T> action)
    {
        if (!IsInstalled)
        {
            throw new McpException("IIS is not installed on this server.");
        }

        try
        {
            using var manager = new ServerManager();
            return action(manager);
        }
        catch (UnauthorizedAccessException)
        {
            throw new McpException("Access denied reading IIS configuration. The MCP process must run as an administrator.");
        }
        catch (COMException ex) when (ex.HResult == AccessDenied)
        {
            throw new McpException("Access denied by IIS. The MCP process must run as an administrator.");
        }
        catch (COMException ex) when (ex.HResult == ServiceNotStarted)
        {
            // 0x80070426 also comes back for a stopped site or pool, so only blame W3SVC when it really is down.
            throw new McpException(WebServiceRunning()
                ? $"IIS says the site or app pool is not started (0x{ex.HResult:X8}): {ex.Message.Trim()}"
                : "The IIS service (W3SVC/WAS) is not running, so sites and app pools cannot be controlled. Check services_list for W3SVC and WAS.");
        }
        catch (COMException ex)
        {
            throw new McpException($"IIS reported an error (0x{ex.HResult:X8}): {ex.Message.Trim()}");
        }
    }

    public IReadOnlyList<IisSiteSummary> ListSites() => Use(manager => manager.Sites.Select(s => Summarize(manager, s)).ToList());

    public IisSiteDetail GetSite(string name) => Use(manager =>
    {
        var site = FindSite(manager, name);
        var (logDirectory, logFormat, loggingEnabled) = LogSettings(manager, site);
        var poolStates = manager.ApplicationPools.ToDictionary(p => p.Name, p => SafeState(() => p.State), StringComparer.OrdinalIgnoreCase);

        var applications = site.Applications.Select(app =>
        {
            var root = app.VirtualDirectories["/"]?.PhysicalPath;
            var physical = root is null ? null : Environment.ExpandEnvironmentVariables(root);
            return new IisApplicationInfo(
                app.Path,
                app.ApplicationPoolName,
                poolStates.GetValueOrDefault(app.ApplicationPoolName),
                physical,
                app.VirtualDirectories.Select(v => new IisVirtualDirectoryInfo(v.Path, Environment.ExpandEnvironmentVariables(v.PhysicalPath ?? string.Empty))).ToList(),
                physical is null ? null : ReadAspNetCore(physical));
        }).ToList();

        return new IisSiteDetail(Summarize(manager, site), logDirectory, logFormat, loggingEnabled, applications);
    });

    public IReadOnlyList<IisAppPoolInfo> ListAppPools() => Use(manager =>
    {
        var appsByPool = manager.Sites
            .SelectMany(s => s.Applications.Select(a => (Pool: a.ApplicationPoolName, Label: $"{s.Name}{(a.Path == "/" ? string.Empty : a.Path)}")))
            .ToLookup(x => x.Pool, x => x.Label, StringComparer.OrdinalIgnoreCase);

        return manager.ApplicationPools.Select(pool => new IisAppPoolInfo(
            Name: pool.Name,
            State: SafeState(() => pool.State),
            Runtime: string.IsNullOrEmpty(pool.ManagedRuntimeVersion) ? "No Managed Code" : pool.ManagedRuntimeVersion,
            Pipeline: pool.ManagedPipelineMode.ToString(),
            Identity: pool.ProcessModel.IdentityType == ProcessModelIdentityType.SpecificUser
                ? pool.ProcessModel.UserName
                : pool.ProcessModel.IdentityType.ToString(),
            StartMode: pool.StartMode.ToString(),
            AutoStart: pool.AutoStart,
            Enable32Bit: pool.Enable32BitAppOnWin64,
            IdleTimeout: pool.ProcessModel.IdleTimeout == TimeSpan.Zero ? "never" : pool.ProcessModel.IdleTimeout.ToString(),
            IdleTimeoutAction: SafeGet(() => Convert.ToInt32(pool.ProcessModel.GetAttributeValue("idleTimeoutAction"), System.Globalization.CultureInfo.InvariantCulture)) == 1 ? "Suspend" : "Terminate",
            PeriodicRestart: pool.Recycling.PeriodicRestart.Time == TimeSpan.Zero ? "never" : pool.Recycling.PeriodicRestart.Time.ToString(),
            RecycleAt: pool.Recycling.PeriodicRestart.Schedule.Select(s => s.Time).Order().Select(t => t.ToString(@"hh\:mm", System.Globalization.CultureInfo.InvariantCulture)).ToList(),
            PrivateMemoryLimit: pool.Recycling.PeriodicRestart.PrivateMemory == 0 ? "off" : $"{pool.Recycling.PeriodicRestart.PrivateMemory} KB",
            QueueLength: pool.QueueLength,
            LoadUserProfile: pool.ProcessModel.LoadUserProfile,
            EnvironmentVariables: PoolEnvironmentVariables(pool).ToDictionary(v => v.Key, v => SecretRedactor.RedactValue(v.Key, v.Value), StringComparer.OrdinalIgnoreCase),
            RapidFail: new RapidFailInfo(pool.Failure.RapidFailProtection, pool.Failure.RapidFailProtectionMaxCrashes, pool.Failure.RapidFailProtectionInterval.ToString()),
            WorkerProcesses: SafeList(() => pool.WorkerProcesses.Select(w => new IisWorkerProcessInfo(w.ProcessId, w.AppPoolName, w.State.ToString(), null)).ToList()),
            Applications: appsByPool[pool.Name].ToList(),
            IsThisMcp: IsOwnPool(pool.Name))).ToList();
    });

    public IReadOnlyList<IisWorkerProcessInfo> WorkerProcesses(bool includeRequests, int minElapsedMs) => Use(manager =>
        manager.WorkerProcesses.Select(w => new IisWorkerProcessInfo(
            w.ProcessId,
            w.AppPoolName,
            w.State.ToString(),
            includeRequests ? Requests(w, minElapsedMs) : null)).ToList());

    public IisControlResult SiteControl(string name, bool start) => Use(manager =>
    {
        var site = FindSite(manager, name);
        var previous = SafeState(() => site.State);
        if (!start && SiteUsesOwnPool(site))
        {
            throw new McpException($"Refusing to stop site '{site.Name}': it hosts this MCP server.");
        }

        // The tools are idempotent: asking for the state a site is already in is a no-op, not a COM error.
        var wanted = start ? nameof(ObjectState.Started) : nameof(ObjectState.Stopped);
        string state;
        string message;
        if (previous == wanted)
        {
            state = previous;
            message = $"Site '{site.Name}' is already {wanted.ToLowerInvariant()}.";
        }
        else
        {
            try
            {
                state = (start ? site.Start() : site.Stop()).ToString();
            }
            catch (COMException ex) when (start && ex.HResult == unchecked((int)0x80070020))
            {
                throw new McpException($"Site '{site.Name}' could not start: another site or program is already listening on one of its bindings ({string.Join(", ", site.Bindings.Select(b => b.BindingInformation))}).");
            }

            message = $"{(start ? "Started" : "Stopped")} site '{site.Name}'.";
        }

        if (start)
        {
            // A started site whose pool is stopped answers every request with 503.
            var stoppedPools = site.Applications
                .Select(a => a.ApplicationPoolName)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Where(p => manager.ApplicationPools[p] is { } pool && SafeState(() => pool.State) == nameof(ObjectState.Stopped))
                .ToList();
            if (stoppedPools.Count > 0)
            {
                message += $" Warning: its app pool {string.Join(", ", stoppedPools.Select(p => $"'{p}'"))} is stopped, so it will answer 503 until the pool is started (iis_app_pool_start).";
            }
        }

        return new IisControlResult(site.Name, previous, state, message);
    });

    public IisControlResult AppPoolControl(string name, string action) => Use(manager =>
    {
        var pool = manager.ApplicationPools.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            ?? throw new McpException($"No app pool named '{name}'. Use iis_app_pools_list.");
        var previous = SafeState(() => pool.State);

        if (action != "start" && IsOwnPool(pool.Name))
        {
            throw new McpException($"Refusing to {action} app pool '{pool.Name}': it hosts this MCP server, and the request would be cut off.");
        }

        switch (action, previous)
        {
            case ("start", nameof(ObjectState.Started) or nameof(ObjectState.Starting)):
                return new IisControlResult(pool.Name, previous, previous, $"App pool '{pool.Name}' is already {previous.ToLowerInvariant()}.");
            case ("stop", nameof(ObjectState.Stopped) or nameof(ObjectState.Stopping)):
                return new IisControlResult(pool.Name, previous, previous, $"App pool '{pool.Name}' is already {previous.ToLowerInvariant()}.");
            case ("recycle", not nameof(ObjectState.Started)):
                // MWA throws 0x80070426 here, which reads like "W3SVC is not running".
                throw new McpException($"App pool '{pool.Name}' is {previous.ToLowerInvariant()}, so there is nothing to recycle. Start it with iis_app_pool_start.");
        }

        var state = action switch
        {
            "start" => pool.Start(),
            "stop" => pool.Stop(),
            "recycle" => pool.Recycle(),
            _ => throw new McpException($"Unknown app pool action '{action}'."),
        };

        var verb = action switch { "start" => "Started", "stop" => "Stopped", _ => "Recycled" };
        return new IisControlResult(pool.Name, previous, state.ToString(), $"{verb} app pool '{pool.Name}'.");
    });

    /// <summary>Recycles a pool after a configuration change, unless it is this MCP's own pool or not running.</summary>
    internal string RecycleAfterChange(string poolName)
    {
        if (IsOwnPool(poolName))
        {
            return $"App pool '{poolName}' hosts this MCP, so it was not recycled; IIS picks up the change on its next recycle.";
        }

        var result = AppPoolControl(poolName, "recycle");
        return result.Message;
    }

    /// <summary>The app pool's IIS 10 environmentVariables (raw values: mask before showing them).</summary>
    public IReadOnlyDictionary<string, string> PoolEnvironmentVariables(string poolName) => Use(manager =>
        manager.ApplicationPools[poolName] is { } pool ? PoolEnvironmentVariables(pool) : new Dictionary<string, string>());

    internal static Dictionary<string, string> PoolEnvironmentVariables(ApplicationPool pool)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var item in pool.GetCollection("environmentVariables"))
            {
                if (item.GetAttributeValue("name") is string name && !string.IsNullOrEmpty(name))
                {
                    result[name] = item.GetAttributeValue("value") as string ?? string.Empty;
                }
            }
        }
        catch (Exception ex) when (ex is COMException or ArgumentException or InvalidOperationException)
        {
            // Before IIS 10 the schema has no environmentVariables collection.
        }

        return result;
    }

    internal static Site FindSite(ServerManager manager, string name) =>
        manager.Sites.FirstOrDefault(s => s.Name.Equals(name?.Trim(), StringComparison.OrdinalIgnoreCase))
        ?? (long.TryParse(name, out var id) ? manager.Sites.FirstOrDefault(s => s.Id == id) : null)
        ?? throw new McpException($"No IIS site named '{name}'. Use iis_sites_list.");

    /// <summary>Effective log directory (…\W3SVC{id}), format and enabled flag, honouring siteDefaults.</summary>
    internal static (string? Directory, string Format, bool Enabled) LogSettings(ServerManager manager, Site site)
    {
        var logFile = site.LogFile;
        var defaults = manager.SiteDefaults.LogFile;
        var directory = logFile.GetAttribute("directory").IsInheritedFromDefaultValue ? defaults.Directory : logFile.Directory;
        var format = logFile.GetAttribute("logFormat").IsInheritedFromDefaultValue ? defaults.LogFormat : logFile.LogFormat;
        var enabled = logFile.GetAttribute("enabled").IsInheritedFromDefaultValue ? defaults.Enabled : logFile.Enabled;
        var path = string.IsNullOrWhiteSpace(directory) ? null : Path.Combine(Environment.ExpandEnvironmentVariables(directory), $"W3SVC{site.Id}");
        return (path, format.ToString(), enabled);
    }

    internal bool IsOwnPool(string poolName) => OwnAppPool is { } own && own.Equals(poolName, StringComparison.OrdinalIgnoreCase);

    internal bool SiteUsesOwnPool(Site site) => site.Applications.Any(a => IsOwnPool(a.ApplicationPoolName));

    private IisSiteSummary Summarize(ServerManager manager, Site site)
    {
        var root = site.Applications["/"];
        var physical = root?.VirtualDirectories["/"]?.PhysicalPath;
        return new IisSiteSummary(
            Id: site.Id,
            Name: site.Name,
            State: SafeState(() => site.State),
            AutoStart: site.ServerAutoStart,
            PhysicalPath: physical is null ? null : Environment.ExpandEnvironmentVariables(physical),
            AppPool: root?.ApplicationPoolName,
            Bindings: site.Bindings.Select(Describe).ToList(),
            ApplicationCount: site.Applications.Count,
            IsThisMcp: SiteUsesOwnPool(site));
    }

    private IisBindingInfo Describe(Binding binding)
    {
        string? ip = null;
        int? port = null;
        if (binding.Protocol is "http" or "https")
        {
            // bindingInformation is "ip:port:host"
            var parts = binding.BindingInformation.Split(':');
            if (parts.Length >= 2)
            {
                ip = parts[0];
                port = int.TryParse(parts[1], out var p) ? p : null;
            }
        }

        CertificateInfo? certificate = null;
        string? note = null;
        string? sslFlags = null;
        if (binding.Protocol == "https")
        {
            sslFlags = SafeGet(() => binding.SslFlags.ToString());
            var hash = SafeGet(() => binding.CertificateHash);
            if (sslFlags?.Contains("CentralCertStore", StringComparison.Ordinal) == true)
            {
                note = "Certificate comes from the Central Certificate Store.";
            }
            else if (hash is null || hash.Length == 0)
            {
                note = "No certificate is bound.";
            }
            else
            {
                var thumbprint = Convert.ToHexString(hash);
                var store = string.IsNullOrEmpty(binding.CertificateStoreName) ? "My" : binding.CertificateStoreName;
                certificate = certificates.Find(thumbprint, store);
                note = certificate is null ? $"Bound certificate {thumbprint} was not found in LocalMachine\\{store}." : null;
            }
        }

        return new IisBindingInfo(binding.Protocol, binding.BindingInformation, string.IsNullOrEmpty(binding.Host) ? null : binding.Host,
            port, ip, sslFlags, certificate, note);
    }

    internal static AspNetCoreInfo? ReadAspNetCore(string physicalPath)
    {
        var webConfig = Path.Combine(physicalPath, "web.config");
        if (!File.Exists(webConfig))
        {
            return null;
        }

        try
        {
            var document = XDocument.Load(webConfig);
            var element = document.Descendants("aspNetCore").FirstOrDefault();
            if (element is null)
            {
                return null;
            }

            var variables = element.Descendants("environmentVariable")
                .Where(e => e.Attribute("name") is not null)
                .ToDictionary(
                    e => (string)e.Attribute("name")!,
                    e => SecretRedactor.RedactValue((string)e.Attribute("name")!, (string?)e.Attribute("value") ?? string.Empty),
                    StringComparer.OrdinalIgnoreCase);

            return new AspNetCoreInfo(
                (string?)element.Attribute("hostingModel") ?? "outofprocess",
                (string?)element.Attribute("processPath"),
                (string?)element.Attribute("arguments"),
                string.Equals((string?)element.Attribute("stdoutLogEnabled"), "true", StringComparison.OrdinalIgnoreCase),
                (string?)element.Attribute("stdoutLogFile"),
                variables);
        }
        catch (Exception ex) when (ex is System.Xml.XmlException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static List<IisRequestInfo> Requests(WorkerProcess worker, int minElapsedMs)
    {
        try
        {
            return worker.GetRequests(Math.Max(0, minElapsedMs))
                .Select(r => new IisRequestInfo(r.Verb, r.Url, r.HostName, r.ClientIPAddr, r.TimeElapsed, r.CurrentModule, r.PipelineState.ToString()))
                .OrderByDescending(r => r.ElapsedMs)
                .ToList();
        }
        catch (COMException)
        {
            // Request Monitor (Web-Request-Monitor) not installed, or the worker exited.
            return [];
        }
    }

    private static bool WebServiceRunning()
    {
        try
        {
            using var w3svc = new System.ServiceProcess.ServiceController("W3SVC");
            return w3svc.Status == System.ServiceProcess.ServiceControllerStatus.Running;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    internal static string SafeState(Func<ObjectState> read)
    {
        try
        {
            return read().ToString();
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException or NotSupportedException)
        {
            return "Unknown";
        }
    }

    private static List<T> SafeList<T>(Func<List<T>> read)
    {
        try
        {
            return read();
        }
        catch (COMException)
        {
            return [];
        }
    }

    private static T? SafeGet<T>(Func<T> read)
    {
        try
        {
            return read();
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException or ArgumentException)
        {
            return default;
        }
    }
}

using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Windows.Services;

/// <summary>A service's configuration as the Service Control Manager holds it.</summary>
public sealed record ServiceConfig(
    string Name,
    string DisplayName,
    uint ServiceType,
    uint StartType,
    uint ErrorControl,
    string BinaryPath,
    string? LoadOrderGroup,
    IReadOnlyList<string> Dependencies,
    string? Account,
    string? Description,
    bool DelayedAutoStart)
{
    /// <summary>True for kernel and file-system drivers, which the service tools never change.</summary>
    public bool IsDriver => (ServiceType & 0x30) == 0;

    /// <summary>True when the service shares its process with others (svchost groups).</summary>
    public bool IsSharedProcess => (ServiceType & 0x20) != 0;
}

public enum RecoveryActionType
{
    None = 0,
    Restart = 1,
    Reboot = 2,
    RunCommand = 3,
}

public sealed record FailureAction(RecoveryActionType Type, TimeSpan Delay);

/// <param name="ResetPeriod">How long without failures before the count resets; null means never.</param>
public sealed record FailureActionsConfig(
    TimeSpan? ResetPeriod,
    string? RebootMessage,
    string? Command,
    IReadOnlyList<FailureAction> Actions,
    bool OnNonCrashFailures);

/// <summary>SERVICE_STATUS_PROCESS, trimmed to what the tools use.</summary>
public sealed record ServiceProcessStatus(uint State, uint Win32ExitCode, uint ServiceSpecificExitCode, int ProcessId, bool RunsInSystemProcess);

/// <summary>
/// Thin wrapper over the Service Control Manager API (advapi32). Replaces sc.exe: errors come back as
/// Win32 codes rather than localised console text, nothing can hang on a child process, and passwords
/// never appear on a command line.
/// </summary>
internal static partial class ServiceControlManager
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ScManagerCreateService = 0x0002;
    private const uint ServiceQueryConfig = 0x0001;
    private const uint ServiceChangeConfig = 0x0002;
    private const uint ServiceQueryStatus = 0x0004;
    private const uint ServiceStart = 0x0010;
    private const uint DeleteAccess = 0x00010000;
    private const uint ServiceNoChange = 0xFFFFFFFF;
    private const uint Infinite = 0xFFFFFFFF;
    private const uint ServiceWin32OwnProcess = 0x00000010;
    private const uint ServiceErrorNormal = 0x00000001;
    private const uint ConfigDescription = 1;
    private const uint ConfigFailureActions = 2;
    private const uint ConfigDelayedAutoStart = 3;
    private const uint ConfigFailureActionsFlag = 4;
    private const int ErrorInsufficientBuffer = 122;

    public const uint StartAuto = 2;
    public const uint StartDemand = 3;
    public const uint StartDisabled = 4;

    public static ServiceConfig QueryConfig(string serviceName)
    {
        using var service = OpenService(serviceName, ServiceQueryConfig);
        var buffer = Query("read the configuration of", serviceName, (nint b, uint size, out uint needed) => Native.QueryServiceConfig(service, b, size, out needed));
        try
        {
            unsafe
            {
                var config = *(QueryServiceConfigW*)buffer;
                return new ServiceConfig(
                    serviceName,
                    Marshal.PtrToStringUni(config.DisplayName) ?? serviceName,
                    config.ServiceType,
                    config.StartType,
                    config.ErrorControl,
                    Marshal.PtrToStringUni(config.BinaryPathName) ?? string.Empty,
                    NullIfEmpty(Marshal.PtrToStringUni(config.LoadOrderGroup)),
                    ReadMultiString(config.Dependencies),
                    NullIfEmpty(Marshal.PtrToStringUni(config.ServiceStartName)),
                    QueryDescription(service, serviceName),
                    QueryDelayedAutoStart(service, serviceName));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public static ServiceProcessStatus QueryStatus(string serviceName)
    {
        using var service = OpenService(serviceName, ServiceQueryStatus);
        unsafe
        {
            ServiceStatusProcess status;
            if (!Native.QueryServiceStatusEx(service, 0 /* SC_STATUS_PROCESS_INFO */, (nint)(&status), (uint)sizeof(ServiceStatusProcess), out _))
            {
                throw Failure("read the status of", serviceName);
            }

            return new ServiceProcessStatus(status.CurrentState, status.Win32ExitCode, status.ServiceSpecificExitCode, (int)status.ProcessId, (status.ServiceFlags & 1) != 0);
        }
    }

    public static FailureActionsConfig QueryFailureActions(string serviceName)
    {
        using var service = OpenService(serviceName, ServiceQueryConfig);
        var buffer = Query("read the recovery settings of", serviceName, (nint b, uint size, out uint needed) => Native.QueryServiceConfig2(service, ConfigFailureActions, b, size, out needed));
        try
        {
            unsafe
            {
                var info = *(ServiceFailureActionsW*)buffer;
                var actions = new List<FailureAction>((int)info.ActionCount);
                for (var i = 0; i < info.ActionCount; i++)
                {
                    var action = ((ScAction*)info.Actions)[i];
                    actions.Add(new FailureAction((RecoveryActionType)action.Type, TimeSpan.FromMilliseconds(action.Delay)));
                }

                return new FailureActionsConfig(
                    info.ResetPeriod == Infinite ? null : TimeSpan.FromSeconds(info.ResetPeriod),
                    NullIfEmpty(Marshal.PtrToStringUni(info.RebootMessage)),
                    NullIfEmpty(Marshal.PtrToStringUni(info.Command)),
                    actions,
                    QueryFailureActionsFlag(service, serviceName));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>Sets the start type, and the delayed flag for automatic services.</summary>
    public static void SetStartType(string serviceName, ServiceStartChoice choice)
    {
        using var service = OpenService(serviceName, ServiceChangeConfig | ServiceQueryConfig);
        var startType = NativeStartType(choice);

        if (!Native.ChangeServiceConfig(service, ServiceNoChange, startType, ServiceNoChange, null, null, 0, null, null, null, null))
        {
            throw Failure("change the start type of", serviceName);
        }

        if (startType == StartAuto)
        {
            SetDelayedAutoStart(service, serviceName, choice == ServiceStartChoice.AutomaticDelayed);
        }
    }

    /// <summary>Changes only what is given (null leaves a value as it is). Dependencies are service names; group names start with '+'.</summary>
    public static void ChangeConfig(string serviceName, string? binaryPath, IReadOnlyList<string>? dependencies, string? account, string? password, string? displayName)
    {
        using var service = OpenService(serviceName, ServiceChangeConfig);
        var dependencyText = dependencies is null ? null : string.Concat(dependencies.Select(d => d + "\0"));
        if (!Native.ChangeServiceConfig(service, ServiceNoChange, ServiceNoChange, ServiceNoChange, binaryPath, null, 0, dependencyText, account, password, displayName))
        {
            throw Failure("change the configuration of", serviceName);
        }
    }

    public static void SetDescription(string serviceName, string? description)
    {
        using var service = OpenService(serviceName, ServiceChangeConfig);
        var text = Marshal.StringToHGlobalUni(description ?? string.Empty);
        try
        {
            unsafe
            {
                var info = new ServiceDescriptionW { Description = text };
                if (!Native.ChangeServiceConfig2(service, ConfigDescription, (nint)(&info)))
                {
                    throw Failure("change the description of", serviceName);
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(text);
        }
    }

    public static void SetDelayedAutoStart(string serviceName, bool delayed)
    {
        using var service = OpenService(serviceName, ServiceChangeConfig);
        SetDelayedAutoStart(service, serviceName, delayed);
    }

    /// <summary>Replaces the whole recovery configuration. Reboot actions are refused by the tools before this is called.</summary>
    public static void SetFailureActions(string serviceName, FailureActionsConfig config)
    {
        var needsStart = config.Actions.Any(a => a.Type == RecoveryActionType.Restart);
        using var service = OpenService(serviceName, ServiceChangeConfig | ServiceQueryConfig | (needsStart ? ServiceStart : 0));
        var reboot = Marshal.StringToHGlobalUni(config.RebootMessage ?? string.Empty);
        var command = Marshal.StringToHGlobalUni(config.Command ?? string.Empty);
        try
        {
            unsafe
            {
                // A zero count with a non-null array clears the actions and the reset period.
                var actions = stackalloc ScAction[Math.Max(1, config.Actions.Count)];
                for (var i = 0; i < config.Actions.Count; i++)
                {
                    actions[i] = new ScAction { Type = (int)config.Actions[i].Type, Delay = (uint)config.Actions[i].Delay.TotalMilliseconds };
                }

                var info = new ServiceFailureActionsW
                {
                    ResetPeriod = config.ResetPeriod is { } reset ? (uint)reset.TotalSeconds : Infinite,
                    RebootMessage = reboot,
                    Command = command,
                    ActionCount = (uint)config.Actions.Count,
                    Actions = (nint)actions,
                };

                if (!Native.ChangeServiceConfig2(service, ConfigFailureActions, (nint)(&info)))
                {
                    throw Failure("change the recovery settings of", serviceName);
                }

                var flag = new ServiceFailureActionsFlag { OnNonCrashFailures = config.OnNonCrashFailures ? 1 : 0 };
                if (!Native.ChangeServiceConfig2(service, ConfigFailureActionsFlag, (nint)(&flag)))
                {
                    throw Failure("change the recovery flag of", serviceName);
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(reboot);
            Marshal.FreeHGlobal(command);
        }
    }

    /// <summary>Creates an own-process Win32 service.</summary>
    public static void Create(string serviceName, string displayName, string binaryPath, uint startType, IReadOnlyList<string> dependencies, string? account, string? password)
    {
        using var manager = OpenManager(ScManagerConnect | ScManagerCreateService);
        var dependencyText = string.Concat(dependencies.Select(d => d + "\0"));
        using var service = Native.CreateService(manager, serviceName, displayName, ServiceQueryConfig | ServiceChangeConfig, ServiceWin32OwnProcess, startType,
            ServiceErrorNormal, binaryPath, null, 0, dependencyText, account, password);
        if (service.IsInvalid)
        {
            throw Failure("create", serviceName);
        }
    }

    /// <summary>True while the SCM still knows the service, including after it was marked for deletion.</summary>
    public static bool Exists(string serviceName)
    {
        using var manager = OpenManager(ScManagerConnect);
        using var service = Native.OpenService(manager, serviceName, ServiceQueryStatus);
        if (!service.IsInvalid)
        {
            return true;
        }

        return Marshal.GetLastPInvokeError() switch
        {
            1060 => false,
            1072 => true,
            _ => throw Failure("open", serviceName),
        };
    }

    internal static uint NativeStartType(ServiceStartChoice choice) => choice switch
    {
        ServiceStartChoice.Automatic or ServiceStartChoice.AutomaticDelayed => StartAuto,
        ServiceStartChoice.Manual => StartDemand,
        _ => StartDisabled,
    };

    /// <summary>Marks the service for deletion; it disappears once every open handle to it is closed.</summary>
    public static void Delete(string serviceName)
    {
        using var service = OpenService(serviceName, DeleteAccess);
        if (!Native.DeleteService(service))
        {
            throw Failure("delete", serviceName);
        }
    }

    internal static IReadOnlyList<string> ReadMultiString(nint pointer)
    {
        var list = new List<string>();
        if (pointer == 0)
        {
            return list;
        }

        while (Marshal.PtrToStringUni(pointer) is { Length: > 0 } item)
        {
            list.Add(item);
            pointer += (item.Length + 1) * sizeof(char);
        }

        return list;
    }

    private static string? NullIfEmpty(string? value) => string.IsNullOrEmpty(value) ? null : value;

    private delegate bool QueryCall(nint buffer, uint size, out uint needed);

    /// <summary>Calls a query that reports the size it needs, and returns an HGlobal buffer the caller frees.</summary>
    private static nint Query(string what, string serviceName, QueryCall call)
    {
        if (call(0, 0, out var needed) || Marshal.GetLastPInvokeError() != ErrorInsufficientBuffer)
        {
            throw Failure(what, serviceName);
        }

        var buffer = Marshal.AllocHGlobal((int)needed);
        if (!call(buffer, needed, out _))
        {
            var error = Failure(what, serviceName);
            Marshal.FreeHGlobal(buffer);
            throw error;
        }

        return buffer;
    }

    private static string? QueryDescription(SafeServiceHandle service, string serviceName)
    {
        var buffer = Query("read the description of", serviceName, (nint b, uint size, out uint needed) => Native.QueryServiceConfig2(service, ConfigDescription, b, size, out needed));
        try
        {
            unsafe
            {
                return NullIfEmpty(Marshal.PtrToStringUni(((ServiceDescriptionW*)buffer)->Description));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static bool QueryDelayedAutoStart(SafeServiceHandle service, string serviceName)
    {
        unsafe
        {
            ServiceDelayedAutoStartInfo info;
            return Native.QueryServiceConfig2(service, ConfigDelayedAutoStart, (nint)(&info), (uint)sizeof(ServiceDelayedAutoStartInfo), out _)
                ? info.DelayedAutoStart != 0
                : throw Failure("read the delayed-start flag of", serviceName);
        }
    }

    private static bool QueryFailureActionsFlag(SafeServiceHandle service, string serviceName)
    {
        unsafe
        {
            ServiceFailureActionsFlag flag;
            return Native.QueryServiceConfig2(service, ConfigFailureActionsFlag, (nint)(&flag), (uint)sizeof(ServiceFailureActionsFlag), out _)
                ? flag.OnNonCrashFailures != 0
                : throw Failure("read the recovery flag of", serviceName);
        }
    }

    private static void SetDelayedAutoStart(SafeServiceHandle service, string serviceName, bool delayed)
    {
        unsafe
        {
            var info = new ServiceDelayedAutoStartInfo { DelayedAutoStart = delayed ? 1 : 0 };
            if (!Native.ChangeServiceConfig2(service, ConfigDelayedAutoStart, (nint)(&info)))
            {
                throw Failure("change the delayed-start flag of", serviceName);
            }
        }
    }

    private static SafeServiceHandle OpenManager(uint access)
    {
        var manager = Native.OpenSCManager(null, null, access);
        if (manager.IsInvalid)
        {
            var error = Marshal.GetLastPInvokeError();
            manager.Dispose();
            throw new McpException(error == 5
                ? "Access denied opening the Service Control Manager. The MCP process must run as an administrator."
                : $"Could not open the Service Control Manager: {new Win32Exception(error).Message}");
        }

        return manager;
    }

    private static SafeServiceHandle OpenService(string serviceName, uint access)
    {
        using var manager = OpenManager(ScManagerConnect);
        var service = Native.OpenService(manager, serviceName, access);
        if (service.IsInvalid)
        {
            var error = Failure("open", serviceName);
            service.Dispose();
            throw error;
        }

        return service;
    }

    private static McpException Failure(string what, string serviceName)
    {
        var error = Marshal.GetLastPInvokeError();
        return error switch
        {
            5 => new McpException($"Access denied trying to {what} '{serviceName}'. The MCP process must run as an administrator."),
            1060 => new McpException($"No service named '{serviceName}'. Use services_list to find it."),
            1072 => new McpException($"'{serviceName}' is already marked for deletion; it goes once every program holding it open (services.msc, for one) lets go."),
            1073 => new McpException($"A service named '{serviceName}' already exists."),
            1078 => new McpException($"Could not {what} '{serviceName}': the display name is already used by another service."),
            1057 => new McpException($"Could not {what} '{serviceName}': the account name is invalid or does not exist."),
            _ => new McpException($"Could not {what} '{serviceName}': {new Win32Exception(error).Message} (error {error})."),
        };
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct QueryServiceConfigW
    {
        public uint ServiceType;
        public uint StartType;
        public uint ErrorControl;
        public nint BinaryPathName;
        public nint LoadOrderGroup;
        public uint TagId;
        public nint Dependencies;
        public nint ServiceStartName;
        public nint DisplayName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceDescriptionW
    {
        public nint Description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceDelayedAutoStartInfo
    {
        public int DelayedAutoStart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceFailureActionsFlag
    {
        public int OnNonCrashFailures;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceFailureActionsW
    {
        public uint ResetPeriod;
        public nint RebootMessage;
        public nint Command;
        public uint ActionCount;
        public nint Actions;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ScAction
    {
        public int Type;
        public uint Delay;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    internal sealed class SafeServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeServiceHandle()
            : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle() => Native.CloseServiceHandle(handle);
    }

    private static partial class Native
    {
        [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        internal static partial SafeServiceHandle OpenSCManager(string? machineName, string? databaseName, uint desiredAccess);

        [LibraryImport("advapi32.dll", EntryPoint = "OpenServiceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        internal static partial SafeServiceHandle OpenService(SafeServiceHandle manager, string serviceName, uint desiredAccess);

        [LibraryImport("advapi32.dll", EntryPoint = "CreateServiceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        internal static partial SafeServiceHandle CreateService(
            SafeServiceHandle manager, string serviceName, string? displayName, uint desiredAccess, uint serviceType, uint startType, uint errorControl,
            string binaryPathName, string? loadOrderGroup, nint tagId, string? dependencies, string? serviceStartName, string? password);

        [LibraryImport("advapi32.dll", EntryPoint = "QueryServiceConfigW", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool QueryServiceConfig(SafeServiceHandle service, nint buffer, uint bufferSize, out uint bytesNeeded);

        [LibraryImport("advapi32.dll", EntryPoint = "QueryServiceConfig2W", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool QueryServiceConfig2(SafeServiceHandle service, uint infoLevel, nint buffer, uint bufferSize, out uint bytesNeeded);

        [LibraryImport("advapi32.dll", EntryPoint = "QueryServiceStatusEx", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool QueryServiceStatusEx(SafeServiceHandle service, int infoLevel, nint buffer, uint bufferSize, out uint bytesNeeded);

        [LibraryImport("advapi32.dll", EntryPoint = "ChangeServiceConfigW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool ChangeServiceConfig(
            SafeServiceHandle service, uint serviceType, uint startType, uint errorControl, string? binaryPathName, string? loadOrderGroup,
            nint tagId, string? dependencies, string? serviceStartName, string? password, string? displayName);

        [LibraryImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool ChangeServiceConfig2(SafeServiceHandle service, uint infoLevel, nint info);

        [LibraryImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool DeleteService(SafeServiceHandle service);

        [LibraryImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool CloseServiceHandle(nint handle);
    }
}

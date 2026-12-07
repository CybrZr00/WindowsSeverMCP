using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using WindowsServerMcp.Core.Hosting;

namespace WindowsServerMcp.Tools.Windows.SystemInfo;

/// <summary>
/// Recognises an IIS worker process (w3wp.exe) and reads its app pool. IIS does not always put APP_POOL_ID
/// in the environment an in-process ASP.NET Core app sees (Server 2016 doesn't), but WAS always starts
/// w3wp.exe with <c>-ap "pool"</c>, so the process command line is the fallback.
/// </summary>
public static partial class IisWorkerProcess
{
    /// <summary>The app pool named by a w3wp.exe command line, or null.</summary>
    public static string? AppPool(string? commandLine)
    {
        if (string.IsNullOrEmpty(commandLine))
        {
            return null;
        }

        var match = AppPoolArgument().Match(commandLine);
        return match.Success ? match.Groups["pool"].Value : null;
    }

    public static bool IsWorkerProcess(string? processPath) =>
        !string.IsNullOrEmpty(processPath)
        && string.Equals(Path.GetFileName(processPath), "w3wp.exe", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// How the MCP is hosted, and its app pool when that is IIS. A Windows service wins; then APP_POOL_ID;
    /// then a w3wp.exe process, with the pool read from its command line (null if that has no -ap).
    /// </summary>
    public static (HostingMode Mode, string? AppPool) Detect(bool isWindowsService, string? appPoolVariable, string? processPath, Func<string?> commandLine)
    {
        ArgumentNullException.ThrowIfNull(commandLine);
        if (isWindowsService)
        {
            return (HostingMode.WindowsService, null);
        }

        if (!string.IsNullOrWhiteSpace(appPoolVariable))
        {
            return (HostingMode.Iis, appPoolVariable.Trim());
        }

        return IsWorkerProcess(processPath)
            ? (HostingMode.Iis, AppPool(commandLine()))
            : (HostingMode.Console, null);
    }

    /// <summary><see cref="Detect"/> for this process.</summary>
    public static (HostingMode Mode, string? AppPool) DetectCurrent(bool isWindowsService) =>
        Detect(isWindowsService, Environment.GetEnvironmentVariable("APP_POOL_ID"), Environment.ProcessPath, CurrentCommandLine);

    /// <summary>
    /// The real process command line. Environment.CommandLine is not it inside w3wp.exe: there it holds the
    /// arguments ANCM passed to the .NET host.
    /// </summary>
    private static string? CurrentCommandLine()
    {
        var pointer = NativeMethods.GetCommandLineW();
        return pointer == 0 ? null : Marshal.PtrToStringUni(pointer);
    }

    [GeneratedRegex("""-ap\s+"(?<pool>[^"]+)"|-ap\s+(?<pool>\S+)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AppPoolArgument();

    private static partial class NativeMethods
    {
        // The buffer belongs to the process and must not be freed.
        [LibraryImport("kernel32.dll", EntryPoint = "GetCommandLineW")]
        internal static partial nint GetCommandLineW();
    }
}

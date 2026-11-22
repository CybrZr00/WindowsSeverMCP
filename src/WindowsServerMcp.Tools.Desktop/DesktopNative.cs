using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace WindowsServerMcp.Tools.Desktop;

/// <summary>An interactive (or disconnected) Windows logon session, from the Terminal Services API.</summary>
public sealed record DesktopSessionInfo(int Id, string? User, string State, string? ClientName, string WinStation);

internal static partial class DesktopNative
{
    private const int WtsUserName = 5;
    private const int WtsDomainName = 7;
    private const int WtsClientName = 10;
    private const uint ProcessQueryLimitedInformation = 0x1000;

    private static readonly string[] States = ["Active", "Connected", "ConnectQuery", "Shadow", "Disconnected", "Idle", "Listen", "Reset", "Down", "Init"];

    [StructLayout(LayoutKind.Sequential)]
    private struct WtsSessionInfo
    {
        public int SessionId;
        public nint WinStationName;
        public int State;
    }

    [LibraryImport("wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSEnumerateSessions(nint server, int reserved, int version, out nint sessions, out int count);

    [LibraryImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSQuerySessionInformation(nint server, int sessionId, int infoClass, out nint buffer, out int bytes);

    [LibraryImport("wtsapi32.dll")]
    private static partial void WTSFreeMemory(nint memory);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ProcessIdToSessionId(uint processId, out uint sessionId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint processId);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageName(SafeProcessHandle process, int flags, char* name, ref int size);

    /// <summary>Sessions with a signed-in user (session 0 and listeners are skipped).</summary>
    public static IReadOnlyList<DesktopSessionInfo> Sessions()
    {
        if (!WTSEnumerateSessions(0, 0, 1, out var buffer, out var count))
        {
            throw new System.ComponentModel.Win32Exception();
        }

        var sessions = new List<DesktopSessionInfo>();
        try
        {
            var size = Marshal.SizeOf<WtsSessionInfo>();
            for (var i = 0; i < count; i++)
            {
                var info = Marshal.PtrToStructure<WtsSessionInfo>(buffer + (i * size));
                var user = Query(info.SessionId, WtsUserName);
                if (info.SessionId == 0 || string.IsNullOrEmpty(user))
                {
                    continue;
                }

                var domain = Query(info.SessionId, WtsDomainName);
                sessions.Add(new DesktopSessionInfo(
                    info.SessionId,
                    string.IsNullOrEmpty(domain) ? user : $"{domain}\\{user}",
                    info.State >= 0 && info.State < States.Length ? States[info.State] : info.State.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    Query(info.SessionId, WtsClientName) is { Length: > 0 } client ? client : null,
                    Marshal.PtrToStringUni(info.WinStationName) ?? string.Empty));
            }
        }
        finally
        {
            WTSFreeMemory(buffer);
        }

        return sessions;
    }

    /// <summary>The process at the other end of a connected pipe.</summary>
    public static int ServerProcessId(SafePipeHandle pipe) =>
        GetNamedPipeServerProcessId(pipe, out var pid) ? (int)pid : throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError());

    public static int? SessionOf(int processId) => ProcessIdToSessionId((uint)processId, out var session) ? (int)session : null;

    public static string? ImagePath(int processId)
    {
        using var process = OpenProcess(ProcessQueryLimitedInformation, false, (uint)processId);
        if (process.IsInvalid)
        {
            return null;
        }

        var buffer = new char[32_768];
        var size = buffer.Length;
        unsafe
        {
            fixed (char* name = buffer)
            {
                return QueryFullProcessImageName(process, 0, name, ref size) ? new string(buffer, 0, size) : null;
            }
        }
    }

    private static string? Query(int sessionId, int infoClass)
    {
        if (!WTSQuerySessionInformation(0, sessionId, infoClass, out var buffer, out _))
        {
            return null;
        }

        try
        {
            return Marshal.PtrToStringUni(buffer);
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }
}

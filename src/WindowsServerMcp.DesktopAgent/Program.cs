using System.Diagnostics;
using System.Security.Principal;

namespace WindowsServerMcp.DesktopAgent
{
    /// <summary>
    /// The desktop agent: runs in an administrator's interactive session (started at logon by a scheduled
    /// task) and lets the Windows Server MCP see and drive that desktop over a local named pipe.
    /// </summary>
    internal static class AgentProgram
    {
        [STAThread]
        public static int Main(string[] args)
        {
            AgentOptions options;
            try
            {
                options = AgentOptions.Parse(args);
            }
            catch (Exception ex) when (ex is ArgumentException or FormatException or OverflowException)
            {
                Console.Error.WriteLine(ex.Message);
                return 2;
            }

            AgentLog.Init(options.LogPath);
            var sessionId = DesktopController.CurrentSessionId;
            using (var identity = WindowsIdentity.GetCurrent())
            {
                if (!AgentIdentity.IsAdministratorsMember(identity))
                {
                    AgentLog.Info($"{identity.Name} is not a member of Administrators; the desktop agent only runs for administrators. Exiting.");
                    return 3;
                }

                if (sessionId == 0)
                {
                    AgentLog.Error("Session 0 has no interactive desktop. Exiting.");
                    return 4;
                }

                AgentLog.Info($"Starting for {identity.Name} in session {sessionId} (elevated: {AgentIdentity.IsElevated(identity)}, pid {Environment.ProcessId}).");
            }

            ApplicationConfiguration.Initialize();
            var state = new AgentState();
            using var controller = new DesktopController(state);
            using var tray = new TrayContext(state);
            AgentPipeServer server;
            try
            {
                server = new AgentPipeServer(sessionId, options, controller, state, tray.NotifyControlStarted);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                AgentLog.Error($"The pipe for session {sessionId} is already taken (another desktop agent, or something squatting the name): {ex.Message.TrimEnd('.')}. Exiting.");
                return 5;
            }

            using (server)
            {
                server.Start(_ => tray.Shutdown());
                if (options.ExitWithProcessId is { } parent)
                {
                    WatchParent(parent, tray);
                }

                AgentLog.Info($"Listening on \\\\.\\pipe\\{server.Name}.");
                Application.Run(tray);
            }

            AgentLog.Info("Stopped.");
            return 0;
        }

        private static void WatchParent(int processId, TrayContext tray) => _ = Task.Run(async () =>
        {
            try
            {
                using var parent = Process.GetProcessById(processId);
                await parent.WaitForExitAsync();
            }
            catch (ArgumentException)
            {
                // already gone
            }

            tray.Shutdown();
        });
    }
}

using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Host;

/// <summary>Small admin commands run from the install folder, e.g. <c>WindowsServerMcp.Host.exe devkey new</c>.</summary>
internal static class CliCommands
{
    public static bool TryRun(string[] args, out int exitCode)
    {
        exitCode = 0;
        if (args.Length == 0 || args[0].StartsWith('-') && args[0] is not ("--help" or "-h" or "/?"))
        {
            return false;
        }

        switch (args[0].ToLowerInvariant())
        {
            case "devkey" when args.Length >= 2 && args[1].Equals("new", StringComparison.OrdinalIgnoreCase):
                var key = DeviceKeys.Generate();
                Console.WriteLine("New development key (shown once; accepted from loopback only):");
                Console.WriteLine();
                Console.WriteLine($"  Key : {key}");
                Console.WriteLine($"  Hash: {DeviceKeys.Hash(key)}");
                Console.WriteLine();
                Console.WriteLine("Add the hash to ServerMcp:Auth:DevKeyHashes (appsettings.Production.json or user secrets),");
                Console.WriteLine("then send the key as:  Authorization: Bearer <key>");
                return true;

            case "devkey" when args.Length >= 3 && args[1].Equals("hash", StringComparison.OrdinalIgnoreCase):
                Console.WriteLine(DeviceKeys.Hash(args[2]));
                return true;

            case "--help" or "-h" or "/?" or "help":
                Console.WriteLine("WindowsServerMcp.Host                 run the server (IIS, Windows service or console)");
                Console.WriteLine("WindowsServerMcp.Host devkey new      generate a loopback-only development key");
                Console.WriteLine("WindowsServerMcp.Host devkey hash K   print the SHA-256 hash of key K");
                return true;

            case "devkey":
                Console.Error.WriteLine("Usage: devkey new | devkey hash <key>");
                exitCode = 1;
                return true;

            default:
                return false; // unknown positional args fall through to the host (e.g. --urls handled by config)
        }
    }
}

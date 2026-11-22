using System.Text;
using WindowsServerMcp.Core.Secrets;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Host;

/// <summary>Admin commands run from the install folder, e.g. <c>WindowsServerMcp.Host.exe secrets set sts-client-secret</c>.</summary>
internal static class CliCommands
{
    public static bool TryRun(string[] args, out int exitCode)
    {
        exitCode = 0;
        if (args.Length == 0 || (args[0].StartsWith('-') && args[0] is not ("--help" or "-h" or "/?")))
        {
            return false;
        }

        try
        {
            switch (args[0].ToLowerInvariant())
            {
                case "devkey":
                    exitCode = DevKey(args[1..]);
                    return true;
                case "secrets":
                    exitCode = Secrets(args[1..]);
                    return true;
                case "browser":
                    exitCode = Browser(args[1..]);
                    return true;
                case "--help" or "-h" or "/?" or "help":
                    Help();
                    return true;
                default:
                    return false; // not a command: let the host handle it
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException or System.Security.Cryptography.CryptographicException)
        {
            Console.Error.WriteLine($"error: {ex.Message}");
            if (ex is UnauthorizedAccessException)
            {
                Console.Error.WriteLine("App_Data is restricted to administrators: run this from an elevated prompt.");
            }

            exitCode = 1;
            return true;
        }
    }

    private static void Help()
    {
        Console.WriteLine("WindowsServerMcp.Host                        run the server (IIS, Windows service or console)");
        Console.WriteLine("WindowsServerMcp.Host secrets set <name>     store a secret, encrypted with machine DPAPI (prompts for the value)");
        Console.WriteLine("WindowsServerMcp.Host secrets list           list stored secret names");
        Console.WriteLine("WindowsServerMcp.Host secrets remove <name>  delete a stored secret");
        Console.WriteLine("WindowsServerMcp.Host devkey new             generate a loopback-only development key");
        Console.WriteLine("WindowsServerMcp.Host devkey hash <key>      print the SHA-256 hash of a key");
        Console.WriteLine("WindowsServerMcp.Host browser install        download Playwright's Chromium (for servers without Edge; then set Browser:Channel to chromium)");
        Console.WriteLine();
        Console.WriteLine($"Secrets live in <data directory>\\{SecretStore.FileName}; add --data <dir> to point somewhere else.");
        Console.WriteLine($"The STS client secret is '{SecretNames.StsClientSecret}'.");
    }

    private static int DevKey(string[] args)
    {
        if (args.Length >= 1 && args[0].Equals("new", StringComparison.OrdinalIgnoreCase))
        {
            var key = DeviceKeys.Generate();
            Console.WriteLine("New development key (shown once; accepted from loopback only):");
            Console.WriteLine();
            Console.WriteLine($"  Key : {key}");
            Console.WriteLine($"  Hash: {DeviceKeys.Hash(key)}");
            Console.WriteLine();
            Console.WriteLine("Add the hash to ServerMcp:Auth:DevKeyHashes (appsettings.Production.json or user secrets),");
            Console.WriteLine("then send the key as:  Authorization: Bearer <key>");
            return 0;
        }

        if (args.Length >= 2 && args[0].Equals("hash", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine(DeviceKeys.Hash(args[1]));
            return 0;
        }

        Console.Error.WriteLine("Usage: devkey new | devkey hash <key>");
        return 1;
    }

    private static int Secrets(string[] args)
    {
        var (dataDirectory, rest) = ExtractDataOption(args);
        var file = new DpapiSecretFile(Path.Combine(dataDirectory, SecretStore.FileName));
        var verb = rest.Length > 0 ? rest[0].ToLowerInvariant() : string.Empty;

        switch (verb)
        {
            case "list":
                var names = file.Names();
                Console.WriteLine(names.Count == 0 ? $"No secrets in {file.Path}." : string.Join(Environment.NewLine, names));
                return 0;

            case "set" when rest.Length >= 2:
                var name = rest[1].Trim();
                if (!DpapiSecretFile.IsValidName(name))
                {
                    Console.Error.WriteLine("Secret names are lower-case letters, digits, '.', '_' or '-' (max 64).");
                    return 1;
                }

                var value = ReadSecretValue(name);
                if (string.IsNullOrEmpty(value))
                {
                    Console.Error.WriteLine("No value entered; nothing stored.");
                    return 1;
                }

                file.Set(name, value);
                Console.WriteLine($"Stored '{name}' in {file.Path} (machine DPAPI). Recycle the app pool or restart the service to pick it up.");
                return 0;

            case "remove" when rest.Length >= 2:
                Console.WriteLine(file.Remove(rest[1].Trim()) ? $"Removed '{rest[1].Trim()}'." : $"No secret named '{rest[1].Trim()}'.");
                return 0;

            default:
                Console.Error.WriteLine("Usage: secrets set <name> | secrets list | secrets remove <name>  [--data <dir>]");
                return 1;
        }
    }

    private static int Browser(string[] args)
    {
        var (dataDirectory, rest) = ExtractDataOption(args);
        if (rest.Length == 0 || !rest[0].Equals("install", StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine("Usage: browser install  [--data <dir>]");
            return 1;
        }

        var configured = LoadConfiguration()["ServerMcp:Browser:BrowsersPath"];
        return WindowsServerMcp.Tools.Browser.BrowserInstaller.Install(
            string.IsNullOrWhiteSpace(configured) ? WindowsServerMcp.Tools.Browser.BrowserHost.DefaultBrowsersPath(dataDirectory) : configured);
    }

    /// <summary>
    /// The data directory the server uses when it runs from this folder (IIS or Windows service):
    /// ServerMcp:Storage:DataDirectory from appsettings.json / appsettings.Production.json, relative
    /// to the install folder. <c>--data</c> overrides it.
    /// </summary>
    private static (string DataDirectory, string[] Remaining) ExtractDataOption(string[] args)
    {
        var index = Array.FindIndex(args, a => a.Equals("--data", StringComparison.OrdinalIgnoreCase));
        if (index >= 0 && index + 1 < args.Length)
        {
            var rest = args.Where((_, i) => i != index && i != index + 1).ToArray();
            return (Path.GetFullPath(args[index + 1]), rest);
        }

        var configured = LoadConfiguration()["ServerMcp:Storage:DataDirectory"];
        var directory = string.IsNullOrWhiteSpace(configured) ? "App_Data" : configured;
        return (Path.IsPathRooted(directory) ? directory : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, directory)), args);
    }

    private static IConfiguration LoadConfiguration() => new ConfigurationBuilder()
        .SetBasePath(AppContext.BaseDirectory)
        .AddJsonFile("appsettings.json", optional: true)
        .AddJsonFile("appsettings.Production.json", optional: true)
        .AddEnvironmentVariables()
        .Build();

    /// <summary>Reads the value from stdin when piped, otherwise from a masked prompt, never from the command line (shell history).</summary>
    private static string ReadSecretValue(string name)
    {
        if (Console.IsInputRedirected)
        {
            return Console.In.ReadLine()?.Trim() ?? string.Empty;
        }

        Console.Write($"Value for '{name}': ");
        var buffer = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return buffer.ToString();
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (buffer.Length > 0)
                {
                    buffer.Length--;
                    Console.Write("\b \b");
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                buffer.Append(key.KeyChar);
                Console.Write('*');
            }
        }
    }
}

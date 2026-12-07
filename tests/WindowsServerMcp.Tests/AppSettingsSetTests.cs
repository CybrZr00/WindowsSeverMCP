using ModelContextProtocol;
using WindowsServerMcp.Tools.Iis;

namespace WindowsServerMcp.Tests;

/// <summary>How appsettings_set picks the file with file=auto, and which environment variables it warns about.</summary>
public sealed class AppSettingsSetTests
{
    private const string Base = """
        {
          "Logging": { "LogLevel": { "Default": "Information" } },
          "Smtp": { "Host": "mail", "Port": 25 },
          "Hosts": [ "a", "b" ],
          "AllowedHosts": "*"
        }
        """;

    private const string Staging = """
        {
          "Logging": { "LogLevel": { "Default": "Debug" } },
          "Features": { "Beta": true }
        }
        """;

    private static SettingsFileChoice Route(string[] sets, string[] removes, string? baseText = Base, string? envText = Staging) =>
        IisAppSettingsTools.Route(sets, removes, "appsettings.json", baseText, "appsettings.Staging.json", envText);

    [Fact]
    public void An_existing_key_is_changed_in_the_file_that_decides_it()
    {
        Assert.Equal(SettingsFileChoice.Environment, Route(["Logging:LogLevel:Default"], []));
        Assert.Equal(SettingsFileChoice.Base, Route(["Smtp:Port", "allowedhosts"], []));
        Assert.Equal(SettingsFileChoice.Environment, Route([], ["Features:Beta"]));
    }

    [Fact]
    public void A_new_key_goes_where_its_section_already_is()
    {
        Assert.Equal(SettingsFileChoice.Base, Route(["Smtp:User"], []));
        Assert.Equal(SettingsFileChoice.Environment, Route(["Features:Gamma"], []));
        Assert.Equal(SettingsFileChoice.Base, Route(["Hosts:-"], [])); // appends land with the array
        Assert.Equal(SettingsFileChoice.Environment, Route(["Logging:LogLevel:System"], [])); // both have it: the environment file wins
        Assert.Equal(SettingsFileChoice.Environment, Route(["Brand:New"], []));
        Assert.Equal(SettingsFileChoice.Base, Route(["Brand:New"], [], envText: null));
    }

    [Fact]
    public void Keys_decided_by_different_files_are_refused_with_the_split()
    {
        var error = Assert.Throws<McpException>(() => Route(["Smtp:Port", "Features:Beta"], []));
        Assert.Contains("Smtp:Port in appsettings.json", error.Message, StringComparison.Ordinal);
        Assert.Contains("Features:Beta in appsettings.Staging.json", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Removing_a_key_neither_file_has_is_an_error()
    {
        Assert.Throws<McpException>(() => Route([], ["Nope:Never"]));
        Assert.Throws<McpException>(() => Route(["A"], [], baseText: null, envText: null));
    }

    [Fact]
    public void Environment_variables_that_override_a_key_are_named()
    {
        var process = AspNetCoreEnvironment.Resolve(
            new Dictionary<string, string> { ["Smtp__Port"] = "2525" },
            new Dictionary<string, string> { ["Logging__LogLevel__Default"] = "Warning" },
            new Dictionary<string, string> { ["PATH"] = @"C:\Windows" },
            "SitePool");

        Assert.Contains("web.config environment variable Smtp__Port", Assert.Single(IisAppSettingsTools.Overrides("Smtp:Port", process, "SitePool")), StringComparison.Ordinal);
        Assert.Contains("app pool 'SitePool' environment variable", Assert.Single(IisAppSettingsTools.Overrides("/Logging", process, "SitePool")), StringComparison.Ordinal);
        Assert.Empty(IisAppSettingsTools.Overrides("Smtp:Host", process, "SitePool"));
        Assert.Empty(IisAppSettingsTools.Overrides("Smtp:Port:Extra", process, "SitePool"));
    }
}

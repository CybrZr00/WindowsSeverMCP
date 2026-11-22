using WindowsServerMcp.Tools.Iis;
using WindowsServerMcp.Tools.Windows.Files;

namespace WindowsServerMcp.Tests;

public sealed class AspNetCoreWebConfigTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("smcp-webconfig-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public void Reads_hosting_model_stdout_settings_and_masks_secret_environment_variables()
    {
        File.WriteAllText(Path.Combine(_directory, "web.config"), """
            <?xml version="1.0" encoding="utf-8"?>
            <configuration>
              <location path="." inheritInChildApplications="false">
                <system.webServer>
                  <aspNetCore processPath=".\Shop.exe" arguments="" stdoutLogEnabled="true" stdoutLogFile=".\logs\stdout" hostingModel="inprocess">
                    <environmentVariables>
                      <environmentVariable name="ASPNETCORE_ENVIRONMENT" value="Production" />
                      <environmentVariable name="ConnectionStrings__Default" value="Server=sql;Password=hunter2" />
                      <environmentVariable name="Stripe__ApiKey" value="sk_live_123" />
                    </environmentVariables>
                  </aspNetCore>
                </system.webServer>
              </location>
            </configuration>
            """);

        var info = IisManager.ReadAspNetCore(_directory);

        Assert.NotNull(info);
        Assert.Equal("inprocess", info.HostingModel);
        Assert.Equal(@".\Shop.exe", info.ProcessPath);
        Assert.True(info.StdoutLogEnabled);
        Assert.Equal(@".\logs\stdout", info.StdoutLogFile);
        Assert.Equal("Production", info.EnvironmentVariables["ASPNETCORE_ENVIRONMENT"]);
        Assert.Equal("***", info.EnvironmentVariables["ConnectionStrings__Default"]);
        Assert.Equal("***", info.EnvironmentVariables["Stripe__ApiKey"]);
    }

    [Fact]
    public void Non_aspnetcore_or_missing_web_config_returns_null()
    {
        Assert.Null(IisManager.ReadAspNetCore(_directory));

        File.WriteAllText(Path.Combine(_directory, "web.config"), "<configuration><system.webServer /></configuration>");
        Assert.Null(IisManager.ReadAspNetCore(_directory));

        File.WriteAllText(Path.Combine(_directory, "web.config"), "<configuration><broken");
        Assert.Null(IisManager.ReadAspNetCore(_directory));
    }

    [Fact]
    public void Tail_reads_the_last_lines_of_a_file_still_open_for_writing()
    {
        var path = Path.Combine(_directory, "stdout_1.log");
        using var writer = new StreamWriter(new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.ReadWrite));
        for (var i = 1; i <= 100; i++)
        {
            writer.WriteLine($"line {i}");
        }

        writer.Flush();

        Assert.Equal(["line 98", "line 99", "line 100"], TailReader.ReadLastLines(path, 3));
        Assert.Equal("line 100", TailReader.ReadLastLines(path, 1, maxBytes: 20).Single());
    }
}

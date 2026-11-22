using Microsoft.Win32;

namespace WindowsServerMcp.Tools.Windows.SystemInfo;

/// <summary>Product name and build from the registry (Environment.OSVersion lies about the edition).</summary>
internal static class OsInfo
{
    public static (string ProductName, string? DisplayVersion, string Build) Read()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        var product = key?.GetValue("ProductName") as string ?? Environment.OSVersion.VersionString;
        var display = key?.GetValue("DisplayVersion") as string;
        var build = key?.GetValue("CurrentBuildNumber") as string ?? Environment.OSVersion.Version.Build.ToString();
        var ubr = key?.GetValue("UBR");

        // Windows 11 / Server 2025 still report "Windows 10" in ProductName; build 22000+ is 11 on clients.
        if (product.StartsWith("Windows 10", StringComparison.Ordinal) && int.TryParse(build, out var b) && b >= 22000)
        {
            product = "Windows 11" + product["Windows 10".Length..];
        }

        return (product, display, ubr is null ? build : $"{build}.{ubr}");
    }
}

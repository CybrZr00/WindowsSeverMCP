using System.Globalization;
using Microsoft.Win32;

namespace WindowsServerMcp.Tools.Windows.Software;

public sealed record InstalledProgram(string Name, string? Version, string? Publisher, DateOnly? Installed, string? Location, decimal? SizeMb, string Architecture);

/// <summary>Installed programs from the machine-wide Uninstall registry keys (64- and 32-bit), as Programs and Features shows them.</summary>
public sealed class InstalledSoftware
{
    private const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    public IReadOnlyList<InstalledProgram> List(string? name, string? publisher, int limit)
    {
        var programs = new List<InstalledProgram>();
        foreach (var (view, architecture) in new[] { (RegistryView.Registry64, "x64"), (RegistryView.Registry32, "x86") })
        {
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var uninstall = hive.OpenSubKey(UninstallKey);
            if (uninstall is null)
            {
                continue;
            }

            foreach (var subKeyName in uninstall.GetSubKeyNames())
            {
                using var key = uninstall.OpenSubKey(subKeyName);
                if (key?.GetValue("DisplayName") is not string display || string.IsNullOrWhiteSpace(display))
                {
                    continue;
                }

                // Hidden components and updates are not listed in Programs and Features either.
                if (key.GetValue("SystemComponent") is int hidden && hidden == 1 || key.GetValue("ParentKeyName") is string)
                {
                    continue;
                }

                programs.Add(new InstalledProgram(
                    display.Trim(),
                    key.GetValue("DisplayVersion") as string,
                    key.GetValue("Publisher") as string,
                    ParseDate(key.GetValue("InstallDate") as string),
                    NullIfEmpty(key.GetValue("InstallLocation") as string),
                    key.GetValue("EstimatedSize") is int kb && kb > 0 ? Math.Round(kb / 1024m, 1) : null,
                    architecture));
            }
        }

        return programs
            .Where(p => name is null || p.Name.Contains(name, StringComparison.OrdinalIgnoreCase))
            .Where(p => publisher is null || (p.Publisher?.Contains(publisher, StringComparison.OrdinalIgnoreCase) ?? false))
            .DistinctBy(p => (p.Name, p.Version, p.Architecture))
            .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .Take(limit)
            .ToList();
    }

    internal static DateOnly? ParseDate(string? value) =>
        DateOnly.TryParseExact(value?.Trim(), "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date) ? date : null;

    private static string? NullIfEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}

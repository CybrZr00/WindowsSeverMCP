using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace WindowsServerMcp.Tools.Windows.SystemInfo;

public sealed record MemoryInfo(double TotalGb, double AvailableGb, int LoadPercent, double CommitLimitGb, double CommitAvailableGb);

public sealed record DiskInfo(string Drive, string? Label, string Format, double TotalGb, double FreeGb, double FreePercent);

public sealed record PendingRebootInfo(bool Pending, IReadOnlyList<string> Reasons);

public sealed record SystemResourcesSnapshot(
    double CpuPercent,
    MemoryInfo Memory,
    IReadOnlyList<DiskInfo> Disks,
    string Uptime,
    DateTimeOffset LastBoot,
    PendingRebootInfo PendingReboot);

/// <summary>CPU, memory, fixed disks, uptime and pending-reboot state.</summary>
public sealed class SystemResources
{
    private const double Gb = 1024d * 1024 * 1024;

    public async Task<SystemResourcesSnapshot> SnapshotAsync(CancellationToken cancellationToken)
    {
        var cpu = await SampleCpuPercentAsync(TimeSpan.FromMilliseconds(500), cancellationToken);
        var uptime = TimeSpan.FromMilliseconds(Environment.TickCount64);
        return new SystemResourcesSnapshot(
            CpuPercent: cpu,
            Memory: ReadMemory(),
            Disks: ReadDisks(),
            Uptime: SystemTools.FormatUptime(uptime),
            LastBoot: DateTimeOffset.Now - uptime,
            PendingReboot: ReadPendingReboot());
    }

    public static async Task<double> SampleCpuPercentAsync(TimeSpan interval, CancellationToken cancellationToken)
    {
        if (!NativeMethods.GetSystemTimes(out var idle1, out var kernel1, out var user1))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        await Task.Delay(interval, cancellationToken);

        if (!NativeMethods.GetSystemTimes(out var idle2, out var kernel2, out var user2))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        var total = (kernel2 - kernel1) + (user2 - user1); // kernel time includes idle time
        var busy = total - (idle2 - idle1);
        return total <= 0 ? 0 : Math.Round(100d * busy / total, 1);
    }

    public static MemoryInfo ReadMemory()
    {
        var status = new NativeMethods.MemoryStatusEx { Length = (uint)Marshal.SizeOf<NativeMethods.MemoryStatusEx>() };
        if (!NativeMethods.GlobalMemoryStatusEx(ref status))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        return new MemoryInfo(
            TotalGb: Math.Round(status.TotalPhys / Gb, 2),
            AvailableGb: Math.Round(status.AvailPhys / Gb, 2),
            LoadPercent: (int)status.MemoryLoad,
            CommitLimitGb: Math.Round(status.TotalPageFile / Gb, 2),
            CommitAvailableGb: Math.Round(status.AvailPageFile / Gb, 2));
    }

    public static IReadOnlyList<DiskInfo> ReadDisks() =>
        DriveInfo.GetDrives()
            .Where(d => d.DriveType == DriveType.Fixed && d.IsReady)
            .Select(d => new DiskInfo(
                Drive: d.Name,
                Label: string.IsNullOrEmpty(d.VolumeLabel) ? null : d.VolumeLabel,
                Format: d.DriveFormat,
                TotalGb: Math.Round(d.TotalSize / Gb, 1),
                FreeGb: Math.Round(d.AvailableFreeSpace / Gb, 1),
                FreePercent: d.TotalSize == 0 ? 0 : Math.Round(100d * d.AvailableFreeSpace / d.TotalSize, 1)))
            .ToList();

    public static PendingRebootInfo ReadPendingReboot()
    {
        var reasons = new List<string>();

        if (KeyExists(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"))
        {
            reasons.Add("Component Based Servicing (Windows updates or features)");
        }

        if (KeyExists(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"))
        {
            reasons.Add("Windows Update");
        }

        using (var sessionManager = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager"))
        {
            if (sessionManager?.GetValue("PendingFileRenameOperations") is string[] { Length: > 0 })
            {
                reasons.Add("Pending file rename operations");
            }
        }

        using (var active = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName"))
        using (var pending = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName"))
        {
            var activeName = active?.GetValue("ComputerName") as string;
            var pendingName = pending?.GetValue("ComputerName") as string;
            if (activeName is not null && pendingName is not null && !string.Equals(activeName, pendingName, StringComparison.OrdinalIgnoreCase))
            {
                reasons.Add($"Computer rename to {pendingName}");
            }
        }

        return new PendingRebootInfo(reasons.Count > 0, reasons);
    }

    private static bool KeyExists(string path)
    {
        using var key = Registry.LocalMachine.OpenSubKey(path);
        return key is not null;
    }
}

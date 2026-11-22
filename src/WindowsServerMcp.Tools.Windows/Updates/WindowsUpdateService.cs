using System.Runtime.InteropServices;
using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Windows.Updates;

public sealed record UpdateHistoryEntry(DateTime Date, string Title, string Operation, string Result, string? Error);

public sealed record PendingUpdate(string Title, string? Kb, string? Severity, bool RebootMayBeRequired, bool Downloaded, decimal? SizeMb, IReadOnlyList<string> Categories);

public sealed record WindowsUpdateStatus(
    DateTime? LastSearchSuccess,
    DateTime? LastInstallSuccess,
    bool RebootRequired,
    int FailedInLast30Days,
    IReadOnlyList<UpdateHistoryEntry> History,
    IReadOnlyList<PendingUpdate>? Pending,
    string? PendingNote);

/// <summary>The Windows Update Agent COM API: history, last search/install, reboot state and (on request) a search for pending updates.</summary>
public sealed class WindowsUpdateService
{
    public async Task<WindowsUpdateStatus> StatusAsync(int historyCount, bool includePending, int searchTimeoutSeconds, CancellationToken cancellationToken)
    {
        var status = await Task.Run(() => ReadStatus(Math.Clamp(historyCount, 0, 200)), cancellationToken);
        if (!includePending)
        {
            return status with { PendingNote = "Pending updates were not searched (pass includePending: true; the search can take a minute or two)." };
        }

        // The search contacts Windows Update or WSUS and cannot be cancelled once started, so it runs on its own thread.
        var search = Task.Factory.StartNew(SearchPending, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            var pending = await search.WaitAsync(TimeSpan.FromSeconds(Math.Clamp(searchTimeoutSeconds, 10, 600)), cancellationToken);
            return status with { Pending = pending, PendingNote = pending.Count == 0 ? "No pending updates found." : null };
        }
        catch (TimeoutException)
        {
            return status with { PendingNote = $"The search for pending updates did not finish within {searchTimeoutSeconds} s (it carries on in the background)." };
        }
        catch (COMException ex)
        {
            return status with { PendingNote = $"The search for pending updates failed: {Hresult(ex.HResult)}." };
        }
    }

    internal static string ResultName(int code) => code switch
    {
        0 => "Not started",
        1 => "In progress",
        2 => "Succeeded",
        3 => "Succeeded with errors",
        4 => "Failed",
        5 => "Aborted",
        _ => $"Result {code}",
    };

    private static WindowsUpdateStatus ReadStatus(int historyCount)
    {
        dynamic session = Create("Microsoft.Update.Session");
        dynamic autoUpdate = Create("Microsoft.Update.AutoUpdate");
        dynamic systemInfo = Create("Microsoft.Update.SystemInfo");
        try
        {
            dynamic searcher = session.CreateUpdateSearcher();
            int total = searcher.GetTotalHistoryCount();
            var history = new List<UpdateHistoryEntry>();
            var failed = 0;
            var since = DateTime.Now.AddDays(-30);
            if (total > 0)
            {
                // Read enough history to count recent failures, return the newest historyCount.
                foreach (dynamic entry in searcher.QueryHistory(0, Math.Min(total, Math.Max(historyCount, 100))))
                {
                    int operation = entry.Operation;
                    int result = entry.ResultCode;
                    DateTime date = entry.Date;
                    string title = entry.Title ?? "(no title)";
                    if (operation == 0 && result == 0)
                    {
                        continue; // placeholder entries
                    }

                    if (result is 4 or 5 && date.ToLocalTime() >= since)
                    {
                        failed++;
                    }

                    if (history.Count < historyCount)
                    {
                        int hresult = entry.HResult;
                        history.Add(new UpdateHistoryEntry(date.ToLocalTime(), title, operation == 2 ? "Uninstall" : "Install", ResultName(result),
                            result is 4 or 5 && hresult != 0 ? Hresult(hresult) : null));
                    }
                }
            }

            DateTime? lastSearch = Date(autoUpdate.Results.LastSearchSuccessDate);
            DateTime? lastInstall = Date(autoUpdate.Results.LastInstallationSuccessDate);
            bool reboot = systemInfo.RebootRequired;
            return new WindowsUpdateStatus(lastSearch, lastInstall, reboot, failed, history, null, null);
        }
        catch (COMException ex)
        {
            throw new McpException($"Windows Update could not be read: {Hresult(ex.HResult)}.");
        }
        finally
        {
            Marshal.FinalReleaseComObject(session);
            Marshal.FinalReleaseComObject(autoUpdate);
            Marshal.FinalReleaseComObject(systemInfo);
        }
    }

    private static IReadOnlyList<PendingUpdate> SearchPending()
    {
        dynamic session = Create("Microsoft.Update.Session");
        try
        {
            dynamic searcher = session.CreateUpdateSearcher();
            searcher.Online = true;
            dynamic result = searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'");
            var list = new List<PendingUpdate>();
            foreach (dynamic update in result.Updates)
            {
                var kbs = new List<string>();
                foreach (dynamic kb in update.KBArticleIDs)
                {
                    kbs.Add("KB" + (string)kb);
                }

                var categories = new List<string>();
                foreach (dynamic category in update.Categories)
                {
                    categories.Add((string)category.Name);
                }

                decimal maxSize = update.MaxDownloadSize;
                list.Add(new PendingUpdate(
                    (string)update.Title,
                    kbs.Count == 0 ? null : string.Join(",", kbs),
                    (string?)update.MsrcSeverity,
                    (int)update.InstallationBehavior.RebootBehavior != 0,
                    (bool)update.IsDownloaded,
                    maxSize > 0 ? Math.Round(maxSize / 1024 / 1024, 1) : null,
                    categories));
            }

            return list;
        }
        finally
        {
            Marshal.FinalReleaseComObject(session);
        }
    }

    private static DateTime? Date(object? value) => value is DateTime date && date.Year > 1900 ? date.ToLocalTime() : null;

    private static object Create(string progId) => Activator.CreateInstance(Type.GetTypeFromProgID(progId, throwOnError: true)!)!;

    private static string Hresult(int hresult) => (uint)hresult switch
    {
        0x8024402C => "0x8024402C (cannot reach the update server: proxy or DNS)",
        0x80244022 => "0x80244022 (the update server is unavailable, HTTP 503)",
        0x8024401C => "0x8024401C (the request to the update server timed out)",
        0x80240438 => "0x80240438 (no route to the update service)",
        0x80070005 => "0x80070005 (access denied)",
        0x800F0922 => "0x800F0922 (installation failed: not enough space in the System Reserved partition, or the VPN blocks it)",
        0x80073712 => "0x80073712 (the component store is damaged: DISM /Online /Cleanup-Image /RestoreHealth)",
        var other => $"0x{other:X8}",
    };
}

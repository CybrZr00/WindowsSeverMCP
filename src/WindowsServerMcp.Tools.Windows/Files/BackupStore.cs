using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;

namespace WindowsServerMcp.Tools.Windows.Files;

public sealed record BackupInfo(
    string Id,
    string OriginalPath,
    DateTimeOffset Created,
    long Size,
    string Sha256,
    string Reason,
    string? ApprovalId,
    string? Device);

/// <summary>
/// Copies of files taken before every change or delete, under App_Data\backups\{id}\. App_Data is
/// outside the file tools' reach, so an agent can restore a backup but never edit or remove one.
/// </summary>
public sealed partial class BackupStore(ServerMcpHostInfo host, IOptionsMonitor<ServerMcpOptions> options, TimeProvider time)
{
    private const string ContentFile = "content";
    private const string MetadataFile = "backup.json";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    private string Root => Path.Combine(host.DataDirectory, "backups");

    public BackupInfo Create(string realPath, string reason, string? approvalId, string? device)
    {
        var bytes = TextFileCodec.ReadAllShared(realPath);
        var now = time.GetUtcNow();
        var id = $"{now.UtcDateTime:yyyyMMdd'T'HHmmssfff}-{RandomNumberGenerator.GetHexString(6, lowercase: true)}";
        var directory = Path.Combine(Root, id);
        Directory.CreateDirectory(directory);
        File.WriteAllBytes(Path.Combine(directory, ContentFile), bytes);

        var info = new BackupInfo(id, realPath, now, bytes.Length, TextFileCodec.Sha256(bytes), reason, approvalId, device);
        File.WriteAllText(Path.Combine(directory, MetadataFile), JsonSerializer.Serialize(info, Json));
        Purge(now);
        return info;
    }

    public IReadOnlyList<BackupInfo> List(string? originalPath, int max)
    {
        if (!Directory.Exists(Root))
        {
            return [];
        }

        return Directory.EnumerateDirectories(Root)
            .Select(d => Path.GetFileName(d))
            .Where(IsValidId)
            .OrderDescending(StringComparer.Ordinal)
            .Select(TryRead)
            .OfType<BackupInfo>()
            .Where(b => originalPath is null || string.Equals(b.OriginalPath, originalPath, StringComparison.OrdinalIgnoreCase))
            .Take(Math.Clamp(max, 1, 500))
            .ToList();
    }

    public (BackupInfo Info, byte[] Content) Get(string id)
    {
        if (!IsValidId(id))
        {
            throw new McpException($"'{id}' is not a backup id. Use backups_list to find one.");
        }

        var info = TryRead(id) ?? throw new McpException($"No backup '{id}'.");
        var content = File.ReadAllBytes(Path.Combine(Root, id, ContentFile));
        if (TextFileCodec.Sha256(content) != info.Sha256)
        {
            throw new McpException($"Backup '{id}' is damaged (its content no longer matches its recorded SHA-256).");
        }

        return (info, content);
    }

    private BackupInfo? TryRead(string id)
    {
        try
        {
            return JsonSerializer.Deserialize<BackupInfo>(File.ReadAllText(Path.Combine(Root, id, MetadataFile)), Json);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private void Purge(DateTimeOffset now)
    {
        var cutoff = now.AddDays(-Math.Clamp(options.CurrentValue.Files.BackupRetentionDays, 1, 3650)).UtcDateTime.ToString("yyyyMMdd'T'HHmmssfff", System.Globalization.CultureInfo.InvariantCulture);
        foreach (var directory in Directory.EnumerateDirectories(Root))
        {
            var name = Path.GetFileName(directory);
            if (IsValidId(name) && string.CompareOrdinal(name, cutoff) < 0)
            {
                try
                {
                    Directory.Delete(directory, recursive: true);
                }
                catch (IOException)
                {
                    // best effort
                }
            }
        }
    }

    private static bool IsValidId(string id) => BackupIdPattern().IsMatch(id);

    [GeneratedRegex(@"^\d{8}T\d{9}-[0-9a-f]{6}$")]
    private static partial Regex BackupIdPattern();
}

using System.Text.Json;
using Microsoft.Data.Sqlite;
using static WindowsServerMcp.Core.Storage.ServerMcpDatabase;

namespace WindowsServerMcp.Core.Storage;

/// <summary>A paired device. The key itself is never stored, only its SHA-256 hash.</summary>
public sealed record DeviceRecord(
    string Id,
    string Name,
    string KeyHash,
    string KeyPrefix,
    string OwnerSubject,
    string OwnerName,
    IReadOnlyList<string> Roles,
    DateTimeOffset CreatedUtc,
    DateTimeOffset ExpiresUtc,
    DateTimeOffset? LastUsedUtc,
    string? LastIp,
    string PairedFromIp,
    DateTimeOffset? RevokedUtc,
    string? RevokedReason,
    string? ProtectedRefreshToken,
    DateTimeOffset? RevalidatedUtc)
{
    public bool IsActive(DateTimeOffset now) => RevokedUtc is null && ExpiresUtc > now;
}

public sealed class DeviceStore(ServerMcpDatabase database)
{
    private const string Columns = """
        id, name, key_hash, key_prefix, owner_sub, owner_name, roles, created_utc, expires_utc, last_used_utc, last_ip,
        paired_from_ip, revoked_utc, revoked_reason, refresh_token_protected, revalidated_utc
        """;

    public void Add(DeviceRecord device)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"""
            INSERT INTO devices ({Columns})
            VALUES (@id, @name, @key_hash, @key_prefix, @owner_sub, @owner_name, @roles, @created, @expires, NULL, NULL,
                    @paired_from_ip, NULL, NULL, @refresh, @revalidated)
            """;
        command.Parameters.AddWithValue("@id", device.Id);
        command.Parameters.AddWithValue("@name", device.Name);
        command.Parameters.AddWithValue("@key_hash", device.KeyHash);
        command.Parameters.AddWithValue("@key_prefix", device.KeyPrefix);
        command.Parameters.AddWithValue("@owner_sub", device.OwnerSubject);
        command.Parameters.AddWithValue("@owner_name", device.OwnerName);
        command.Parameters.AddWithValue("@roles", JsonSerializer.Serialize(device.Roles));
        command.Parameters.AddWithValue("@created", Stamp(device.CreatedUtc));
        command.Parameters.AddWithValue("@expires", Stamp(device.ExpiresUtc));
        command.Parameters.AddWithValue("@paired_from_ip", device.PairedFromIp);
        command.Parameters.AddWithValue("@refresh", (object?)device.ProtectedRefreshToken ?? DBNull.Value);
        command.Parameters.AddWithValue("@revalidated", device.RevalidatedUtc is { } r ? Stamp(r) : DBNull.Value);
        command.ExecuteNonQuery();
    }

    public DeviceRecord? FindByKeyHash(string keyHash) => QuerySingle("key_hash = @value", keyHash);

    public DeviceRecord? Get(string id) => QuerySingle("id = @value", id);

    public IReadOnlyList<DeviceRecord> List(bool includeRevoked)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {Columns} FROM devices {(includeRevoked ? string.Empty : "WHERE revoked_utc IS NULL")} ORDER BY created_utc DESC";
        return ReadAll(command);
    }

    /// <summary>
    /// Records use and slides the expiry, at most once per <paramref name="throttle"/> per device
    /// so a busy agent does not write on every request.
    /// </summary>
    public bool Touch(string id, string? ip, DateTimeOffset now, DateTimeOffset newExpiry, TimeSpan throttle)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE devices SET last_used_utc = @now, last_ip = @ip, expires_utc = @expires
            WHERE id = @id AND revoked_utc IS NULL AND (last_used_utc IS NULL OR last_used_utc < @threshold OR last_ip IS NOT @ip)
            """;
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@ip", (object?)ip ?? DBNull.Value);
        command.Parameters.AddWithValue("@now", Stamp(now));
        command.Parameters.AddWithValue("@expires", Stamp(newExpiry));
        command.Parameters.AddWithValue("@threshold", Stamp(now - throttle));
        return command.ExecuteNonQuery() == 1;
    }

    public bool Revoke(string id, string reason, DateTimeOffset now)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE devices SET revoked_utc = @now, revoked_reason = @reason, refresh_token_protected = NULL
            WHERE id = @id AND revoked_utc IS NULL
            """;
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@reason", reason);
        command.Parameters.AddWithValue("@now", Stamp(now));
        return command.ExecuteNonQuery() == 1;
    }

    /// <summary>Active devices whose STS grant was last checked before <paramref name="checkedBefore"/>.</summary>
    public IReadOnlyList<DeviceRecord> DueForRevalidation(DateTimeOffset checkedBefore)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"""
            SELECT {Columns} FROM devices
            WHERE revoked_utc IS NULL AND refresh_token_protected IS NOT NULL
              AND (revalidated_utc IS NULL OR revalidated_utc < @before)
            """;
        command.Parameters.AddWithValue("@before", Stamp(checkedBefore));
        return ReadAll(command);
    }

    /// <summary>
    /// Claims a device for revalidation until <paramref name="leaseUntil"/>. Refresh tokens are
    /// one-time use, so two worker processes must never redeem the same one.
    /// </summary>
    public bool TryLeaseRevalidation(string id, DateTimeOffset now, DateTimeOffset leaseUntil)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE devices SET revalidation_lease_utc = @until
            WHERE id = @id AND revoked_utc IS NULL AND (revalidation_lease_utc IS NULL OR revalidation_lease_utc < @now)
            """;
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@now", Stamp(now));
        command.Parameters.AddWithValue("@until", Stamp(leaseUntil));
        return command.ExecuteNonQuery() == 1;
    }

    public void CompleteRevalidation(string id, string protectedRefreshToken, IReadOnlyList<string> roles, DateTimeOffset now)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE devices SET refresh_token_protected = @refresh, roles = @roles, revalidated_utc = @now, revalidation_lease_utc = NULL
            WHERE id = @id AND revoked_utc IS NULL
            """;
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@refresh", protectedRefreshToken);
        command.Parameters.AddWithValue("@roles", JsonSerializer.Serialize(roles));
        command.Parameters.AddWithValue("@now", Stamp(now));
        command.ExecuteNonQuery();
    }

    public void ReleaseRevalidation(string id)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "UPDATE devices SET revalidation_lease_utc = NULL WHERE id = @id";
        command.Parameters.AddWithValue("@id", id);
        command.ExecuteNonQuery();
    }

    private DeviceRecord? QuerySingle(string where, string value)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {Columns} FROM devices WHERE {where}";
        command.Parameters.AddWithValue("@value", value);
        return ReadAll(command).FirstOrDefault();
    }

    private static List<DeviceRecord> ReadAll(SqliteCommand command)
    {
        var devices = new List<DeviceRecord>();
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            devices.Add(new DeviceRecord(
                Id: reader.GetString(0),
                Name: reader.GetString(1),
                KeyHash: reader.GetString(2),
                KeyPrefix: reader.GetString(3),
                OwnerSubject: reader.GetString(4),
                OwnerName: reader.GetString(5),
                Roles: JsonSerializer.Deserialize<List<string>>(reader.GetString(6)) ?? [],
                CreatedUtc: ParseStamp(reader.GetString(7)),
                ExpiresUtc: ParseStamp(reader.GetString(8)),
                LastUsedUtc: ParseStampOrNull(reader.IsDBNull(9) ? null : reader.GetString(9)),
                LastIp: reader.IsDBNull(10) ? null : reader.GetString(10),
                PairedFromIp: reader.GetString(11),
                RevokedUtc: ParseStampOrNull(reader.IsDBNull(12) ? null : reader.GetString(12)),
                RevokedReason: reader.IsDBNull(13) ? null : reader.GetString(13),
                ProtectedRefreshToken: reader.IsDBNull(14) ? null : reader.GetString(14),
                RevalidatedUtc: ParseStampOrNull(reader.IsDBNull(15) ? null : reader.GetString(15))));
        }

        return devices;
    }
}

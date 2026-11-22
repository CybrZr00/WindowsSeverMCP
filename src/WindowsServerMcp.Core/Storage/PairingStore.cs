using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;
using static WindowsServerMcp.Core.Storage.ServerMcpDatabase;

namespace WindowsServerMcp.Core.Storage;

[JsonConverter(typeof(JsonStringEnumConverter<PairingStatus>))]
public enum PairingStatus
{
    Pending,
    Completed,
    Denied,
    Expired,
    Failed,
}

public sealed record PairingSession(
    string Id,
    string DeviceName,
    string RequestedFromIp,
    string ProtectedDeviceCode,
    string UserCode,
    string VerificationUri,
    string? VerificationUriComplete,
    int IntervalSeconds,
    DateTimeOffset CreatedUtc,
    DateTimeOffset ExpiresUtc,
    DateTimeOffset NextPollUtc,
    PairingStatus Status,
    string? Failure,
    string? DeviceId,
    bool KeyDelivered);

public sealed class PairingStore(ServerMcpDatabase database)
{
    private const string Columns = """
        id, device_name, requested_from_ip, device_code_protected, user_code, verification_uri, verification_uri_complete,
        interval_seconds, created_utc, expires_utc, next_poll_utc, status, failure, device_id, key_delivered
        """;

    public void Add(PairingSession session)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"""
            INSERT INTO pairing_sessions ({Columns})
            VALUES (@id, @name, @ip, @code, @user_code, @uri, @uri_complete, @interval, @created, @expires, @next, @status, NULL, NULL, 0)
            """;
        command.Parameters.AddWithValue("@id", session.Id);
        command.Parameters.AddWithValue("@name", session.DeviceName);
        command.Parameters.AddWithValue("@ip", session.RequestedFromIp);
        command.Parameters.AddWithValue("@code", session.ProtectedDeviceCode);
        command.Parameters.AddWithValue("@user_code", session.UserCode);
        command.Parameters.AddWithValue("@uri", session.VerificationUri);
        command.Parameters.AddWithValue("@uri_complete", (object?)session.VerificationUriComplete ?? DBNull.Value);
        command.Parameters.AddWithValue("@interval", session.IntervalSeconds);
        command.Parameters.AddWithValue("@created", Stamp(session.CreatedUtc));
        command.Parameters.AddWithValue("@expires", Stamp(session.ExpiresUtc));
        command.Parameters.AddWithValue("@next", Stamp(session.NextPollUtc));
        command.Parameters.AddWithValue("@status", session.Status.ToString());
        command.ExecuteNonQuery();
    }

    public PairingSession? Get(string id)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {Columns} FROM pairing_sessions WHERE id = @id";
        command.Parameters.AddWithValue("@id", id);
        using var reader = command.ExecuteReader();
        return reader.Read() ? Read(reader) : null;
    }

    /// <summary>
    /// Claims the right to poll the STS once, no sooner than the agreed interval. Only one caller
    /// (thread or worker process) wins, so the one-time device code is redeemed at most once.
    /// </summary>
    public bool TryClaimPoll(string id, DateTimeOffset now, TimeSpan interval)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE pairing_sessions SET next_poll_utc = @next, interval_seconds = @interval
            WHERE id = @id AND status = 'Pending' AND next_poll_utc <= @now
            """;
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@now", Stamp(now));
        command.Parameters.AddWithValue("@next", Stamp(now + interval));
        command.Parameters.AddWithValue("@interval", (int)interval.TotalSeconds);
        return command.ExecuteNonQuery() == 1;
    }

    public void Complete(string id, string deviceId, string protectedKey)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE pairing_sessions SET status = 'Completed', device_id = @device, key_protected = @key, device_code_protected = ''
            WHERE id = @id AND status = 'Pending'
            """;
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@device", deviceId);
        command.Parameters.AddWithValue("@key", protectedKey);
        command.ExecuteNonQuery();
    }

    public void Finish(string id, PairingStatus status, string failure)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE pairing_sessions SET status = @status, failure = @failure, device_code_protected = ''
            WHERE id = @id AND status = 'Pending'
            """;
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@status", status.ToString());
        command.Parameters.AddWithValue("@failure", failure);
        command.ExecuteNonQuery();
    }

    /// <summary>
    /// Returns the protected key exactly once and erases it. The erase is conditioned on the exact
    /// value read, so of two concurrent callers only the one whose update lands gets the key.
    /// (SQLite's RETURNING reports post-update values, which would always be NULL here.)
    /// </summary>
    public string? TakeKey(string id)
    {
        using var connection = database.Open();
        string? key;
        using (var read = connection.CreateCommand())
        {
            read.CommandText = "SELECT key_protected FROM pairing_sessions WHERE id = @id AND status = 'Completed'";
            read.Parameters.AddWithValue("@id", id);
            key = read.ExecuteScalar() as string;
        }

        if (key is null)
        {
            return null;
        }

        using var erase = connection.CreateCommand();
        erase.CommandText = "UPDATE pairing_sessions SET key_protected = NULL, key_delivered = 1 WHERE id = @id AND key_protected = @key";
        erase.Parameters.AddWithValue("@id", id);
        erase.Parameters.AddWithValue("@key", key);
        return erase.ExecuteNonQuery() == 1 ? key : null;
    }

    /// <summary>Deletes sessions older than <paramref name="olderThan"/> (keys never delivered go with them).</summary>
    public int Purge(DateTimeOffset olderThan)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM pairing_sessions WHERE created_utc < @before";
        command.Parameters.AddWithValue("@before", Stamp(olderThan));
        return command.ExecuteNonQuery();
    }

    private static PairingSession Read(SqliteDataReader reader) => new(
        Id: reader.GetString(0),
        DeviceName: reader.GetString(1),
        RequestedFromIp: reader.GetString(2),
        ProtectedDeviceCode: reader.GetString(3),
        UserCode: reader.GetString(4),
        VerificationUri: reader.GetString(5),
        VerificationUriComplete: reader.IsDBNull(6) ? null : reader.GetString(6),
        IntervalSeconds: reader.GetInt32(7),
        CreatedUtc: ParseStamp(reader.GetString(8)),
        ExpiresUtc: ParseStamp(reader.GetString(9)),
        NextPollUtc: ParseStamp(reader.GetString(10)),
        Status: Enum.Parse<PairingStatus>(reader.GetString(11)),
        Failure: reader.IsDBNull(12) ? null : reader.GetString(12),
        DeviceId: reader.IsDBNull(13) ? null : reader.GetString(13),
        KeyDelivered: reader.GetInt64(14) == 1);
}

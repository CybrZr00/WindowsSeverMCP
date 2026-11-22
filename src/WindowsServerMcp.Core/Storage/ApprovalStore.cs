using Microsoft.Data.Sqlite;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Policy;
using static WindowsServerMcp.Core.Storage.ServerMcpDatabase;

namespace WindowsServerMcp.Core.Storage;

public sealed class ApprovalStore(ServerMcpDatabase database)
{
    private const string Columns = """
        id, code, device_id, device_name, owner_sub, owner_name, client_ip, tool, tier, arguments_hash, arguments_summary,
        title, summary, details, precondition, created_utc, expires_utc, status, decided_utc, decided_by_sub, decided_by_name,
        decided_amr, consumed_utc, outcome, denial_reported
        """;

    public void Add(ApprovalRecord approval)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"""
            INSERT INTO approvals ({Columns}) VALUES
            (@id, @code, @device_id, @device_name, @owner_sub, @owner_name, @client_ip, @tool, @tier, @hash, @args,
             @title, @summary, @details, @precondition, @created, @expires, @status, NULL, NULL, NULL, NULL, NULL, NULL, 0)
            """;
        command.Parameters.AddWithValue("@id", approval.Id);
        command.Parameters.AddWithValue("@code", approval.Code);
        command.Parameters.AddWithValue("@device_id", approval.DeviceId);
        command.Parameters.AddWithValue("@device_name", approval.DeviceName);
        command.Parameters.AddWithValue("@owner_sub", approval.OwnerSubject);
        command.Parameters.AddWithValue("@owner_name", approval.OwnerName);
        command.Parameters.AddWithValue("@client_ip", (object?)approval.ClientIp ?? DBNull.Value);
        command.Parameters.AddWithValue("@tool", approval.Tool);
        command.Parameters.AddWithValue("@tier", approval.Tier.ToString());
        command.Parameters.AddWithValue("@hash", approval.ArgumentsHash);
        command.Parameters.AddWithValue("@args", approval.ArgumentsSummary);
        command.Parameters.AddWithValue("@title", approval.Title);
        command.Parameters.AddWithValue("@summary", approval.Summary);
        command.Parameters.AddWithValue("@details", (object?)approval.Details ?? DBNull.Value);
        command.Parameters.AddWithValue("@precondition", (object?)approval.Precondition ?? DBNull.Value);
        command.Parameters.AddWithValue("@created", Stamp(approval.CreatedUtc));
        command.Parameters.AddWithValue("@expires", Stamp(approval.ExpiresUtc));
        command.Parameters.AddWithValue("@status", approval.Status.ToString());
        command.ExecuteNonQuery();
    }

    public ApprovalRecord? Get(string id) => Query("WHERE id = @id", ("@id", id)).FirstOrDefault();

    /// <summary>The newest request for exactly this device, tool and argument hash.</summary>
    public ApprovalRecord? FindLatest(string deviceId, string tool, string argumentsHash) =>
        Query("WHERE device_id = @device AND tool = @tool AND arguments_hash = @hash ORDER BY created_utc DESC LIMIT 1",
            ("@device", deviceId), ("@tool", tool), ("@hash", argumentsHash)).FirstOrDefault();

    public IReadOnlyList<ApprovalRecord> Recent(int max) => Query($"ORDER BY created_utc DESC LIMIT {Math.Clamp(max, 1, 500)}");

    /// <summary>Records a decision on a still-pending, unexpired request. Only the first decision wins.</summary>
    public bool TryDecide(string id, ApprovalStatus decision, DateTimeOffset now, string bySubject, string byName, string? amr, DateTimeOffset newExpiry)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE approvals SET status = @status, decided_utc = @now, decided_by_sub = @sub, decided_by_name = @name, decided_amr = @amr, expires_utc = @expires
            WHERE id = @id AND status = 'Pending' AND expires_utc > @now
            """;
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@status", decision.ToString());
        command.Parameters.AddWithValue("@now", Stamp(now));
        command.Parameters.AddWithValue("@sub", bySubject);
        command.Parameters.AddWithValue("@name", byName);
        command.Parameters.AddWithValue("@amr", (object?)amr ?? DBNull.Value);
        command.Parameters.AddWithValue("@expires", Stamp(newExpiry));
        return command.ExecuteNonQuery() == 1;
    }

    /// <summary>Uses an approval: Approved to Consumed, once, before it expires.</summary>
    public bool TryConsume(string id, DateTimeOffset now)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "UPDATE approvals SET status = 'Consumed', consumed_utc = @now WHERE id = @id AND status = 'Approved' AND expires_utc > @now";
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@now", Stamp(now));
        return command.ExecuteNonQuery() == 1;
    }

    public void RecordOutcome(string id, string outcome)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "UPDATE approvals SET outcome = @outcome WHERE id = @id";
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@outcome", outcome.Length > 2000 ? outcome[..2000] : outcome);
        command.ExecuteNonQuery();
    }

    /// <summary>Marks a denial as reported to the agent, so the next identical call opens a fresh request.</summary>
    public bool TryMarkDenialReported(string id)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "UPDATE approvals SET denial_reported = 1 WHERE id = @id AND status = 'Denied' AND denial_reported = 0";
        command.Parameters.AddWithValue("@id", id);
        return command.ExecuteNonQuery() == 1;
    }

    private List<ApprovalRecord> Query(string clause, params (string Name, object Value)[] parameters)
    {
        using var connection = database.Open();
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {Columns} FROM approvals {clause}";
        foreach (var (name, value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }

        var result = new List<ApprovalRecord>();
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            result.Add(Read(reader));
        }

        return result;
    }

    private static string? Text(SqliteDataReader reader, int index) => reader.IsDBNull(index) ? null : reader.GetString(index);

    private static ApprovalRecord Read(SqliteDataReader r) => new(
        Id: r.GetString(0),
        Code: r.GetString(1),
        DeviceId: r.GetString(2),
        DeviceName: r.GetString(3),
        OwnerSubject: r.GetString(4),
        OwnerName: r.GetString(5),
        ClientIp: Text(r, 6),
        Tool: r.GetString(7),
        Tier: Enum.Parse<RiskTier>(r.GetString(8)),
        ArgumentsHash: r.GetString(9),
        ArgumentsSummary: r.GetString(10),
        Title: r.GetString(11),
        Summary: r.GetString(12),
        Details: Text(r, 13),
        Precondition: Text(r, 14),
        CreatedUtc: ParseStamp(r.GetString(15)),
        ExpiresUtc: ParseStamp(r.GetString(16)),
        Status: Enum.Parse<ApprovalStatus>(r.GetString(17)),
        DecidedUtc: ParseStampOrNull(Text(r, 18)),
        DecidedBySubject: Text(r, 19),
        DecidedByName: Text(r, 20),
        DecidedAmr: Text(r, 21),
        ConsumedUtc: ParseStampOrNull(Text(r, 22)),
        Outcome: Text(r, 23),
        DenialReported: r.GetInt64(24) == 1);
}

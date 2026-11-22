using System.Data;
using System.Diagnostics;
using System.Globalization;
using Microsoft.Data.SqlClient;
using ModelContextProtocol;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Tools.Sql;

public sealed record SqlColumn(string Name, string Type);

public sealed record SqlResultSet(IReadOnlyList<SqlColumn> Columns, IReadOnlyList<object?[]> Rows, int RowCount, bool Truncated);

public sealed record SqlBatchOutcome(IReadOnlyList<int> RowCounts, IReadOnlyList<SqlResultSet> ResultSets, IReadOnlyList<string> Messages);

/// <summary>Runs batches on an open connection and turns results into JSON-friendly rows.</summary>
public static class SqlRunner
{
    private const int MaxCellChars = 1000;
    private const int MaxBinaryBytes = 32;

    /// <summary>
    /// Runs every batch in order on <paramref name="connection"/> (inside <paramref name="transaction"/> when given),
    /// collecting per-statement row counts (StatementCompleted), result sets (capped) and PRINT/info messages.
    /// </summary>
    public static async Task<SqlBatchOutcome> RunAsync(
        SqlConnection connection,
        SqlTransaction? transaction,
        IReadOnlyList<SqlBatch> batches,
        int timeoutSeconds,
        int maxRowsPerSet,
        CancellationToken cancellationToken,
        bool maskSecrets = true)
    {
        var counts = new List<int>();
        var sets = new List<SqlResultSet>();
        var messages = new List<string>();
        void OnMessage(object sender, SqlInfoMessageEventArgs e) => messages.AddRange(e.Errors.Cast<SqlError>().Select(x => x.Message));
        connection.InfoMessage += OnMessage;
        try
        {
            foreach (var batch in batches)
            {
                await using var command = new SqlCommand(batch.Text, connection, transaction) { CommandTimeout = Math.Clamp(timeoutSeconds, 1, 3600) };
                command.StatementCompleted += (_, e) => counts.Add(e.RecordCount);
                await using var reader = await command.ExecuteReaderAsync(cancellationToken);
                do
                {
                    if (reader.FieldCount > 0)
                    {
                        sets.Add(await ReadSetAsync(reader, maxRowsPerSet, cancellationToken, maskSecrets));
                    }
                }
                while (await reader.NextResultAsync(cancellationToken));
            }
        }
        finally
        {
            connection.InfoMessage -= OnMessage;
        }

        return new SqlBatchOutcome(counts, sets, messages);
    }

    public static async Task<SqlResultSet> ReadSetAsync(SqlDataReader reader, int maxRows, CancellationToken cancellationToken, bool maskSecrets = true)
    {
        var columns = Enumerable.Range(0, reader.FieldCount)
            .Select(i => new SqlColumn(string.IsNullOrEmpty(reader.GetName(i)) ? $"(column {i + 1})" : reader.GetName(i), reader.GetDataTypeName(i)))
            .ToList();
        var masked = columns.Select(c => maskSecrets && SecretRedactor.IsSecretName(c.Name)).ToArray();

        var rows = new List<object?[]>();
        var total = 0;
        while (await reader.ReadAsync(cancellationToken))
        {
            total++;
            if (rows.Count >= maxRows)
            {
                continue; // keep counting
            }

            var row = new object?[reader.FieldCount];
            for (var i = 0; i < row.Length; i++)
            {
                row[i] = reader.IsDBNull(i) ? null : masked[i] ? SecretRedactor.Mask : Convert(reader.GetValue(i));
            }

            rows.Add(row);
        }

        return new SqlResultSet(columns, rows, total, total > rows.Count);
    }

    /// <summary>A short, readable rendering of a SQL error (number, line, message).</summary>
    public static string Describe(SqlException ex) =>
        string.Join(" ", ex.Errors.Cast<SqlError>().Select(e => $"[{e.Number}, line {e.LineNumber}] {e.Message}"));

    /// <summary>Rolls back unless SQL Server already did (a doomed transaction after XACT_ABORT).</summary>
    public static async Task SafeRollbackAsync(SqlTransaction transaction)
    {
        try
        {
            if (transaction.Connection is not null)
            {
                await transaction.RollbackAsync(CancellationToken.None);
            }
        }
        catch (InvalidOperationException)
        {
            // already completed on the server
        }
    }

    private static object? Convert(object value) => value switch
    {
        string s => s.Length > MaxCellChars ? s[..MaxCellChars] + "…" : s,
        byte[] bytes => "0x" + System.Convert.ToHexString(bytes, 0, Math.Min(bytes.Length, MaxBinaryBytes)) + (bytes.Length > MaxBinaryBytes ? "…" : string.Empty),
        DateTime dateTime => dateTime.ToString("o", CultureInfo.InvariantCulture),
        DateTimeOffset dateTimeOffset => dateTimeOffset.ToString("o", CultureInfo.InvariantCulture),
        TimeSpan time => time.ToString("c", CultureInfo.InvariantCulture),
        Guid guid => guid.ToString(),
        double d when double.IsNaN(d) || double.IsInfinity(d) => d.ToString(CultureInfo.InvariantCulture),
        float f when float.IsNaN(f) || float.IsInfinity(f) => f.ToString(CultureInfo.InvariantCulture),
        bool or byte or short or int or long or decimal or double or float => value,
        _ => value.ToString(),
    };
}

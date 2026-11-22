using Microsoft.Data.SqlClient;
using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Sql;

public sealed record SqlDatabaseInfo(
    string Name,
    string State,
    string RecoveryModel,
    int CompatibilityLevel,
    bool ReadOnly,
    string UserAccess,
    decimal? SizeMb,
    DateTimeOffset? LastFullBackup,
    DateTimeOffset? LastLogBackup);

public sealed record SqlDatabaseList(string Connection, string Server, string Version, IReadOnlyList<SqlDatabaseInfo> Databases, string? Note);

public sealed record SqlObjectInfo(string Schema, string Name, string Type, long? Rows, DateTimeOffset Modified);

public sealed record SqlSchemaResult(string Connection, string Database, int Count, bool Truncated, IReadOnlyList<SqlObjectInfo> Objects);

public sealed record SqlColumnInfo(string Name, string Type, bool Nullable, bool Identity, bool Computed, string? Default);

public sealed record SqlIndexInfo(string Name, string Type, bool Unique, bool PrimaryKey, string Columns, string? Included);

public sealed record SqlForeignKeyInfo(string Name, string Columns, string References);

public sealed record SqlTableDescription(
    string Schema,
    string Name,
    string Type,
    long? Rows,
    IReadOnlyList<SqlColumnInfo> Columns,
    IReadOnlyList<SqlIndexInfo> Indexes,
    IReadOnlyList<SqlForeignKeyInfo> ForeignKeys);

public sealed record SqlObjectDefinition(string Name, string? Type, string Definition);

/// <summary>Metadata queries against the system catalog. All user input is passed as parameters.</summary>
public sealed class SqlCatalog(SqlConnectionRegistry connections)
{
    private const int ConnectTimeout = 15;

    public async Task<SqlDatabaseList> DatabasesAsync(string connection, CancellationToken cancellationToken)
    {
        await using var sql = await connections.OpenAsync(connection, forWrite: false, database: null, ConnectTimeout, cancellationToken);
        var (server, version) = await ServerAsync(sql, cancellationToken);

        var databases = new List<SqlDatabaseInfo>();
        await using (var command = new SqlCommand("""
            SELECT d.name, d.state_desc, d.recovery_model_desc, d.compatibility_level, d.is_read_only, d.user_access_desc,
                   CAST(SUM(CAST(mf.size AS bigint)) * 8 / 1024.0 AS decimal(18,1)) AS size_mb
            FROM sys.databases d LEFT JOIN sys.master_files mf ON mf.database_id = d.database_id
            GROUP BY d.name, d.state_desc, d.recovery_model_desc, d.compatibility_level, d.is_read_only, d.user_access_desc
            ORDER BY d.name;
            """, sql))
        await using (var reader = await command.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                databases.Add(new SqlDatabaseInfo(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetByte(3), reader.GetBoolean(4),
                    reader.GetString(5), reader.IsDBNull(6) ? null : reader.GetDecimal(6), null, null));
            }
        }

        var (backups, note) = await BackupsAsync(sql, cancellationToken);
        var merged = databases.Select(d => backups.TryGetValue(d.Name, out var b) ? d with { LastFullBackup = b.Full, LastLogBackup = b.Log } : d).ToList();
        return new SqlDatabaseList(connection, server, version, merged, note);
    }

    public async Task<SqlSchemaResult> SchemaAsync(string connection, string database, string? filter, CancellationToken cancellationToken)
    {
        await using var sql = await connections.OpenAsync(connection, forWrite: false, database, ConnectTimeout, cancellationToken);
        await using var command = new SqlCommand("""
            SELECT TOP (501) s.name, o.name, o.type_desc, o.modify_date,
                   (SELECT SUM(p.rows) FROM sys.partitions p WHERE p.object_id = o.object_id AND p.index_id IN (0, 1)) AS row_count
            FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id
            WHERE o.is_ms_shipped = 0 AND o.type IN ('U', 'V', 'P', 'FN', 'IF', 'TF', 'TR', 'SN')
              AND (s.name + '.' + o.name LIKE @filter OR o.name LIKE @filter)
            ORDER BY o.type_desc, s.name, o.name;
            """, sql);
        command.Parameters.AddWithValue("@filter", string.IsNullOrWhiteSpace(filter) ? "%" : filter.Replace('*', '%'));

        var objects = new List<SqlObjectInfo>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            objects.Add(new SqlObjectInfo(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.IsDBNull(4) ? null : reader.GetInt64(4),
                new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(3), DateTimeKind.Local))));
        }

        var truncated = objects.Count > 500;
        return new SqlSchemaResult(connection, sql.Database, Math.Min(objects.Count, 500), truncated, objects.Take(500).ToList());
    }

    public async Task<SqlTableDescription> DescribeAsync(string connection, string database, string table, CancellationToken cancellationToken)
    {
        await using var sql = await connections.OpenAsync(connection, forWrite: false, database, ConnectTimeout, cancellationToken);
        await using var command = new SqlCommand("""
            DECLARE @id int = OBJECT_ID(@name);
            SELECT s.name, o.name, o.type_desc, (SELECT SUM(p.rows) FROM sys.partitions p WHERE p.object_id = @id AND p.index_id IN (0, 1))
            FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id WHERE o.object_id = @id;

            SELECT c.name, TYPE_NAME(c.user_type_id), c.max_length, c.precision, c.scale, c.is_nullable, c.is_identity, c.is_computed, dc.definition
            FROM sys.columns c LEFT JOIN sys.default_constraints dc ON dc.parent_object_id = c.object_id AND dc.parent_column_id = c.column_id
            WHERE c.object_id = @id ORDER BY c.column_id;

            SELECT i.name, i.type_desc, i.is_unique, i.is_primary_key,
                   STUFF((SELECT ', ' + c.name + CASE WHEN ic.is_descending_key = 1 THEN ' DESC' ELSE '' END
                          FROM sys.index_columns ic JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
                          WHERE ic.object_id = i.object_id AND ic.index_id = i.index_id AND ic.is_included_column = 0
                          ORDER BY ic.key_ordinal FOR XML PATH('')), 1, 2, ''),
                   STUFF((SELECT ', ' + c.name
                          FROM sys.index_columns ic JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
                          WHERE ic.object_id = i.object_id AND ic.index_id = i.index_id AND ic.is_included_column = 1
                          FOR XML PATH('')), 1, 2, '')
            FROM sys.indexes i WHERE i.object_id = @id AND i.type > 0 ORDER BY i.index_id;

            SELECT fk.name,
                   STUFF((SELECT ', ' + COL_NAME(fkc.parent_object_id, fkc.parent_column_id) FROM sys.foreign_key_columns fkc
                          WHERE fkc.constraint_object_id = fk.object_id ORDER BY fkc.constraint_column_id FOR XML PATH('')), 1, 2, ''),
                   OBJECT_SCHEMA_NAME(fk.referenced_object_id) + '.' + OBJECT_NAME(fk.referenced_object_id) + ' (' +
                   STUFF((SELECT ', ' + COL_NAME(fkc.referenced_object_id, fkc.referenced_column_id) FROM sys.foreign_key_columns fkc
                          WHERE fkc.constraint_object_id = fk.object_id ORDER BY fkc.constraint_column_id FOR XML PATH('')), 1, 2, '') + ')'
            FROM sys.foreign_keys fk WHERE fk.parent_object_id = @id;
            """, sql);
        command.Parameters.AddWithValue("@name", table);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            throw new McpException($"No table or view '{table}' in {sql.Database}. Use sql_schema to find it (schema-qualify it, e.g. dbo.Orders).");
        }

        var (schema, name, type, rows) = (reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.IsDBNull(3) ? (long?)null : reader.GetInt64(3));

        await reader.NextResultAsync(cancellationToken);
        var columns = new List<SqlColumnInfo>();
        while (await reader.ReadAsync(cancellationToken))
        {
            columns.Add(new SqlColumnInfo(reader.GetString(0), TypeName(reader.GetString(1), reader.GetInt16(2), reader.GetByte(3), reader.GetByte(4)),
                reader.GetBoolean(5), reader.GetBoolean(6), reader.GetBoolean(7), reader.IsDBNull(8) ? null : reader.GetString(8)));
        }

        await reader.NextResultAsync(cancellationToken);
        var indexes = new List<SqlIndexInfo>();
        while (await reader.ReadAsync(cancellationToken))
        {
            indexes.Add(new SqlIndexInfo(reader.IsDBNull(0) ? "(heap)" : reader.GetString(0), reader.GetString(1), reader.GetBoolean(2), reader.GetBoolean(3),
                reader.IsDBNull(4) ? string.Empty : reader.GetString(4), reader.IsDBNull(5) ? null : reader.GetString(5)));
        }

        await reader.NextResultAsync(cancellationToken);
        var foreignKeys = new List<SqlForeignKeyInfo>();
        while (await reader.ReadAsync(cancellationToken))
        {
            foreignKeys.Add(new SqlForeignKeyInfo(reader.GetString(0), reader.IsDBNull(1) ? string.Empty : reader.GetString(1), reader.IsDBNull(2) ? string.Empty : reader.GetString(2)));
        }

        return new SqlTableDescription(schema, name, type, rows, columns, indexes, foreignKeys);
    }

    public async Task<SqlObjectDefinition> DefinitionAsync(string connection, string database, string name, CancellationToken cancellationToken)
    {
        await using var sql = await connections.OpenAsync(connection, forWrite: false, database, ConnectTimeout, cancellationToken);
        await using var command = new SqlCommand("SELECT OBJECT_DEFINITION(OBJECT_ID(@name)), (SELECT type_desc FROM sys.objects WHERE object_id = OBJECT_ID(@name));", sql);
        command.Parameters.AddWithValue("@name", name);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        await reader.ReadAsync(cancellationToken);
        if (reader.IsDBNull(0))
        {
            throw new McpException(reader.IsDBNull(1)
                ? $"No object '{name}' in {sql.Database}."
                : $"'{name}' ({reader.GetString(1)}) has no readable definition: it is a table, is encrypted, or this login lacks VIEW DEFINITION.");
        }

        return new SqlObjectDefinition(name, reader.IsDBNull(1) ? null : reader.GetString(1), reader.GetString(0));
    }

    internal static async Task<(string Server, string Version)> ServerAsync(SqlConnection sql, CancellationToken cancellationToken)
    {
        await using var command = new SqlCommand("SELECT @@SERVERNAME, CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)), CAST(SERVERPROPERTY('Edition') AS nvarchar(128));", sql);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        await reader.ReadAsync(cancellationToken);
        return (reader.IsDBNull(0) ? sql.DataSource : reader.GetString(0), $"{reader.GetString(1)} ({reader.GetString(2)})");
    }

    /// <summary>Last full and log backup per database from msdb, or a note when msdb cannot be read.</summary>
    internal static async Task<(Dictionary<string, (DateTimeOffset? Full, DateTimeOffset? Log)> Backups, string? Note)> BackupsAsync(SqlConnection sql, CancellationToken cancellationToken)
    {
        var result = new Dictionary<string, (DateTimeOffset?, DateTimeOffset?)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            await using var command = new SqlCommand("""
                SELECT database_name, MAX(CASE WHEN type = 'D' THEN backup_finish_date END), MAX(CASE WHEN type = 'L' THEN backup_finish_date END)
                FROM msdb.dbo.backupset GROUP BY database_name;
                """, sql);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                result[reader.GetString(0)] = (Local(reader, 1), Local(reader, 2));
            }

            return (result, null);
        }
        catch (SqlException ex)
        {
            return (result, $"Backup history unavailable (msdb): {ex.Message}");
        }
    }

    private static DateTimeOffset? Local(SqlDataReader reader, int index) =>
        reader.IsDBNull(index) ? null : new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(index), DateTimeKind.Local));

    private static string TypeName(string type, short maxLength, byte precision, byte scale) => type switch
    {
        "varchar" or "char" or "varbinary" or "binary" => $"{type}({(maxLength == -1 ? "max" : maxLength.ToString(System.Globalization.CultureInfo.InvariantCulture))})",
        "nvarchar" or "nchar" => $"{type}({(maxLength == -1 ? "max" : (maxLength / 2).ToString(System.Globalization.CultureInfo.InvariantCulture))})",
        "decimal" or "numeric" => $"{type}({precision},{scale})",
        "datetime2" or "time" or "datetimeoffset" => $"{type}({scale})",
        _ => type,
    };
}

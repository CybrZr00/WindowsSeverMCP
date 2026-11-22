using System.ServiceProcess;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Secrets;

namespace WindowsServerMcp.Tools.Sql;

public sealed record SqlConnectionInfo(
    string Name,
    string DataSource,
    string? Database,
    string Authentication,
    bool AllowWrites,
    string Source,
    string? Description);

/// <summary>
/// Named SQL Server connections: configured ones, plus read-only "local" connections for the SQL
/// Server instances installed on this machine. Connection strings with passwords are only accepted
/// from the encrypted secret store, never from configuration.
/// </summary>
public sealed class SqlConnectionRegistry(IOptionsMonitor<ServerMcpOptions> options, ISecretStore secrets)
{
    private const string ApplicationName = "WindowsServerMcp";

    public IReadOnlyList<SqlConnectionInfo> List() =>
        All().Select(e => Describe(e.Name, e.Options, e.Source)).OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToList();

    public async Task<SqlConnection> OpenAsync(string name, bool forWrite, string? database, int connectTimeoutSeconds, CancellationToken cancellationToken)
    {
        var entry = All().FirstOrDefault(e => e.Name.Equals(name?.Trim(), StringComparison.OrdinalIgnoreCase));
        if (entry.Name is null)
        {
            var known = string.Join(", ", All().Select(e => e.Name));
            throw new McpException($"No SQL connection named '{name}'. Known: {(known.Length == 0 ? "none (configure ServerMcp:Sql:Connections)" : known)}.");
        }

        if (forWrite && !entry.Options.AllowWrites)
        {
            throw new McpException($"The SQL connection '{entry.Name}' is read-only. Set ServerMcp:Sql:Connections:{entry.Name}:AllowWrites to true to allow sql_execute on it.");
        }

        var builder = Build(entry.Name, entry.Options, forWrite);
        if (!string.IsNullOrWhiteSpace(database))
        {
            if (database.Length > 128)
            {
                throw new McpException("Database names are at most 128 characters.");
            }

            builder.InitialCatalog = database.Trim();
        }

        builder.ConnectTimeout = Math.Clamp(connectTimeoutSeconds, 1, 60);
        var connection = new SqlConnection(builder.ConnectionString);
        try
        {
            await connection.OpenAsync(cancellationToken);
            return connection;
        }
        catch (SqlException ex)
        {
            await connection.DisposeAsync();
            throw new McpException($"Could not connect to '{entry.Name}' ({builder.DataSource}): {ex.Message}");
        }
    }

    private IEnumerable<(string Name, SqlConnectionOptions Options, string Source)> All()
    {
        var configured = options.CurrentValue.Sql.Connections;
        foreach (var (name, connection) in configured)
        {
            yield return (name, connection, "configured");
        }

        if (!options.CurrentValue.Sql.DiscoverLocalInstances)
        {
            yield break;
        }

        foreach (var (name, dataSource) in LocalInstances())
        {
            if (!configured.ContainsKey(name))
            {
                yield return (name, new SqlConnectionOptions
                {
                    ConnectionString = $"Data Source={dataSource};Integrated Security=true;Encrypt=true;TrustServerCertificate=true",
                    AllowWrites = false,
                    Description = "Found on this machine (read-only; configure it to allow writes).",
                }, "discovered");
            }
        }
    }

    /// <summary>"local" for the default instance (MSSQLSERVER), "local-name" for named ones (MSSQL$NAME).</summary>
    internal static IEnumerable<(string Name, string DataSource)> LocalInstances()
    {
        ServiceController[] services;
        try
        {
            services = ServiceController.GetServices();
        }
        catch (InvalidOperationException)
        {
            yield break;
        }

        foreach (var service in services)
        {
            using (service)
            {
                if (service.ServiceName.Equals("MSSQLSERVER", StringComparison.OrdinalIgnoreCase))
                {
                    yield return ("local", ".");
                }
                else if (service.ServiceName.StartsWith("MSSQL$", StringComparison.OrdinalIgnoreCase))
                {
                    var instance = service.ServiceName[6..];
                    yield return ($"local-{instance.ToLowerInvariant()}", $@".\{instance}");
                }
            }
        }
    }

    private SqlConnectionStringBuilder Build(string name, SqlConnectionOptions connection, bool forWrite)
    {
        string? text = null;
        if (forWrite && connection.WriteConnectionStringSecret is { Length: > 0 } writeSecret)
        {
            text = secrets.Find(writeSecret) ?? throw new McpException($"The secret '{writeSecret}' for '{name}' writes is not set (secrets set {writeSecret}).");
        }
        else if (connection.ConnectionStringSecret is { Length: > 0 } readSecret)
        {
            text = secrets.Find(readSecret) ?? throw new McpException($"The secret '{readSecret}' for '{name}' is not set (secrets set {readSecret}).");
        }
        else if (connection.ConnectionString is { Length: > 0 } plain)
        {
            var parsed = Parse(name, plain);
            if (!string.IsNullOrEmpty(parsed.Password))
            {
                throw new McpException($"The connection string for '{name}' in configuration contains a password. Store it as a secret instead and set ConnectionStringSecret.");
            }

            text = plain;
        }

        if (text is null)
        {
            throw new McpException($"The SQL connection '{name}' has no ConnectionString or ConnectionStringSecret.");
        }

        var builder = Parse(name, text);
        builder.ApplicationName = ApplicationName;
        return builder;
    }

    private static SqlConnectionStringBuilder Parse(string name, string text)
    {
        try
        {
            return new SqlConnectionStringBuilder(text);
        }
        catch (ArgumentException ex)
        {
            throw new McpException($"The connection string for '{name}' is not valid: {ex.Message}");
        }
    }

    private SqlConnectionInfo Describe(string name, SqlConnectionOptions connection, string source)
    {
        string dataSource = "(secret)", authentication = "unknown";
        string? database = null;
        try
        {
            var builder = Build(name, connection, forWrite: false);
            dataSource = builder.DataSource;
            database = string.IsNullOrEmpty(builder.InitialCatalog) ? null : builder.InitialCatalog;
            authentication = builder.IntegratedSecurity ? "Windows (this server's app pool account)"
                : builder.Authentication != SqlAuthenticationMethod.NotSpecified ? builder.Authentication.ToString()
                : string.IsNullOrEmpty(builder.UserID) ? "unknown" : $"SQL login {builder.UserID}";
        }
        catch (McpException ex)
        {
            authentication = ex.Message;
        }

        return new SqlConnectionInfo(name, dataSource, database, authentication, connection.AllowWrites, source, connection.Description);
    }
}

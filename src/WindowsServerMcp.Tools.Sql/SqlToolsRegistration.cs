using Microsoft.Extensions.DependencyInjection;
using WindowsServerMcp.Core.Health;

namespace WindowsServerMcp.Tools.Sql;

/// <summary>DI registration for the SQL Server tool set; also the marker type for tool discovery.</summary>
public static class SqlToolsRegistration
{
    public static IServiceCollection AddSqlTools(this IServiceCollection services)
    {
        services.AddSingleton<SqlConnectionRegistry>();
        services.AddSingleton<SqlCatalog>();
        services.AddSingleton<SqlHealthChecker>();
        services.AddSingleton<SqlClassifier.TierResolver>();
        services.AddSingleton<IHealthContributor, SqlHealthContributor>();
        return services;
    }
}

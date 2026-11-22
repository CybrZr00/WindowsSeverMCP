using System.ComponentModel;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Policy;

namespace WindowsServerMcp.Core.Secrets;

[McpServerToolType]
public sealed class SecretTools(ISecretStore secrets)
{
    [McpServerTool(Name = "secrets_list", Title = "Secret names", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Names of the secrets this server holds (DPAPI-encrypted file, configuration, and allowed environment variables such as STS_USER). Values are never returned by any tool; use a name with browser_fill_secret or a SQL connection's secret setting. Store new ones on the server with 'WindowsServerMcp.Host.exe secrets set <name>'.")]
    [RiskTier(RiskTier.Read)]
    public IReadOnlyList<string> List() => secrets.Names();
}

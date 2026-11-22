# Windows Server MCP

A remote [Model Context Protocol](https://modelcontextprotocol.io) server for administering Windows servers.
It is hosted in IIS (or as a Windows service), so Claude or any other MCP client can answer
"is everything running, and do the logs show problems?" and then act on what it finds,
within guard rails.

The full design and phase plan is in [docs/plan.md](docs/plan.md).

## Status

| Phase | Scope | State |
|---|---|---|
| 0 | Foundation: stateless MCP endpoint, IP allow list, device-key auth seam, audit, risk-tier policy, IIS `web.config`, installer | **done** |
| 1 | Device-flow pairing against the STS, device store, `/devices` page | next (needs the STS client, see below) |
| 2 | Services, event logs, CPU/memory/disks, `server_health` | **done** |
| 3 | IIS sites, app pools, worker processes, W3C logs, ASP.NET Core stdout, config, certificates | **done** |
| 4 | Approval page (fresh STS login), file/config read and edit with backups | planned |
| 5 | SQL (ScriptDom-classified, approval-gated writes) | planned |
| 6 | Server-side browser (Playwright) | planned |
| 7 | PowerShell, scheduled tasks, desktop automation (WindowsMCP parity) | planned |

## Security model

Every request goes through the same pipeline:

```
IP allow list → device key (Bearer smcp_…) → MCP (stateless) → tool gateway [tier → policy → audit] → tool
```

- **IP allow list.** Loopback and the server's own *private* NIC subnets are allowed by default, plus
  any configured ranges. Public NIC subnets are never auto-allowed. Any other address gets a 403
  before authentication runs.
- **Device keys.** `Authorization: Bearer smcp_…`. Only a SHA-256 hash is stored. Until pairing lands
  (Phase 1), development keys are accepted **from loopback only**. There is deliberately no OAuth
  discovery endpoint: Claude Code ignores configured headers when a server advertises one.
- **Risk tiers.** Every tool declares one of four tiers, and a unit test enforces that:

  | Tier | Examples | Default policy |
  |---|---|---|
  | Read | `server_health`, `services_list`, `iis_logs_summary` | runs |
  | Operate | `service_restart`, `iis_app_pool_recycle` | runs, audited |
  | Write | `service_set_start_type`, config edits, SQL writes | needs approval (blocked until Phase 4) |
  | Destructive | deletes, `DROP`, arbitrary PowerShell | needs approval (blocked until Phase 4) |

  A tool without a tier is treated as Destructive. `ServerMcp:Policy` adds a read-only kill switch,
  per-tool overrides and a disabled-tools list.
- **Self-protection.** The server will not stop W3SVC or WAS while hosted in IIS, or its own service
  when running as a Windows service. It will not stop or recycle its own app pool or site, or touch
  services in `ProtectedServices`.
- **Audit.** Every call is written to `App_Data/logs/audit-*.log`, blocked calls included. Each entry
  records the device, the user, the client IP, the tier, the outcome, the duration and a hash of the
  arguments. Secret-looking argument values are masked.

## Tools (27)

- **Health:** `server_health` (start here)
- **System:** `server_info`, `system_resources`, `processes_top`, `certificates_list`
- **Services:** `services_list`, `service_get`, `service_start`, `service_stop`, `service_restart`, `service_set_start_type`
- **Event logs:** `eventlog_summary`, `eventlog_query`, `eventlog_list_logs`
- **IIS:**
  - Inventory: `iis_sites_list`, `iis_site_get`, `iis_app_pools_list`, `iis_worker_processes`
  - Control: `iis_site_start`/`stop`, `iis_app_pool_start`/`stop`/`recycle`
  - Logs and config: `iis_logs_summary`, `iis_logs_query`, `iis_aspnetcore_stdout_log`, `iis_config_get`

## Develop

Requires the .NET 10 SDK.

```powershell
dotnet build
```

```powershell
dotnet test
```

Run locally with a loopback-only development key:

```powershell
dotnet run --project src/WindowsServerMcp.Host -- devkey new
```

```powershell
dotnet user-secrets --project src/WindowsServerMcp.Host set "ServerMcp:Auth:DevKeyHashes:0" "<hash>"
```

```powershell
dotnet run --project src/WindowsServerMcp.Host --launch-profile http
```

```powershell
claude mcp add --transport http local-server http://localhost:5285/mcp --header "Authorization: Bearer <key>"
```

Service control, the Security log and IIS configuration need the process to run elevated.
Run the console host from an elevated terminal to try those tools.

## Deploy to a server

1. Install the IIS role and the [.NET 10 Hosting Bundle](https://dotnet.microsoft.com/download/dotnet/10.0) on the server.
2. Build the package on your machine:

   ```powershell
   .\deploy\Publish-WindowsServerMcp.ps1
   ```

   This produces `artifacts\WindowsServerMcp-<version>.zip`.
3. Copy the zip to the server and extract it. Then, from an elevated PowerShell:

   ```powershell
   .\Install-WindowsServerMcp.ps1 -CertificateThumbprint <thumbprint> -HostName web01.example.local
   ```

   The script:
   - creates the `svc-servermcp` account (local Administrators);
   - creates an app pool with No Managed Code, AlwaysRunning, no idle timeout and the user profile loaded;
   - creates an HTTPS site on port 8443;
   - locks down `App_Data`;
   - registers an Event Log source;
   - adds a firewall rule limited to `LocalSubnet` (change it with `-FirewallRemoteAddress`).

   Re-run the script to update in place. It leaves `App_Data` and `appsettings.Production.json` untouched.
4. Edit `appsettings.Production.json` on the server to add allowed client ranges and adjust the policy.

If the servers use a private CA, set `NODE_EXTRA_CA_CERTS` on the client so Claude Code trusts the certificate.

## STS setup for pairing (Phase 1)

In the STS admin (`https://idadmin.digital-jeeves.co.uk`):

- **Client `windows-server-mcp`:**
  - grants `device_code` and `authorization_code`, with PKCE required;
  - a client secret;
  - scopes `openid profile roles offline_access`;
  - offline access allowed;
  - `AlwaysIncludeUserClaimsInIdToken`;
  - redirect URI `https://<server>:8443/signin-oidc` for each server;
  - device code lifetime 300 s.
- **Role:** `ServerMcpAdmin`, assigned to your user. Your account should have 2FA enabled, because the
  approval flow forces a fresh login.

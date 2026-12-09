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
| 1 | Device-flow pairing against the STS, device store, daily re-check, `/devices` page, encrypted secret store | **done** |
| 2 | Services, event logs, CPU/memory/disks, `server_health` | **done** |
| 3 | IIS sites, app pools, worker processes, W3C logs, ASP.NET Core stdout, config, certificates | **done** |
| 4 | Approvals (fresh STS login with 2FA), file and config read/edit with diffs and backups | **done** |
| 5 | SQL Server: catalog, read-only queries, approval-gated writes (ScriptDom-classified, dry run with row counts), health | **done** |
| 6 | Server-side browser (Playwright + Edge): allow-listed hosts, approved sessions for clicking and typing, secrets typed by name | **done** |
| 7 | PowerShell (checked read-only, or approved), scheduled tasks, firewall, Windows Update, software, network diagnostics, desktop automation through a per-session agent | **done** |

## Security model

Every request goes through the same pipeline:

```
IP allow list → device key (Bearer smcp_…) → MCP (stateless) → tool gateway [tier → policy → audit] → tool
```

- **IP allow list.** Loopback and the server's own *private* NIC subnets are allowed by default, plus
  any configured ranges. Public NIC subnets are never auto-allowed. Any other address gets a 403
  before authentication runs.
- **Device keys.** `Authorization: Bearer smcp_…`, issued by pairing (below). Only a SHA-256 hash is
  stored. Every request is checked against the device store, so a revocation takes effect at once.
  A key expires after 90 days without use. Loopback-only development keys are still available
  for local testing. There is deliberately no OAuth discovery endpoint: Claude Code ignores
  configured headers when a server advertises one.
- **Pairing (device flow).**
  1. You start pairing from the client machine.
  2. The server asks the STS for a device code.
  3. You approve it at the STS with your normal login and 2FA.
  4. The server checks that you hold the `ServerMcpAdmin` role, then hands the key over once, only to
     the IP that started the pairing.
- **Daily re-check.** Once a day the server redeems each device's refresh token. If the account is
  disabled, the grant is revoked, or the role is removed, the device is revoked. An STS outage only
  defers the check.
- **Device management.** `/devices` lists and revokes devices. It needs a fresh STS sign-in
  (`prompt=login`) by someone with the role. Pairings, revocations, approvals and denials are written
  to the Windows Application log (source `WindowsServerMcp`, events 1001-1006).
- **Risk tiers.** Every tool declares one of four tiers, and a unit test enforces that:

  | Tier | Examples | Default policy |
  |---|---|---|
  | Read | `server_health`, `services_list`, `iis_logs_summary` | runs |
  | Operate | `service_restart`, `iis_app_pool_recycle`, `scheduled_task_run`, `browser_click` (within an approved browser session) | runs, audited |
  | Write | `appsettings_set`, `iis_app_pool_set`, `service_set_config`, `config_set_json_value`, `fs_write`, `service_set_start_type`, `sql_execute` with INSERT/UPDATE…WHERE, `fs_read` with `revealSecrets`, `scheduled_task_set_enabled`, `firewall_rule_add`, `browser_session_start` | needs approval |
  | Destructive | `fs_delete`, `sql_execute` with DELETE/DROP/TRUNCATE/ALTER/dynamic SQL, `powershell_run`, `firewall_rule_remove`, `service_create`, `service_delete`, `iis_site_binding_remove` | needs approval |

  A tool without a tier is treated as Destructive. Some Write tools need the Destructive approval for
  particular arguments: an app pool or service set to run as LocalSystem, a new service program, or a
  service recovery action that runs a command. `ServerMcp:Policy` adds a read-only kill switch,
  per-tool overrides and a disabled-tools list.
- **Approvals.** The first call to a Write or Destructive tool changes nothing:
  1. The server dry-runs the tool (only tools built to dry-run; any other tool is never run early)
     and freezes the preview, usually a diff, together with a hash of the arguments.
  2. The agent gets an approval link and hands it to you.
  3. At `/approve/{id}` you see exactly what will change. Approving needs all of the following:
     - an STS login made within the last 5 minutes;
     - your own account (the person who paired the device);
     - a sign-in the STS reports as 2FA (`amr` = `mfa`).

     Deny always works.
  4. The agent then repeats the identical call, and it runs once. Different arguments need a new
     approval. If the target changed after the preview, the call is refused.
- **Files.** The file tools only reach these folders:
  - IIS site folders and log folders;
  - `%SystemDrive%\inetpub`;
  - `ServerMcp:Files:AllowedRoots`.

  Paths are checked after resolving junctions and symlinks. UNC paths, device paths and alternate data
  streams are refused, and so are private-key files (`*.pfx`, `*.key`, …) and the MCP's own folders.
  Secrets are masked when files are read. Every change keeps the file's encoding, BOM and line
  endings, is written atomically, must still parse (JSON/XML), and is backed up under
  `App_Data\backups` first.
- **SQL.** Every statement is parsed with Microsoft's T-SQL parser (ScriptDom) and classified,
  including statements nested in IF/BEGIN/TRY blocks:
  - **Read:** SELECT.
  - **Write:** INSERT, UPDATE with a WHERE, CREATE, and EXEC of a named procedure.
  - **Destructive:** DELETE, DROP, TRUNCATE, ALTER, GRANT, KILL, RESTORE, dynamic SQL, `xp_cmdshell`,
    and UPDATE without a WHERE.
  - **Rejected:** anything that doesn't parse. Anything unrecognised counts as Destructive.

  `sql_query` only accepts Read SQL, and even that runs in a transaction that is always rolled back.
  `sql_execute` works like this:
  1. It dry-runs the batch in a transaction that is rolled back, so the approval shows the SQL and the
     row counts.
  2. After approval it runs again in a transaction and commits only if the row counts still match.
     If you approved "14 rows" and it would now touch 1,400, nothing is committed.

  BEGIN/COMMIT/ROLLBACK inside the batch are refused. Columns with secret-looking names are masked in
  results.
- **PowerShell.** Scripts never run inside the server: each one gets a fresh Windows PowerShell 5.1 process,
  killed at its timeout. Variables named in `SecretsFromEnvironment` are removed from its environment, and the
  values of every known secret are masked in its output.
  - **`powershell_run_readonly`** needs no approval. PowerShell's own parser checks the script against an allow
    list. Commands must be read-only cmdlets (`Get-Service`, `Get-WinEvent`, `Get-CimInstance`,
    `Get-NetTCPConnection`, `Get-ScheduledTask`, …) or pipeline helpers, or a few read-only programs (`netstat`,
    `whoami`, `ipconfig /all`). Refused: `Get-Content` and other file or registry reads, `-ComputerName`, most
    `$env:` variables, .NET method calls except string, date and maths helpers, functions, splatting and
    redirection to files. Anything the checker does not recognise is refused. The script then runs in
    ConstrainedLanguage mode as a second barrier.
  - **`powershell_run`** runs any script, but always needs approval. The approver sees the exact script and the
    commands it uses.
- **Desktop.** A small agent starts, elevated, when a member of Administrators signs in. It listens on
  `\\.\pipe\WindowsServerMcp.Desktop.<session>`.
  - **Who can connect:** the pipe lets in only SYSTEM and Administrators, and denies network logons.
  - **Who the server trusts:** it only talks to the pipe if the process serving it is the installed agent
    executable running in that session. A program that grabbed the name first never receives a command or a
    keystroke.
  - **Control:** listing sessions needs nothing. Everything else needs an approved `desktop_session_start`
    for that session (fresh 2FA sign-in, at most `Desktop:MaxSessionMinutes`). Control ends early if another
    person takes over that session ID.
  - **The person at the desktop** sees a shield icon and a notice when control starts, and can pause or exit
    from the tray.
- **Browser.** A headless Edge runs on the server for admin UIs that only answer there, such as the STS admin.
  - **Where it can go:** pages on loopback or `Browser:AllowedHosts`, over http(s) only.
  - **This server's own pages:** `/approve`, `/pair`, `/devices` and `/mcp` are refused under any name for this
    machine. The host also returns 403 to any request carrying the browser's per-process User-Agent marker,
    so the browser can never approve the agent's own actions. The STS device-approval page is refused too.
  - **Clicking and typing:** reading needs nothing, but clicking and typing need an approved
    `browser_session_start`, which you approve once with 2FA. When the approved time ends, the browser
    is closed and its sign-ins are gone.
  - **Secrets:** `browser_fill_secret` types a named secret (`STS_USER`, `STS_PASSWORD`). It only types
    secrets listed in `Browser:FillableSecrets`, on the hosts listed for each. The value is masked in
    everything returned, and blacked out in screenshots.
- **Self-protection.** The server will not stop W3SVC or WAS while hosted in IIS, or its own service
  when running as a Windows service. It will not stop, recycle or reconfigure its own app pool or site,
  or touch its own settings files. Those services, and any in `ProtectedServices`, can't be stopped,
  disabled, killed or deleted, and keep their account, program, dependencies and recovery command.
- **Accounts.** App pools and services that run as a user account get the password from a stored
  secret, named in the call (`passwordSecret`). No tool takes a password, and the MCP's own STS secret
  is refused.
- **Audit.** Every call is written to `App_Data/logs/audit-*.log`, blocked calls included. Each entry
  records the device, the user, the client IP, the tier, the outcome, the duration and a hash of the
  arguments. Secret-looking argument values are masked.

## Tools (113)

- **Desktop (agent in an administrator's session):**
  - `desktop_sessions` (no approval)
  - Control (approved per session): `desktop_session_start`, `desktop_session_end`
  - See: `desktop_screenshot`, `desktop_windows`, `desktop_ui_tree`
  - Act: `desktop_ui_click`, `desktop_ui_set_value`, `desktop_click`, `desktop_type`, `desktop_key`, `desktop_scroll`, `desktop_window_focus`, `desktop_window_state`, `desktop_launch`
- **Server browser:**
  - Read: `browser_navigate`, `browser_snapshot`, `browser_get_text`, `browser_screenshot`, `browser_back`, `browser_wait_for`, `browser_status`, `browser_close`
  - Interact (approved session): `browser_session_start`, `browser_click`, `browser_type`, `browser_select`, `browser_press_key`, `browser_fill_secret`
  - Secrets: `secrets_list` (names only)
- **SQL Server:**
  - Catalog: `sql_connections_list`, `sql_databases_list`, `sql_schema`, `sql_describe_table`, `sql_object_definition`
  - Query and change: `sql_query`, `sql_execute`
  - Health: `sql_health`

- **PowerShell:** `powershell_run_readonly` (checked, no approval), `powershell_run` (approval)
- **Scheduled tasks:** `scheduled_tasks_list`, `scheduled_task_get`, `scheduled_task_run`, `scheduled_task_stop`, `scheduled_task_set_enabled`
- **Firewall:** `firewall_status`, `firewall_rules_list`, `firewall_rule_set_enabled`, `firewall_rule_add`, `firewall_rule_remove`
- **Network:** `network_connections`, `network_config`, `net_ping`, `net_port_test`, `net_dns_resolve`, `net_http_check`
- **Inventory:** `software_list`, `windows_updates`
- **Health:** `server_health` (start here; includes failed scheduled tasks and Windows Update)
- **Devices and approvals:** `devices_list`, `approval_wait`
- **Files:**
  - Read: `fs_list`, `fs_read`, `fs_tail`, `fs_search`
  - Change: `fs_write`, `fs_replace_text`, `fs_delete`
  - Backups: `backups_list`, `backup_restore`
- **Config:**
  - Read: `config_read`, `appsettings_effective`
  - Change: `appsettings_set` (by site and key, in the file that wins), `config_edit_json` (several keys in any allowed JSON file), `config_set_json_value`
- **System:** `server_info`, `system_resources`, `processes_top`, `certificates_list`
- **Services:**
  - Read and control: `services_list`, `service_get`, `service_start`, `service_stop`, `service_restart`
  - Configure: `service_set_start_type`, `service_set_config`, `service_set_recovery`
  - Create and remove: `service_create`, `service_delete`, and `service_kill` for one that hangs
- **Event logs:** `eventlog_summary`, `eventlog_query`, `eventlog_list_logs`
- **IIS:**
  - Inventory: `iis_sites_list`, `iis_site_get`, `iis_app_pools_list`, `iis_worker_processes`
  - Control: `iis_site_start`/`stop`, `iis_app_pool_start`/`stop`/`recycle`
  - Logs and config: `iis_logs_summary`, `iis_logs_query`, `iis_httperr_log`, `iis_aspnetcore_stdout_log`, `iis_config_get`
  - Configure: `iis_app_pool_set`, `iis_aspnetcore_set`, `iis_app_offline`
  - Bindings: `iis_site_binding_add`, `iis_site_binding_set_certificate`, `iis_site_binding_remove`

## Develop

Requires the .NET 10 SDK.

```powershell
dotnet build
```

```powershell
dotnet test
```

For pairing on a dev box, put the STS client secret in user-secrets:

```powershell
$s = Read-Host -AsSecureString 'STS client secret'; dotnet user-secrets --project src/WindowsServerMcp.Host set "ServerMcp:Sts:ClientSecret" ([Net.NetworkCredential]::new('', $s).Password)
```

Or run locally with a loopback-only development key:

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
3. Copy the whole zip to the server and extract it into an empty folder. The installer cannot run on its own: it
   installs the `app` folder next to it. From an elevated PowerShell in that folder:

   ```powershell
   .\Install-WindowsServerMcp.ps1 -CertificateThumbprint <thumbprint> -HostName web01.example.local
   ```

   Leave out `-CertificateThumbprint` to get a list of the usable certificates on the server. `-HostName`
   is optional: with it the site only answers for that name (SNI), and the certificate must cover it (in
   its Subject Alternative Names, or in its common names if it has none; browsers refuse a certificate
   without Subject Alternative Names, but Claude Code accepts it).

   Before it changes anything, the script checks the certificate and that no other program or site uses the
   port. Then it:
   - creates the `svc-servermcp` account (local Administrators);
   - creates an app pool with No Managed Code, AlwaysRunning, no idle timeout and the user profile loaded;
   - creates an HTTPS site on port 8443, and binds the certificate in http.sys;
   - locks down `App_Data`;
   - registers an Event Log source;
   - adds a firewall rule limited to `LocalSubnet` (change it with `-FirewallRemoteAddress`).

   Last, it runs `Test-WindowsServerMcp.ps1`, which connects to the site from the server the way a browser
   would. The install fails if the wrong certificate is served or the app does not answer. Run that script
   yourself any time to check the site; it changes nothing.

   Re-run the installer to update in place. Settings you do not pass again (port, host name, certificate,
   firewall addresses, desktop agent) keep their current values. It leaves `App_Data` and
   `appsettings.Production.json` untouched. It manages only the site's HTTPS binding on its port: other
   HTTPS bindings you added to the site (another host name or port, for example one a proxy forwards to)
   are kept, with their certificates. If the site has several and none is on 8443, pass `-Port`.
4. Edit `appsettings.Production.json` on the server to add allowed client ranges and adjust the policy.
5. Store the STS client secret, encrypted with machine DPAPI under `App_Data`. From an elevated prompt
   in the install folder:

   ```powershell
   .\WindowsServerMcp.Host.exe secrets set sts-client-secret
   ```

   It prompts for the value. Then recycle the app pool.

If the servers use a private CA, set `NODE_EXTRA_CA_CERTS` on the client so Claude Code trusts the certificate.

### SQL Server connections

Local SQL Server instances are found automatically, as read-only connections named `local` or
`local-<instance>`. They use Windows authentication as the app pool account, which the installer
creates as the local user `<SERVER>\svc-servermcp` (not an `IIS APPPOOL\...` name). Give it read
access only; it doesn't need any server role. In SSMS:

```sql
CREATE LOGIN [WEB01\svc-servermcp] FROM WINDOWS;
GRANT VIEW SERVER STATE TO [WEB01\svc-servermcp];    -- blocking and long-running requests
GRANT VIEW ANY DEFINITION TO [WEB01\svc-servermcp];  -- database file sizes (metadata, not data)
USE msdb;                                            -- backup and Agent job history
CREATE USER [WEB01\svc-servermcp] FOR LOGIN [WEB01\svc-servermcp];
ALTER ROLE db_datareader ADD MEMBER [WEB01\svc-servermcp];
```

Then map the login into each database it should read, with `db_datareader`.

To allow writes, or to use a SQL login, configure the connection in `appsettings.Production.json`.
Connection strings with passwords are refused in config. Store them as a secret instead:

```json
"Sql": { "Connections": {
  "shop": { "ConnectionString": "Server=.;Database=Shop;Integrated Security=true;TrustServerCertificate=true", "AllowWrites": true },
  "crm":  { "ConnectionStringSecret": "sql-crm", "WriteConnectionStringSecret": "sql-crm-writer", "AllowWrites": true }
} }
```

```powershell
.\WindowsServerMcp.Host.exe secrets set sql-crm
```

### Desktop agent

The desktop tools need an agent in the administrator's session, and most servers do not need them. With
`-InstallDesktopAgent`, the installer registers the scheduled task "WindowsServerMcp Desktop Agent", which
starts `DesktopAgent\WindowsServerMcp.DesktopAgent.exe` for each administrator who signs in. The agent needs
the [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0), which the Hosting Bundle
does not include; the installer refuses `-InstallDesktopAgent` without it. `-RemoveDesktopAgent` removes the
task. Administrators already signed in get an agent at their next sign-in. Locked or disconnected sessions cannot
be captured or driven, and UAC prompts and the lock screen are out of reach.

### Server browser

The browser uses the installed Microsoft Edge, in headless mode. A server without Edge can use Playwright's
Chromium instead. Install it from an elevated prompt in the install folder (into `App_Data\browsers`), then set
`ServerMcp:Browser:Channel` to `chromium`:

```powershell
.\WindowsServerMcp.Host.exe browser install
```

For the STS admin, give the app pool the sign-in it should use. Either set the `STS_USER` and
`STS_PASSWORD` machine environment variables, which the server reads because
`ServerMcp:SecretsFromEnvironment` lists them (run `iisreset` afterwards, because IIS caches the
environment), or store them as secrets with lower-case names and list those under `Browser:FillableSecrets`. Use an STS account **without** `ServerMcpAdmin`. If that account
has 2FA, the sign-in stops at the 2FA prompt.

`AllowedHosts` in `appsettings.Production.json` merges with `appsettings.json` by position, so keep the two STS
hosts first and add yours after them.

## Pair a device

From the machine the agent runs on, either open `https://<server>:8443/pair` in a browser, or run:

```powershell
.\tools\Pair-WindowsServerMcp.ps1 -Server https://<server>:8443 -AddToClaudeCode
```

Approve the code at the STS. The script then registers the server with Claude Code; without
`-AddToClaudeCode` it prints the key and a `.mcp.json` snippet for other clients. Pair once per
server. Revoke devices at `https://<server>:8443/devices`.

## STS setup

In the STS admin (`https://idadmin.digital-jeeves.co.uk`):

- **Client `windows-server-mcp`:**
  - grants `device_code` and `authorization_code`, with PKCE required;
  - a client secret;
  - scopes `openid profile roles offline_access`;
  - offline access allowed;
  - `AlwaysIncludeUserClaimsInIdToken`; otherwise roles are read from userinfo;
  - redirect URI `https://<server>:8443/signin-oidc` for each server, plus `https://localhost:8443/signin-oidc` for development;
  - device code lifetime 300 s.
- **Refresh tokens:** use `RefreshTokenExpiration = Sliding` with a sliding lifetime of at least a few days
  (the server refreshes daily). Set `AbsoluteRefreshTokenLifetime` to `0` or to at least the device key
  lifetime (90 days). IdentityServer's default is an absolute 30 days. With that default, every device
  is revoked a month after pairing, with `invalid_grant`. `OneTimeOnly` usage is fine, because the server
  keeps the rotated token.
- **Role:** `ServerMcpAdmin`, assigned to your user. Your account should have 2FA enabled, because
  admin sign-in forces a fresh login.

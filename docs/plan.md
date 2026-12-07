# Windows Server MCP — project plan

## Context

You administer several Windows servers and want any agent (Claude Code or another MCP client) to reach them through one remote MCP server on each box. It would be hosted in IIS and secured by:

- **device-flow pairing** against your STS (`https://login.digital-jeeves.co.uk`, IdentityServer4: it supports `device_code`, `authorization_code`+PKCE, `refresh_token`, introspection and revocation; it has no dynamic client registration and no CIBA);
- an **IP allow list** (loopback and the local network by default);
- a **2FA approval step** for write and destructive actions.

The daily use is "is everything running, do the logs show problems?". It is followed by reading config, sometimes editing appsettings, SQL work, and a server-side browser for localhost-only admin UIs (STS admin at `$STS_ADMIN` = `https://idadmin.digital-jeeves.co.uk`). The long-term goal is parity with WindowsMCP-style desktop control.

**Decisions taken:**
- **Pairing:** an MCP-issued per-device key (a static `Authorization: Bearer` header).
- **2FA:** an MCP approval page with a forced fresh STS login.
- **Privileges:** a single app whose app pool runs as a dedicated local admin account, with privileged code behind interfaces.
- **Approval tiers:** approval for Write and Destructive tiers; Operate (restart/recycle) is audited only.

**Current repo state:** an empty `net10.0` class library, `WindowsSeverMCP/WindowsSeverMCP.csproj`, inside `WindowsSeverMCP.slnx`. SDK 10.0.404 is installed. I'll replace it with the layout below and fix the "Sever" typo in project names. The repo folder stays as is.

## Architecture

```
Agent (Claude Code etc.) --HTTPS + Bearer smcp_…--> IIS site :8443 (in-process ANCM)
                                                    └─ WindowsServerMcp.Host (ASP.NET Core, net10.0)
   pipeline:  IP allow list → DeviceKey auth → MCP (stateless) → CallToolFilter[audit → policy/approval] → tool
   side endpoints: /pair (device flow), /approve/{id} + /devices (OIDC cookie login), /healthz (loopback)
   storage: App_Data/servermcp.db (SQLite: devices, pairings, approvals, audit) + Windows Event Log source
```

- **MCP SDK:** `ModelContextProtocol.AspNetCore` v2.x with `HttpServerSessionMode.Stateless`. This makes it safe across app-pool recycles and needs no sticky sessions. It means no server→client elicitation, which is fine because approvals are out of band. Tools are declared with `[McpServerToolType]`/`[McpServerTool]` and the SDK annotations (`ReadOnly`, `Destructive`, `Idempotent`), so clients can auto-allow read-only tools.
- **Same binary, two hosts:** IIS (the default), or a Windows Service via `UseWindowsService()` + Kestrel. That second mode is break-glass for when IIS is the thing that's broken.
- **Interfaces for privileged work:** `IServiceManager`, `IIisManager`, `IEventLogReader`, `IFileGateway`, `ISqlGateway`, `IBrowserHost`, `ISecretStore`. These let the work move to a broker service later (needed anyway for desktop automation, see Phase 7) without changing the tools.

### Solution layout

```
WindowsServerMcp.slnx
src/WindowsServerMcp.Host/          Program.cs, web.config, Pages/ (Pair, Approve, Devices), auth handlers, endpoints
src/WindowsServerMcp.Core/          options, policy + RiskTier, approvals, audit, IP allow list, secrets, redaction, SQLite store (EF Core Sqlite)
src/WindowsServerMcp.Tools.Windows/ system, services, event log, processes, certificates, files/config, server_health
src/WindowsServerMcp.Tools.Iis/     Microsoft.Web.Administration 11.1.0, W3C log parser
src/WindowsServerMcp.Tools.Sql/     Microsoft.Data.SqlClient + Microsoft.SqlServer.TransactSql.ScriptDom
src/WindowsServerMcp.Tools.Browser/ Microsoft.Playwright
tests/WindowsServerMcp.Tests/       xUnit unit tests
tests/WindowsServerMcp.IntegrationTests/  WebApplicationFactory + ModelContextProtocol client
deploy/Install-WindowsServerMcp.ps1, Update-WindowsServerMcp.ps1, appsettings.Production.sample.json
```

## Security design

**IP allow list** is the first middleware, and it applies to every endpoint, `/pair` and `/approve` included.
- **Defaults:** `127.0.0.0/8` and `::1`, plus the subnets of the server's own NICs, but only where those subnets are private (RFC1918, ULA, link-local).
  - A public NIC subnet on a VPS is never auto-allowed, because it can include other tenants.
- **Extra ranges:** additional CIDRs come from config, for example your home or VPN range.
- **Startup log:** the effective list is logged at startup.
- **Forwarded headers:** `X-Forwarded-For` is honoured only from configured `KnownProxies` (none by default).
- **Firewall:** the install script also sets the Windows Firewall rule's `RemoteAddress` to the same list (defence in depth).

**Pairing (device flow, MCP-issued key):**
1. You open `https://<server>:8443/pair` from the client machine (there is also `POST /pair/start` for scripting) and enter a device name.
2. The MCP, as STS client `windows-server-mcp`, calls `/connect/deviceauthorization` with scopes `openid profile roles offline_access`. It shows the `user_code` and `verification_uri_complete`.
3. You approve at the STS with your login and 2FA. The MCP polls `/connect/token` and validates the id_token: JWKS signature, `iss`, `aud`. It then requires the role `ServerMcpAdmin`.
4. The MCP generates the key `smcp_<32 random bytes base64url>`. It stores a SHA-256 hash and a prefix, and keeps the refresh token encrypted with ASP.NET Data Protection (keys under App_Data, DPAPI-protected).
5. The key is shown **once**, together with ready-to-paste config:
   - `claude mcp add --transport http <server> https://<server>:8443/mcp --header "Authorization: Bearer smcp_…"`
   - a JSON snippet for other clients.
- **Device record:** name, owner sub and name, created, expiry (90 days, sliding, configurable), last used, last IP, revoked.
- **Revalidation:** a daily background job runs the refresh_token grant. `invalid_grant` (the user was disabled or the grant revoked) suspends the device.
- **`DeviceKeyAuthenticationHandler`** compares the key hash in constant time.
- **No OAuth discovery:** the server does **not** publish `/.well-known/oauth-protected-resource` and returns a plain 401. Claude Code ignores configured headers when it sees OAuth discovery.

**Risk tiers and policy:**
- **Tiers:** Read, Operate, Write, Destructive.
- **How a tool gets its tier:** each tool declares `[RiskTier]`. SQL and file tools compute their tier from the actual statement or path.
- **Config:** a default approval requirement per tier, per-tool overrides, and a server-wide `ReadOnlyMode` kill switch.
- **Self-protection:** the server refuses to stop or recycle its own app pool or site (`APP_POOL_ID` env var set by ANCM). File tools deny the MCP's own install dir and App_Data, so the agent cannot edit its own policy.

**Approvals (2FA):**
1. A `CallToolFilter` freezes the action: tool name, canonical args, device id and preview, all hashed.
2. It stores the action as Pending for 5 minutes and returns a normal result: "approval required, open `https://<server>:8443/approve/K7Q2`, then call `approval_wait(id)`".
3. The approval page uses OIDC auth-code+PKCE cookie login with `prompt=login`, so the STS forces a fresh login and your 2FA runs (not `max_age=0`: IdentityServer4 keeps re-checking it after the login and loops back to the login page). It requires `sub` to be the device owner and `auth_time` to be no more than 2 minutes old (the admin sign-in built in Phase 1 already rejects an `auth_time` older than 5 minutes). It also requires `amr` to include mfa, once Phase 4 confirms the STS emits it.
4. The page renders the frozen preview itself, HTML-encoded: SQL text with the rolled-back row count, the file diff, the service name. Approve and Deny are antiforgery-protected POSTs.
5. `approval_wait(id)` long-polls for up to about 50 seconds; the agent re-calls it if needed. On approval the server **replays the frozen action**, single use, so its args cannot change after you approve. Denied or expired requests return an error.
- **Agents cannot approve their own actions:** the server-side browser blocks the MCP's own `/approve`, `/pair`, `/devices` and `/signin-oidc` on every host alias. Requiring mfa means a password alone cannot approve.

**Secrets:**
- **`ISecretStore`** has two providers:
  - environment variables, for `STS_USER`, `STS_PASSWORD` and `STS_ADMIN`;
  - a DPAPI machine-scope JSON file, managed with `WindowsServerMcp.Host.exe secrets set <name>`.
- **Agent access:** the agent sees secret names only (`secrets_list`). Every tool output is scrubbed of known secret values.
- **Config files the agent reads:** values whose keys match `password|secret|key|token|connectionstring` are redacted, as is `Password=` inside connection strings.

**Audit:**
- **Coverage:** every tool call — device, user, IP, tool, args hash, redacted args, tier, approval id, outcome and duration.
- **Where it goes:** SQLite and a Windows Event Log source `WindowsServerMcp`, plus Serilog rolling files.

## Delivery phases (each phase ends usable and tested)

**Phase 0 — Foundation**
- Restructure the solution and create the Host project (`Microsoft.NET.Sdk.Web`).
- Map the MCP endpoint at `/mcp` (stateless), add the IP allow list, Serilog, options validation, `/healthz` (loopback) and a `server_info` tool.
- Add an interim loopback-only dev key, removed in Phase 1.
- **web.config:** in-process ANCM, and `urlCompression doDynamicCompression="false"` so streamed responses aren't buffered.
- **`Install-WindowsServerMcp.ps1`:**
  - checks for the .NET 10 Hosting Bundle;
  - creates the `svc-servermcp` local account in Administrators;
  - creates an app pool with No Managed Code, `LoadUserProfile`, `AlwaysRunning`, idle timeout 0 and preload;
  - creates the site with an HTTPS binding on 8443 from a cert thumbprint;
  - locks App_Data down with ACLs, registers the Event Log source and adds the firewall rule.
- Windows Service mode.

**Phase 1 — Pairing and auth**
- Device-flow pairing pages and API, the SQLite store, `DeviceKeyAuthenticationHandler` and the revalidation job.
- A `/devices` page (OIDC login) to list and revoke devices, plus the `devices_list` tool.

**Phase 2 — Services, event logs, system health** (first priority)
- **System:** `system_resources` (CPU, memory, disks, uptime, pending reboot) and `processes_top`.
- **Services:** `services_list` (filter by name, status and start type) and `service_get`. `service_get` covers start type including delayed and trigger start, account, binary path, PID, dependencies, recovery, and recent SCM events 7031/7034/7036.
- **Service control:** `service_start`, `service_stop` and `service_restart` are Operate tier. `service_set_start_type` is Write tier.
- **Event logs:** `eventlog_query` (log, level, since, provider, event ids, text, max) through `EventLogReader` with XPath. `eventlog_summary` groups errors by provider and event id, with count, first and last occurrence, and a sample message.
- **`server_health`:** one call that answers the daily question. It reports:
  - auto-start services that are not running, with an ignore list for trigger-start services;
  - disks below a threshold, a pending reboot, and Error/Critical counts for the last 24 hours;
  - later phases plug in IIS, certificate and SQL checks.
- **Packages:** `System.ServiceProcess.ServiceController`, `System.Management` (WMI `Win32_Service`), `System.Diagnostics.EventLog`.

**Phase 3 — IIS**
- **Read:** `iis_sites_list` and `iis_site_get` (bindings, cert expiry, apps and vdirs, app pool, log dir, state). `iis_app_pools_list` (state, identity, CLR, recycling, rapid-fail, worker PIDs) and `iis_worker_processes` (including executing requests).
- **Control:** `iis_site_start`/`iis_site_stop` and `iis_app_pool_start`/`stop`/`recycle` are Operate tier, with the self-protection guard.
- **Logs:** `iis_logs_query` and `iis_logs_summary` for a site's W3C logs: status distribution, top 5xx paths and slow requests. `iis_aspnetcore_stdout_logs`.
- **Config and certificates:** `iis_config_get` (read only) and `certificates_list` (LocalMachine stores, expiring within N days).
- `server_health` gains stopped sites and pools, 5xx spikes and expiring binding certs.

**Phase 4 — Policy engine, approvals, files and config**
- The `RiskTier` policy, the approval filter, the `/approve` pages and `approval_wait`.
- **Files:** configured allowed roots. `fs_list`, `fs_read` (paged, size cap, refuses binaries), `fs_tail` (opened with `FileShare.ReadWrite` so live logs can be read) and `fs_search`.
- **Config reading:** `config_read` for JSON and XML, with redaction. `appsettings_effective` merges appsettings.json with the `.{Environment}` file named by the site's web.config.
- **Writes (Write tier):** `config_set_json_value` (JSON pointer), `fs_replace_text` (diff preview) and `fs_write`. All three keep encoding, BOM and line endings, write atomically, re-parse JSON before committing, and make a timestamped backup under App_Data/backups.
- **Restore and delete:** `backups_list` and `backup_restore` are Write tier; `fs_delete` is Destructive.
- Confirm that the STS emits `amr` after 2FA, and enforce it.

**Phase 5 — SQL**
- **Connections:** named connections in config, each with a read secret and an optional write secret. Use a db_datareader login for reads where possible.
- **Read tools:** `sql_connections_list`, `sql_databases_list` (state, size, recovery, last backup), `sql_schema`, `sql_describe_table` and `sql_object_definition`.
- **`sql_query`:** must classify as SELECT-only. It runs on the read connection with a row cap of 200 and a 30-second timeout.
- **`sql_execute`:** ScriptDom classifies the statement:
  - **Write:** INSERT, UPDATE or MERGE with a WHERE clause, and EXEC.
  - **Destructive:** DELETE, DROP, TRUNCATE, ALTER, and UPDATE or DELETE without a WHERE clause.
  - **Rejected:** any statement that fails to parse.
- **Preview and run:** for DML, the preview runs inside a transaction and rolls back to capture the row counts. After approval it runs with `XACT_ABORT ON` and commits.
- **`sql_health`:** database states, failed Agent jobs in the last 24 hours, blocking sessions, long-running queries and the age of the last backup. It feeds `server_health`.

**Phase 6 — Server-side browser** (done)
- **Engine:** Playwright 1.65, preferring the installed Edge (`Channel="msedge"`). Otherwise Playwright's Chromium, installed with `WindowsServerMcp.Host.exe browser install` into `App_Data\browsers` (or `Browser:BrowsersPath`). Headless, one isolated context per device, closed after 10 idle minutes, downloads and service workers off.
- **URL policy:** every request a page makes goes through a Playwright route.
  - Pages must be http(s) on loopback or `Browser:AllowedHosts` (default: the two digital-jeeves STS hosts).
  - The MCP's own `/approve`, `/pair`, `/devices`, `/signin-oidc` and `/mcp` paths are refused on every name that resolves to this machine. The STS's device-approval page (`/device`) is refused too, so the browser can never pair a device.
  - The browser's User-Agent carries a random per-process marker, and the host returns 403 to any request bearing it, whatever host name or proxy it came through.
- **Tiers:**
  - Reading is Read tier: `browser_navigate`, `browser_snapshot` (text snapshot with `eN` element refs), `browser_get_text` (paged), `browser_screenshot` (JPEG image content), `browser_back`, `browser_wait_for`, `browser_status`, `browser_close`.
  - Interacting is Operate tier but needs an approved session: `browser_click`, `browser_type`, `browser_select`, `browser_press_key`, `browser_fill_secret`. `browser_session_start(purpose, minutes)` is Write tier, so the user approves it once with a fresh 2FA sign-in, for up to `Browser:MaxSessionMinutes` (60). When the session ends, the device's browser is closed, so sign-in cookies never outlive the approval.
- **Secrets:**
  - `browser_fill_secret(element, secret)` types a named secret.
  - Only names listed in `Browser:FillableSecrets` can be used, and only on the hosts listed for each. Default: `STS_USER` and `STS_PASSWORD`, on login.digital-jeeves.co.uk only.
  - Environment variables count as secrets only when named in `ServerMcp:SecretsFromEnvironment`.
  - Typed values are masked (raw, URL- and HTML-encoded) in snapshots, text, titles, URLs and errors, and blacked out in screenshots. `secrets_list` shows names only.
- **Dialogs:** dismissed unless the click passes `acceptDialog`. Either way it is reported in the result's notes, as is a blocked navigation (the page stays where it was).
- **Untrusted content:** page content is marked untrusted in tool descriptions and in every result.

**Phase 7 — Toward WindowsMCP parity**
- **PowerShell:** each script runs in its own `powershell.exe` (5.1) process, never in the server. The script arrives on stdin, all output streams come back as text, the process tree is killed at the timeout, secret-holding environment variables are removed, and known secret values are masked in the output.
  - `powershell_run_readonly` (Read) checks the script with PowerShell's parser (the `System.Management.Automation` 7.6 package). The check is an allow list:
    - curated read-only cmdlets and pipeline helpers, plus a few read-only programs;
    - no file or registry reads, `-ComputerName`, provider variables (apart from a few `$env:` names), .NET calls except pure string, date and maths helpers, functions, splatting or file redirection;
    - unknown syntax is refused.

    The script then runs in ConstrainedLanguage mode, after the modules it uses are loaded (CDXML modules cannot load once the session is constrained). `ServerMcp:PowerShell:ExtraReadOnlyCommands` extends the list.
  - `powershell_run` (Destructive) runs any script after approval. The approver sees the exact script and the commands it calls.
- **Other tools** (done):
  - scheduled tasks via the Task Scheduler COM API: list, details, run, stop, enable or disable (Write);
  - firewall via `HNetCfg.FwPolicy2`: status, rules, enable or disable (Write), add (Write; inbound allow rules must name ports or a program), remove (Destructive);
  - Windows Update via the WUA COM API: history, last search and install, reboot, and an optional search for pending updates;
  - installed software from the Uninstall keys;
  - network: connections with owning process and services, adapters, ping, TCP port test with optional TLS certificate, DNS, and an HTTP check that refuses link-local (cloud metadata) addresses.

  `server_health` gains failed scheduled tasks and Windows Update staleness.
- **Desktop UI automation** (done): IIS runs in session 0 and cannot see desktops, so each administrator's session gets its own agent. It is a WinForms tray app using FlaUI (UI Automation), started elevated at logon by a scheduled task for the Administrators group.
  - **Protocol:** newline-delimited JSON over a pipe whose access list allows only SYSTEM and Administrators and denies network logons. Before sending anything, the server checks that the pipe's serving process is in that session and is the installed agent executable.
  - **Tools:** 15 `desktop_*` tools: screenshots with coordinate scaling, windows, the UI Automation tree with refs, pattern-based clicks and value setting, mouse, keys, scrolling, launching programs. Every tool except `desktop_sessions` needs an approved `desktop_session_start`, which is bound to the session's signed-in user; control ends if someone else takes over that session ID.
  - **The person at the desktop** sees a notice and can pause control from the tray.
  - **Known limits:** the agent needs the .NET 10 Desktop Runtime. Locked or disconnected sessions, UAC prompts and the lock screen are out of reach. There is no desktop counterpart to `browser_fill_secret` yet.

**Phase 8 — Day-to-day configuration** (done)
- **Bug fixes from an audit:**
  - Approval holes: `fs_search` matched secrets before masking them, recursion in `fs_list`/`fs_search` skipped the path policy, `sql_execute` dry-ran procedures and dynamic SQL a rollback can't undo, approvers saw `***` inside scripts, truncated previews could still be approved, and `service_set_start_type` let `demand` past the protected-service guard.
  - Services: exit codes above 0x7FFFFFFF overflowed, dependents ignored the timeout, pending states failed at once, and `sc.exe` is replaced by native SCM calls (`ServiceControlManager`).
  - IIS: the log reader dropped the newest lines of busy sites, recycling a stopped pool was misreported, and `appsettings_effective` ignored app pool and machine environment variables.
  - Files: comment-only JSON objects were wiped on insert, `File.Replace` had no backup, Latin-1 files silently turned new characters into `?`, and a failed database migration was cached until recycle.
- **appsettings:** `appsettings_set` changes a site's settings by key in the file that wins for each key (`appsettings.json` or the environment file), refuses when keys land in two files, and warns about environment variables that override them. `config_edit_json` does the same multi-key set and remove for any allowed JSON file. `JsonTextEditor` gained remove, array append, case-insensitive keys and a refusal for duplicate keys.
- **IIS configuration:**
  - `iis_app_pool_set` (Write; LocalSystem is Destructive) for identity, recycling, idle, memory, runtime, rapid-fail and IIS 10 environment variables.
  - `iis_site_binding_add`, `iis_site_binding_set_certificate` and `iis_site_binding_remove` (Destructive) check clashes and the certificate (private key, dates, server-auth EKU, host name), then confirm or repair the HTTP.sys binding with `netsh`.
  - `iis_aspnetcore_set` edits the `<aspNetCore>` element of web.config without touching the rest of the file. `iis_app_offline` writes or removes `app_offline.htm`. `iis_httperr_log` reads the HTTP.sys error log.
- **Service configuration:** `service_set_config` (display name, description, account, program, dependencies), `service_set_recovery` (up to three actions, reset period, command, non-crash flag), `service_kill` for hung services, and `service_create` / `service_delete` (Destructive).
  - A new program, LocalSystem, or a run-command recovery action needs the Destructive approval.
  - Unquoted program paths with spaces and reboot recovery actions are refused.
  - `service_kill` lists every service in the process and refuses shared processes unless asked, critical system processes and the MCP's own process. `service_delete` only removes stopped services nothing depends on, outside the Windows folder.
- **Accounts:** app pools and services that run as a user account take `passwordSecret`, the name of a stored secret; no tool takes a password, and `sts-client-secret` is refused.

## Your setup outside the repo (STS admin)

- **Create the client `windows-server-mcp`:**
  - grants `device_code` and `authorization_code` with PKCE required;
  - a client secret;
  - scopes `openid profile roles offline_access`, with offline access allowed;
  - `AlwaysIncludeUserClaimsInIdToken`, so `role` is in the id_token;
  - a redirect URI `https://<server>:8443/signin-oidc` for each server, plus post-logout URIs;
  - a device code lifetime of 300 seconds.
- **Role:** create `ServerMcpAdmin` and assign it to your user. Make sure your account has 2FA enabled.
- **`STS_USER`:** ideally a separate account **without** `ServerMcpAdmin`. If it has 2FA, the browser login will stop at the 2FA prompt and need your code.
- **Client trust:** if the servers use a private CA cert, set `NODE_EXTRA_CA_CERTS` on the client so Claude Code trusts it.

## Verification

- **Unit tests:**
  - CIDR matching and the private-subnet auto-detection;
  - key generation, hashing and validation;
  - a table-driven ScriptDom classifier;
  - redaction, and tier resolution with overrides;
  - approval hash binding: changed args invalidate an approval, and a replay is single use;
  - JSON edits that preserve formatting.
- **Integration tests:** `WebApplicationFactory<Program>` with the MCP C# client over HTTP. They cover:
  - tools listed;
  - no key → 401; a blocked IP → 403;
  - Read tools run directly;
  - a Write tool returns approval-required, a test-hook approval then lets `approval_wait` execute once, and a second call is rejected.
- **Local IIS on this Windows 11 box:**
  1. Enable IIS and the Hosting Bundle, then run the install script.
  2. Pair through the real STS device flow and `claude mcp add` it.
  3. Ask "is everything running, do the logs show problems?" and check what `server_health` returns.
  4. Stop a test service and recycle a test app pool.
  5. Edit a test appsettings file through the approval page, then restore its backup.
  6. Against SQL Express, check that a SELECT runs freely, an UPDATE goes to the approval page with a preview, and a DELETE without WHERE is classed Destructive.
- **On the real server (Phase 6 acceptance):** "log into `$STS_ADMIN` with `STS_USER`/`STS_PASSWORD` and list the STS clients." It only works there. Also confirm the browser cannot load `/approve/*`.

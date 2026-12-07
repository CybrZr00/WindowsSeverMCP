using WindowsServerMcp.Core.Policy;

namespace WindowsServerMcp.Core.Configuration;

/// <summary>Root options, bound from the <c>ServerMcp</c> configuration section.</summary>
public sealed class ServerMcpOptions
{
    public const string SectionName = "ServerMcp";

    public NetworkOptions Network { get; set; } = new();

    public AuthOptions Auth { get; set; } = new();

    public StorageOptions Storage { get; set; } = new();

    public PolicyOptions Policy { get; set; } = new();

    public HealthOptions Health { get; set; } = new();

    public StsOptions Sts { get; set; } = new();

    public PairingOptions Pairing { get; set; } = new();

    public ApprovalOptions Approvals { get; set; } = new();

    public FilesOptions Files { get; set; } = new();

    public PowerShellOptions PowerShell { get; set; } = new();

    public SqlOptions Sql { get; set; } = new();

    public BrowserOptions Browser { get; set; } = new();

    public DesktopOptions Desktop { get; set; } = new();

    /// <summary>
    /// Environment variables that may be used as named secrets (e.g. STS_USER, STS_PASSWORD), so a
    /// value already in the server's environment can be typed by browser_fill_secret without being shown.
    /// </summary>
    public List<string> SecretsFromEnvironment { get; set; } = [];
}

public sealed class BrowserOptions
{
    public bool Enabled { get; set; } = true;

    /// <summary>Hosts pages may be opened from (exact, or *.example.com). Loopback is controlled by AllowLoopback.</summary>
    public List<string> AllowedHosts { get; set; } = [];

    /// <summary>Allow http(s)://localhost, 127.0.0.1 and ::1 (this MCP's own pages stay blocked).</summary>
    public bool AllowLoopback { get; set; } = true;

    /// <summary>Also refuse scripts, styles and images from hosts that are not allowed (stricter, may break CDN-hosted pages).</summary>
    public bool BlockThirdPartyResources { get; set; }

    /// <summary>"msedge" (the installed Edge, default), "chrome", or "chromium" for Playwright's own build (browser install).</summary>
    public string Channel { get; set; } = "msedge";

    /// <summary>Where Playwright's own browsers live when Channel is "chromium" (PLAYWRIGHT_BROWSERS_PATH).</summary>
    public string? BrowsersPath { get; set; }

    /// <summary>A device's browser is closed after this many idle minutes.</summary>
    public int IdleMinutes { get; set; } = 10;

    /// <summary>Clicking and typing need an approved browser_session_start; reading pages does not.</summary>
    public bool RequireApprovedSession { get; set; } = true;

    /// <summary>Longest browser session that can be approved.</summary>
    public int MaxSessionMinutes { get; set; } = 60;

    /// <summary>Accept invalid TLS certificates (internal sites with self-signed certificates).</summary>
    public bool IgnoreCertificateErrors { get; set; }

    /// <summary>
    /// Secrets browser_fill_secret may type, each mapped to the hosts it may be typed on (exact or
    /// *.example.com; an empty list means any allowed host). A secret not listed here is never typed.
    /// </summary>
    public Dictionary<string, List<string>> FillableSecrets { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>Desktop automation through the per-session desktop agent (started at logon for administrators).</summary>
public sealed class DesktopOptions
{
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// The agent executable. The server only talks to a pipe whose server process is this file, in the
    /// session it claims to be. Default: &lt;install folder&gt;\DesktopAgent\WindowsServerMcp.DesktopAgent.exe.
    /// </summary>
    public string? AgentPath { get; set; }

    /// <summary>Longest desktop session that can be approved.</summary>
    public int MaxSessionMinutes { get; set; } = 60;

    /// <summary>Screenshots are scaled down to at most this width.</summary>
    public int ScreenshotMaxWidth { get; set; } = 1600;

    public int RequestTimeoutSeconds { get; set; } = 30;
}

public sealed class SqlOptions
{
    /// <summary>Named connections. Never put a password here: use integrated security, or a secret holding the whole connection string.</summary>
    public Dictionary<string, SqlConnectionOptions> Connections { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Add a read-only "local" connection for each SQL Server instance installed on this machine (integrated security).</summary>
    public bool DiscoverLocalInstances { get; set; } = true;

    /// <summary>Rows returned per result set by sql_query.</summary>
    public int MaxRows { get; set; } = 200;

    public int QueryTimeoutSeconds { get; set; } = 30;

    public int ExecuteTimeoutSeconds { get; set; } = 60;

    /// <summary>Check every connection in server_health.</summary>
    public bool IncludeInHealth { get; set; } = true;

    /// <summary>A user database whose last full backup is older than this is reported.</summary>
    public int BackupWarningDays { get; set; } = 7;
}

public sealed class SqlConnectionOptions
{
    /// <summary>A connection string without credentials, e.g. "Server=.;Integrated Security=true;TrustServerCertificate=true".</summary>
    public string? ConnectionString { get; set; }

    /// <summary>Name of a secret (secrets set &lt;name&gt;) holding the full read connection string; wins over ConnectionString.</summary>
    public string? ConnectionStringSecret { get; set; }

    /// <summary>Name of a secret holding a separate connection string for writes (e.g. a login with more rights).</summary>
    public string? WriteConnectionStringSecret { get; set; }

    /// <summary>Allow sql_execute on this connection (still approval-gated).</summary>
    public bool AllowWrites { get; set; }

    public string? Description { get; set; }
}

public sealed class ApprovalOptions
{
    /// <summary>How long a request waits for a decision (the target is re-checked when it runs, so a longer wait is safe).</summary>
    public int PendingMinutes { get; set; } = 30;

    /// <summary>How long an approved request may wait to be run.</summary>
    public int ApprovedMinutes { get; set; } = 10;

    /// <summary>
    /// Require the approver's STS sign-in to report 2FA (an <c>amr</c> claim of <c>mfa</c>). A sign-in
    /// that skipped 2FA, e.g. via "remember this machine", cannot approve. Turn off only if the STS
    /// never reports <c>amr</c>.
    /// </summary>
    public bool RequireMfa { get; set; } = true;

    /// <summary>The approver must have logged in to the STS within this many minutes.</summary>
    public int FreshSignInMinutes { get; set; } = 5;

    /// <summary>
    /// The address people open approval links on, e.g. https://web01.example.local:8443. When empty, links
    /// use the address the agent connected to, which is wrong when the agent connects as localhost.
    /// </summary>
    public string? PublicBaseUrl { get; set; }
}

public sealed class FilesOptions
{
    /// <summary>
    /// Directories the file tools may touch (and everything under them). Defaults to
    /// %SystemDrive%\inetpub when empty. The MCP's own install folder and data directory are always denied.
    /// </summary>
    public List<string> AllowedRoots { get; set; } = [];

    /// <summary>Also allow every IIS site's physical paths and log directories.</summary>
    public bool IncludeIisSitePaths { get; set; } = true;

    /// <summary>File name patterns that are never read or written (private keys by default).</summary>
    public List<string> DeniedPatterns { get; set; } = [];

    /// <summary>Largest file fs_read and the editors will load.</summary>
    public long MaxReadBytes { get; set; } = 10 * 1024 * 1024;

    /// <summary>Backups older than this are removed when a new one is taken.</summary>
    public int BackupRetentionDays { get; set; } = 90;
}

/// <summary>The OpenID Connect provider used for device pairing and admin/approval sign-in.</summary>
public sealed class StsOptions
{
    /// <summary>Issuer URL, e.g. https://login.digital-jeeves.co.uk.</summary>
    public string Authority { get; set; } = string.Empty;

    public string ClientId { get; set; } = "windows-server-mcp";

    /// <summary>
    /// Client secret. Leave empty on servers and store it encrypted instead:
    /// <c>WindowsServerMcp.Host.exe secrets set sts-client-secret</c>. On a dev box, user-secrets works.
    /// </summary>
    public string? ClientSecret { get; set; }

    public string Scope { get; set; } = "openid profile roles offline_access";

    /// <summary>Claim type carrying roles in tokens and userinfo.</summary>
    public string RoleClaimType { get; set; } = "role";
}

public sealed class PairingOptions
{
    /// <summary>Allow new devices to pair. Existing devices keep working when this is off.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>A device key expires after this many days without use (sliding).</summary>
    public int KeyLifetimeDays { get; set; } = 90;

    /// <summary>How often each device's STS grant is re-checked (refresh token + role).</summary>
    public int RevalidationHours { get; set; } = 24;
}

public sealed class NetworkOptions
{
    /// <summary>Allow 127.0.0.0/8 and ::1.</summary>
    public bool AllowLoopback { get; set; } = true;

    /// <summary>
    /// Allow the subnets of this machine's own network interfaces, but only where the
    /// subnet is private (RFC1918, IPv6 ULA, link-local). Public NIC subnets are never
    /// auto-allowed: on a hosted VPS they can include other tenants.
    /// </summary>
    public bool AllowPrivateLocalSubnets { get; set; } = true;

    /// <summary>Extra CIDR ranges or single addresses, e.g. a home or VPN range.</summary>
    public List<string> AllowedRanges { get; set; } = [];

    /// <summary>
    /// Reverse proxies whose X-Forwarded-For header is trusted. Empty by default, which
    /// means the TCP peer address is always the address that gets checked.
    /// </summary>
    public List<string> KnownProxies { get; set; } = [];
}

public sealed class AuthOptions
{
    /// <summary>
    /// Interim development keys (SHA-256 hex of the key). They are accepted only from
    /// loopback, and are replaced by paired device keys. Generate one with
    /// <c>WindowsServerMcp.Host.exe devkey new</c>.
    /// </summary>
    public List<string> DevKeyHashes { get; set; } = [];

    /// <summary>STS role required to pair a device or approve an action.</summary>
    public string RequiredRole { get; set; } = "ServerMcpAdmin";
}

public sealed class StorageOptions
{
    /// <summary>Data directory (logs, database, backups). Relative paths resolve against the content root.</summary>
    public string DataDirectory { get; set; } = "App_Data";
}

public sealed class PolicyOptions
{
    /// <summary>Kill switch: when true, only <see cref="RiskTier.Read"/> tools may run.</summary>
    public bool ReadOnlyMode { get; set; }

    /// <summary>Tiers that need an out-of-band approval before they run.</summary>
    public List<RiskTier> ApprovalRequiredTiers { get; set; } = [];

    /// <summary>Tool names that are switched off on this server.</summary>
    public List<string> DisabledTools { get; set; } = [];

    /// <summary>Per-tool tier overrides, e.g. <c>"service_restart": "Write"</c> to require approval for restarts.</summary>
    public Dictionary<string, RiskTier> TierOverrides { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Services the Operate-tier tools refuse to stop or restart (case-insensitive service names).
    /// The MCP's own app pool and the IIS service are always protected regardless of this list.
    /// </summary>
    public List<string> ProtectedServices { get; set; } = [];
}

public sealed class HealthOptions
{
    /// <summary>Disks below this free percentage are reported.</summary>
    public double DiskFreePercentWarning { get; set; } = 10;

    /// <summary>How far back server_health looks in the event logs.</summary>
    public int EventLogLookbackHours { get; set; } = 24;

    /// <summary>Automatic services that are expected to be stopped (e.g. trigger-start services that stop when idle).</summary>
    public List<string> IgnoredStoppedServices { get; set; } = [];

    /// <summary>Certificates expiring within this many days are reported.</summary>
    public int CertificateExpiryWarningDays { get; set; } = 30;

    /// <summary>Scheduled tasks whose last run failed are reported when that run was within this many days.</summary>
    public int ScheduledTaskLookbackDays { get; set; } = 7;

    /// <summary>A warning when no update has installed successfully for this many days.</summary>
    public int UpdateWarningDays { get; set; } = 45;
}

public sealed class PowerShellOptions
{
    public bool Enabled { get; set; } = true;

    /// <summary>"powershell.exe" (Windows PowerShell 5.1, has every Windows Server module) or a path to pwsh.exe.</summary>
    public string Executable { get; set; } = "powershell.exe";

    public int DefaultTimeoutSeconds { get; set; } = 60;

    public int MaxTimeoutSeconds { get; set; } = 600;

    /// <summary>Output beyond this many characters is cut off.</summary>
    public int MaxOutputChars { get; set; } = 100_000;

    /// <summary>Extra commands powershell_run_readonly accepts, on top of the built-in read-only list. Only add commands that cannot change anything.</summary>
    public List<string> ExtraReadOnlyCommands { get; set; } = [];

    /// <summary>Scripts that may run at once.</summary>
    public int MaxConcurrent { get; set; } = 4;
}

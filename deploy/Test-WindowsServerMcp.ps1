#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    Checks an installed Windows Server MCP site from the server itself, and says plainly what is wrong.

.DESCRIPTION
    Changes nothing. It reads the IIS site and its app pool, looks for anything else using the port, then
    connects over loopback the way a browser would. It reports which certificate is actually served for
    the site's host name, whether Windows accepts that certificate for the name, and whether the app answers.

    Install-WindowsServerMcp.ps1 runs it at the end. Run it yourself any time, elevated, from the folder
    you extracted the package into. It exits with code 1 if any check fails.

.PARAMETER Port
    The port of the binding to check, when the site has more than one HTTPS binding (another host name or
    port added by hand). Without a binding on it, the first HTTPS binding is checked.

.PARAMETER HostName
    The host name of the binding to check, when more than one HTTPS binding uses the port.

.PARAMETER ExpectedThumbprint
    The certificate the site should serve. Without it, the served certificate is compared with the one
    bound in http.sys.

.EXAMPLE
    .\Test-WindowsServerMcp.ps1
#>
[CmdletBinding()]
param(
    [string] $SiteName = 'WindowsServerMcp',
    [ValidateRange(1, 65535)] [int] $Port = 8443,
    [string] $HostName = '',
    [string] $ExpectedThumbprint,
    [ValidateRange(5, 300)] [int] $TimeoutSeconds = 20
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$iisAppId = '{4dc3e181-e14b-4a21-b022-59fc669b0914}'
$script:failures = 0

function Write-Pass([string] $Message) { Write-Host "  OK    $Message" -ForegroundColor Green }
function Write-Caution([string] $Message) { Write-Host "  WARN  $Message" -ForegroundColor Yellow }
function Write-Failure([string] $Message) { Write-Host "  FAIL  $Message" -ForegroundColor Red; $script:failures++ }
function Write-Detail([string] $Message) { Write-Host "        $Message" }

function ConvertFrom-Binding($Binding) {
    $match = [regex]::Match($Binding.BindingInformation, '^(?<address>.*):(?<port>\d+):(?<host>[^:]*)$')
    if (-not $match.Success) { return $null }
    $address = $match.Groups['address'].Value
    $bindingPort = [int]$match.Groups['port'].Value
    $bindingHost = $match.Groups['host'].Value
    $sni = $Binding.Protocol -eq 'https' -and ([int]$Binding.SslFlags -band 1) -ne 0
    $ipPort = if ($address -in '*', '') { "0.0.0.0:$bindingPort" } else { "${address}:$bindingPort" }
    [pscustomobject]@{
        Protocol = $Binding.Protocol
        Port     = $bindingPort
        Host     = $bindingHost
        Sni      = $sni
        Endpoint = if ($sni) { "hostnameport=${bindingHost}:$bindingPort" } else { "ipport=$ipPort" }
    }
}

# The HTTPS binding the MCP is installed on: the one on $Port, preferring $HostName, else the site's only one.
# $null when there is none, or when there are several and none is on $Port.
function Select-McpBinding($Bindings, [int] $Port, [string] $HostName) {
    $https = @($Bindings | Where-Object { $_.Protocol -eq 'https' })
    $onPort = @($https | Where-Object { $parsed = ConvertFrom-Binding $_; $parsed -and $parsed.Port -eq $Port })
    $exact = @($onPort | Where-Object { (ConvertFrom-Binding $_).Host -eq $HostName.Trim() })
    if ($exact.Count -gt 0) { return $exact[0] }
    if ($onPort.Count -gt 0) { return $onPort[0] }
    if ($https.Count -eq 1) { return $https[0] }
    return $null
}

# The certificate http.sys serves for an endpoint ('ipport=0.0.0.0:8443' or 'hostnameport=name:8443').
function Get-SslBinding([string] $Endpoint) {
    $output = & { $ErrorActionPreference = 'Continue'; netsh http show sslcert $Endpoint 2>&1 } | Out-String
    $hash = [regex]::Match($output, '(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])')
    if (-not $hash.Success) { return $null }
    $appId = [regex]::Match($output, '\{[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}')
    [pscustomobject]@{ Thumbprint = $hash.Value.ToUpperInvariant(); AppId = $appId.Value.ToLowerInvariant() }
}

function Find-Certificate([string] $Thumbprint) {
    foreach ($store in 'My', 'WebHosting') {
        $path = "Cert:\LocalMachine\$store\$Thumbprint"
        if (Test-Path $path) { return Get-Item $path }
    }
    return $null
}

function Get-CertificateNames($Certificate) {
    # With a Subject Alternative Name extension, clients match only the names in it.
    $hasSan = [bool]($Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' })
    if ($hasSan -and $Certificate.PSObject.Properties['DnsNameList']) {
        $names = @($Certificate.DnsNameList | ForEach-Object { $_.Unicode } | Where-Object { $_ })
        if ($names.Count -gt 0) { return $names }
    }
    # Without one they match the subject's common names, and a subject can have several (CN=a, CN=b).
    if (-not $hasSan) {
        $subject = $Certificate.SubjectName.Decode([System.Security.Cryptography.X509Certificates.X500DistinguishedNameFlags]::UseNewLines)
        $commonNames = @($subject -split "`r?`n" | ForEach-Object { if ($_ -match '^\s*CN=(.+)$') { $Matches[1].Trim().Trim('"') } } |
            Where-Object { $_ })
        if ($commonNames.Count -gt 0) { return $commonNames }
    }
    return @($Certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false))
}

function Format-Certificate([string] $Thumbprint) {
    $certificate = Find-Certificate $Thumbprint
    if (-not $certificate) { return "$Thumbprint (not in Cert:\LocalMachine\My)" }
    "$Thumbprint, $($certificate.Subject), for $((Get-CertificateNames $certificate) -join ', '), expires $($certificate.NotAfter.ToString('yyyy-MM-dd'))"
}

function Show-RecentEvents {
    $since = (Get-Date).AddHours(-1)
    $queries = @(
        @{ LogName = 'Application'; ProviderName = 'IIS AspNetCore Module V2'; Level = 1, 2, 3; StartTime = $since },
        @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WAS'; Level = 1, 2, 3; StartTime = $since })
    foreach ($query in $queries) {
        # Throws (not just errors) when the provider is not registered on this machine.
        $entry = try { Get-WinEvent -FilterHashtable $query -MaxEvents 1 -ErrorAction SilentlyContinue } catch { $null }
        if ($entry) {
            Write-Detail "Last $($query.ProviderName) event, $($entry.TimeCreated.ToString('HH:mm:ss')): $((($entry.Message -split "`r?`n") | Where-Object { $_ } | Select-Object -First 2) -join ' ')"
        }
    }
}

# A TLS client that records the certificate it is given instead of rejecting it, then makes one GET request.
$probeSource = @'
using System;
using System.IO;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

public sealed class WindowsServerMcpProbeResult
{
    public string Thumbprint;
    public DateTime NotAfter;
    public SslPolicyErrors PolicyErrors;
    public int StatusCode;
    public string StatusLine = "";
    public string Headers = "";
    public string Body = "";
    public string Error;
}

public static class WindowsServerMcpProbe
{
    public static WindowsServerMcpProbeResult Get(string address, int port, string serverName, string hostHeader, string path, int timeoutMs)
    {
        WindowsServerMcpProbeResult result = new WindowsServerMcpProbeResult();
        SslPolicyErrors errors = SslPolicyErrors.None;
        try
        {
            using (TcpClient client = new TcpClient())
            {
                IAsyncResult connect = client.BeginConnect(address, port, null, null);
                bool connected = connect.AsyncWaitHandle.WaitOne(timeoutMs);
                if (connected)
                {
                    try { client.EndConnect(connect); }
                    catch (SocketException) { connected = false; }
                }
                if (!connected)
                {
                    result.Error = "Nothing accepted a connection on " + address + ":" + port + ".";
                    return result;
                }
                client.ReceiveTimeout = timeoutMs;
                client.SendTimeout = timeoutMs;
                RemoteCertificateValidationCallback record = delegate (object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors policyErrors)
                {
                    errors = policyErrors;
                    return true;
                };
                using (SslStream ssl = new SslStream(client.GetStream(), false, record))
                {
                    ssl.AuthenticateAsClient(serverName, null, SslProtocols.Tls12, false);
                    X509Certificate2 served = ssl.RemoteCertificate as X509Certificate2 ?? new X509Certificate2(ssl.RemoteCertificate);
                    result.Thumbprint = served.Thumbprint;
                    result.NotAfter = served.NotAfter;
                    result.PolicyErrors = errors;

                    byte[] request = Encoding.ASCII.GetBytes("GET " + path + " HTTP/1.1\r\nHost: " + hostHeader +
                        "\r\nUser-Agent: WindowsServerMcp-Test\r\nConnection: close\r\n\r\n");
                    ssl.Write(request, 0, request.Length);
                    ssl.Flush();

                    MemoryStream response = new MemoryStream();
                    byte[] buffer = new byte[8192];
                    try
                    {
                        int read;
                        while (response.Length < 65536 && (read = ssl.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            response.Write(buffer, 0, read);
                        }
                    }
                    catch (IOException)
                    {
                        if (response.Length == 0) { throw; }
                    }

                    string text = Encoding.UTF8.GetString(response.ToArray());
                    int headerEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    string head = headerEnd >= 0 ? text.Substring(0, headerEnd) : text;
                    result.Body = headerEnd >= 0 ? text.Substring(headerEnd + 4) : "";
                    int lineEnd = head.IndexOf("\r\n", StringComparison.Ordinal);
                    result.StatusLine = lineEnd >= 0 ? head.Substring(0, lineEnd) : head;
                    result.Headers = lineEnd >= 0 ? head.Substring(lineEnd + 2) : "";
                    string[] parts = result.StatusLine.Split(' ');
                    int code;
                    if (parts.Length > 1 && int.TryParse(parts[1], out code)) { result.StatusCode = code; }
                }
            }
        }
        catch (Exception ex)
        {
            result.Error = ex.GetBaseException().Message;
        }
        return result;
    }
}
'@
if (-not ('WindowsServerMcpProbe' -as [type])) { Add-Type -TypeDefinition $probeSource -IgnoreWarnings }

# --- The site ---------------------------------------------------------------------------------
Write-Host "Checking IIS site '$SiteName'"
Import-Module IISAdministration
$manager = Get-IISServerManager
$site = $manager.Sites[$SiteName]
if (-not $site) {
    Write-Failure "IIS has no site named '$SiteName'. Run Install-WindowsServerMcp.ps1."
    exit 1
}
$binding = Select-McpBinding $site.Bindings $Port $HostName
$parsed = if ($binding) { ConvertFrom-Binding $binding } else { $null }
$siteHttps = @($site.Bindings | Where-Object { $_.Protocol -eq 'https' })
if (-not $binding -and $siteHttps.Count -gt 1) {
    Write-Failure ("Site '$SiteName' has several HTTPS bindings and none on port ${Port}: " + (($siteHttps | ForEach-Object { $_.BindingInformation }) -join ', ') +
        '. Pass -Port (and -HostName if several use it) for the one this MCP uses.')
    exit 1
}
if (-not $parsed) {
    Write-Failure "Site '$SiteName' has no https binding. Re-run Install-WindowsServerMcp.ps1 with -CertificateThumbprint."
    exit 1
}
$port = $parsed.Port
Write-Detail "Binding: https $($binding.BindingInformation)$(if ($parsed.Sni) { ' (SNI: only requests for this host name)' } else { ' (any host name)' })"
foreach ($other in @($site.Bindings | Where-Object { $_.Protocol -eq 'https' -and $_.BindingInformation -ne $binding.BindingInformation })) {
    Write-Detail "Also on this site: https $($other.BindingInformation) (not checked)"
}

$siteState = try { "$($site.State)" } catch { 'unknown' }
if ($siteState -eq 'Started') { Write-Pass 'The site is started.' }
else { Write-Failure "The site is $siteState. Start it with: Start-IISSite -Name '$SiteName' (an error there names the conflict)." }

$poolName = $site.Applications['/'].ApplicationPoolName
$pool = $manager.ApplicationPools[$poolName]
$poolState = if ($pool) { try { "$($pool.State)" } catch { 'unknown' } } else { 'missing' }
if ($poolState -eq 'Started') { Write-Pass "App pool '$poolName' is started." }
else {
    Write-Failure "App pool '$poolName' is $poolState. Start it with: (Get-IISAppPool '$poolName').Start()"
    Show-RecentEvents
}

# --- The port ---------------------------------------------------------------------------------
$holders = @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.OwningProcess -ne 4 } | Select-Object -ExpandProperty OwningProcess -Unique)
foreach ($processId in $holders) {
    $process = Get-Process -Id $processId -ErrorAction SilentlyContinue
    $processName = if ($process) { $process.ProcessName } else { 'an unknown process' }
    Write-Failure "Port $port is held by $processName (PID $processId), not IIS, so requests to it may never reach this site."
}

$otherEndpoints = @()
foreach ($other in $manager.Sites) {
    if ($other.Name -eq $SiteName) { continue }
    foreach ($otherBinding in $other.Bindings) {
        $theirs = ConvertFrom-Binding $otherBinding
        if (-not $theirs -or $theirs.Port -ne $port) { continue }
        if ($theirs.Protocol -ne 'https') { Write-Failure "Site '$($other.Name)' uses port $port for $($theirs.Protocol); a port cannot serve both." }
        elseif ($theirs.Host -eq $parsed.Host) { Write-Failure "Site '$($other.Name)' has the same binding (https $($otherBinding.BindingInformation)); IIS starts only one of them." }
        else {
            $otherEndpoints += $theirs.Endpoint
            Write-Caution "Site '$($other.Name)' also uses port $port (https $($otherBinding.BindingInformation)). A browser that uses another name for this server gets that site's certificate."
        }
    }
}

# --- The certificate --------------------------------------------------------------------------
$configured = Get-SslBinding $parsed.Endpoint
if (-not $configured) {
    Write-Failure "http.sys has no certificate for $($parsed.Endpoint), so HTTPS connections to it fail. Re-run Install-WindowsServerMcp.ps1 with -CertificateThumbprint."
}
else {
    Write-Detail "Bound in http.sys ($($parsed.Endpoint)): $(Format-Certificate $configured.Thumbprint)"
    if ($configured.AppId -and $configured.AppId -ne $iisAppId) {
        Write-Caution "That http.sys binding belongs to another application ($($configured.AppId)), not IIS."
    }
}
$expected = if ($ExpectedThumbprint) { ($ExpectedThumbprint -replace '[^0-9a-fA-F]', '').ToUpperInvariant() }
    elseif ($configured) { $configured.Thumbprint } else { $null }
if ($ExpectedThumbprint -and $configured -and $configured.Thumbprint -ne $expected) {
    Write-Failure "http.sys has $($configured.Thumbprint) bound, not the expected $expected."
}

# The name a browser would use: the binding's host name, otherwise a name the certificate covers.
$serverName = $parsed.Host
$expectedCertificate = if ($expected) { Find-Certificate $expected } else { $null }
if (-not $serverName) {
    $names = if ($expectedCertificate) { @(Get-CertificateNames $expectedCertificate) } else { @() }
    $exact = @($names | Where-Object { $_ -notlike '`**' })
    $wildcard = @($names | Where-Object { $_ -like '`*.*' })
    $serverName = if ($exact.Count -gt 0) { $exact[0] }
        elseif ($wildcard.Count -gt 0) { $env:COMPUTERNAME.ToLowerInvariant() + $wildcard[0].Substring(1) }
        else { [System.Net.Dns]::GetHostEntry([string]::Empty).HostName.ToLowerInvariant() }
}

# --- Connect the way a browser would ----------------------------------------------------------
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$waited = $false
do {
    $probe = [WindowsServerMcpProbe]::Get('127.0.0.1', $port, $serverName, "${serverName}:$port", '/healthz', 10000)
    # A site that has only just started can refuse or answer 502/503 for a few seconds.
    $retry = ($probe.Error -or $probe.StatusCode -in 502, 503) -and (Get-Date) -lt $deadline
    if ($retry) {
        if (-not $waited) { Write-Detail "Waiting up to $TimeoutSeconds s for https://${serverName}:$port/ to answer..."; $waited = $true }
        Start-Sleep -Seconds 2
    }
} while ($retry)

if (-not $probe.Thumbprint) {
    if ($probe.Error -like 'Nothing accepted*') { Write-Failure "Nothing answered on port $port. Is the site started?" }
    else {
        Write-Failure "The HTTPS handshake for '$serverName' failed ($($probe.Error)). Usually no certificate is bound for that name and port: re-run Install-WindowsServerMcp.ps1 with -CertificateThumbprint."
    }
}
else {
    Write-Detail "Served to a browser asking for '$serverName': $(Format-Certificate $probe.Thumbprint)"
    if ($expected -and $probe.Thumbprint -ne $expected) {
        Write-Failure "Port $port serves certificate $($probe.Thumbprint) for '$serverName', not the expected $expected."
    }
    elseif ($expected) { Write-Pass 'It serves the expected certificate.' }

    if ($probe.NotAfter -lt (Get-Date)) { Write-Failure "That certificate expired on $($probe.NotAfter.ToString('yyyy-MM-dd'))." }
    elseif ($probe.NotAfter -lt (Get-Date).AddDays(30)) { Write-Caution "That certificate expires on $($probe.NotAfter.ToString('yyyy-MM-dd'))." }

    if (([int]$probe.PolicyErrors -band 2) -ne 0) { # RemoteCertificateNameMismatch
        Write-Failure "That certificate is not valid for '$serverName', so browsers will warn. Bind a certificate for $serverName, or reinstall with -HostName set to a name the certificate covers."
    }
    if (([int]$probe.PolicyErrors -band 4) -ne 0) { # RemoteCertificateChainErrors
        Write-Caution 'This server does not trust the certificate''s issuer (self-signed or a private CA). Your PC has to trust it as well, and Claude Code needs NODE_EXTRA_CA_CERTS.'
    }
}

if ($probe.Thumbprint) {
    $fromHttpSys = $probe.Headers -match '(?im)^Server:\s*Microsoft-HTTPAPI'
    $subStatus = [regex]::Match($probe.Body, 'HTTP Error (\d{3}\.\d+)[^<]*').Value
    if ($probe.StatusCode -eq 200 -and $probe.Body -match 'ok') {
        Write-Pass "The app answers on https://${serverName}:$port/ (checked /healthz from the server itself)."
    }
    elseif ($fromHttpSys) {
        Write-Failure "Windows answered '$($probe.StatusLine)' itself: no running IIS site takes requests for ${serverName}:$port. Check the site is started and its binding's host name is the name you browse to."
    }
    elseif ($probe.StatusCode -eq 503) {
        Write-Failure 'IIS answered 503: the app pool is stopped or keeps failing (for example a wrong service account password).'
        Show-RecentEvents
    }
    elseif ($probe.StatusCode -in 500, 502) {
        Write-Failure "The app failed to start ($(if ($subStatus) { $subStatus } else { $probe.StatusLine }))."
        Show-RecentEvents
        Write-Detail "Its own log is in $(Join-Path $site.Applications['/'].VirtualDirectories['/'].PhysicalPath 'App_Data\logs')."
    }
    elseif ($probe.StatusCode -eq 403) {
        Write-Failure 'The app refused a request from the server itself (403): ServerMcp:Network:AllowLoopback is off in appsettings.Production.json.'
    }
    else { Write-Failure "Unexpected answer to /healthz: $($probe.StatusLine)" }
}

# --- Firewall ---------------------------------------------------------------------------------
$rule = Get-NetFirewallRule -Name 'WindowsServerMcp-HTTPS' -ErrorAction SilentlyContinue
if ($rule) {
    $allowedFrom = (@($rule | Get-NetFirewallAddressFilter)[0].RemoteAddress) -join ', '
    $rulePort = "$(@($rule | Get-NetFirewallPortFilter)[0].LocalPort)"
    if ("$($rule.Enabled)" -ne 'True') { Write-Caution "Firewall rule 'WindowsServerMcp-HTTPS' is disabled." }
    elseif ($rulePort -ne "$port") { Write-Caution "Firewall rule 'WindowsServerMcp-HTTPS' opens port $rulePort, but the site uses $port." }
    else { Write-Detail "Firewall: port $port is open to $allowedFrom." }
}
else { Write-Caution "No 'WindowsServerMcp-HTTPS' firewall rule, so other machines may not get through." }

Write-Host ''
if ($script:failures -gt 0) {
    Write-Host "$($script:failures) check(s) failed." -ForegroundColor Red
    exit 1
}
Write-Host "All checks passed. From your PC, open https://${serverName}:$port/" -ForegroundColor Green
Write-Host 'Your PC has to be on a network the server allows: by default the server''s own private subnets. Add others under'
Write-Host 'ServerMcp:Network:AllowedRanges in appsettings.Production.json, and to the firewall rule.'
exit 0

#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    Installs or updates Windows Server MCP as an IIS site.

.DESCRIPTION
    Run it on the server, elevated, from the folder you extracted the package zip into. The zip is built
    on your PC by deploy\Publish-WindowsServerMcp.ps1; this script cannot install without the 'app'
    folder that comes with it.

    Run it again with a newer package to update. Settings you do not pass again keep their current
    values: port, host name, certificate, firewall addresses and the desktop agent.

    It checks everything it can before it changes anything:
      - IIS, the ASP.NET Core Module V2 and the ASP.NET Core 10 runtime (the .NET 10 Hosting Bundle);
      - the certificate: in Cert:\LocalMachine\My, with its private key, not expired, for server
        authentication, and valid for -HostName;
      - that no other program or IIS site already uses the port.
    Then it
      - creates the local service account (in Administrators) if it does not exist;
      - copies the app, keeping App_Data and appsettings.Production.json, behind app_offline.htm;
      - locks App_Data and appsettings.Production.json down to SYSTEM, Administrators and the service account;
      - creates or updates the app pool (No Managed Code, AlwaysRunning, no idle timeout, user profile loaded);
      - creates or updates the HTTPS site, binds the certificate in http.sys, and removes certificate
        bindings an earlier install left behind. Only the site's binding on -Port is managed: other HTTPS
        bindings on the site (another host name or port added by hand) are kept, with their certificates;
      - registers the 'WindowsServerMcp' Event Log source;
      - creates or updates an inbound firewall rule;
      - with -InstallDesktopAgent only, registers the desktop agent's logon task.
    Last, it runs Test-WindowsServerMcp.ps1, which connects to the site the way a browser would. The
    install fails if the wrong certificate is served or the app does not answer.

.PARAMETER SourcePath
    The published app folder. Defaults to the 'app' folder next to this script.

.PARAMETER CertificateThumbprint
    Thumbprint of a certificate in Cert:\LocalMachine\My for the HTTPS binding. Required on the first
    install. On updates, leave it out to keep the current certificate, or pass it to change it.

.PARAMETER HostName
    The name clients use for this server, for example web01.example.local. When set, the binding only
    answers for that name (SNI), and the certificate must cover it. Leave it out to answer on any name
    the certificate covers.

.PARAMETER ServiceAccount
    Local account the app pool runs as. Created if missing and added to the local Administrators group.

.PARAMETER ServiceAccountPassword
    Password for the service account. Prompted for when the account or the app pool identity needs it.

.PARAMETER FirewallRemoteAddress
    Remote addresses allowed through Windows Firewall. Keep this in step with ServerMcp:Network in
    appsettings.Production.json. 'LocalSubnet' matches the app's default (local private subnets).

.PARAMETER InstallDesktopAgent
    Also start the desktop agent when an administrator signs in, for the desktop automation tools.
    It needs the .NET 10 Desktop Runtime. Most servers do not need it; everything else works without it.

.PARAMETER RemoveDesktopAgent
    Remove the desktop agent's logon task that an earlier install added.

.EXAMPLE
    .\Install-WindowsServerMcp.ps1 -CertificateThumbprint 3F2A...C1 -HostName web01.example.local

.EXAMPLE
    .\Install-WindowsServerMcp.ps1            # update an existing install in place
#>
[CmdletBinding()]
param(
    [string] $SourcePath = (Join-Path $PSScriptRoot 'app'),
    [string] $InstallPath = 'C:\inetpub\WindowsServerMcp',
    [string] $SiteName = 'WindowsServerMcp',
    [ValidateRange(1, 65535)] [int] $Port = 8443,
    [string] $CertificateThumbprint,
    [string] $HostName = '',
    [string] $ServiceAccount = 'svc-servermcp',
    [securestring] $ServiceAccountPassword,
    [string[]] $FirewallRemoteAddress = @('LocalSubnet'),
    [switch] $SkipFirewall,
    [switch] $InstallDesktopAgent,
    [switch] $RemoveDesktopAgent
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$iisAppId = '{4dc3e181-e14b-4a21-b022-59fc669b0914}'
$agentTask = 'WindowsServerMcp Desktop Agent'

function Write-Step([string] $Message) { Write-Host "==> $Message" -ForegroundColor Cyan }

function ConvertTo-PlainText([securestring] $Secure) {
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

function Get-ServiceAccountPassword {
    if (-not $script:ServiceAccountPassword) {
        $script:ServiceAccountPassword = Read-Host -AsSecureString "Password for local account '$ServiceAccount'"
    }
    return $script:ServiceAccountPassword
}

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

# The HTTPS binding this script manages. A site can have more (another host name or port added by hand, for
# example one a proxy forwards to), so take the one on $Port, preferring $HostName, else the site's only one.
# $null when there is none, or when there are several and none is on $Port: then it cannot tell which.
function Select-McpBinding($Bindings, [int] $Port, [string] $HostName) {
    $https = @($Bindings | Where-Object { $_.Protocol -eq 'https' })
    $onPort = @($https | Where-Object { $parsed = ConvertFrom-Binding $_; $parsed -and $parsed.Port -eq $Port })
    $exact = @($onPort | Where-Object { (ConvertFrom-Binding $_).Host -eq $HostName.Trim() })
    if ($exact.Count -gt 0) { return $exact[0] }
    if ($onPort.Count -gt 0) { return $onPort[0] }
    if ($https.Count -eq 1) { return $https[0] }
    return $null
}

# Points the managed binding at $BindingInformation, replacing it when the port, host name or SNI changes,
# and returns the http.sys endpoints the replaced one used. The site's other HTTPS bindings are left alone.
function Set-McpBinding($Site, $Current, [string] $BindingInformation, [bool] $Sni) {
    $stale = @()
    if ($Current) {
        $old = ConvertFrom-Binding $Current
        if ($Current.BindingInformation -ne $BindingInformation -or -not $old -or $old.Sni -ne $Sni) {
            if ($old) { $stale += $old.Endpoint }
            $null = $Site.Bindings.Remove($Current)
        }
    }
    if (-not @($Site.Bindings | Where-Object { $_.Protocol -eq 'https' -and $_.BindingInformation -eq $BindingInformation })) {
        $added = $Site.Bindings.Add($BindingInformation, 'https')
        $added.SslFlags = if ($Sni) { [Microsoft.Web.Administration.SslFlags]::Sni } else { [Microsoft.Web.Administration.SslFlags]::None }
        Write-Host "    binding https $BindingInformation$(if ($Sni) { ' (SNI)' })"
    }
    return $stale
}

# http.sys certificate bindings, by endpoint: 'ipport=0.0.0.0:8443' or 'hostnameport=name:8443'.
function Invoke-Netsh([string[]] $Arguments) {
    $output = & { $ErrorActionPreference = 'Continue'; netsh @Arguments 2>&1 } | Out-String
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output.Trim() }
}

function Get-SslBinding([string] $Endpoint) {
    $result = Invoke-Netsh @('http', 'show', 'sslcert', $Endpoint)
    $hash = [regex]::Match($result.Output, '(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])')
    if (-not $hash.Success) { return $null }
    $appId = [regex]::Match($result.Output, '\{[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}')
    [pscustomobject]@{ Thumbprint = $hash.Value.ToUpperInvariant(); AppId = $appId.Value.ToLowerInvariant() }
}

function Set-SslBinding([string] $Endpoint, [string] $Thumbprint) {
    $verb = if (Get-SslBinding $Endpoint) { 'update' } else { 'add' }
    $result = Invoke-Netsh @('http', $verb, 'sslcert', $Endpoint, "certhash=$Thumbprint", "appid=$iisAppId", 'certstorename=MY')
    if ($result.ExitCode -ne 0) { throw "netsh http $verb sslcert $Endpoint failed: $($result.Output)" }
    $bound = Get-SslBinding $Endpoint
    if (-not $bound -or $bound.Thumbprint -ne $Thumbprint) { throw "http.sys did not take certificate $Thumbprint for $Endpoint." }
}

function Test-SubjectAlternativeName($Certificate) {
    [bool]($Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' })
}

function Get-CertificateNames($Certificate) {
    # With a Subject Alternative Name extension, clients match only the names in it.
    $hasSan = Test-SubjectAlternativeName $Certificate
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

function Test-CertificateName([string[]] $Names, [string] $Name) {
    foreach ($pattern in $Names) {
        if ($pattern -eq $Name) { return $true }
        # *.example.com covers a.example.com, not example.com or a.b.example.com.
        if ($pattern.StartsWith('*.')) {
            $dot = $Name.IndexOf('.')
            if ($dot -gt 0 -and $Name.Substring($dot) -eq $pattern.Substring(1)) { return $true }
        }
    }
    return $false
}

function Format-CertificateChoices {
    $now = Get-Date
    $lines = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt $now } |
        Sort-Object NotAfter -Descending |
        ForEach-Object { "    $($_.Thumbprint)  expires $($_.NotAfter.ToString('yyyy-MM-dd'))  $((Get-CertificateNames $_) -join ', ')" })
    if ($lines.Count -eq 0) { return '    (none: no certificate there has a private key and is still valid)' }
    return $lines -join "`n"
}

# --- 1. Prerequisites (nothing is changed until these pass) -----------------------------------
Write-Step 'Checking prerequisites'
if (-not (Get-Service -Name W3SVC -ErrorAction SilentlyContinue)) {
    throw 'IIS (W3SVC) is not installed. Install the Web-Server role first: Install-WindowsFeature Web-Server -IncludeManagementTools'
}
if (-not (Test-Path "$env:ProgramFiles\IIS\Asp.Net Core Module\V2\aspnetcorev2.dll")) {
    throw 'The ASP.NET Core Module V2 is missing. Install the .NET 10 Hosting Bundle (https://dotnet.microsoft.com/download/dotnet/10.0), then run iisreset.'
}
if (-not (Get-ChildItem "$env:ProgramFiles\dotnet\shared\Microsoft.AspNetCore.App" -Directory -Filter '10.*' -ErrorAction SilentlyContinue)) {
    throw 'The ASP.NET Core 10 runtime is missing. Install the .NET 10 Hosting Bundle.'
}
if (-not (Test-Path (Join-Path $SourcePath 'WindowsServerMcp.Host.dll'))) {
    throw ("There is no app at '$SourcePath'. This script installs from the package and cannot run on its own: copy the whole " +
        "WindowsServerMcp-<version>.zip (built on your PC by deploy\Publish-WindowsServerMcp.ps1) to this server, extract it " +
        "into an empty folder, and run Install-WindowsServerMcp.ps1 from that folder.")
}
if ($InstallDesktopAgent -and $RemoveDesktopAgent) { throw 'Pass -InstallDesktopAgent or -RemoveDesktopAgent, not both.' }
$desktopRuntime = Get-ChildItem "$env:ProgramFiles\dotnet\shared\Microsoft.WindowsDesktop.App" -Directory -Filter '10.*' -ErrorAction SilentlyContinue
if ($InstallDesktopAgent -and -not $desktopRuntime) {
    throw 'The desktop agent needs the .NET 10 Desktop Runtime, which is not installed. Leave out -InstallDesktopAgent: everything else works without it.'
}
Import-Module IISAdministration
$manager = Get-IISServerManager
$site = $manager.Sites[$SiteName]

# On an update, keep the port and host name the site already has unless new ones are passed.
$currentBinding = if ($site) { Select-McpBinding $site.Bindings $Port $HostName } else { $null }
$siteHttps = if ($site) { @($site.Bindings | Where-Object { $_.Protocol -eq 'https' }) } else { @() }
if (-not $currentBinding -and $siteHttps.Count -gt 1) {
    throw ("Site '$SiteName' has several HTTPS bindings and none on port ${Port}: " + (($siteHttps | ForEach-Object { $_.BindingInformation }) -join ', ') +
        ". Pass -Port (and -HostName if several use it) for the one this MCP uses. To move the MCP to another port, remove its old binding in IIS Manager first.")
}
$current = if ($currentBinding) { ConvertFrom-Binding $currentBinding } else { $null }
if ($current) {
    if (-not $PSBoundParameters.ContainsKey('Port')) { $Port = $current.Port }
    if (-not $PSBoundParameters.ContainsKey('HostName')) { $HostName = $current.Host }
}
$HostName = $HostName.Trim().ToLowerInvariant()
$parsedAddress = $null
if ($HostName -and [System.Net.IPAddress]::TryParse($HostName, [ref] $parsedAddress)) {
    throw "-HostName must be a DNS name, not an address. Leave it out to answer on any name."
}
$endpoint = if ($HostName) { "hostnameport=${HostName}:$Port" } else { "ipport=0.0.0.0:$Port" }

# The certificate: the one passed, or on an update the one the site already serves.
if ($CertificateThumbprint) {
    # Thumbprints copied from the certificate dialog often carry an invisible character; keep hex only.
    $thumbprint = ($CertificateThumbprint -replace '[^0-9a-fA-F]', '').ToUpperInvariant()
}
else {
    $thumbprint = $null
    foreach ($candidate in @($endpoint) + @(if ($current) { $current.Endpoint })) {
        $bound = Get-SslBinding $candidate
        if ($bound) { $thumbprint = $bound.Thumbprint; break }
    }
    if (-not $thumbprint) {
        throw "Pass -CertificateThumbprint. These certificates in Cert:\LocalMachine\My have a private key and are still valid:`n$(Format-CertificateChoices)"
    }
}
$certificatePath = "Cert:\LocalMachine\My\$thumbprint"
if ($thumbprint.Length -ne 40 -or -not (Test-Path $certificatePath)) {
    $which = if ($CertificateThumbprint) { "Certificate $thumbprint is" } else { "The site's current certificate $thumbprint is no longer" }
    throw "$which not in Cert:\LocalMachine\My. Pass -CertificateThumbprint with one of these (private key, still valid):`n$(Format-CertificateChoices)"
}
$certificate = Get-Item $certificatePath
$certificateNames = @(Get-CertificateNames $certificate)
if (-not $certificate.HasPrivateKey) {
    throw "Certificate $thumbprint has no private key on this server, so IIS cannot use it. Import it with its key (a .pfx file)."
}
if ($certificate.NotAfter -lt (Get-Date)) { throw "Certificate $thumbprint expired on $($certificate.NotAfter.ToString('yyyy-MM-dd'))." }
$usages = @($certificate.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } |
    ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value })
if ($usages.Count -gt 0 -and $usages -notcontains '1.3.6.1.5.5.7.3.1') {
    throw "Certificate $thumbprint is not for server authentication, so browsers will refuse it. Pick another:`n$(Format-CertificateChoices)"
}
if ($HostName -and -not (Test-CertificateName $certificateNames $HostName)) {
    throw ("Certificate $thumbprint is not valid for '$HostName'; it covers $($certificateNames -join ', '). " +
        "Pass a certificate for $HostName, or -HostName with a name this one covers. Certificates here:`n$(Format-CertificateChoices)")
}
if (-not (Test-SubjectAlternativeName $certificate)) {
    Write-Warning ("Certificate $thumbprint has no Subject Alternative Name. Claude Code accepts it by its common name " +
        "($($certificateNames -join ', ')), but browsers (Edge, Chrome) refuse it for any name, so /pair and the approval pages show a certificate error.")
}
# The address to give people: the host name, else the first name the certificate covers.
$exactNames = @($certificateNames | Where-Object { $_ -notlike '`**' })
$wildcardNames = @($certificateNames | Where-Object { $_ -like '`*.*' })
$browseHost = if ($HostName) { $HostName }
    elseif ($exactNames.Count -gt 0) { $exactNames[0].ToLowerInvariant() }
    elseif ($wildcardNames.Count -gt 0) { $env:COMPUTERNAME.ToLowerInvariant() + $wildcardNames[0].Substring(1).ToLowerInvariant() }
    else { [System.Net.Dns]::GetHostEntry([string]::Empty).HostName.ToLowerInvariant() }

# The port must be free for IIS: no other program, no clashing binding on another site.
$holders = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.OwningProcess -ne 4 } | Select-Object -ExpandProperty OwningProcess -Unique)
if ($holders.Count -gt 0) {
    $names = ($holders | ForEach-Object {
            $process = Get-Process -Id $_ -ErrorAction SilentlyContinue
            if ($process) { "$($process.ProcessName) (PID $_)" } else { "PID $_" } }) -join ', '
    throw "Port $Port is already used by $names, not IIS. Stop that program, or pass -Port with a free port."
}
$otherEndpoints = @()
foreach ($other in $manager.Sites) {
    if ($other.Name -eq $SiteName) { continue }
    foreach ($otherBinding in $other.Bindings) {
        $theirs = ConvertFrom-Binding $otherBinding
        if (-not $theirs -or $theirs.Port -ne $Port) { continue }
        if ($theirs.Protocol -ne 'https') { throw "Site '$($other.Name)' already uses port $Port for $($theirs.Protocol). Pass -Port with another port." }
        if ($theirs.Host -eq $HostName) {
            throw "Site '$($other.Name)' already has the binding https $($otherBinding.BindingInformation). Pass -HostName with a name the certificate covers, or another -Port."
        }
        $otherEndpoints += $theirs.Endpoint
    }
}
$existingSsl = Get-SslBinding $endpoint
if ($existingSsl -and $existingSsl.AppId -and $existingSsl.AppId -ne $iisAppId) {
    throw "Another program already has a certificate bound to $endpoint (application $($existingSsl.AppId)). Pass -Port with another port, or -HostName."
}
Write-Host "    certificate $thumbprint ($($certificate.Subject)) for https://${browseHost}:$Port/"

# --- 2. Service account -----------------------------------------------------------------------
Write-Step "Service account $ServiceAccount"
$accountCreated = $false
if (-not (Get-LocalUser -Name $ServiceAccount -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name $ServiceAccount -Password (Get-ServiceAccountPassword) -PasswordNeverExpires -UserMayNotChangePassword `
        -AccountNeverExpires -Description 'Windows Server MCP app pool identity' | Out-Null
    $accountCreated = $true
    Write-Host "    created local account $ServiceAccount"
}
$administrators = Get-LocalGroup -SID 'S-1-5-32-544'
$isMember = @(Get-LocalGroupMember -Group $administrators | Where-Object { $_.Name -like "*\$ServiceAccount" }).Count -gt 0
if (-not $isMember) {
    Add-LocalGroupMember -Group $administrators -Member $ServiceAccount
    Write-Host "    added $ServiceAccount to $($administrators.Name)"
}
$qualifiedAccount = "$env:COMPUTERNAME\$ServiceAccount"

# --- 3. Files ---------------------------------------------------------------------------------
Write-Step "Copying app to $InstallPath"
$offline = Join-Path $InstallPath 'app_offline.htm'
if (Test-Path $InstallPath) {
    Set-Content -Path $offline -Value '<!doctype html><title>Updating</title><p>Windows Server MCP is being updated.</p>' -Encoding UTF8
    Start-Sleep -Seconds 3 # let ANCM shut the app down and release file locks
}
New-Item -ItemType Directory -Force -Path $InstallPath | Out-Null
# Running desktop agents (one per signed-in administrator) lock their files; stop them for the copy.
Get-Process -Name 'WindowsServerMcp.DesktopAgent' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
robocopy $SourcePath $InstallPath /MIR /XD App_Data /XF appsettings.Production.json app_offline.htm /R:3 /W:2 /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "robocopy failed with exit code $LASTEXITCODE" }

$productionSettings = Join-Path $InstallPath 'appsettings.Production.json'
if (-not (Test-Path $productionSettings)) {
    $sample = Join-Path $PSScriptRoot 'appsettings.Production.sample.json'
    if (Test-Path $sample) {
        Copy-Item $sample $productionSettings
        Write-Host '    created appsettings.Production.json from the sample'
    }
}

# --- 4. Lock down data and settings ----------------------------------------------------------
Write-Step 'Securing App_Data and production settings'
$dataPath = Join-Path $InstallPath 'App_Data'
New-Item -ItemType Directory -Force -Path (Join-Path $dataPath 'logs') | Out-Null
& icacls $dataPath /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${qualifiedAccount}:(OI)(CI)M" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $dataPath" }
if (Test-Path $productionSettings) {
    & icacls $productionSettings /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' "${qualifiedAccount}:R" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $productionSettings" }
}

# --- 5. App pool, site and certificate --------------------------------------------------------
Write-Step "IIS app pool and site '$SiteName'"
$pool = $manager.ApplicationPools[$SiteName]
$poolCreated = $false
if (-not $pool) {
    $pool = $manager.ApplicationPools.Add($SiteName)
    $poolCreated = $true
}
$pool.ManagedRuntimeVersion = ''
$pool.ManagedPipelineMode = [Microsoft.Web.Administration.ManagedPipelineMode]::Integrated
$pool.StartMode = [Microsoft.Web.Administration.StartMode]::AlwaysRunning
$pool.AutoStart = $true
$pool.ProcessModel.IdleTimeout = [TimeSpan]::Zero
$pool.ProcessModel.LoadUserProfile = $true
$pool.Recycling.PeriodicRestart.Time = [TimeSpan]::Zero
if ($poolCreated -or $accountCreated -or $ServiceAccountPassword -or $pool.ProcessModel.UserName -ne $qualifiedAccount) {
    $pool.ProcessModel.IdentityType = [Microsoft.Web.Administration.ProcessModelIdentityType]::SpecificUser
    $pool.ProcessModel.UserName = $qualifiedAccount
    $pool.ProcessModel.Password = ConvertTo-PlainText (Get-ServiceAccountPassword)
}

$bindingInformation = "*:${Port}:$HostName"
if (-not $site) {
    $site = $manager.Sites.Add($SiteName, 'https', $bindingInformation, $InstallPath)
    $currentBinding = Select-McpBinding $site.Bindings $Port $HostName
    Write-Host "    created site '$SiteName'"
}
$site.ServerAutoStart = $true
$rootApp = $site.Applications['/']
$rootApp.ApplicationPoolName = $SiteName
$rootApp.VirtualDirectories['/'].PhysicalPath = $InstallPath
$rootApp.SetAttributeValue('preloadEnabled', $true)

# IIS config holds the binding; http.sys holds its certificate, which is set (and checked) with netsh below.
$staleEndpoints = @(Set-McpBinding $site $currentBinding $bindingInformation ([bool]$HostName))
$keptEndpoints = @($site.Bindings | Where-Object { $_.Protocol -eq 'https' } | ForEach-Object { ConvertFrom-Binding $_ } |
    Where-Object { $_ } | ForEach-Object { $_.Endpoint })
foreach ($kept in @($site.Bindings | Where-Object { $_.Protocol -eq 'https' -and $_.BindingInformation -ne $bindingInformation })) {
    Write-Host "    kept https $($kept.BindingInformation) (not managed by this script)"
}
$manager.CommitChanges()

Write-Step "Certificate binding $endpoint"
Set-SslBinding -Endpoint $endpoint -Thumbprint $thumbprint
Write-Host "    $thumbprint ($($certificate.Subject))"
# Certificate bindings an earlier install of this site left behind (another host name or port, or the
# catch-all 0.0.0.0 one when the site now uses SNI) would serve the old certificate. Remove those that
# no other site, and none of this site's other bindings, uses.
$leftoverCandidates = @($staleEndpoints) + @(if ($HostName) { "ipport=0.0.0.0:$Port" })
foreach ($stale in ($leftoverCandidates | Select-Object -Unique)) {
    if ($stale -eq $endpoint -or $otherEndpoints -contains $stale -or $keptEndpoints -contains $stale) { continue }
    $leftover = Get-SslBinding $stale
    if ($leftover -and $leftover.AppId -eq $iisAppId) {
        $result = Invoke-Netsh @('http', 'delete', 'sslcert', $stale)
        if ($result.ExitCode -ne 0) { throw "Could not remove the old certificate binding $stale : $($result.Output)" }
        Write-Host "    removed old binding $stale (certificate $($leftover.Thumbprint))"
    }
}

# --- 6. Event Log source ----------------------------------------------------------------------
Write-Step 'Event Log source'
if (-not [System.Diagnostics.EventLog]::SourceExists('WindowsServerMcp')) {
    [System.Diagnostics.EventLog]::CreateEventSource('WindowsServerMcp', 'Application')
    Write-Host '    registered WindowsServerMcp in the Application log'
}

# --- 7. Firewall ------------------------------------------------------------------------------
if (-not $SkipFirewall) {
    $ruleName = 'WindowsServerMcp-HTTPS'
    if (Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue) {
        $update = @{ Name = $ruleName; LocalPort = $Port; Protocol = 'TCP' }
        if ($PSBoundParameters.ContainsKey('FirewallRemoteAddress')) { $update.RemoteAddress = $FirewallRemoteAddress }
        Set-NetFirewallRule @update
    }
    else {
        New-NetFirewallRule -Name $ruleName -DisplayName "Windows Server MCP (HTTPS $Port)" -Direction Inbound -Protocol TCP `
            -LocalPort $Port -RemoteAddress $FirewallRemoteAddress -Action Allow -Profile Any | Out-Null
    }
    $allowedFrom = (@(Get-NetFirewallRule -Name $ruleName | Get-NetFirewallAddressFilter)[0].RemoteAddress) -join ', '
    Write-Step "Firewall rule: TCP $Port open to $allowedFrom"
}

# --- 8. Desktop agent (only when asked for) ---------------------------------------------------
$agentExe = Join-Path $InstallPath 'DesktopAgent\WindowsServerMcp.DesktopAgent.exe'
$agentTaskExists = [bool](Get-ScheduledTask -TaskName $agentTask -ErrorAction SilentlyContinue)
$agentNote = $null
if ($InstallDesktopAgent -or ($agentTaskExists -and -not $RemoveDesktopAgent)) {
    Write-Step "Desktop agent logon task '$agentTask'"
    if (-not (Test-Path $agentExe)) { throw "$agentExe is missing from the package. Rebuild it with deploy\Publish-WindowsServerMcp.ps1." }
    $administratorsName = ([Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value
    $taskAction = New-ScheduledTaskAction -Execute $agentExe
    $taskTrigger = New-ScheduledTaskTrigger -AtLogOn
    $taskPrincipal = New-ScheduledTaskPrincipal -GroupId $administratorsName -RunLevel Highest
    $taskSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -MultipleInstances Parallel -StartWhenAvailable
    Register-ScheduledTask -TaskName $agentTask -Action $taskAction -Trigger $taskTrigger -Principal $taskPrincipal -Settings $taskSettings `
        -Description 'Lets Windows Server MCP see and drive this administrator''s desktop when an approved desktop session is active. Pause it from the shield icon in the tray.' `
        -Force | Out-Null
    if ($desktopRuntime) { $agentNote = "Desktop agent: starts when an administrator signs in (or run the '$agentTask' task now)." }
    else {
        Write-Warning "The '$agentTask' task is registered, but the .NET 10 Desktop Runtime is not installed, so the agent cannot start. Remove the task with -RemoveDesktopAgent."
    }
}
elseif ($agentTaskExists) {
    Unregister-ScheduledTask -TaskName $agentTask -Confirm:$false
    Write-Step "Removed the desktop agent logon task '$agentTask'"
}

# --- 9. Bring online and check ----------------------------------------------------------------
Write-Step 'Starting'
Remove-Item $offline -ErrorAction SilentlyContinue
$manager = Get-IISServerManager
try {
    if ($manager.ApplicationPools[$SiteName].State -ne 'Started') { $manager.ApplicationPools[$SiteName].Start() | Out-Null }
    if ($manager.Sites[$SiteName].State -ne 'Started') { $manager.Sites[$SiteName].Start() | Out-Null }
}
catch {
    # The check below says why in plainer terms.
    Write-Warning "IIS could not start '$SiteName': $($_.Exception.GetBaseException().Message)"
}

Write-Step 'Checking the site the way a browser would'
$test = Join-Path $PSScriptRoot 'Test-WindowsServerMcp.ps1'
if (-not (Test-Path $test)) { throw "$test is missing; it comes in the package zip next to this script." }
& $test -SiteName $SiteName -Port $Port -HostName $HostName -ExpectedThumbprint $thumbprint -TimeoutSeconds 60
if ($LASTEXITCODE -ne 0) {
    throw 'The site is installed, but the check failed: see the FAIL lines above. After fixing them, run .\Test-WindowsServerMcp.ps1 to check again.'
}

$exe = Join-Path $InstallPath 'WindowsServerMcp.Host.exe'
$secretNames = & { $ErrorActionPreference = 'Continue'; & $exe secrets list 2>&1 } | ForEach-Object { "$_".Trim() }
$hasStsSecret = @($secretNames) -contains 'sts-client-secret'

# Name the STS and client from the installed settings, so the steps say where to go. Display only, so a
# regex is enough (the files may hold comments, which ConvertFrom-Json in PowerShell 5.1 rejects).
function Get-InstalledSetting([string] $Name) {
    $value = $null
    foreach ($file in (Join-Path $InstallPath 'appsettings.json'), $productionSettings) {
        if (Test-Path $file) {
            $match = [regex]::Match((Get-Content $file -Raw), '"' + $Name + '"\s*:\s*"([^"]+)"')
            if ($match.Success) { $value = $match.Groups[1].Value }
        }
    }
    $value
}
$stsAuthority = Get-InstalledSetting 'Authority'
$stsClientId = Get-InstalledSetting 'ClientId'
if (-not $stsClientId) { $stsClientId = 'windows-server-mcp' }
$stsWhere = if ($stsAuthority) { "the STS that signs you in ($stsAuthority)" } else { 'your STS' }
$subnets = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' } |
    ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
$subnetText = if ($subnets.Count -gt 0) { $subnets -join ', ' } else { 'none found' }

Write-Host ''
Write-Host 'Next steps:' -ForegroundColor Green
$step = 0
Write-Host "  $((++$step)). In the admin site of $stsWhere, not on this server:"
Write-Host "     open the client '$stsClientId' and add this redirect URI:"
Write-Host "       https://${browseHost}:$Port/signin-oidc"
if (-not $hasStsSecret) {
    Write-Host "  $((++$step)). Store that client's secret on this server. In an elevated PowerShell here, run the line below;"
    Write-Host "     it prompts for the value, so the secret never goes on a command line:"
    Write-Host "       & '$exe' secrets set sts-client-secret"
    Write-Host "     Then recycle the app pool: (Get-IISAppPool '$SiteName').Recycle()"
}
Write-Host "  $((++$step)). Your PC must connect from one of this server's private subnets ($subnetText)."
Write-Host "     If it doesn't, add its range to ServerMcp:Network:AllowedRanges in $productionSettings"
Write-Host "     (this MCP's own settings file, not a website's)."
Write-Host "  $((++$step)). From your PC, open https://${browseHost}:$Port/pair to pair it."
if ($agentNote) { Write-Host "  $agentNote" }

#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    Installs or updates Windows Server MCP as an IIS site.

.DESCRIPTION
    Idempotent: run it again with a newer package to update. It
      - checks IIS, the ASP.NET Core Module V2 and the ASP.NET Core 10 runtime (Hosting Bundle);
      - creates the local service account (in Administrators) if it does not exist;
      - copies the app, keeping App_Data and appsettings.Production.json, behind app_offline.htm;
      - locks App_Data and appsettings.Production.json down to SYSTEM, Administrators and the service account;
      - creates or updates the app pool (No Managed Code, AlwaysRunning, no idle timeout, user profile loaded);
      - creates or updates the HTTPS site and its certificate binding;
      - registers the 'WindowsServerMcp' Event Log source;
      - creates or updates an inbound firewall rule limited to -FirewallRemoteAddress.

.PARAMETER SourcePath
    The published app folder. Defaults to the 'app' folder next to this script (the package layout
    produced by Publish-WindowsServerMcp.ps1).

.PARAMETER CertificateThumbprint
    Thumbprint of a certificate in Cert:\LocalMachine\My for the HTTPS binding. Required on the
    first install; optional on updates (pass it to rotate the certificate).

.PARAMETER HostName
    Optional host name for the binding. When set, the binding uses SNI.

.PARAMETER ServiceAccount
    Local account the app pool runs as. Created if missing and added to the local Administrators group.

.PARAMETER ServiceAccountPassword
    Password for the service account. Prompted for when the account or the app pool identity needs it.

.PARAMETER FirewallRemoteAddress
    Remote addresses allowed through Windows Firewall. Keep this in step with ServerMcp:Network in
    appsettings.Production.json. 'LocalSubnet' matches the app's default (local private subnets).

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
    [switch] $SkipFirewall
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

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

# --- 1. Prerequisites -------------------------------------------------------------------------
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
    throw "No published app found at '$SourcePath'. Run deploy\Publish-WindowsServerMcp.ps1 first, or pass -SourcePath."
}
Import-Module IISAdministration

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

# --- 5. App pool and site ---------------------------------------------------------------------
Write-Step "IIS app pool and site '$SiteName'"
$manager = Get-IISServerManager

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
$site = $manager.Sites[$SiteName]
if (-not $site) {
    if (-not $CertificateThumbprint) { throw 'First install needs -CertificateThumbprint (a certificate in Cert:\LocalMachine\My).' }
    $site = $manager.Sites.Add($SiteName, 'https', $bindingInformation, $InstallPath)
    Write-Host "    created site on https $bindingInformation"
}
$site.ServerAutoStart = $true
$rootApp = $site.Applications['/']
$rootApp.ApplicationPoolName = $SiteName
$rootApp.VirtualDirectories['/'].PhysicalPath = $InstallPath
$rootApp.SetAttributeValue('preloadEnabled', $true)

$binding = $site.Bindings | Where-Object { $_.Protocol -eq 'https' } | Select-Object -First 1
if (-not $binding) {
    $binding = $site.Bindings.Add($bindingInformation, 'https')
}
$binding.BindingInformation = $bindingInformation
if ($CertificateThumbprint) {
    $cert = Get-Item "Cert:\LocalMachine\My\$($CertificateThumbprint -replace '\s', '')"
    if ($cert.NotAfter -lt (Get-Date)) { throw "Certificate $($cert.Thumbprint) expired on $($cert.NotAfter)." }
    $binding.CertificateHash = $cert.GetCertHash()
    $binding.CertificateStoreName = 'My'
}
if ($HostName) { $binding.SslFlags = [Microsoft.Web.Administration.SslFlags]::Sni }

$manager.CommitChanges()

# --- 6. Event Log source ----------------------------------------------------------------------
Write-Step 'Event Log source'
if (-not [System.Diagnostics.EventLog]::SourceExists('WindowsServerMcp')) {
    [System.Diagnostics.EventLog]::CreateEventSource('WindowsServerMcp', 'Application')
    Write-Host '    registered WindowsServerMcp in the Application log'
}

# --- 7. Firewall ------------------------------------------------------------------------------
if (-not $SkipFirewall) {
    Write-Step "Firewall rule (TCP $Port from $($FirewallRemoteAddress -join ', '))"
    $ruleName = 'WindowsServerMcp-HTTPS'
    if (Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue) {
        Set-NetFirewallRule -Name $ruleName -LocalPort $Port -Protocol TCP -RemoteAddress $FirewallRemoteAddress
    }
    else {
        New-NetFirewallRule -Name $ruleName -DisplayName "Windows Server MCP (HTTPS $Port)" -Direction Inbound -Protocol TCP `
            -LocalPort $Port -RemoteAddress $FirewallRemoteAddress -Action Allow -Profile Any | Out-Null
    }
}

# --- 8. Bring online --------------------------------------------------------------------------
Write-Step 'Starting'
Remove-Item $offline -ErrorAction SilentlyContinue
$manager = Get-IISServerManager
if ($manager.ApplicationPools[$SiteName].State -ne 'Started') { $manager.ApplicationPools[$SiteName].Start() | Out-Null }
if ($manager.Sites[$SiteName].State -ne 'Started') { $manager.Sites[$SiteName].Start() | Out-Null }

$probeHost = if ($HostName) { $HostName } else { 'localhost' }
try {
    $response = Invoke-WebRequest -Uri "https://${probeHost}:$Port/healthz" -UseBasicParsing -TimeoutSec 30
    Write-Host "    /healthz answered $($response.StatusCode) $($response.Content)" -ForegroundColor Green
}
catch {
    Write-Warning "Health probe failed: $($_.Exception.Message). If the certificate does not match '$probeHost', that is expected; check App_Data\logs instead."
}

Write-Host ''
Write-Host 'Installed. Next steps:' -ForegroundColor Green
Write-Host "  1. Review $productionSettings (allowed client ranges, policy)."
Write-Host "  2. For a local test, create a loopback-only development key:"
Write-Host "       & '$InstallPath\WindowsServerMcp.Host.exe' devkey new"
Write-Host "     add its hash to ServerMcp:Auth:DevKeyHashes, then recycle the '$SiteName' app pool."
Write-Host "  3. MCP endpoint: https://${probeHost}:$Port/mcp"

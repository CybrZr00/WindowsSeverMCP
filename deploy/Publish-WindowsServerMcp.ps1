#Requires -Version 5.1
<#
.SYNOPSIS
    Builds a deployable package on your PC: artifacts\package\{app\, Install-WindowsServerMcp.ps1,
    Test-WindowsServerMcp.ps1, appsettings.Production.sample.json} plus a versioned zip next to it.
    Copy the whole zip to a server, extract it, and run Install-WindowsServerMcp.ps1 there, elevated.
#>
[CmdletBinding()]
param(
    [string] $Configuration = 'Release',
    [string] $OutputRoot = (Join-Path $PSScriptRoot '..\artifacts')
)

$ErrorActionPreference = 'Stop'
$project = Join-Path $PSScriptRoot '..\src\WindowsServerMcp.Host\WindowsServerMcp.Host.csproj'
$package = Join-Path $OutputRoot 'package'

if (Test-Path $package) { Remove-Item $package -Recurse -Force }
New-Item -ItemType Directory -Force -Path $package | Out-Null

dotnet publish $project -c $Configuration -o (Join-Path $package 'app') --nologo
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed ($LASTEXITCODE)" }

# The desktop agent (optional: installed only with -InstallDesktopAgent, and needs the .NET 10 Desktop Runtime).
$agentProject = Join-Path $PSScriptRoot '..\src\WindowsServerMcp.DesktopAgent\WindowsServerMcp.DesktopAgent.csproj'
dotnet publish $agentProject -c $Configuration -o (Join-Path $package 'app\DesktopAgent') --nologo
if ($LASTEXITCODE -ne 0) { throw "dotnet publish of the desktop agent failed ($LASTEXITCODE)" }

Copy-Item (Join-Path $PSScriptRoot 'Install-WindowsServerMcp.ps1'), (Join-Path $PSScriptRoot 'Test-WindowsServerMcp.ps1'),
    (Join-Path $PSScriptRoot 'appsettings.Production.sample.json') $package

$version = (Get-Item (Join-Path $package 'app\WindowsServerMcp.Host.dll')).VersionInfo.ProductVersion -replace '\+.*$', ''
$zip = Join-Path $OutputRoot "WindowsServerMcp-$version.zip"
Compress-Archive -Path (Join-Path $package '*') -DestinationPath $zip -Force
Write-Host "Package: $zip" -ForegroundColor Green

#Requires -Version 5.1
<#
.SYNOPSIS
    Pairs this machine with a Windows Server MCP and, optionally, registers it with Claude Code.

.DESCRIPTION
    Starts device-flow pairing on the server, opens your STS so you can approve the code (with your
    normal login and 2FA), waits for approval, then prints the device key and ready-made client
    configuration. With -AddToClaudeCode it runs 'claude mcp add' for you instead of printing the key.

    The key is shown once. Treat it like a password; revoke it at <server>/devices.

.EXAMPLE
    .\Pair-WindowsServerMcp.ps1 -Server https://web01.example.local:8443 -AddToClaudeCode

.EXAMPLE
    .\Pair-WindowsServerMcp.ps1 -Server https://web01:8443 -DeviceName "mark-laptop" -ServerName web01
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [Uri] $Server,
    [string] $DeviceName = $env:COMPUTERNAME,
    [string] $ServerName,
    [switch] $AddToClaudeCode,
    [ValidateSet('user', 'project', 'local')] [string] $ClaudeScope = 'user',
    [switch] $SkipCertificateCheck
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -lt 6) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

$base = $Server.GetLeftPart([UriPartial]::Authority) + ($Server.AbsolutePath -replace '/(mcp|pair)?/?$', '')
$common = @{}
if ($SkipCertificateCheck) {
    if ($PSVersionTable.PSVersion.Major -lt 6) { throw '-SkipCertificateCheck needs PowerShell 7.' }
    $common.SkipCertificateCheck = $true
}

function Invoke-Pairing([string] $Method, [string] $Path, $Body) {
    $arguments = @{ Method = $Method; Uri = "$base$Path"; UseBasicParsing = $true } + $common
    if ($Body) { $arguments.ContentType = 'application/json'; $arguments.Body = ($Body | ConvertTo-Json -Compress) }
    try {
        Invoke-RestMethod @arguments
    }
    catch {
        $detail = $_.ErrorDetails.Message
        if ($detail) { try { $detail = ($detail | ConvertFrom-Json).error } catch { } }
        throw "Pairing request to $Path failed: $(if ($detail) { $detail } else { $_.Exception.Message })"
    }
}

$start = Invoke-Pairing POST '/pair/start' @{ deviceName = $DeviceName }
$approveUrl = if ($start.verificationUriComplete) { $start.verificationUriComplete } else { $start.verificationUri }

Write-Host ''
Write-Host "Pairing '$($start.deviceName)' with $base" -ForegroundColor Cyan
Write-Host "Approve this code at your STS:  $($start.userCode)" -ForegroundColor Yellow
Write-Host "  $approveUrl"
Write-Host '  (opening it in your browser; only approve a code you started)'
Start-Process $approveUrl

$deadline = (Get-Date).AddSeconds([int]$start.expiresIn)
$wait = [Math]::Max(1, [int]$start.interval)
do {
    Start-Sleep -Seconds $wait
    $status = Invoke-Pairing GET "/pair/status/$($start.pairingId)"
    $wait = [Math]::Max(1, [int]$status.retryAfter)
    Write-Host '.' -NoNewline
} while ($status.status -eq 'pending' -and (Get-Date) -lt $deadline)
Write-Host ''

if ($status.status -ne 'completed') { throw "Not paired ($($status.status)): $($status.message)" }
if (-not $status.key) { throw 'The server says the key was already handed over. Pair again to get a new one.' }

$name = if ($ServerName) { $ServerName } else { $status.serverName }
Write-Host "Paired as $($status.deviceName) for $($status.owner)." -ForegroundColor Green

if ($AddToClaudeCode) {
    if (-not (Get-Command claude -ErrorAction SilentlyContinue)) { throw "The 'claude' CLI is not on PATH. Run again without -AddToClaudeCode to get the key." }
    & claude mcp add --transport http --scope $ClaudeScope $name $status.mcpUrl --header "Authorization: Bearer $($status.key)"
    if ($LASTEXITCODE -ne 0) { throw "claude mcp add failed ($LASTEXITCODE)." }
    Write-Host "Added '$name' to Claude Code ($ClaudeScope scope)." -ForegroundColor Green
}
else {
    Write-Host ''
    Write-Host 'Device key (shown once):' -ForegroundColor Yellow
    Write-Host "  $($status.key)"
    Write-Host ''
    Write-Host 'Claude Code:'
    Write-Host "  claude mcp add --transport http --scope $ClaudeScope $name $($status.mcpUrl) --header `"Authorization: Bearer $($status.key)`""
    Write-Host ''
    Write-Host 'Other MCP clients (.mcp.json):'
    ($status.mcpJson | ConvertTo-Json -Depth 6) -split "`n" | ForEach-Object { Write-Host "  $_" }
}

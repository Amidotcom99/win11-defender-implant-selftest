#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs or updates Sysmon with the lab configuration (sysmon-lab.xml).

.DESCRIPTION
    Run from an elevated PowerShell in this folder:
        .\install-sysmon.ps1

    - Reuses the already-downloaded Sysmon in .\sysmon\ if present, otherwise
      downloads it from Sysinternals.
    - Validates the XML before handing it to Sysmon.
    - Installs the service if missing, otherwise updates the config in place.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'sysmon-lab.xml')
)

$ErrorActionPreference = 'Stop'

$exe = Join-Path $PSScriptRoot 'sysmon\Sysmon64.exe'
if (-not (Test-Path -LiteralPath $exe)) {
    $zip = Join-Path $PSScriptRoot 'Sysmon.zip'
    if (-not (Test-Path -LiteralPath $zip)) {
        Write-Host 'Downloading Sysmon from Sysinternals...'
        Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing
    }
    Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $PSScriptRoot 'sysmon') -Force
}
if (-not (Test-Path -LiteralPath $exe)) { throw "Sysmon64.exe not found at $exe" }
if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "Config not found: $ConfigPath" }

# fail early on malformed XML instead of letting Sysmon reject it
try {
    $doc = [xml](Get-Content -LiteralPath $ConfigPath -Raw)
} catch {
    throw "Invalid XML in ${ConfigPath}: $($_.Exception.Message)"
}
Write-Host "Config parsed: schema $($doc.Sysmon.schemaversion)"

$service = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
if ($service) {
    Write-Host 'Sysmon64 already installed - updating configuration'
    & $exe -c $ConfigPath
} else {
    Write-Host 'Installing Sysmon64'
    & $exe -accepteula -i $ConfigPath
}
if ($LASTEXITCODE -ne 0) { throw "Sysmon exited with code $LASTEXITCODE" }

Get-Service Sysmon64 | Format-List Name, Status, StartType
Write-Host 'Active configuration:'
& $exe -c

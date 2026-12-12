<#
.SYNOPSIS
    Onboard (or remove) a Windows host to a local or remote Simverse instance.
.DESCRIPTION
    1. Configures a Windows Split-DNS NRPT rule so only .<TLD> queries hit Simverse.
    2. Downloads the auto-generated Simverse Root CA (simverse-ca.pem).
    3. Downloads the embedded WireGuard client profile (simverse-wg.conf) for 10.10.0.0/16.
.EXAMPLE
    .\scripts\onboard-windows.ps1 -ServerIP 127.0.0.1 -TLD simverse
.EXAMPLE
    .\scripts\onboard-windows.ps1 -Uninstall -TLD simverse
#>
[CmdletBinding()]
param(
    [string]$ServerIP = "127.0.0.1",
    [int]$AdminPort = 9090,
    [string]$TLD = "simverse",
    [string]$OutDir = ".",
    [switch]$ImportRootCA,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$namespace = "." + $TLD.TrimStart(".")

if ($Uninstall) {
    Write-Host "Removing Windows NRPT Split-DNS rules for $namespace..." -ForegroundColor Yellow
    Get-DnsClientNrptRule | Where-Object { $_.Namespace -eq $namespace } | Remove-DnsClientNrptRule -Force
    Clear-DnsClientCache
    Write-Host "Removed Split-DNS rules for $namespace." -ForegroundColor Green
    exit 0
}

$adminBase = "http://${ServerIP}:${AdminPort}"

Write-Host "[1/3] Checking Simverse control plane at $adminBase/_admin/health ..." -ForegroundColor Cyan
$health = Invoke-RestMethod -Uri "$adminBase/_admin/health" -TimeoutSec 5
Write-Host "      Connected: TLD=.$($health.tld) SaaS=$($health.saas_twin_count) Devices=$($health.device_twin_count) WG=$($health.wireguard_enabled)" -ForegroundColor Green

Write-Host "[2/3] Downloading Root CA and WireGuard client profile into $OutDir ..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$caPath = Join-Path $OutDir "simverse-ca.pem"
$wgPath = Join-Path $OutDir "simverse-wg.conf"

Invoke-WebRequest -Uri "$adminBase/_admin/ca.pem" -OutFile $caPath
Write-Host "      Saved Root CA -> $caPath" -ForegroundColor Green

try {
    Invoke-WebRequest -Uri "$adminBase/_admin/wg-client.conf" -OutFile $wgPath
    Write-Host "      Saved WireGuard profile -> $wgPath" -ForegroundColor Green
} catch {
    Write-Warning "WireGuard profile unavailable (is SIMVERSE_ENABLE_WG=true?): $_"
}

if ($ImportRootCA) {
    Write-Host "      Importing $caPath into CurrentUser\Root certificate store..." -ForegroundColor Yellow
    Import-Certificate -FilePath $caPath -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
}

Write-Host "[3/3] Configuring Windows NRPT Split-DNS rule ($namespace -> $ServerIP)..." -ForegroundColor Cyan
try {
    Get-DnsClientNrptRule | Where-Object { $_.Namespace -eq $namespace } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue
    Add-DnsClientNrptRule -Namespace $namespace -NameServers $ServerIP | Out-Null
    Clear-DnsClientCache
    Write-Host "      NRPT rule installed. Only *$namespace resolves via $ServerIP." -ForegroundColor Green
} catch {
    Write-Warning "Could not install NRPT rule (run PowerShell as Administrator): $_"
}

Write-Host ""
Write-Host "Onboarding complete! Next steps:" -ForegroundColor Green
Write-Host "  - Set `$env:SSL_CERT_FILE = '$((Resolve-Path $caPath).Path)' for CLI/Python/Go tools"
Write-Host "  - Import '$((Resolve-Path $wgPath -ErrorAction SilentlyContinue))' into WireGuard for Windows to reach 10.10.0.1 / 10.10.0.2"

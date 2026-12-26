<#
.SYNOPSIS
    Authenticates to the Simverse Windows twins over WinRM HTTPS and lists installed hotfixes.
.DESCRIPTION
    Connects to each target Windows host over WinRM HTTPS (:5986/wsman) using HTTP Basic
    authentication (compatible with both ws01 and hardened ws02, where SSH and HTTP WinRM are
    disabled), performs WS-Management Identify -> Create -> Command (Get-HotFix) -> Receive -> Delete,
    and outputs the installed hotfixes as structured PowerShell objects.
.EXAMPLE
    .\examples\scripts\list-windows-hotfixes.ps1
.EXAMPLE
    .\examples\scripts\list-windows-hotfixes.ps1 | Format-Table -AutoSize
.EXAMPLE
    .\examples\scripts\list-windows-hotfixes.ps1 -SkipCertificateCheck
#>
[CmdletBinding()]
param(
    [hashtable[]]$Targets = @(
        @{
            Name     = "ws01"
            HostName = "ws01.corp.simverse"
            Port     = 5986
            UseSSL   = $true
            Username = "Administrator"
            Password = "Password123!"
        },
        @{
            Name     = "ws02"
            HostName = "ws02.corp.simverse"
            Port     = 5986
            UseSSL   = $true
            Username = "Administrator"
            Password = "HardenedPassword123!"
        }
    ),

    [int]$TimeoutSec = 10,

    [switch]$SkipCertificateCheck
)

$ErrorActionPreference = "Stop"

function Invoke-WinRMSoap {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][hashtable]$Headers,
        [Parameter(Mandatory)][string]$Body,
        [int]$TimeoutSec = 10,
        [switch]$SkipCertCheck
    )

    $params = @{
        Uri             = $Uri
        Method          = "Post"
        Headers         = $Headers
        ContentType     = "application/soap+xml;charset=UTF-8"
        Body            = $Body
        TimeoutSec      = $TimeoutSec
        UseBasicParsing = $true
    }

    if ($SkipCertCheck -and $PSVersionTable.PSVersion.Major -ge 6) {
        $params.SkipCertificateCheck = $true
    }

    $resp = Invoke-WebRequest @params
    return [xml]$resp.Content
}

function Invoke-WinRMCommand {
    param(
        [Parameter(Mandatory)][string]$HostName,
        [int]$Port = 5986,
        [bool]$UseSSL = $true,
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][string]$Password,
        [Parameter(Mandatory)][string]$Command,
        [int]$TimeoutSec = 10,
        [switch]$SkipCertCheck
    )

    $scheme = if ($UseSSL) { "https" } else { "http" }
    $uri = "${scheme}://${HostName}:${Port}/wsman"

    $basicToken = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${Username}:${Password}"))
    $headers = @{ Authorization = "Basic $basicToken" }

    # 1. Identify (verifies credentials and returns OS product version)
    $identifySoap = @'
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <wsmid:Identify xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"/>
  </s:Body>
</s:Envelope>
'@
    $idXml = Invoke-WinRMSoap -Uri $uri -Headers $headers -Body $identifySoap -TimeoutSec $TimeoutSec -SkipCertCheck:$SkipCertCheck
    $osVersion = ($idXml.SelectSingleNode("//*[local-name()='ProductVersion']")).InnerText

    # 2. Create remote shell
    $createMsgId = "uuid:" + [Guid]::NewGuid().ToString()
    $createSoap = @"
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
  <s:Header>
    <a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Create</a:Action>
    <a:MessageID>$createMsgId</a:MessageID>
  </s:Header>
  <s:Body/>
</s:Envelope>
"@
    $createXml = Invoke-WinRMSoap -Uri $uri -Headers $headers -Body $createSoap -TimeoutSec $TimeoutSec -SkipCertCheck:$SkipCertCheck
    $winrmShellId = ($createXml.SelectSingleNode("//*[local-name()='ShellId']")).InnerText
    if (-not $winrmShellId) {
        throw "WinRM Create did not return a ShellId for $HostName"
    }

    try {
        # 3. Execute command inside shell
        $cmdMsgId = "uuid:" + [Guid]::NewGuid().ToString()
        $escapedCmd = [Security.SecurityElement]::Escape($Command)
        $cmdSoap = @"
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command</a:Action>
    <a:MessageID>$cmdMsgId</a:MessageID>
    <w:SelectorSet><w:Selector Name="ShellId">$winrmShellId</w:Selector></w:SelectorSet>
  </s:Header>
  <s:Body>
    <rsp:CommandLine>
      <rsp:Command>$escapedCmd</rsp:Command>
    </rsp:CommandLine>
  </s:Body>
</s:Envelope>
"@
        $cmdXml = Invoke-WinRMSoap -Uri $uri -Headers $headers -Body $cmdSoap -TimeoutSec $TimeoutSec -SkipCertCheck:$SkipCertCheck
        $commandId = ($cmdXml.SelectSingleNode("//*[local-name()='CommandId']")).InnerText
        if (-not $commandId) {
            throw "WinRM Command did not return a CommandId for $HostName"
        }

        # 4. Receive stdout/stderr and exit code
        $recvMsgId = "uuid:" + [Guid]::NewGuid().ToString()
        $recvSoap = @"
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive</a:Action>
    <a:MessageID>$recvMsgId</a:MessageID>
    <w:SelectorSet><w:Selector Name="ShellId">$winrmShellId</w:Selector></w:SelectorSet>
  </s:Header>
  <s:Body>
    <rsp:Receive>
      <rsp:DesiredStream CommandId="$commandId">stdout stderr</rsp:DesiredStream>
    </rsp:Receive>
  </s:Body>
</s:Envelope>
"@
        $recvXml = Invoke-WinRMSoap -Uri $uri -Headers $headers -Body $recvSoap -TimeoutSec $TimeoutSec -SkipCertCheck:$SkipCertCheck

        $stdoutParts = @()
        $stderrParts = @()
        foreach ($node in $recvXml.SelectNodes("//*[local-name()='Stream']")) {
            $b64 = $node.InnerText.Trim()
            if (-not $b64) { continue }
            $decoded = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))
            if ($node.GetAttribute("Name") -eq "stderr") {
                $stderrParts += $decoded
            } else {
                $stdoutParts += $decoded
            }
        }

        $exitNode = $recvXml.SelectSingleNode("//*[local-name()='ExitCode']")
        $exitCode = if ($exitNode) { [int]$exitNode.InnerText } else { 0 }

        [PSCustomObject]@{
            OSVersion = $osVersion
            Stdout    = ($stdoutParts -join "").Trim()
            Stderr    = ($stderrParts -join "").Trim()
            ExitCode  = $exitCode
        }
    }
    finally {
        # 5. Clean up remote shell
        $delMsgId = "uuid:" + [Guid]::NewGuid().ToString()
        $delSoap = @"
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
  <s:Header>
    <a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete</a:Action>
    <a:MessageID>$delMsgId</a:MessageID>
    <w:SelectorSet><w:Selector Name="ShellId">$winrmShellId</w:Selector></w:SelectorSet>
  </s:Header>
  <s:Body/>
</s:Envelope>
"@
        try {
            $null = Invoke-WinRMSoap -Uri $uri -Headers $headers -Body $delSoap -TimeoutSec $TimeoutSec -SkipCertCheck:$SkipCertCheck
        } catch {
            Write-Verbose "Cleanup Delete failed for ${HostName}: $_"
        }
    }
}

if ($SkipCertificateCheck -and $PSVersionTable.PSVersion.Major -lt 6) {
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
}

$results = foreach ($t in $Targets) {
    $hostName = $t.HostName
    $port     = if ($t.ContainsKey("Port"))   { [int]$t.Port }   else { 5986 }
    $useSSL   = if ($t.ContainsKey("UseSSL")) { [bool]$t.UseSSL } else { $true }

    Write-Verbose "Querying hotfixes on $hostName ($($t.Username)) via WinRM..."

    $exec = Invoke-WinRMCommand `
        -HostName $hostName `
        -Port $port `
        -UseSSL $useSSL `
        -Username $t.Username `
        -Password $t.Password `
        -Command "Get-HotFix | ConvertTo-Json" `
        -TimeoutSec $TimeoutSec `
        -SkipCertCheck:$SkipCertificateCheck

    if ($exec.ExitCode -ne 0) {
        Write-Error "Get-HotFix failed on $hostName (exit $($exec.ExitCode)): $($exec.Stderr)"
        continue
    }

    if (-not $exec.Stdout) {
        continue
    }

    $hotfixes = $exec.Stdout | ConvertFrom-Json
    foreach ($hf in @($hotfixes)) {
        [PSCustomObject]@{
            Host        = $hostName
            Computer    = $hf.Source
            OSVersion   = $exec.OSVersion
            HotFixID    = $hf.HotFixID
            Description = $hf.Description
            InstalledBy = $hf.InstalledBy
            InstalledOn = $hf.InstalledOn
        }
    }
}

$results

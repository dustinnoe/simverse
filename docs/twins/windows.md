# Windows Client Twin

<span class="sv-pill">Vendor: `windows` &middot; Dedicated Virtual IP (`10.10.x.y`) &middot; Standard Ports (`:135`, `:445`, `:22`, `:5985`, `:5986`, `:49152`)</span>

<div class="sv-banner" markdown="1">
The Windows twin emulates a stateful Windows 10, Windows 11, or Windows Server host over **SMB2/SMB3 + DCE/RPC (`:445`)**, **WMI over DCOM (`:135` / `:49152`)**, **toggleable OpenSSH for Windows (`:22`)**, and **WinRM (`:5985` / `:5986`)**. It shares a unified virtual filesystem, live registry, synthetic PE/JAR artifact generator, and `cmd.exe`/PowerShell command engine so credentialed security scanners and IT inventory tools can inspect OS build versions, binary patch levels, WMI classes, and files just like a real Windows endpoint.
</div>

## Dedicated Virtual IP Addressing

Windows twins always bind **standard Windows ports directly on their own virtual IP address** (such as `10.10.0.10:445`, `10.10.0.10:22`, `10.10.0.10:5985`) and **never** allocate alternate localhost fallback ports. This avoids conflicts with a host machine's own `LanmanServer` (`:445`) while letting scanners probe authentic port layouts:

- **Tier 1 (Linux / Docker with `NET_ADMIN`)**: `NetRouter` binds each enabled service directly on the twin's virtual IP (`10.10.x.y:<port>`).
- **Tier 2 (Windows, macOS, and Cloud via Embedded WireGuard)**: `WireGuardServer` binds each enabled service on `10.10.x.y:<port>` inside the embedded gVisor userspace netstack.

!!! info "Genuine Closed-Port Behavior for OpenSSH"
    When `ssh.installed: false` or `ssh.running: false`, Simverse does **not** bind TCP `:22` on that Windows IP. Port scans and SSH clients receive a genuine `TCP RST` (`ECONNREFUSED`), matching a real Windows host without OpenSSH Server running. Starting or stopping the `sshd` service via `sc`, PowerShell, or `\pipe\svcctl` immediately binds or closes `:22`.

## Protocol Architecture

```mermaid
flowchart LR
    Scanner["Security Scanner / Client (smbclient, ssh, WinRM, WMI)"]
    Scanner -->|"TCP :445 (SMB2/3 + NTLMv2)"| SMB["SMB2/3 Server"]
    Scanner -->|"TCP :135 & :49152 (DCOM + PKT_PRIVACY)"| WMI["WMI over DCOM"]
    Scanner -->|"TCP :22 (if sshd running)"| SSH["OpenSSH for Windows"]
    Scanner -->|"TCP :5985 / :5986 (SOAP)"| WinRM["WinRM (/wsman)"]

    SMB -->|"C$, ADMIN$, Custom Shares"| VFS["Virtual Filesystem + PE/JAR Synthesis"]
    SMB -->|"IPC$ Named Pipes"| RPC["DCE/RPC Engine (srvsvc, winreg, svcctl, samr, lsarpc, wkssvc)"]
    RPC -->|"winreg"| Reg["Live Virtual Registry"]
    RPC -->|"svcctl CreateService/StartService"| Cmd["Unified cmd.exe & PowerShell Engine"]
    WMI -->|"WQL & Win32_Process.Create"| Cmd
    WMI -->|"WQL Queries (MS-WMIO)"| VFS
    SSH --> Cmd
    WinRM --> Cmd
    Cmd --> VFS
    Cmd --> Reg
```

## Protocols & Named Pipes

### SMB2 / SMB3 (`:445`)
- **Negotiation**: Supports SMB `2.0.2`, `2.1`, `3.0`, and `3.0.2` (including SMBv1-to-SMB2 multi-protocol negotiate upgrades).
- **Authentication**: SPNEGO + NTLMv2 (`NTLMSSP`) with realistic Windows OS version bytes (`10.0.<build>`) and full `TargetInfo` `AV_PAIR`s (NetBIOS computer/domain name, DNS computer/domain name, and timestamp).
- **Posture Toggles**: Configurable `signing_required` (for SMB signing checks), `allow_null_session`, `auto_share_wks` (`C$` and `ADMIN$`), and `uac_remote_filter` (`LocalAccountTokenFilterPolicy`).
- **Shares**: `IPC$`, `ADMIN$` (`C:\Windows`), `C$` (`C:\`), plus custom scenario shares with per-share `read_only` and `allow_guest` flags.

### DCE/RPC over `IPC$` Named Pipes
| Named Pipe | Interface | Supported Operations |
| :--- | :--- | :--- |
| `\pipe\srvsvc` | MS-SRVS | `NetrShareEnum` (opnum 15, Level 0 & Level 1), `NetrServerGetInfo` (opnum 21) |
| `\pipe\winreg` | MS-RRP | `OpenClassesRoot`, `OpenCurrentUser`, `OpenLocalMachine`, `OpenUsers`, `BaseRegCloseKey`, `BaseRegOpenKey`, `BaseRegQueryValue`, `BaseRegEnumKey`, `BaseRegEnumValue`, `BaseRegQueryInfoKey` |
| `\pipe\svcctl` | MS-SCMR | `ROpenSCManagerW`, `ROpenServiceW`, `REnumServicesStatusW` (opnum 14), `RCreateServiceW`, `RStartServiceW`, `RControlService`, `RDeleteService`, `RQueryServiceStatus`, `RQueryServiceConfigW` (opnum 17), `RCloseServiceHandle` |
| `\pipe\wkssvc` | MS-WKST | `NetrWkstaGetInfo` (opnum 0) |
| `\pipe\lsarpc` | MS-LSAD | `LsarOpenPolicy2`, `LsarQueryInformationPolicy` (domain name + binary `RPC_SID`), `LsarClose` |
| `\pipe\samr` | MS-SAMR | `SamrConnect2`/`5`, `SamrEnumerateDomainsInSamServer`, `SamrOpenDomain`, `SamrEnumerateUsersInDomain`, `SamrCloseHandle` |

!!! tip "How Remote Command Execution Works Over SMB"
    When a remote client creates a temporary service via `RCreateServiceW` (for example, with `cmd.exe /c powershell.exe -EncodedCommand ... > %SystemRoot%\Temp\scan_out.TMP 2>&1`) and calls `RStartServiceW`, Simverse runs that command through the shared Windows Command Engine and writes the redirected output directly into the virtual filesystem. The client then reads the file back over `ADMIN$` or `C$` and removes the temporary service via `RDeleteService`.

### WMI over DCOM (`:135` & `:49152`)
- Controlled by `wmi.enabled` (default `true`) and linked live to the `Winmgmt` Windows service. Stopping `Winmgmt` via `sc`, PowerShell, or `\pipe\svcctl` immediately closes TCP `:135` and `:49152`.
- Implements `ncacn_ip_tcp` DCE/RPC with NTLMSSP `PKT_PRIVACY` (continuous RC4 sealing and HMAC-MD5 signing), `ISystemActivator::RemoteCreateInstance` on `:135` (advertising `<ip>[49152]`), `IRemUnknown`/`IRemUnknown2` (`RemQueryInterface`, `RemRelease`), `IWbemLevel1Login::NTLMLogin`, `IWbemServices` (`GetObject`, `ExecQuery`, `ExecMethod`), `IWbemFetchSmartEnum::GetSmartEnum`, and `IWbemWCOSmartEnum::Next` with MS-WMIO `WBEMDATA` binary encoding.
- Evaluates WQL queries against live `WindowsState` (`Win32_OperatingSystem`, `Win32_ComputerSystem`, `Win32_ComputerSystemProduct`, `Win32_BIOS`, `Win32_BaseBoard`, `Win32_SystemEnclosure`, `Win32_Processor`, `Win32_LogicalDisk`, `Win32_QuickFixEngineering`, `Win32_Product`, `Win32_Service`, `Win32_Process`, `Win32_Share`, `Win32_UserAccount`, `Win32_Group`, `Win32_GroupUser`, `Win32_NetworkAdapterConfiguration`, `Win32_PrinterDriver`, `Win32_Environment`, `Win32_ShortcutFile`, `CIM_DataFile`, `AntiVirusProduct`, `FirewallProduct`, `SoftwareLicensingProduct`).
- Supports `Win32_Process.Create` via `ExecMethod` so WMI command-execution workflows (including `dism.exe /online /get-packages`, `Get-AppxPackage`, PowerShell background-job wrappers, and recursive filesystem searches) execute through the shared command engine and write output files readable over `ADMIN$\Temp`.

### OpenSSH for Windows (`:22`, Optional)
- Controlled by `ssh.installed` and `ssh.running`.
- When `ssh.installed: false`, `C:\Windows\System32\OpenSSH\sshd.exe`, `C:\ProgramData\ssh\sshd_config`, the `sshd` service, and `HKLM\SOFTWARE\OpenSSH` are absent and `Get-WindowsCapability -Online` reports `OpenSSH.Server~~~~0.0.1.0` as `NotPresent`.
- Supports password and `authorized_keys` authentication, custom OpenSSH version banners (such as `SSH-2.0-OpenSSH_for_Windows_8.1`), and `cmd` or `powershell` default shells.

### WinRM (`:5985` HTTP / `:5986` HTTPS)
- Serves WS-Management SOAP requests on `/wsman` (`Identify`, `Create`, `Command`, `Receive`, `Signal`, `Delete`) backed by the shared Windows Command Engine.

## Synthetic Artifacts for Patch & File Hunting

Rather than storing multi-megabyte Windows binaries in scenarios, Simverse synthesizes valid files on demand from declarative YAML fields:

- **PE Binaries (`.exe`, `.dll`, `.sys`)**: Core OS binaries (`ntoskrnl.exe`, `kernel32.dll`, `srv2.sys`, `dism.exe`, `wevtutil.exe`, etc.) and any software `pe_binary` or `files[].pe` entries are generated as valid PE32 (`arch: x86`) or PE32+ (`arch: x64`) binaries containing a `.rsrc` section with real `VS_VERSIONINFO` / `VS_FIXEDFILEINFO` and full `StringFileInfo` metadata (`CompanyName`, `ProductName`, `FileDescription`, `LegalCopyright`, `Comments`, `LegalTrademarks`, `SpecialBuild`, `PrivateBuild`), configurable COFF timestamps, optional `.rdata` `extra_strings`, and optional `authenticode` metadata returned by `Get-AuthenticodeSignature`.
- **Generic Archives (`.jar`, `.war`, `.ear`, `.zip`, `.whl`, `.egg`, `.vsix`, `.xpi`)**: Software entries with `jar_path` synthesize ZIP/JAR archives containing `META-INF/MANIFEST.MF`, Maven `pom.properties`, and optional `org/apache/logging/log4j/core/lookup/JndiLookup.class`. File seeds with `archive:` (`entries`, `entries_base64`, `nested_archives`) synthesize arbitrary ZIP-compatible archives—including nested JARs inside WAR/EAR archives—declaratively in YAML.
- **Software Placement & CLI Probes**: `software[]` entries support `arch: x86` (auto-routing Uninstall keys to `HKLM\SOFTWARE\WOW6432Node\...\Uninstall` and emitting PE32 binaries), `per_user: <username>` (auto-routing to `HKU\<SID>\...\Uninstall`), and `cli_responses` (alongside host-level `cli_responses` and automatic `--version` / `-v` fallback for seeded PE binaries).

## Supported Commands (`cmd.exe` & PowerShell)

All remote execution channels (SSH, SMB `svcctl`, WMI `Win32_Process.Create`, and WinRM) share the same command engine:

- **File & Artifact Hunting**: `dir` (`/s`, `/b`), `where /r`, `findstr` (`/s`, `/i`, `/m`, `/c:` — searches text files and inside ZIP/JAR archives), `type`, `certutil -hashfile`, `Get-ChildItem` (`-Path`, `-Filter`, `-Include`, `-Recurse`, `-File`), `Select-String`, `Get-Content`, `Get-FileHash` (`MD5`/`SHA1`/`SHA256`), `Get-AuthenticodeSignature`, `Test-Path`, recursive PowerShell directory search scripts, output redirection (`>`, `>>`, `2>&1`), `&`/`&&` command chaining, PowerShell background-job (`sajb`/`wjb`/`rcjb`) unwrapping, and PowerShell `-EncodedCommand` (UTF-16LE Base64).
- **OS, Registry & Patch Inspection**: `ver`, `hostname`, `systeminfo`, `dism.exe /online /get-packages`, `wevtutil qe` (`/f:text`, `/f:xml`), `reg query` (`/v`, `/s`), `reg add`, `wmic os/qfe/product/service`, `Get-HotFix`, `Get-AppxPackage` (`-AllUsers`, `Format-List`, configurable via `appx_packages`), `Get-MpComputerStatus`, `$PSVersionTable`, `Get-ItemProperty` (`HKLM:\...`), `Get-CimInstance` / `Get-WmiObject`.
- **Services, Accounts, Tasks & Network**: `sc query/qc/start/stop`, `Get-Service`, `Start-Service`, `Stop-Service`, `Get-Process`, `Get-ScheduledTask` (configurable via `scheduled_tasks` with XML files in `C:\Windows\System32\Tasks\`), `Get-WindowsCapability`, `Add-WindowsCapability`, `Remove-WindowsCapability`, `whoami` (`/all`, `/groups`, `/priv`), `net user/localgroup/share/accounts/start`, `ipconfig`, `netstat`, `tasklist`, `Get-LocalUser`, `Get-LocalGroup`, `Get-LocalGroupMember`, `Get-SmbServerConfiguration`, `set` (with configurable `env_vars`).

## Scenario Example

See [windows-endpoints.yaml](https://github.com/dustinnoe/simverse/blob/main/examples/scenarios/windows-endpoints.yaml) for a ready-to-run two-host lab (`ws01` at `10.10.0.10` running Windows 10 with OpenSSH + SMB + WinRM, and `ws02` at `10.10.0.11` running hardened Windows 11 with OpenSSH uninstalled and SMB signing required):

```yaml
devices:
  - id: ws01
    vendor: windows
    ip: 10.10.0.10
    hostname: ws01.corp.simverse
    config:
      os_profile: windows_10_22h2   # windows_10_22h2 | windows_11_23h2 | windows_server_2022
      computer_name: WS01
      domain: CORP
      ubr: 3636
      ssh:
        installed: true
        running: true
        banner: "SSH-2.0-OpenSSH_for_Windows_8.1"
        default_shell: cmd
      smb:
        enabled: true
        signing_required: false
        auto_share_wks: true
        shares:
          - name: Finance
            path: C:\Shares\Finance
      winrm:
        enabled: true
        enable_http: true
        enable_https: true
      hotfixes:
        - kb: KB5031356
          installed_on: "10/10/2023"
      software:
        - name: Google Chrome
          version: 118.0.5993.70
          install_dir: C:\Program Files\Google\Chrome\Application
          pe_binary: chrome.exe
        - name: Apache Log4j Core
          version: 2.14.1
          jar_path: C:\opt\billing-app\lib\log4j-core-2.14.1.jar
          include_jndi_lookup: true
```

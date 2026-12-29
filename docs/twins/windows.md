# Windows Client Twin

<span class="sv-pill">Vendor: `windows` &middot; Schema: `v1` &middot; Dedicated Virtual IP (`10.10.x.y`) &middot; Standard Ports (`:135`, `:445`, `:22`, `:5985`, `:5986`, `:49152`)</span>

<div class="sv-banner" markdown="1">
The Windows twin emulates a stateful Windows 10, Windows 11, or Windows Server host over **SMB2/SMB3 + DCE/RPC (`:445`)**, **WMI & Endpoint Mapper over DCOM (`:135` / `:49152`)**, **toggleable OpenSSH for Windows (`:22`)**, and **WinRM (`:5985` / `:5986`)**. It shares a unified virtual filesystem, live registry, synthetic PE/JAR artifact generator, and `cmd.exe`/PowerShell command engine with versioned declarative configuration (`schema_version: v1`) so security scanners, configuration management tools, and IT inventory clients can inspect OS builds, SMB/SAMR posture, BIOS/hardware telemetry, binary patch levels, WMI classes, and files just like a real Windows endpoint.
</div>

## Dedicated Virtual IP Addressing

Windows twins always bind **standard Windows ports directly on their own virtual IP address** (such as `10.10.0.10:445`, `10.10.0.10:135`, `10.10.0.10:49152`, `10.10.0.10:22`, `10.10.0.10:5985`) and **never** allocate alternate localhost fallback ports. This avoids conflicts with a host machine's own `LanmanServer` (`:445`) while letting scanners probe authentic port layouts:

- **Tier 1 (Linux / Docker with `NET_ADMIN`, or local TUN)**: `NetRouter` / `LocalTUN` binds each enabled service directly on the twin's virtual IP (`10.10.x.y:<port>`).
- **Tier 2 (Windows, macOS, and Cloud via Embedded WireGuard)**: `WireGuardServer` binds each enabled service on `10.10.x.y:<port>` inside the embedded gVisor userspace netstack.

!!! info "Genuine Closed-Port Behavior for OpenSSH"
    When `ssh.installed: false` or `ssh.running: false`, Simverse does **not** bind TCP `:22` on that Windows IP. Port scans and SSH clients receive a genuine `TCP RST` (`ECONNREFUSED`), matching a real Windows host without OpenSSH Server running. Starting or stopping the `sshd` service via `sc`, PowerShell, or `\pipe\svcctl` immediately binds or closes `:22`.

## Protocol Architecture

```mermaid
flowchart LR
    Scanner["Management / Discovery Client (smbclient, ssh, WinRM, WMI)"]
    Scanner -->|"TCP :445 (SMB2/3 + NTLMv2)"| SMB["SMB2/3 Server"]
    Scanner -->|"TCP :135 & :49152 (EPMAP + DCOM PKT_PRIVACY)"| WMI["EPMAP & WMI over DCOM"]
    Scanner -->|"TCP :22 (if sshd running)"| SSH["OpenSSH for Windows"]
    Scanner -->|"TCP :5985 / :5986 (SOAP)"| WinRM["WinRM (/wsman)"]

    SMB -->|"C$, ADMIN$, Custom Shares"| VFS["Virtual Filesystem + PE/JAR Synthesis"]
    SMB -->|"IPC$ Named Pipes"| RPC["DCE/RPC Engine (srvsvc, winreg, svcctl, samr, lsarpc, wkssvc, epmapper)"]
    RPC -->|"winreg"| Reg["Live Virtual Registry"]
    RPC -->|"svcctl CreateService/StartService"| Cmd["Unified cmd.exe & PowerShell Engine"]
    WMI -->|"WQL, StdRegProv & Win32_Process.Create"| Cmd
    WMI -->|"WQL Queries (MS-WMIO)"| VFS
    WMI -->|"StdRegProv"| Reg
    SSH --> Cmd
    WinRM --> Cmd
    Cmd --> VFS
    Cmd --> Reg
```

## Protocols & Named Pipes

### SMB2 / SMB3 (`:445`)
- **Negotiation**: Supports SMB `2.0.2`, `2.1`, `3.0`, and `3.0.2` (including SMBv1-to-SMB2 multi-protocol negotiate upgrades). When `smb.smbv1_enabled` is `false` *(default)*, SMBv1-only probes are closed immediately (matching modern Windows and preventing scanner timeouts); when `true`, the twin responds to `NT LM 0.12` negotiates.
- **Wire Fidelity**: Emits exact 88-byte SMB2 `CREATE` responses, supports two-step `SMB2 QUERY_INFO` sizing (`STATUS_BUFFER_TOO_SMALL` with 4-byte `RequiredBufferLength` in `ErrorData`), and derives SMB 3.0/3.0.2 AES-CMAC signing keys (`SMB2AESCMAC`).
- **Authentication**: SPNEGO + NTLMv2 (`NTLMSSP`) with realistic Windows OS version bytes (`10.0.<build>`) and full `TargetInfo` `AV_PAIR`s (`MsvAvNbDomainName`, `MsvAvNbComputerName`, `MsvAvDnsDomainName`, `MsvAvDnsComputerName`, `MsvAvDnsTreeName`, and timestamp).
- **Posture Toggles**: Configurable `signing_required`, `smbv1_enabled`, `allow_null_session`, `auto_share_wks` (`C$` and `ADMIN$`), and `uac_remote_filter` (`LocalAccountTokenFilterPolicy`).
- **Shares**: `IPC$`, `ADMIN$` (`C:\Windows`), `C$` (`C:\`), plus custom scenario shares with per-share `read_only` and `allow_guest` flags.

### DCE/RPC over `IPC$` Named Pipes & TCP `:135`
| Named Pipe / Endpoint | Interface | Supported Operations |
| :--- | :--- | :--- |
| `\pipe\srvsvc` | MS-SRVS | `NetrShareEnum` (opnum 15, Level 0 & Level 1), `NetrServerGetInfo` (opnum 21) |
| `\pipe\winreg` | MS-RRP | `OpenClassesRoot`, `OpenCurrentUser`, `OpenLocalMachine`, `OpenUsers`, `BaseRegCloseKey`, `BaseRegOpenKey`, `BaseRegQueryValue`, `BaseRegEnumKey` (opnum 9), `BaseRegEnumValue` (opnum 10, including `lpData=NULL` name/type probes), `BaseRegQueryInfoKey` (opnum 16) |
| `\pipe\svcctl` | MS-SCMR | `ROpenSCManagerW`, `ROpenServiceW`, `REnumServicesStatusW` (opnum 14), `RCreateServiceW`, `RStartServiceW`, `RControlService`, `RDeleteService`, `RQueryServiceStatus`, `RQueryServiceConfigW` (opnum 17), `RCloseServiceHandle` |
| `\pipe\wkssvc` | MS-WKST | `NetrWkstaGetInfo` (opnum 0) |
| `\pipe\lsarpc` | MS-LSAD | `LsarOpenPolicy2`, `LsarQueryInformationPolicy` (domain name + binary `RPC_SID`), `LsarClose` |
| `\pipe\samr` | MS-SAMR | `SamrConnect`/`2`/`4`/`5`, `SamrLookupDomainInSamServer` (opnum 5), `SamrEnumerateDomainsInSamServer` (opnum 6), `SamrOpenDomain` (opnum 7), `SamrQueryInformationDomain`/`2` (opnums 8 & 46: Levels 1, 3, 12 for password/lockout policy), `SamrEnumerateUsersInDomain` (opnum 13), `SamrQueryDisplayInformation` (opnum 40, paginated `DomainDisplayUser`), `SamrCloseHandle` |
| `\pipe\epmapper` & TCP `:135` | MS-RPCE EPMAP | `ept_lookup` (opnum 2) returning 5-floor DCE/RPC endpoint towers for TCP (`:135`, `:49152`) and SMB named pipes (`\PIPE\svcctl`, `\PIPE\winreg`, `\PIPE\srvsvc`, `\PIPE\samr`, `\PIPE\lsarpc`) |

!!! tip "How Remote Command Execution Works Over SMB"
    When a remote client creates a temporary service via `RCreateServiceW` (for example, with `cmd.exe /c powershell.exe -EncodedCommand ... > %SystemRoot%\Temp\scan_out.TMP 2>&1`) and calls `RStartServiceW`, Simverse runs that command through the shared Windows Command Engine and writes the redirected output directly into the virtual filesystem. The client then reads the file back over `ADMIN$` or `C$` and removes the temporary service via `RDeleteService`.

### WMI over DCOM (`:135` & `:49152`)
- Controlled by `wmi.enabled` (default `true`) and linked live to the `Winmgmt` Windows service. Stopping `Winmgmt` via `sc`, PowerShell, or `\pipe\svcctl` immediately closes TCP `:135` and `:49152`.
- Implements `ncacn_ip_tcp` DCE/RPC with NTLMSSP `PKT_PRIVACY` (continuous RC4 sealing and HMAC-MD5 signing), `ept_lookup` and `ISystemActivator::RemoteCreateInstance` on `:135` (advertising `<ip>[49152]`), `IRemUnknown`/`IRemUnknown2` (`RemQueryInterface`, `RemRelease`), `IWbemLevel1Login::NTLMLogin`, `IWbemServices` (`GetObject`, `ExecQuery`, `ExecMethod`), `IWbemFetchSmartEnum::GetSmartEnum`, and `IWbemWCOSmartEnum::Next` with MS-WMIO `WBEMDATA` binary encoding.
- Evaluates WQL queries (including `WHERE` clauses with unquoted `TRUE`/`FALSE` and numeric boolean filters such as `WHERE IPEnabled = TRUE` and `WHERE LocalAccount = 1`) against live `WindowsState`:
  - **System & Hardware**: `Win32_OperatingSystem`, `Win32_ComputerSystem`, `Win32_ComputerSystemProduct`, `Win32_BIOS` (including `ReleaseDate`), `Win32_BaseBoard`, `Win32_SystemEnclosure`, `Win32_Processor`, `Win32_PhysicalMemory`, `Win32_LogicalDisk`.
  - **Networking**: `Win32_NetworkAdapterConfiguration` (multi-NIC `IPAddress`, `IPSubnet`, `DNSServerSearchOrder`, `InterfaceIndex`, `MTU`), `Win32_NetworkAdapter` (`PNPDeviceID`, `PhysicalAdapter`, `NetConnectionStatus`).
  - **Identity, Software & Security**: `Win32_QuickFixEngineering`, `Win32_Product`, `Win32_Service`, `Win32_Process`, `Win32_Share`, `Win32_UserAccount`, `Win32_Group`, `Win32_GroupUser` (full `\\HOST\root\cimv2:` paths), `Win32_Account`, `Win32_PrinterDriver`, `Win32_Environment`, `Win32_ShortcutFile`, `CIM_DataFile`, `AntiVirusProduct`, `AntiSpywareProduct`, `FirewallProduct`, `SoftwareLicensingProduct`.
- Supports `StdRegProv` (`GetDWORDValue`, `GetStringValue`, `GetExpandedStringValue`, `GetMultiStringValue`) for WMI-based registry inspection (such as UEFI Secure Boot checks) and `Win32_Process.Create` via `ExecMethod` for WMI command execution (`netstat -ano`, `dism.exe /online /get-packages`, `Get-AppxPackage`, PowerShell scripts).

### OpenSSH for Windows (`:22`, Optional)
- Controlled by `ssh.installed` and `ssh.running`.
- When `ssh.installed: false`, `C:\Windows\System32\OpenSSH\sshd.exe`, `C:\ProgramData\ssh\sshd_config`, the `sshd` service, and `HKLM\SOFTWARE\OpenSSH` are absent and `Get-WindowsCapability -Online` reports `OpenSSH.Server~~~~0.0.1.0` as `NotPresent`.
- Supports password and `authorized_keys` authentication, custom OpenSSH version banners (such as `SSH-2.0-OpenSSH_for_Windows_8.1`), and `cmd` or `powershell` default shells.
- **Shell-native interactive tab completion**: Both `cmd` and `powershell` PTY sessions use forward (`Tab`) and reverse (`Shift+Tab`) inline cycling rather than Bash-style listings, with `Ctrl+Space` printing a PSReadLine-style candidate grid in PowerShell.

### WinRM (`:5985` HTTP / `:5986` HTTPS)
- Serves WS-Management SOAP requests on `/wsman` (`Identify`, `Create`, `Command`, `Receive`, `Signal`, `Delete`) backed by the shared Windows Command Engine.

---

## Schema Versioning (`v1`) & Built-In Presets

Windows twin configurations are explicitly versioned via `config.schema_version` (`"v1"`, defaulted automatically if omitted). Unsupported future versions fail fast during scenario load.

### OS Profiles (`os_profile`)

| Profile ID | Product Name | Edition / Type | Display Version | Build / Default UBR |
| :--- | :--- | :--- | :--- | :--- |
| `windows_10_22h2` *(default)* | Windows 10 Pro | `Professional` (`Client`) | `22H2` | `19045.3636` |
| `windows_11_23h2` | Windows 11 Pro | `Professional` (`Client`) | `23H2` | `22631.3880` |
| `windows_11_24h2` | Windows 11 Pro | `Professional` (`Client`) | `24H2` | `26100.2033` |
| `windows_server_2019` | Windows Server 2019 Standard | `ServerStandard` (`Server`) | `1809` | `17763.6414` |
| `windows_server_2022` | Windows Server 2022 Standard | `ServerStandard` (`Server`) | `21H2` | `20348.2582` |
| `windows_server_2025` | Windows Server 2025 Standard | `ServerStandard` (`Server`) | `24H2` | `26100.2314` |

### Hardware Profiles (`hardware.preset`)

Hardware presets populate SMBIOS/BIOS/CPU/memory metadata coherently across WMI (`Win32_BIOS`, `Win32_ComputerSystem`, `Win32_ComputerSystemProduct`, `Win32_BaseBoard`, `Win32_SystemEnclosure`, `Win32_Processor`, `Win32_PhysicalMemory`), Registry (`HKLM\HARDWARE\DESCRIPTION\System*`, `Control\SecureBoot\State`), and `systeminfo`:

| Preset | Manufacturer / Model | BIOS Vendor / Version | Virtualized | Default Secure Boot |
| :--- | :--- | :--- | :--- | :--- |
| `bare_metal` *(default)* | Dell Inc. / OptiPlex 7090 | Dell Inc. / `1.22.0` | No | Enabled |
| `vmware` *(aliases: `esxi`, `vsphere`)* | VMware, Inc. / VMware Virtual Platform | Phoenix Technologies LTD / `6.00` | Yes | Enabled |
| `qemu` *(aliases: `kvm`, `libvirt`)* | QEMU / Standard PC (Q35 + ICH9, 2009) | EFI Development Kit II / OVMF | Yes | Disabled |
| `aws_ec2` *(aliases: `ec2`, `aws`)* | Amazon EC2 / `t3.xlarge` | Amazon EC2 / `1.0` | Yes | Disabled |
| `azure` *(aliases: `hyperv`, `hyper-v`)* | Microsoft Corporation / Virtual Machine | Microsoft Corporation / Hyper-V UEFI v4.1 | Yes | Enabled |

---

## Configuration Reference (`config`)

Every field inside `devices[].config` is optional and layers over the active `os_profile` and `hardware.preset`:

| Section / Field | Description |
| :--- | :--- |
| `schema_version` | Schema version (`"v1"`). |
| `os_profile`, `product_name`, `edition_id`, `installation_type`, `build_number`, `ubr`, `display_version`, `architecture`, `csd_version`, `product_type`, `build_lab_ex` | OS identity exposed in `CurrentVersion` registry, `Win32_OperatingSystem`, NTLMSSP `Version`, `prodspec.ini`, and `systeminfo`/`ver`. |
| `computer_name`, `domain`, `workgroup`, `dns_domain`, `machine_sid`, `registered_owner` | Host identity across NTLMSSP `TargetInfo`, `lsarpc`, `samr`, `wkssvc`, Registry, and WMI. |
| `hardware` | `preset`, `cpus`, `cores`, `sockets`, `cpu_model`, `memory_mb`, `manufacturer`, `model`, `serial_number`, `uuid`, `bios_vendor`, `bios_version`, `bios_date`, `board_vendor`, `board_product`, `chassis_code`, `asset_tag`, `virtualized`, `uefi`, `secure_boot`. |
| `clock` | `timezone`, `uptime` (e.g., `"18d4h"`), `fixed_time` (RFC3339), `time_offset`. Controls `Win32_OperatingSystem.LastBootUpTime` and `systeminfo`. |
| `network` | `interfaces[]` (`name`, `description`, `driver_version`, `manufacturer`, `guid`, `addresses[]`, `mac`, `mtu`, `physical`, `enabled`) and `dns` (`nameservers[]`, `search[]`). Exposed in Registry (`Control\Class\{4D36E972...}`, `Tcpip\Parameters`), WMI (`Win32_NetworkAdapter*`), and `ipconfig`. |
| `storage` | `volumes[]` (`drive_letter`, `label`, `filesystem`, `size_gb`, `free_gb`, `drive_type`). Exposed in `Win32_LogicalDisk`, `HKLM\SYSTEM\MountedDevices`, and VFS. |
| `security` | `uac`, `lm_compatibility` (`0`–`5`), `reboot_required`, `pending_file_renames[]`, `dotnet_version`, `dotnet_release`, `defender` (`enabled`, `realtime_protection`, `product_name`, `av_signature_version`, `engine_version`, `product_version`, `last_updated`), `firewall` (`enabled`, `product_name`), `startup_items[]` (`name`, `command`, `wow64`). |
| `smb`, `wmi`, `winrm`, `ssh` | Protocol listeners, signing/SMBv1/null-session/UAC remote filter posture, custom shares, and OpenSSH installation/shell settings. |
| `password_policy` | `min_length`, `max_age_days`, `min_age_days`, `lockout_threshold`, `lockout_duration_minutes`, `lockout_observation_minutes`, `history_length`, `complexity_required`. Reported via SAMR `SamrQueryInformationDomain2` and `net accounts`. |
| `users[]`, `services[]`, `hotfixes[]`, `software[]`, `appx_packages[]`, `scheduled_tasks[]`, `processes[]`, `listening_ports[]`, `env_vars`, `cli_responses`, `files[]`, `registry[]` | Local accounts, SCM services (including unquoted path testing), QFE/CBS hotfixes with `InstallTimeHigh`/`InstallTimeLow`, software + PE/JAR synthesis, AppX packages, Task Scheduler XML tasks, extra processes & `netstat -ano` sockets, VFS file seeds, and arbitrary registry overrides. |

## Synthetic Artifacts for Patch & File Hunting

Rather than storing multi-megabyte Windows binaries in scenarios, Simverse synthesizes valid files on demand from declarative YAML fields:

- **PE Binaries (`.exe`, `.dll`, `.sys`)**: Core OS binaries (`ntoskrnl.exe`, `kernel32.dll`, `srv2.sys`, `dism.exe`, `wevtutil.exe`, etc.) and any software `pe_binary` or `files[].pe` entries are generated as valid PE32 (`arch: x86`) or PE32+ (`arch: x64`) binaries containing a `.rsrc` section with real `VS_VERSIONINFO` / `VS_FIXEDFILEINFO` and full `StringFileInfo` metadata, configurable COFF timestamps, optional `.rdata` `extra_strings`, and optional `authenticode` metadata returned by `Get-AuthenticodeSignature`.
- **Generic Archives (`.jar`, `.war`, `.ear`, `.zip`, `.whl`, `.egg`, `.vsix`, `.xpi`)**: Software entries with `jar_path` synthesize ZIP/JAR archives containing `META-INF/MANIFEST.MF`, Maven `pom.properties`, and optional `org/apache/logging/log4j/core/lookup/JndiLookup.class`. File seeds with `archive:` (`entries`, `entries_base64`, `nested_archives`) synthesize arbitrary ZIP-compatible archives—including nested JARs inside WAR/EAR archives—declaratively in YAML.
- **Software Placement & CLI Probes**: `software[]` entries support `arch: x86` (auto-routing Uninstall keys to `HKLM\SOFTWARE\WOW6432Node\...\Uninstall` and emitting PE32 binaries), `per_user: <username>` (auto-routing to `HKU\<SID>\...\Uninstall`), and `cli_responses` (alongside host-level `cli_responses` and automatic `--version` / `-v` fallback for seeded PE binaries).

## Supported Commands (`cmd.exe` & PowerShell)

All remote execution channels (SSH, SMB `svcctl`, WMI `Win32_Process.Create`, and WinRM) share the same command engine:

- **File & Artifact Hunting**: `dir` (`/s`, `/b`), `where /r`, `findstr` (`/s`, `/i`, `/m`, `/c:` — searches text files and inside ZIP/JAR archives), `type`, `certutil -hashfile`, `Get-ChildItem`, `Select-String`, `Get-Content`, `Get-FileHash`, `Get-AuthenticodeSignature`, `Test-Path`, output redirection (`>`, `>>`, `2>&1`), `&`/`&&` command chaining, PowerShell background-job (`sajb`/`wjb`/`rcjb`) unwrapping, and PowerShell `-EncodedCommand` (UTF-16LE Base64).
- **OS, Registry & Patch Inspection**: `ver`, `hostname`, `systeminfo`, `dism.exe /online /get-packages`, `wevtutil qe`, `reg query` (`/v`, `/s`), `reg add`, `wmic os/qfe/product/service`, `Get-HotFix`, `Get-AppxPackage`, `Get-MpComputerStatus`, `$PSVersionTable`, `Get-ItemProperty`, `Get-CimInstance` / `Get-WmiObject`.
- **Services, Accounts, Tasks & Network**: `sc query/qc/start/stop`, `Get-Service`, `Start-Service`, `Stop-Service`, `Get-Process`, `Get-ScheduledTask`, `Get-WindowsCapability`, `Add-WindowsCapability`, `Remove-WindowsCapability`, `whoami` (`/all`, `/groups`, `/priv`), `net user/localgroup/share/accounts/start`, `ipconfig`, `netstat`, `tasklist`, `Get-LocalUser`, `Get-LocalGroup`, `Get-LocalGroupMember`, `Get-SmbServerConfiguration`, `set`.

## Minimal Windows Twin

A minimal Windows twin requires only `id`, `vendor` (`windows`, or aliases `win`, `win10`, `win11`, `windows_client`), and a dedicated virtual `ip`:

```yaml
devices:
  - id: ws01
    vendor: windows
    ip: 10.10.0.10
```

Without a `config` block, it boots as **Windows 10 Pro 22H2** (build `19045.3636`, `x64`, `WORKGROUP`, `bare_metal` hardware profile), with `Administrator` / `Password123!`, SMB2/3 (`:445`) + WinRM (`:5985`/`:5986`) + WMI/DCOM (`:135`/`:49152`) enabled, OpenSSH Server uninstalled/closed, and default services, `KB5031356`, and AppX packages.

## Scenario Examples

- **[windows-enterprise.yaml](https://github.com/dustinnoe/simverse/blob/main/examples/scenarios/windows-enterprise.yaml)**: Three-host Windows Schema `v1` enterprise lab covering diverse OS builds, hardware presets, and protocol postures (`win10-wks` at `10.10.0.10`, hardened `win11-corp` on VMware at `10.10.0.11`, and multi-NIC `win2022-app` on AWS EC2 at `10.10.0.12`).
- **[windows-endpoints.yaml](https://github.com/dustinnoe/simverse/blob/main/examples/scenarios/windows-endpoints.yaml)**: Compact two-host Windows workstation lab (`ws01` and `ws02`) alongside `fw01` and `sw01`.

```yaml
devices:
  - id: win10-wks
    vendor: windows
    ip: 10.10.0.10
    hostname: win10-wks.corp.simverse
    config:
      schema_version: v1
      os_profile: windows_10_22h2
      computer_name: WIN10-WKS
      domain: CORP
      dns_domain: corp.simverse
      hardware:
        preset: bare_metal
        cpus: 4
        memory_mb: 16384
        secure_boot: true
      clock:
        timezone: America/Chicago
        uptime: 18d4h
      network:
        interfaces:
          - name: Ethernet0
            description: Intel(R) Ethernet Connection (14) I219-LM
            addresses: [10.10.0.10/16]
        dns:
          nameservers: [10.10.0.53, 1.1.1.1]
      security:
        reboot_required: true
        startup_items:
          - name: SecurityHealth
            command: '%windir%\system32\SecurityHealthSystray.exe'
      smb:
        enabled: true
        signing_required: false
        auto_share_wks: true
      wmi:
        enabled: true
      hotfixes:
        - kb: KB5031356
          installed_on: "10/10/2023"
```

# macOS Endpoint Twin

<span class="sv-pill">Vendor: `macos` &middot; OpenSSH (`:22/tcp`) &middot; VNC / ARD (`:5900/tcp`) &middot; Optional SNMP (`:161/udp`)</span>

<div class="sv-banner" markdown="1">
The macOS twin emulates a stateful Apple endpoint running **macOS Sequoia**, **Sonoma**, **Ventura**, or **Intel macOS** over **OpenSSH (`:22/tcp`)**, **Apple Remote Desktop / VNC (`:5900/tcp`)**, and optional **SNMPv1/v2c (`:161/udp`)**. It provides an interactive and `exec`-capable `zsh` environment covering Apple hardware/software profiling, `launchd` service control, Open Directory (`dscl`), MDM enrollment posture, Homebrew and Installer package inventories, macOS security controls, and property list (`plutil` / `defaults`) inspection.
</div>

## Protocols & Ports

| Protocol | Port | Default State | Implementation Details |
| :--- | :--- | :--- | :--- |
| **OpenSSH** | `22/tcp` | Enabled | Serves banner `SSH-2.0-OpenSSH_9.8` via `internal/sshserver` with password and `authorized_keys` public-key authentication and a stateful `zsh` interpreter. |
| **VNC / Apple Remote Desktop** | `5900/tcp` | Enabled | Registered via `CustomPortsTwin`. Emits the macOS Screen Sharing `RFB 003.889` handshake banner, negotiates Apple Diffie-Hellman (type `30`) or VNC DES Authentication (type `2`), and serves `ServerInit` desktop metadata. |
| **SNMPv1 / v2c** | `161/udp` | Disabled | Disabled by default to match real macOS hosts where `snmpd` is inactive. Enable with `snmp_enabled: true` to expose Darwin MIB-II (`sysObjectID` `.1.3.6.1.4.1.8072.3.2.16`) and `HOST-RESOURCES-MIB` OIDs. |

!!! info "Live Listener Synchronization"
    Stopping or starting `com.openssh.sshd`, `com.apple.screensharing`, or `org.net-snmp.snmpd` through `launchctl` updates the twin's live port policy and notifies Simverse's router immediately so listeners open or close at runtime.

## Minimal macOS Twin

Every field under `config` is optional. The smallest declaration requires only `id`, `vendor`, and `ip`:

```yaml
devices:
  - id: mac01
    vendor: macos
    ip: 10.10.0.50
```

Without a `config` block, the twin boots with these defaults:

| Subsystem | Default Value |
| :--- | :--- |
| **OS Profile** | `macos_sequoia` — macOS 15.2 (Build `24C101`), Apple M3 Pro MacBook Pro (`Mac15,6`), `arm64`, Darwin `24.2.0` |
| **Hostname / ComputerName** | Short label of `DeviceSpec.hostname` (e.g., `mac01`) / FQDN `mac01.net.simverse` |
| **Accounts** | `admin` (`simverse`, UID `501`, GID `20` `staff`, shell `/bin/zsh`) and `root` (`simverse`, UID `0`, home `/var/root`, shell `/bin/sh`) |
| **OpenSSH (`:22/tcp`)** | Enabled, banner `SSH-2.0-OpenSSH_9.8`, password and public-key auth enabled |
| **VNC / ARD (`:5900/tcp`)** | Enabled, `RFB 003.889`, default VNC password `simverse` |
| **SNMP (`:161/udp`)** | Disabled (`snmp_enabled: false`), community `public` when enabled |
| **Security Posture** | FileVault On, SIP Enabled, Gatekeeper Enabled, Application Firewall Enabled (`State = 1`), MDM Unenrolled |
| **Packages & Apps** | Baseline Homebrew formulae (`git`, `jq`, `openssl@3`, `python@3.12`, `wget`, `ca-certificates`), Apple CLI tool receipts, and core `.app` bundles (`Safari.app`, `Visual Studio Code.app`, `Terminal.app`, `System Settings.app`) |

## Built-In OS Profiles

Select a hardware and macOS release baseline with `config.os_profile` (or its alias `config.profile`):

| Profile ID | macOS Release | Build | Hardware Model | Chip / CPU | Arch | Darwin Kernel |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `macos_sequoia` *(default)* | macOS 15.2 | `24C101` | MacBook Pro (`Mac15,6`) | Apple M3 Pro (12 cores: 6P + 6E) | `arm64` | `24.2.0` |
| `macos_sonoma` | macOS 14.7.2 | `23H311` | MacBook Pro (`Mac14,9`) | Apple M2 Pro (12 cores: 8P + 4E) | `arm64` | `23.6.0` |
| `macos_ventura` | macOS 13.7.2 | `22H313` | Mac Studio (`Mac13,1`) | Apple M1 Max (10 cores: 8P + 2E) | `arm64` | `22.6.0` |
| `macos_intel` | macOS 14.7.2 | `23H311` | MacBook Pro (`MacBookPro16,1`) | 8-Core Intel Core i9 (2.3 GHz) | `x86_64` | `23.6.0` |

Serial numbers, hardware UUIDs, and `en0` MAC addresses are deterministically derived from the twin's ID, hostname, and IP unless overridden in `config`, keeping asset inventories stable across restarts and snapshots.

## Configuration Reference (`config`)

All fields sit inside `devices[].config` and override the selected OS profile defaults.

### Identity & Protocols

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `os_profile` / `profile` | `string` | `"macos_sequoia"` | Built-in macOS release and hardware profile (`macos_sequoia`, `macos_sonoma`, `macos_ventura`, `macos_intel`). |
| `hostname` | `string` | Short label of FQDN | Short hostname shown in prompts and `hostname -s`. |
| `computer_name` | `string` | Same as `hostname` | Friendly macOS ComputerName returned by `scutil --get ComputerName`, `system_profiler`, and VNC `ServerInit`. |
| `local_host_name` | `string` | Same as `hostname` | Bonjour LocalHostName returned by `scutil --get LocalHostName` and `uname -n` (`<name>.local`). |
| `serial_number` | `string` | Deterministic 10-char ID | Hardware serial number reported by `system_profiler SPHardwareDataType`. |
| `hardware_uuid` | `string` | Deterministic UUID | Hardware UUID reported by `system_profiler` and `SystemVersion.plist`. |
| `ssh_enabled` | `bool` | `true` | Enables or disables the OpenSSH `:22/tcp` listener. |
| `ssh_banner` | `string` | `"SSH-2.0-OpenSSH_9.8"` | OpenSSH server identification banner sent during the SSH handshake. |
| `allow_passwords` | `bool` | `true` | Enables or disables SSH password authentication. |
| `vnc_enabled` | `bool` | `true` | Enables or disables Apple Remote Desktop / VNC on `:5900/tcp`. |
| `vnc_password` | `string` | `"simverse"` | Password validated during RFB VNC Authentication (security type `2`). |
| `vnc_allow_none` | `bool` | `false` | When `true`, advertises RFB security type `1` (None) in addition to VNC Auth and Apple DH. |
| `snmp_enabled` | `bool` | `false` | Enables or disables optional net-snmp UDP `:161` responses. |
| `snmp_community` | `string` | `"public"` | Accepted SNMPv1/v2c read community string (also configurable under `snmp.community`). |
| `snmp_sys_contact` | `string` | `"admin@<fqdn>"` | Value returned for `MIB-II sysContact.0`. |
| `snmp_sys_location` | `string` | `"Corporate Office"` | Value returned for `MIB-II sysLocation.0`. |

### Security Posture & MDM

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `filevault_enabled` | `bool` | `true` | Controls `fdesetup status` (`FileVault is On.` vs. `FileVault is Off.`). |
| `sip_enabled` | `bool` | `true` | Controls `csrutil status` and `system_profiler SPSoftwareDataType`. |
| `gatekeeper_enabled` | `bool` | `true` | Controls `spctl --status` (`assessments enabled` vs. `assessments disabled`). |
| `firewall_enabled` | `bool` | `true` | Controls `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` and `com.apple.alf` `globalstate`. |
| `firewall_stealth_mode` | `bool` | `false` | Controls `socketfilterfw --getstealthmode` and `com.apple.alf` `stealthenabled`. |
| `mdm.enrolled` | `bool` | `false` | Controls `profiles status -type enrollment` (`MDM enrollment: Yes` / `No`). |
| `mdm.dep_enrolled` | `bool` | `false` | Controls `Enrolled via DEP: Yes` / `No` (Automated Device Enrollment). |
| `mdm.user_approved` | `bool` | `false` | Appends `(User Approved)` when `mdm.enrolled` is `true`. |
| `mdm.organization` | `string` | `""` | MDM organization name shown in `profiles status` and `profiles list`. |
| `mdm.server_url` | `string` | `""` | MDM server URL shown in `profiles status -type enrollment`. |

### Accounts, Software, Daemons, Defaults & Files

- **`users[]`**: Replaces the baseline `root` / `admin` user list. Each entry supports `username`, `password`, `real_name`, `uid`, `gid` (default `20` `staff`), `home` (default `/Users/<username>`), `shell` (default `/bin/zsh`), `groups[]`, `authorized_keys[]`, `admin`, and `locked`.
- **`packages[]`**: Merges Homebrew formulae (`name`, `version`, optional `cask`) into the baseline Homebrew list returned by `brew list` and `brew list --versions`.
- **`pkgutil_pkgs[]`**: Appends Apple Installer receipt IDs to `pkgutil --pkgs` and `pkgutil --pkg-info`.
- **`applications[]`**: Merges `.app` bundles (`name`, `version`, `bundle_id`, `location`, `obtained_from`, `signed_by`, `arch`) into `/Applications` and `system_profiler SPApplicationsDataType`.
- **`launch_daemons[]`**: Merges `launchd` jobs (`label`, `pid`, `status`, `running`, `program`, `path`, `disabled`) into `launchctl list`, `ps aux`, and synthesized `/Library/LaunchDaemons/<label>.plist` files.
- **`defaults`**: Nested map `domain -> key -> value` merged into the macOS `defaults` preference store (`com.apple.alf`, `com.apple.loginwindow`, `com.apple.screensaver`, `com.apple.SoftwareUpdate`, `NSGlobalDomain`).
- **`files[]`**: Seeds virtual files (`path`, `content` or `content_base64`, `mode`, `owner`, `group`) readable by `ls`, `cat`, and `plutil`.
- **`env`**: Additional environment variables merged into every SSH session.

## Supported macOS `zsh` Commands

Both interactive PTY sessions (`admin@mac01 ~ % `) and non-interactive SSH `exec` requests support pipelines (`|`), `;`, `&&`, `||`, `sudo`, environment expansion (`$VAR`, `~`), and output redirections (`>`, `>>`, `2>/dev/null`, `2>&1`):

| Category | Commands |
| :--- | :--- |
| **OS & Hardware** | `sw_vers` (`-productName`, `-productVersion`, `-buildVersion`), `uname` (`-a`, `-s`, `-r`, `-m`, `-n`, `-v`, `-p`), `hostname` (`-s`), `scutil` (`--get`/`--set ComputerName\|LocalHostName\|HostName`), `system_profiler` (`SPSoftwareDataType`, `SPHardwareDataType`, `SPApplicationsDataType`, `-json`), `sysctl` |
| **Users & Directory** | `whoami`, `id` (`-u`, `-g`, `-G`, `-n`), `dscl . -list /Users [UniqueID]`, `dscl . -read /Users/<name> [keys]`, `dscl . -list /Groups`, `dscl . -read /Groups/<name>` |
| **Services & Processes** | `launchctl` (`list`, `list <label>`, `start <label>`, `stop <label>`, `kickstart`, `print`), `ps` (`aux`, `-ef`) |
| **Security & MDM** | `csrutil status`, `fdesetup status`, `spctl --status`, `/usr/libexec/ApplicationFirewall/socketfilterfw` (`--getglobalstate`, `--setglobalstate`, `--getstealthmode`, `--setstealthmode`), `profiles status -type enrollment`, `profiles list` |
| **Packages & Plists** | `brew` (`list`, `list --versions`, `--version`), `pkgutil` (`--pkgs`, `--pkg-info`), `defaults` (`read`, `write`, `domains`), `plutil` (`-lint`, `-p`, `-convert json\|xml1`, `-extract`) |
| **Network & Files** | `ifconfig` (`en0`, `lo0`), `ls` (`-l`, `-a`, `/Applications`, `/Library/LaunchDaemons`), `cat`, `pwd`, `cd`, `echo`, `printf`, `grep`, `head`, `tail`, `wc`, `cut`, `sort`, `uniq`, `tr`, `awk`, `sed`, `which`, `date`, `uptime` |

## Telemetry & Persistence

All mutable state (daemon start/stop state, `defaults write` changes, firewall toggles, `scutil --set` edits, and written files) is persisted in `st.NewRepository("device:" + id)`, so Simverse snapshots, rollbacks, and `Reset` restore endpoint state deterministically.

When a `TelemetryBus` is attached, the twin emits structured `core.TelemetryEvent` records for:

- SSH authentication successes (`category: "auth"`, `severity: "info"`) and failures (`severity: "warn"`)
- VNC / ARD authentication successes and failures (`protocol: "vnc"`)
- `launchctl start` / `stop` / `kickstart` mutations (`category: "audit"`)
- `defaults write`, `scutil --set`, and file write mutations (`category: "audit"`)
- Application Firewall changes via `socketfilterfw` (`category: "security"`, `severity: "warn"`)

## Protocol Examples

### OpenSSH Inventory & Posture Checks

```bash
# OS version, Darwin kernel, and Apple Silicon hardware details
ssh admin@10.10.0.50 "sw_vers && uname -a && system_profiler SPHardwareDataType"

# Endpoint security compliance audit (SIP, FileVault, Gatekeeper, Firewall, MDM)
ssh admin@10.10.0.50 "csrutil status; fdesetup status; spctl --status; /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate; profiles status -type enrollment"

# Directory users, Homebrew formulae, and plist inspection
ssh admin@10.10.0.50 "dscl . -list /Users && brew list --versions && plutil -convert json -o - /System/Library/CoreServices/SystemVersion.plist"

# Mutate a launchd daemon at runtime (persisted + emits telemetry)
ssh admin@10.10.0.50 "sudo launchctl stop com.apple.screensharing && launchctl list | grep screensharing"
```

### VNC / Apple Remote Desktop Banner Verification

```bash
# Read the RFB 003.889 Screen Sharing banner on TCP :5900
nc -w 2 10.10.0.50 5900 | head -c 12
# RFB 003.889
```

### Optional SNMP Query (When `snmp_enabled: true`)

```bash
snmpget -v2c -c mac-ro 10.10.0.50 1.3.6.1.2.1.1.1.0 1.3.6.1.2.1.1.2.0
```

## Full Scenario Example

```yaml
devices:
  - id: eng-mbp-01
    vendor: macos
    ip: 10.10.0.50
    hostname: eng-mbp-01.corp.simverse
    config:
      os_profile: macos_sequoia
      computer_name: "Eng-MBP-01"
      local_host_name: "Eng-MBP-01"
      vnc_enabled: true
      vnc_password: "ScreenShare99!"
      snmp_enabled: true
      snmp_community: "mac-ro"
      filevault_enabled: true
      sip_enabled: true
      gatekeeper_enabled: true
      firewall_enabled: true
      mdm:
        enrolled: true
        dep_enrolled: true
        user_approved: true
        organization: "Acme Corp"
        server_url: "https://mdm.acme.simverse/mdm"
      users:
        - username: root
          password: simverse
        - username: admin
          password: simverse
          real_name: "Endpoint Admin"
          admin: true
          authorized_keys:
            - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyData admin@workstation"
      packages:
        - name: ripgrep
          version: "14.1.1"
        - name: osquery
          version: "5.14.1"
      applications:
        - name: "Slack"
          version: "4.41.97"
          bundle_id: "com.tinyspeck.slackmacgap"
      launch_daemons:
        - label: "io.osquery.agent"
          running: true
          pid: 710
          program: "/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd"
      files:
        - path: "/Library/Preferences/com.acme.security.plist"
          mode: "0644"
          owner: root
          group: wheel
          content: |
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">
            <dict>
            	<key>ComplianceProfile</key>
            	<string>CIS-macOS-15-L1</string>
            	<key>TelemetryEnabled</key>
            	<true/>
            </dict>
            </plist>
```

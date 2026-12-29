# Linux Server Twin

<span class="sv-pill">Vendor: `linux` &middot; Schema: `v1` &middot; SSH (`:22`) &middot; Dedicated Virtual IP or Localhost Fallback</span>

<div class="sv-banner" markdown="1">
The Linux twin emulates a stateful Linux host over **OpenSSH (`:22`)** with versioned declarative configuration (`schema_version: v1`), built-in **Ubuntu**, **Debian**, and **RHEL** OS profiles, hardware/virtualization presets, multi-NIC OS networking, storage mounts, security posture synthesis, and POSIX/Bash shell semantics. All state lives in Simverse's unified store so snapshots, rollbacks, and resets apply atomically.
</div>

## Minimal Linux Twin

Every `config` field is optional. The smallest valid Linux twin declaration requires only `id`, `vendor`, and `ip`:

```yaml
devices:
  - id: web01
    vendor: linux
    ip: 10.10.0.20
```

You can also start a minimal Linux twin dynamically against a running `simversed` instance:

```bash
curl -s -X POST http://127.0.0.1:9090/_admin/twins/devices \
  -H "Content-Type: application/json" \
  -d '{"id":"web01","vendor":"linux","ip":"10.10.0.20"}'
```

Without any `config` block, Simverse boots the host with these defaults:

| Subsystem | Default Value |
| :--- | :--- |
| **Hostname / FQDN** | `web01` / `web01.net.simverse` |
| **Schema Version** | `v1` |
| **OS Profile** | `ubuntu_24_04` (Ubuntu 24.04.1 LTS, kernel `6.8.0-49-generic`, `x86_64`, `dpkg`) |
| **Hardware Profile** | `bare_metal` (Dell Inc. PowerEdge R650, 2 vCPUs, ~4 GB RAM, ~2 GB swap, Legacy BIOS) |
| **Clock** | `Etc/UTC`, NTP synced & active, uptime tracked from twin start |
| **Network** | Single `eth0` with `<ip>/16`, deterministic MAC (`52:54:00:xx:xx:xx`), MTU `1500`, `UP`, auto-derived subnet + default gateway routes, `/etc/resolv.conf` nameserver `127.0.0.53` |
| **Storage** | `sda` (`40G`) with `sda1` (`1M`) and `sda2` (`40G`, `/`, `ext4`, 22% used) plus standard virtual mounts (`/proc`, `/sys`, `/dev`, `/run`, `/dev/shm`) |
| **Accounts** | `root` (`simverse`, UID `0`) and `ubuntu` (`simverse`, UID `1000`, `sudo` group), password auth enabled |
| **Services & Ports** | `ssh` (PID `812`, `tcp/22`), `systemd-journald` (PID `318`), `cron` (PID `744`) |
| **Packages** | 10 baseline profile packages (`bash`, `coreutils`, `libc6`, `linux-image-*`, `openssh-server`, `openssh-client`, `openssl`, `curl`, `sudo`, `systemd`) |

!!! tip "Vendor Aliases"
    In scenarios and `/_admin/twins/devices`, `vendor: linux` also accepts `ubuntu`, `debian`, `rhel`, `centos`, `rocky`, and `alpine` as aliases. The `vendor` field selects the Linux twin implementation, while `config.os_profile` selects the distribution metadata and package manager (`dpkg` vs. `rpm`).

## Connectivity & Multi-NIC Model

The Linux twin exposes OpenSSH (`:22`) and works in **both** Simverse networking modes:

- **Dedicated Virtual IP (`10.10.x.y:22`)** via Tier 1 Linux local routes, embedded local TUN, or Tier 2 WireGuard.
- **Localhost Port-Offset Fallback (`127.0.0.1:22xxx`)** when running `simversed` without dedicated-IP routing (inspect the assigned port via `GET /_admin/twins`).

When a scenario configures multiple network interfaces under `config.network.interfaces`, Simverse binds only **one reachable IP (`DeviceSpec.ip`)** on its virtual netstack while representing all configured NICs, subnets, IPv4/IPv6 addresses, MAC addresses, and routes consistently inside the simulated Linux OS (`ip addr`, `ip link`, `ip route`, `ifconfig`, `netstat -rn`, `hostname -I`, and `/etc/hosts`).

## Schema Versioning (`v1`)

Linux twin configurations are explicitly versioned via `config.schema_version`:

- Supported value: `"v1"` (omitting `schema_version` defaults to `"v1"`).
- Unsupported or future versions fail fast during scenario load (`POST /_admin/seed` or `-scenario`) so breaking schema changes are never silently ignored.
- Machine-readable JSON Schema (Draft 2020-12): [`schemas/linux-twin.v1.schema.json`](https://github.com/dustinnoe/simverse/blob/main/schemas/linux-twin.v1.schema.json).

## Built-In Presets

### OS Profiles (`os_profile`)

| Profile ID | Distribution | Kernel Release | Package Manager | Default SELinux | Default SSH Banner |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ubuntu_24_04` *(default)* | Ubuntu 24.04.1 LTS (Noble) | `6.8.0-49-generic` | `dpkg` | `disabled` | `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5` |
| `ubuntu_22_04` | Ubuntu 22.04.5 LTS (Jammy) | `5.15.0-125-generic` | `dpkg` | `disabled` | `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` |
| `debian_12` | Debian GNU/Linux 12 (bookworm) | `6.1.0-27-amd64` | `dpkg` | `disabled` | `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3` |
| `rhel_9` *(alias: `rocky_9`)* | Red Hat Enterprise Linux 9.4 (Plow) | `5.14.0-427.42.1.el9_4.x86_64` | `rpm` | `enforcing` | `SSH-2.0-OpenSSH_8.7` |

Selecting an `rpm`-based profile automatically renames the default SSH unit from `ssh` to `sshd`, switches default package architecture from `amd64` to `x86_64`, populates `/etc/redhat-release`, and defaults SELinux to `enforcing`.

### Hardware Profiles (`hardware_profile`)

| Preset | DMI Vendor / Product | CPUs / RAM / Swap | Virtualized (`hypervisor` flag) | Firmware |
| :--- | :--- | :--- | :--- | :--- |
| `bare_metal` *(default)* | Dell Inc. / PowerEdge R650 | 2 / ~4 GB / ~2 GB | No | Legacy BIOS |
| `vmware` *(aliases: `esxi`, `vsphere`)* | VMware, Inc. / VMware Virtual Platform | 2 / ~4 GB / ~2 GB | Yes | Legacy BIOS |
| `qemu` *(aliases: `kvm`, `libvirt`)* | QEMU / Standard PC (Q35 + ICH9, 2009) | 2 / ~4 GB / ~2 GB | Yes | Legacy BIOS |
| `aws_ec2` *(aliases: `ec2`, `aws`)* | Amazon EC2 / t3.medium | 2 / ~4 GB / 0 | Yes (`/sys/hypervisor/uuid` populated) | Legacy BIOS |
| `azure` *(aliases: `hyperv`, `hyper-v`)* | Microsoft Corporation / Virtual Machine | 2 / ~8 GB / 0 | Yes | UEFI + Secure Boot |

Hardware presets derive deterministic serial numbers and UUIDs from the twin's FQDN and IP so DMI metadata stays stable across restarts and snapshots.

---

## Configuration Reference (`config`)

Every field below sits inside `devices[].config` and layers cleanly over the active `os_profile` and `hardware_profile`.

### Top-Level Fields & Shorthands

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `schema_version` | `string` | `"v1"` | Configuration schema version (`"v1"`). |
| `os_profile` | `string` | `"ubuntu_24_04"` | Baseline distribution preset (`ubuntu_24_04`, `ubuntu_22_04`, `debian_12`, `rhel_9`, `rocky_9`). |
| `hostname` | `string` | Short label of `DeviceSpec.hostname` | Overrides the short Linux hostname reported by `hostname`, `/etc/hostname`, and shell prompts. |
| `kernel_release` | `string` | From `os_profile` | Shorthand override for `os.kernel_release`. |
| `timezone` | `string` | `"Etc/UTC"` | Shorthand IANA timezone override for `clock.timezone` (e.g., `"America/Chicago"`). |
| `hardware_profile` | `string` | `"bare_metal"` | Baseline hardware/DMI preset (`bare_metal`, `vmware`, `qemu`, `aws_ec2`, `azure`). |
| `ssh_enabled` | `bool` | `true` | Controls whether TCP `:22` is bound on startup. |
| `ssh_banner` | `string` | From `os_profile` | Overrides the OpenSSH server version banner sent during the SSH handshake. |
| `allow_passwords` | `bool` | `true` | Enables or disables SSH password authentication (also reflected in `sshd -T` and `/etc/ssh/sshd_config`). |
| `env` | `map[string]string` | `PATH`, `LANG=C.UTF-8` | Additional default environment variables merged into every SSH session. |

### `os` — OS & Kernel Overrides

Field-level overrides applied on top of `os_profile`. Drives `uname`, `lsb_release`, `/etc/os-release`, `/etc/lsb-release`, `/etc/debian_version`, `/etc/redhat-release`, and `/proc/version`.

| Field | Type | Description |
| :--- | :--- | :--- |
| `id` | `string` | `ID=` value in `/etc/os-release` (e.g., `ubuntu`, `debian`, `rhel`). |
| `pretty_name` | `string` | `PRETTY_NAME=` value (e.g., `Ubuntu 24.04.1 LTS`). |
| `name` | `string` | `NAME=` value (e.g., `Ubuntu`). |
| `version_id` | `string` | `VERSION_ID=` value (e.g., `24.04`, `9.4`). |
| `version` | `string` | `VERSION=` value (e.g., `24.04.1 LTS (Noble Numbat)`). |
| `version_codename` | `string` | `VERSION_CODENAME=` value (e.g., `noble`, `bookworm`). |
| `id_like` | `string` | `ID_LIKE=` value (e.g., `debian`, `fedora`). |
| `debian_version` | `string` | Contents of `/etc/debian_version`. |
| `redhat_release` | `string` | Contents of `/etc/redhat-release`. |
| `kernel_release` | `string` | Kernel release returned by `uname -r` and `/proc/sys/kernel/osrelease`. |
| `kernel_version` | `string` | Kernel build string returned by `uname -v` and `/proc/version`. |
| `arch` | `string` | Machine architecture returned by `uname -m` (e.g., `x86_64`, `aarch64`). |
| `pkg_manager` | `string` | Package manager format: `dpkg` or `rpm`. |
| `ssh_banner` | `string` | OpenSSH server version string. |

### `hardware` — DMI, CPU, Memory & Firmware

Field-level overrides applied on top of `hardware_profile`. Drives `dmidecode`, `free`, `/proc/cpuinfo`, `/proc/meminfo`, `/sys/devices/virtual/dmi/id/*`, `/sys/hypervisor/uuid`, and `/sys/firmware/efi`.

| Field | Type | Description |
| :--- | :--- | :--- |
| `preset` | `string` | Equivalent to top-level `hardware_profile` (`bare_metal`, `vmware`, `qemu`, `aws_ec2`, `azure`). |
| `cpus` | `integer` | Number of logical processors exposed in `/proc/cpuinfo` (minimum `1`). |
| `cpu_model` | `string` | Processor `model name` string in `/proc/cpuinfo`. |
| `memory_kb` | `integer` | Total RAM in KiB exposed in `/proc/meminfo` and `free` (minimum `65536`). |
| `swap_kb` | `integer` | Total swap space in KiB (`0` disables swap). |
| `sys_vendor` | `string` | System manufacturer (`/sys/devices/virtual/dmi/id/sys_vendor`). |
| `product_name` | `string` | System product name (`dmidecode -s system-product-name`). |
| `product_version` | `string` | System product version. |
| `product_serial` | `string` | System serial number (`dmidecode -s system-serial-number`). |
| `product_uuid` | `string` | System UUID (`dmidecode -s system-uuid`). |
| `bios_vendor`, `bios_version`, `bios_date` | `string` | BIOS DMI metadata (`dmidecode -t bios`). |
| `board_vendor`, `board_name` | `string` | Baseboard DMI metadata (`dmidecode -t baseboard`). |
| `chassis_type`, `chassis_code` | `string` | Chassis type label (e.g., `Rack Mount Chassis`) and SMBIOS type code (e.g., `23`). |
| `asset_tag` | `string` | Chassis asset tag. |
| `virtualized` | `bool` | Adds or omits the `hypervisor` flag in `/proc/cpuinfo`. |
| `hypervisor_uuid` | `string` | When set, synthesizes `/sys/hypervisor/uuid`. |
| `uefi` | `bool` | When `true`, synthesizes `/sys/firmware/efi` directory presence. |
| `secure_boot` | `bool` | When `true` (with `uefi: true`), synthesizes `/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c`. |

### `clock` — Timezone, Clock & Uptime

Backed by Go's embedded IANA timezone database (`time/tzdata`) so named timezones work consistently across Windows, macOS, and Linux hosts. Drives `date`, `timedatectl`, `uptime`, `last reboot`, `/etc/timezone`, `/etc/localtime`, and `/proc/uptime`.

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `timezone` | `string` | `"Etc/UTC"` | IANA timezone name (e.g., `"America/Chicago"`, `"Europe/London"`). |
| `time_offset` | `string` | `""` | Relative clock skew added to current time; supports Go durations plus `d` days (e.g., `"-2h"`, `"+15m"`, `"-1d4h"`). |
| `fixed_time` | `string` | `""` | Fixed RFC3339 timestamp (e.g., `"2026-03-15T14:30:00Z"`) for deterministic time-sensitive tests. |
| `ntp_synced` | `bool` | `true` | Reported by `timedatectl` (`System clock synchronized: yes/no`). |
| `ntp_service` | `string` | `"active"` | Reported by `timedatectl` (`active` or `inactive`). |
| `uptime` | `string` | Elapsed twin runtime | Baseline uptime added to twin runtime (e.g., `"14d6h"`, `"48h30m"`). |

### `network` — Multi-NIC Interfaces, Routes & DNS

Drives `ip addr`, `ip link`, `ip route`, `ifconfig`, `netstat -rn`, `hostname -I`, `/etc/hosts`, and `/etc/resolv.conf`.

| Sub-field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `interfaces[]` | `list` | Single `eth0` with `<ip>/16` | List of NIC objects. Each item supports: `name` *(required, e.g. `ens192`)*, `addresses[]` *(IPv4/IPv6 CIDR strings, e.g. `10.10.0.20/16`, `fe80::1/64`)*, `mac` *(auto-generated deterministically if omitted)*, `mtu` *(default `1500`)*, `state` (`UP` \| `DOWN`, default `UP`). |
| `routes[]` | `list` | Auto-derived from `UP` IPv4 interfaces | Explicit routing table entries: `destination` *(required: `"default"` or CIDR)*, `dev` *(required)*, `gateway`, `src`, `metric`. |
| `dns.nameservers` | `list[string]` | `["127.0.0.53"]` | `nameserver` lines in `/etc/resolv.conf`. |
| `dns.search` | `list[string]` | Domain suffix of `FQDN` | `search` domains in `/etc/resolv.conf`. |
| `dns.options` | `list[string]` | `["edns0", "trust-ad"]` | `options` tokens in `/etc/resolv.conf`. |

### `storage` — Block Devices & Mounts

Drives `lsblk`, `df`, `mount`, `/proc/mounts`, `/proc/cmdline`, and `find -fstype`.

| Sub-field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `disks[]` | `list` | `sda` (`40G`) with `sda1` (`1M`), `sda2` (`40G`, `/`) | Block devices for `lsblk`: `name` *(required)*, `size` *(required)*, `type` *(default `"disk"`)*, `partitions[]` (`name`, `size`, `mountpoint`). |
| `mounts[]` | `list` | `/sys`, `/proc`, `/dev`, `/dev/pts`, `/run`, `/`, `/dev/shm` | Mounted filesystems: `device` *(required)*, `mountpoint` *(required)*, `fstype` *(required, e.g. `ext4`, `xfs`, `tmpfs`, `nfs4`)*, `options` *(default `"rw,relatime"`)*, `size_kb`, `used_pct` (`0`–`100`). |

### `security` — SSHD, Sysctl, Login Policy, SELinux & Kernel Modules

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `sshd` | `map[string]string` | Standard OpenSSH defaults | Directive overrides merged into `/etc/ssh/sshd_config` and `sshd -T` (e.g., `PermitRootLogin: "no"`, `MaxAuthTries: "3"`). |
| `sysctl` | `map[string]string` | Baseline kernel & net parameters | Key/value overrides exposed identically through `sysctl -a`, `sysctl <key>`, and `/proc/sys/<path>` (for example, `net.ipv4.ip_forward` maps to `/proc/sys/net/ipv4/ip_forward`). |
| `login_defs` | `map[string]string` | Standard `/etc/login.defs` defaults | Password aging and UID/GID directives in `/etc/login.defs` (e.g., `PASS_MAX_DAYS: "90"`, `PASS_MIN_DAYS: "7"`). |
| `selinux` | `string` | `enforcing` on RPM, `disabled` on dpkg | Mode reported by `getenforce`, `sestatus`, and `/etc/selinux/config` (`disabled`, `permissive`, `enforcing`). |
| `kernel_modules` | `list[string]` | `["ext4", "mbcache", "jbd2"]` | Loaded modules listed by `lsmod` and `/proc/modules`. |
| `reboot_required_pkgs` | `list[string]` | `[]` | When non-empty, synthesizes `/run/reboot-required` and `/run/reboot-required.pkgs` (and `/var/run/reboot-required*`). |

### `users` & `groups`

Seeding `users` replaces the baseline `root`/`ubuntu` list (include `root` if you want root login available). Synthesizes `/etc/passwd`, `/etc/shadow`, `/etc/group`, `id`, `getent`, and `<home>/.ssh/authorized_keys` (`0600`).

| Field (`users[]`) | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `username` | `string` | *(required)* | Account login name. |
| `password` | `string` | `""` | Password accepted when `allow_passwords: true`. |
| `uid`, `gid` | `integer` | `0` for `root`; auto-assigned from `1000` | Numeric user and primary group IDs. |
| `home` | `string` | `/root` or `/home/<username>` | Home directory path. |
| `shell` | `string` | `"/bin/bash"` | Login shell path. |
| `groups` | `list[string]` | `[]` | Supplementary groups. Members of `sudo`, `wheel`, or `root` can run `sudo` commands. |
| `authorized_keys` | `list[string]` | `[]` | OpenSSH public keys accepted for key-based auth and written to `<home>/.ssh/authorized_keys`. |
| `locked` | `bool` | `false` | Locks the account (rejects SSH logins and marks `/etc/shadow` with `!`). |

Explicit groups can also be defined in `groups[]` with `name` *(required)*, `gid` *(required)*, and `members[]`.

### `services`, `processes` & `listening_ports`

- **`services[]`** merges into the baseline units (`ssh`/`sshd`, `systemd-journald`, `cron`) by name: `name` *(required)*, `description`, `active` (`active` \| `inactive` \| `failed`, default `active`), `enabled` (`enabled` \| `disabled`, default `enabled`), `pid`.
- **`processes[]`** appends to the baseline process table (`ps`, `/proc/<pid>/cmdline`, `/proc/<pid>/exe`, `/proc/<pid>/status`): `pid` *(required)*, `ppid`, `user` *(required)*, `command` *(required)*, `exe`.
- **`listening_ports[]`** appends to the baseline listening sockets (`ss`, `netstat`): `proto` (`tcp` \| `udp` \| `tcp6` \| `udp6`), `addr`, `port`, `process`, `pid`.

Stopping a service via `systemctl stop <unit>` dynamically removes its matching PID from `ps` and its listening sockets from `ss`/`netstat` (restoring them on `systemctl start`), and stopping `ssh`/`sshd` dynamically closes TCP `:22`.

### `packages`, `packages_mode` & `remove_packages`

Drives `dpkg`, `dpkg-query`, `apt list`, `apt-cache policy`, and `rpm` (`-qa`, `-q`, `-qi`, `-ql`, `-qf`, `--qf`).

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `packages_mode` | `string` | `"merge"` | `"merge"` updates/adds entries over the OS profile baseline; `"replace"` starts from an empty package database. |
| `remove_packages` | `list[string]` | `[]` | Package names stripped from the resulting package list. |
| `packages[]` | `list` | 10 OS profile packages | Package objects: `name` *(required)*, `version` *(required)*, `arch` *(default `amd64` or `x86_64`)*, `description`, `source_package`, `files[]` *(virtual file paths owned by the package)*, `cli_responses{}` *(map of CLI arguments—or `"*"`—to stdout when the binary is executed)*. |

Common packages (`openssh-server`, `nginx`, `openssl`, `curl`, `python3`, `bash`, `sudo`, `systemd`, `postgresql-server`) automatically populate default binary paths, ELF stubs, and version flags (such as `nginx -v`, `openssl version`, `curl --version`, `python3 --version`) matching the configured package `version`.

### `files` — Virtual Files, Metadata & Symlinks

Each entry in `files[]` seeds a file or symlink into the virtual filesystem (`ls -la`, `stat`, `file`, `readlink`, `find`, `cat`):

| Field | Type | Description |
| :--- | :--- | :--- |
| `path` | `string` | *(required)* Absolute POSIX path. |
| `content` | `string` | UTF-8 text content. |
| `content_base64` | `string` | Base64-encoded binary/raw content (takes precedence over `content` when set). |
| `mode` | `string` | Octal permission string (e.g., `"0644"`, `"0600"`, `"0755"`, `"4755"`). |
| `owner`, `group` | `string` | File owner and group names. |
| `symlink` | `string` | Symlink target path (creates a symbolic link instead of a regular file). |

---

## Authentication & Audit Trail

The Linux twin serves SSH through `internal/sshserver.ServeConnWithOptions` with Ed25519, ECDSA, and RSA host keys:

- **Password authentication**: Controlled by `allow_passwords` (default `true`) against `users[]`.
- **Public-key authentication**: Matches client SSH keys against `users[].authorized_keys` and synthesizes `<home>/.ssh/authorized_keys` (`0600`).
- **Live account lockout**: Running `sudo usermod -L <user>` or `sudo passwd -l <user>` persists `locked: true` in the store, immediately rejecting subsequent SSH logins until unlocked (`-U`) or rolled back via `/_admin/rollback`.
- **Auth log & `/_admin/audit`**: Successful and failed SSH logins are appended to `/var/log/auth.log` (and `/var/log/secure`) and recorded in `/_admin/audit` alongside executed commands.

## Supported Shell Features & Commands

The built-in shell supports `;`, `\n`, `&&`, `||`, `!` negation, `|` pipelines, background `&` (`$!`), POSIX file descriptor redirections (`>`, `>>`, `2>/dev/null`, `>/dev/null 2>&1`, `&>`, `<`), inline `VAR=val` prefixes, `export`/`unset`/`$VAR` expansion, dynamic `PS1`, subshells `( ... )`, functions `fn(){ ... }`, `if/elif/else/fi`, `while/for/do/done`, and `(( ... ))` arithmetic:

| Category | Commands |
| :--- | :--- |
| **OS, Clock & Hardware** | `whoami`, `id`, `hostname`, `uname`, `uptime`, `last`, `date`, `timedatectl`, `lsb_release`, `dmidecode`, `free`, `df`, `mount`, `lsblk`, `lsmod`, `sysctl`, `getenforce`, `sestatus`, `env`, `printenv` |
| **Files & Text Processing** | `pwd`, `cd`, `ls`, `cat`, `head`, `tail`, `grep`/`egrep`/`fgrep`, `awk`, `sed`, `cut`, `tr`, `sort`, `uniq`, `wc`, `stat`, `file`, `readlink`, `find`, `basename`, `dirname`, `od`/`hexdump`, `echo`, `printf`, `test`/`[`, `touch`, `rm`, `which`/`command`/`type`, `bash`/`sh -c` |
| **Packages** | `dpkg` (`-l`, `-s`, `-L`, `-S`, `--print-architecture`), `dpkg-query -W -f=...`, `apt list`, `apt-cache policy`, `rpm` (`-qa`, `-q`, `-qi`, `-ql`, `-qf`, `--qf`) |
| **Services, Processes & Network** | `systemctl` (`list-units`, `status`, `is-active`, `is-enabled`, `start`, `stop`, `restart`, `enable`, `disable`), `ps`, `kill` (`-0`, `-9`), `ip`, `ifconfig`, `ss`, `netstat`, `sshd` (`-T`, `-V`), `getent` |
| **Account Containment** | `usermod -L/-U <user>`, `passwd -l/-u <user>`, `sudo` |

### Interactive Bash Tab Completion

Interactive PTY sessions implement GNU Readline / Bash completion semantics:

- **Single vs. double `Tab`**: Unique matches complete inline (appending `/` for directories and a trailing space for commands and files). When multiple matches exist, the first `Tab` expands the longest common prefix and rings the terminal bell; a second `Tab` prints a terminal-width-aware multi-column grid and reprints the prompt.
- **Context-aware completion**: Completes commands across `;`, `&&`, `|`, and `sudo` boundaries; virtual filesystem paths (including `~`, relative paths, synthesized `/etc/*` files, and directory-only completion for `cd`); `$VAR` environment variables; live systemd units for `systemctl`; live usernames for `usermod`/`passwd`/`id`; live packages for `rpm -q`; and live PIDs for `kill`. `?` remains a literal character.

## Full Scenario Example

See [`examples/scenarios/linux-servers.yaml`](https://github.com/dustinnoe/simverse/blob/main/examples/scenarios/linux-servers.yaml) for a ready-to-run two-host lab. Below is a full `v1` example configuring a multi-NIC Ubuntu host with a custom timezone, VMware hardware preset, secondary NFS mount, hardened SSH/sysctl posture, custom file permissions, and a package-backed service:

```yaml
devices:
  - id: web01
    vendor: linux
    ip: 10.10.0.20
    hostname: web01.prod.simverse
    config:
      schema_version: v1
      os_profile: ubuntu_24_04
      hardware_profile: vmware
      hardware:
        cpus: 4
        memory_kb: 8147968
      clock:
        timezone: America/Chicago
        uptime: "14d6h"
        ntp_synced: true
      network:
        interfaces:
          - name: ens192
            addresses: ["10.10.0.20/16"]
          - name: ens224
            addresses: ["192.168.50.20/24", "fe80::5054:ff:fe00:20/64"]
        dns:
          nameservers: ["10.10.0.53"]
          search: ["prod.simverse"]
      storage:
        disks:
          - name: sda
            size: 60G
            partitions:
              - name: sda1
                size: 1M
              - name: sda2
                size: 60G
                mountpoint: /
        mounts:
          - device: /dev/sda2
            mountpoint: /
            fstype: ext4
            size_kb: 61729218
            used_pct: 28
          - device: 192.168.50.10:/exports/backups
            mountpoint: /mnt/backups
            fstype: nfs4
            size_kb: 209715200
            used_pct: 40
      security:
        sshd:
          PermitRootLogin: "no"
          MaxAuthTries: "3"
        sysctl:
          net.ipv4.ip_forward: "0"
          kernel.kptr_restrict: "2"
        login_defs:
          PASS_MAX_DAYS: "90"
        reboot_required_pkgs:
          - linux-image-6.8.0-49-generic
      users:
        - username: root
          password: simverse
          groups: [root]
        - username: ops
          password: OpsPassword123!
          groups: [ops, sudo]
      services:
        - name: nginx
          description: A high performance web server and reverse proxy
          active: active
          enabled: enabled
          pid: 1204
      packages:
        - name: nginx
          version: 1.24.0-2ubuntu7.1
          description: small, powerful, scalable web/proxy server
      processes:
        - pid: 1204
          user: www-data
          command: "nginx: master process /usr/sbin/nginx -g daemon on;"
      listening_ports:
        - proto: tcp
          addr: 0.0.0.0
          port: 443
          process: nginx
          pid: 1204
      files:
        - path: /etc/nginx/sites-enabled/default
          mode: "0644"
          owner: root
          group: root
          content: |
            server {
                listen 443 ssl;
                server_name web01.prod.simverse;
            }
```

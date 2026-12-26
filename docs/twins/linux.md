# Linux Server Twin

<span class="sv-pill">Vendor: `linux` &middot; SSH (`:22`) &middot; Dedicated Virtual IP or Localhost Fallback</span>

<div class="sv-banner" markdown="1">
The Linux twin emulates a lightweight, stateful Linux host over **OpenSSH (`:22`)** with built-in **Ubuntu**, **Debian**, and **RHEL** OS profiles. It persists users, systemd services, packages, running processes, listening ports, and virtual files in Simverse's unified store so SSH inventory scripts, configuration automation, and incident response containment playbooks can run with full snapshot and rollback support.
</div>

## Connectivity Modes

Unlike the Windows twin (which requires dedicated virtual IPs), the Linux twin only exposes SSH (`:22`) and works in **both** networking modes:

- **Dedicated Virtual IP (`10.10.x.y:22`)** via Tier 1 Linux local routes (Docker with `CAP_NET_ADMIN`) or Tier 2 embedded WireGuard.
- **Localhost Port-Offset Fallback (`127.0.0.1:22xxx`)** when running `simversed` natively without `CAP_NET_ADMIN` or WireGuard (inspect the assigned port via `GET /_admin/twins`).

## Supported OS Profiles (`os_profile`)

| Profile ID | Distribution | Kernel Release | Package Manager | Default SSH Banner |
| :--- | :--- | :--- | :--- | :--- |
| `ubuntu_24_04` *(default)* | Ubuntu 24.04.1 LTS (Noble) | `6.8.0-49-generic` | `dpkg` / `apt` | `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5` |
| `ubuntu_22_04` | Ubuntu 22.04.5 LTS (Jammy) | `5.15.0-125-generic` | `dpkg` / `apt` | `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` |
| `debian_12` | Debian GNU/Linux 12 (bookworm) | `6.1.0-27-amd64` | `dpkg` / `apt` | `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3` |
| `rhel_9` | Red Hat Enterprise Linux 9.4 (Plow) | `5.14.0-427.42.1.el9_4.x86_64` | `rpm` | `SSH-2.0-OpenSSH_8.7` |

## Authentication & Audit Trail

The Linux twin serves SSH through `internal/sshserver.ServeConnWithOptions`:

- **Password authentication**: Controlled by `allow_passwords` (default `true`) against seeded `users[]` accounts.
- **Public-key authentication**: Matches client SSH keys against each user's `authorized_keys[]` entries (OpenSSH authorized-key format).
- **Live account lockout**: Running `sudo usermod -L <user>` or `sudo passwd -l <user>` persists `locked: true` in the store, immediately rejecting subsequent SSH logins for that user until unlocked (`-U`) or rolled back via `/_admin/rollback`.
- **Auth log & `/_admin/audit`**: Successful and failed SSH logins are appended to `/var/log/auth.log` (and `/var/log/secure`) and recorded in `/_admin/audit` alongside executed commands.

## Supported Shell Commands

Commands support `;` and `&&` chaining, `sudo` privilege checks (`root`, `sudo`, or `wheel` group membership), output redirection (`>` and `>>`), and `|` filters (`grep`, `head`, `tail`, `wc`):

| Category | Commands |
| :--- | :--- |
| **OS & Identity** | `whoami`, `id`, `hostname` (`-f`, `-I`), `uname` (`-a`, `-r`, `-n`, `-m`), `uptime`, `date`, `env`, `pwd`, `cd` |
| **Files & Logs** | `ls` (`-l`, `-a`), `cat`, `head`, `tail`, `grep` (`-i`), `echo`, `touch`, `rm` — plus synthesized `/etc/os-release`, `/etc/hostname`, `/etc/hosts`, `/etc/passwd`, `/etc/group`, `/proc/version`, and `/var/log/auth.log` |
| **Packages** | `dpkg -l`, `dpkg-query`, `apt list`, `rpm -qa`, `rpm -q <package>` |
| **Services** | `systemctl list-units`, `status`, `is-active`, `start`, `stop`, `restart`, `enable`, `disable` (stopping `ssh`/`sshd` dynamically closes `:22`) |
| **Processes & Network** | `ps`, `kill <pid>`, `ip addr`, `ip route`, `ss`, `netstat` |
| **Account Containment** | `usermod -L/-U <user>`, `passwd -l/-u <user>` |

## Scenario Example

See `examples/scenarios/linux-servers.yaml` for a ready-to-run two-host lab (`web01.prod.simverse` running Ubuntu 24.04 at `10.10.0.20` and `db01.prod.simverse` running RHEL 9 at `10.10.0.21`):

```yaml
devices:
  - id: web01
    vendor: linux
    ip: 10.10.0.20
    hostname: web01.prod.simverse
    config:
      os_profile: ubuntu_24_04
      users:
        - username: ops
          password: OpsPassword123!
          groups: [ops, sudo]
        - username: deploy
          password: DeployPassword123!
          groups: [deploy]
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
        - path: /opt/webapp/config.env
          content: "APP_ENV=production\nDB_HOST=db01.prod.simverse\n"
```

!!! tip "Vendor Aliases"
    In scenarios, `vendor: linux` also accepts `ubuntu`, `debian`, `rhel`, `centos`, `rocky`, and `alpine` as aliases, while `os_profile` selects the distribution metadata and default package format.

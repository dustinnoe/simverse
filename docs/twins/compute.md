# Compute, Virtualization & Container Twin (`compute`)

<div class="sv-banner" markdown="1">
The Compute, Virtualization & Container Orchestration twin (`internal/twins/devices/compute`) simulates enterprise hypervisors, virtualization managers, and container platforms—**VMware vCenter Server 8.0 / ESXi 8.0**, **Proxmox VE 8.2**, **Kubernetes Control Plane v1.31** (API server + Kubelet), and **Docker Engine 27.3**—across native REST APIs, vendor-flavored **SSH CLI** (`:22/tcp`), and **SNMPv1/v2c** (`:161/udp`).
</div>

<span class="sv-pill">Vendor: `compute`</span>
<span class="sv-pill">Default Profile: `vmware_vcenter`</span>
<span class="sv-pill">Protocols: vSphere REST &middot; Proxmox VE API &middot; Kubernetes API &amp; Kubelet &middot; Docker Engine API &middot; SSH &middot; SNMP</span>

All control-plane APIs, SSH commands, and SNMP MIBs share a single persisted device state record (`device:<id>`) in Simverse's SQLite or PostgreSQL store. Stopping a VM over SSH (`vim-cmd vmsvc/power.off 101` or `qm stop 100`) immediately updates the vSphere or Proxmox REST API, updates SNMP VM status OIDs, and publishes an `audit` `TelemetryEvent` on the Simverse `TelemetryBus`.

## Protocols and Ports

Each profile automatically activates only the listeners realistic for that platform. Individual listeners can be enabled or disabled under `config.services`.

| Protocol | Transport & Port | Active Profiles (Default) | Implementation Surface |
| :--- | :--- | :--- | :--- |
| **HTTPS Control Plane** | `tcp/443` | `vmware_vcenter`, `proxmox_ve`, `kubernetes` | Standard device HTTPS listener (`HandleHTTP`), optional self-signed appliance cert |
| **HTTP Control Plane** | `tcp/80` | `vmware_vcenter` | `CustomPortsTwin` (`http:80`), serves vSphere REST API and `/sdk/vimServiceVersions.xml` |
| **Proxmox VE Web / API** | `tcp/8006` | `proxmox_ve` | `CustomPortsTwin` (`pve_https:8006`), Proxmox VE `/api2/json/*` REST API |
| **Kubernetes API Server** | `tcp/6443` | `kubernetes` | `CustomPortsTwin` (`k8s_api:6443`), Kubernetes `/api/v1/*` and `/apis/apps/v1/*` REST API |
| **Kubernetes Kubelet** | `tcp/10250` | `kubernetes` | `CustomPortsTwin` (`kubelet:10250`), Kubelet `/pods` and `/healthz` endpoints |
| **Docker Engine HTTP** | `tcp/2375` | `docker_host` | `CustomPortsTwin` (`docker_http:2375`), unencrypted Docker Engine API (`v1.47`) |
| **Docker Engine HTTPS** | `tcp/2376` | `docker_host` | `CustomPortsTwin` (`docker_https:2376`), TLS-wrapped Docker Engine API (`v1.47`) |
| **SSH CLI** | `tcp/22` | `vmware_vcenter`, `proxmox_ve`, `docker_host` | Interactive and exec SSH (`esxcli`, `vim-cmd`, `qm`, `docker`, `uname -a`) |
| **SNMPv1/v2c** | `udp/161` | `vmware_vcenter`, `proxmox_ve` | MIB-II, `HOST-RESOURCES-MIB`, `ENTITY-MIB`, and `VMWARE-SYSTEM-MIB` / `VMWARE-VMINFO-MIB` |

## Built-In Profiles

Select a platform with `config.profile`. If omitted, the twin defaults to `vmware_vcenter`.

| Profile | Emulated Platform | Default Ports | Default Credentials / Auth | SNMP `sysObjectID` |
| :--- | :--- | :--- | :--- | :--- |
| `vmware_vcenter` *(default)* | VMware vCenter Server 8.0 / ESXi 8.0 (`8.0.3`) | `:443/https`, `:80/http`, `:22/tcp`, `:161/udp` | `administrator@vsphere.local` / `simverse` (`root` / `simverse` for SSH) | `.1.3.6.1.4.1.6876.4.1` |
| `proxmox_ve` | Proxmox VE 8.2 (`8.2.4`) | `:8006/https`, `:443/https`, `:22/tcp`, `:161/udp` | `root@pam` / `simverse` (`root` / `simverse` for SSH) | `.1.3.6.1.4.1.8072.3.2.10` |
| `kubernetes` | Kubernetes Control Plane v1.31 (`v1.31.2`) | `:6443/https`, `:10250/https`, `:443/https` | Bearer token `simverse-k8s-token` | `.1.3.6.1.4.1.8072.3.2.10` |
| `docker_host` | Docker Engine 27.3 (`27.3.1`, API `1.47`) | `:2375/http`, `:2376/https`, `:22/tcp` | Docker API unauthenticated; SSH `root` / `simverse` | `.1.3.6.1.4.1.8072.3.2.10` |

!!! tip "Profile Aliases"
    Shorthand aliases (`vmware`, `vcenter`, `vsphere`, `esxi`, `proxmox`, `pve`, `k8s`, `kube`, `docker`) resolve to their canonical profile automatically.

## Minimal Scenario YAML

Declare one or more compute twins in a scenario file (see [Scenarios](../operate/scenarios.md)):

```yaml
devices:
  - id: vcenter01
    vendor: compute
    ip: 10.10.5.10
    hostname: vcenter01.net.simverse
    config:
      profile: vmware_vcenter

  - id: pve01
    vendor: compute
    ip: 10.10.5.20
    hostname: pve01.net.simverse
    config:
      profile: proxmox_ve

  - id: k8s01
    vendor: compute
    ip: 10.10.5.30
    hostname: k8s01.net.simverse
    config:
      profile: kubernetes
      k8s_token: simverse-k8s-token

  - id: docker01
    vendor: compute
    ip: 10.10.5.40
    hostname: docker01.net.simverse
    config:
      profile: docker_host
```

## Configuration Options

All fields under `config` are optional; omitted fields inherit defaults from the selected `profile`.

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `profile` | `string` | `vmware_vcenter` | Platform profile (`vmware_vcenter`, `proxmox_ve`, `kubernetes`, `docker_host`) |
| `hostname` | `string` | short device hostname | Short host/node name reported in APIs, SSH (`uname -a`), and SNMP `sysName` |
| `product_version` | `string` | profile default | Overrides product version (for example `8.0.3`, `8.2.4`, `v1.31.2`, `27.3.1`) |
| `build` | `string` | profile default | Overrides build number / commit hash |
| `username` / `password` | `string` | profile default | Overrides primary admin username and account passwords |
| `accounts` | `list` | profile defaults | Explicit list of `{username, password, role}` accounts for vSphere, Proxmox, and SSH |
| `k8s_token` (or `token`) | `string` | `simverse-k8s-token` | Bearer token required by Kubernetes API server (`:6443`, `:443`) and Kubelet (`:10250`) |
| `kubelet_anonymous_auth` | `bool` | `false` | When `true`, allows unauthenticated `GET /pods` on Kubelet (`:10250`) to simulate misconfigured nodes |
| `proxmox_api_token` | `string` | `""` | Optional `Authorization: PVEAPIToken=<token>` credential accepted by Proxmox VE API |
| `community` | `string` | `public` | Shorthand for `snmp.community` |
| `snmp` | `object` | profile defaults | Fine-grained SNMP overrides (`community`, `sys_descr`, `sys_object_id`, `sys_location`, `sys_contact`) |
| `services` | `object` | profile defaults | Per-listener boolean toggles: `https`, `http`, `ssh`, `snmp`, `pve_https`, `k8s_api`, `kubelet`, `docker_http`, `docker_https` |
| `tls.appliance_cert` | `bool` | `false` | Serve a platform-branded self-signed certificate instead of the Simverse Root CA |
| `vsphere_vms`, `proxmox_vms`, `k8s_pods`, `docker_containers` | `list` | profile defaults | Optional custom initial inventory overriding the built-in workloads |

## Protocol Surfaces & Example Calls

### VMware vSphere / vCenter REST API (`:443/https` & `:80/http`)

Authenticate with HTTP Basic Auth against `POST /api/session` to obtain a persisted session token, then pass it in the `vmware-api-session-id` header for all `/api/vcenter/*` calls.

| Method & Path | Auth | Behavior |
| :--- | :--- | :--- |
| `GET /sdk/vimServiceVersions.xml` | No | Returns VMware `urn:vim25` version XML for scanner and SDK discovery |
| `POST /api/session` | Basic Auth | Creates a session, returns `201 Created` with JSON session ID string and `vmware-api-session-id` header |
| `GET /api/session` | Session header | Returns session metadata (`user`, `created_time`, `last_accessed_time`) |
| `DELETE /api/session` | Session header | Revokes and deletes the session (`204 No Content`) |
| `GET /api/vcenter/vm` | Session header | Lists VMs (supports optional `power_states` and `names` query filters) |
| `GET /api/vcenter/vm/{vm}` | Session header | Returns detailed VM configuration (`power_state`, `cpu`, `memory`, `hardware`, `host`, `datastore`, `network`) |
| `POST /api/vcenter/vm/{vm}/power/start\|stop\|reset\|suspend` | Session header | Transitions persistent `power_state` (`POWERED_ON`, `POWERED_OFF`, `SUSPENDED`) and emits `audit` telemetry |
| `GET /api/vcenter/host`, `/datastore`, `/network` | Session header | Lists ESXi hosts, datastores, and standard/distributed portgroups |

```bash
# 1. Create a vCenter API session
SESSION=$(curl -s --cacert simverse-ca.pem -u administrator@vsphere.local:simverse \
  -X POST https://vcenter01.net.simverse/api/session | tr -d '"')

# 2. List VMs and inspect vm-101
curl --cacert simverse-ca.pem -H "vmware-api-session-id: $SESSION" \
  https://vcenter01.net.simverse/api/vcenter/vm

# 3. Suspend and restart vm-101
curl --cacert simverse-ca.pem -X POST -H "vmware-api-session-id: $SESSION" \
  https://vcenter01.net.simverse/api/vcenter/vm/vm-101/power/suspend

curl --cacert simverse-ca.pem -X POST -H "vmware-api-session-id: $SESSION" \
  https://vcenter01.net.simverse/api/vcenter/vm/vm-101/power/start

# 4. Close the session
curl --cacert simverse-ca.pem -X DELETE -H "vmware-api-session-id: $SESSION" \
  https://vcenter01.net.simverse/api/session
```

### Proxmox VE REST API (`:8006/https` & `:443/https`)

Authenticate with `POST /api2/json/access/ticket` to receive a `PVEAuthCookie` ticket and `CSRFPreventionToken`. Read requests accept `Cookie: PVEAuthCookie=<ticket>`; state-changing `POST` requests additionally require the matching `CSRFPreventionToken` header (matching real Proxmox VE behavior).

| Method & Path | Behavior |
| :--- | :--- |
| `POST /api2/json/access/ticket` | Issues `PVEAuthCookie` ticket + `CSRFPreventionToken` (accepts form-encoded or JSON credentials) |
| `GET /api2/json/version` | Returns Proxmox VE version, release (`8.2`), and repoid |
| `GET /api2/json/nodes` | Lists cluster nodes with CPU, memory, disk, and uptime metrics |
| `GET /api2/json/nodes/{node}/qemu` | Lists QEMU virtual machines on `{node}` |
| `POST /api2/json/nodes/{node}/qemu/{vmid}/status/start\|stop\|reboot` | Mutates VM status (`running`/`stopped`), returns a task `UPID`, and emits `audit` telemetry |
| `GET /api2/json/cluster/resources` | Lists cluster nodes, QEMU VMs, and storage pools (optional `?type=node\|qemu\|storage`) |

```bash
# 1. Obtain Proxmox ticket and CSRF token
RESP=$(curl -s --cacert simverse-ca.pem -X POST \
  https://pve01.net.simverse:8006/api2/json/access/ticket \
  --data-urlencode "username=root@pam" \
  --data-urlencode "password=simverse")
TICKET=$(echo "$RESP" | jq -r '.data.ticket')
CSRF=$(echo "$RESP" | jq -r '.data.CSRFPreventionToken')

# 2. List QEMU VMs on pve01
curl --cacert simverse-ca.pem -b "PVEAuthCookie=$TICKET" \
  https://pve01.net.simverse:8006/api2/json/nodes/pve01/qemu

# 3. Stop VM 100
curl --cacert simverse-ca.pem -X POST \
  -b "PVEAuthCookie=$TICKET" -H "CSRFPreventionToken: $CSRF" \
  https://pve01.net.simverse:8006/api2/json/nodes/pve01/qemu/100/status/stop
```

### Kubernetes API Server (`:6443/https`, `:443/https`) & Kubelet (`:10250/https`)

All `/api/*` and `/apis/*` endpoints enforce `Authorization: Bearer <token>` (default `simverse-k8s-token`). Health probes (`/healthz`, `/livez`, `/readyz`) and `/version` respond without requiring a token.

| Method & Path | Port | Behavior |
| :--- | :--- | :--- |
| `GET /version`, `/healthz`, `/livez`, `/readyz` | `:6443`, `:443` | Cluster version (`v1.31.2`) and control-plane health probes |
| `GET`, `POST /api/v1/namespaces` | `:6443`, `:443` | List or create Kubernetes namespaces |
| `GET /api/v1/nodes`, `GET` / `PATCH /api/v1/nodes/{name}` | `:6443`, `:443` | Inspect nodes or cordon/uncordon via `spec.unschedulable` (merge patch or JSON patch) with `audit` telemetry |
| `GET`, `POST /api/v1/namespaces/{ns}/pods`, `GET` / `DELETE .../{name}` | `:6443`, `:443` | List, create, inspect, and delete pods |
| `GET`, `POST /api/v1/namespaces/{ns}/secrets`, `GET` / `DELETE .../{name}` | `:6443`, `:443` | Manage opaque/TLS secrets (automatically base64-encodes `stringData`) with `security` telemetry |
| `GET /api/v1/namespaces/{ns}/services` | `:6443`, `:443` | List ClusterIP / NodePort / LoadBalancer services |
| `GET`, `POST`, `PATCH`, `DELETE /apis/apps/v1/namespaces/{ns}/deployments[/{name}]` | `:6443`, `:443` | Full deployment lifecycle plus `GET` / `PUT` / `PATCH .../{name}/scale` |
| `GET /pods`, `GET /healthz` | `:10250` | Kubelet pod inventory and health check (requires Bearer token unless `kubelet_anonymous_auth: true`) |

```bash
# 1. Cordon worker node k8s01-worker-01
curl --cacert simverse-ca.pem -X PATCH \
  -H "Authorization: Bearer simverse-k8s-token" \
  -H "Content-Type: application/strategic-merge-patch+json" \
  https://k8s01.net.simverse:6443/api/v1/nodes/k8s01-worker-01 \
  -d '{"spec":{"unschedulable":true}}'

# 2. Scale the api-gateway deployment to 4 replicas
curl --cacert simverse-ca.pem -X PUT \
  -H "Authorization: Bearer simverse-k8s-token" \
  -H "Content-Type: application/json" \
  https://k8s01.net.simverse:6443/apis/apps/v1/namespaces/default/deployments/api-gateway/scale \
  -d '{"spec":{"replicas":4}}'

# 3. Query pods directly from Kubelet on :10250
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer simverse-k8s-token" \
  https://k8s01.net.simverse:10250/pods
```

### Docker Engine API (`:2375/http` & `:2376/https`)

Supports both unversioned paths (`/containers/json`) and version-prefixed paths (`/v1.47/containers/json`), returning `Api-Version: 1.47` and `Server: Docker/27.3.1 (linux)` headers.

| Method & Path | Behavior |
| :--- | :--- |
| `GET /_ping`, `GET /version`, `GET /info` | Daemon health (`OK`), engine version (`27.3.1`), and live container/image counts |
| `GET /containers/json` | Lists running containers (pass `?all=1` to include created/exited containers) |
| `POST /containers/create` | Creates a new container (`?name=<name>`), persists state, returns `201 Created` with `Id` |
| `GET /containers/{id}/json` | Inspects a container by full ID, short ID prefix, or name |
| `POST /containers/{id}/start\|stop\|kill` | Starts (`running`), stops (`exited`, code `0`), or kills (`exited`, code `137`) a container |
| `DELETE /containers/{id}` | Removes a stopped container (returns `409 Conflict` if running unless `?force=true`) |
| `GET /images/json` | Lists local container images |

```bash
# 1. Create and start a container over Docker HTTP (:2375)
CID=$(curl -s -X POST "http://10.10.5.40:2375/containers/create?name=demo-app" \
  -H "Content-Type: application/json" \
  -d '{"Image":"nginx:1.27-alpine","Cmd":["nginx","-g","daemon off;"]}' | jq -r '.Id')

curl -X POST "http://10.10.5.40:2375/containers/${CID}/start"
curl "http://10.10.5.40:2375/containers/${CID}/json"
curl -X POST "http://10.10.5.40:2375/containers/${CID}/stop"
curl -X DELETE "http://10.10.5.40:2375/containers/${CID}"
```

### SSH CLI (`:22/tcp`)

Enabled by default on `vmware_vcenter`, `proxmox_ve`, and `docker_host`. Supports both interactive sessions and single-command `ssh` exec calls:

```bash
# VMware ESXi / vCenter
ssh root@10.10.5.10 "esxcli system version get"
ssh root@10.10.5.10 "vim-cmd vmsvc/getallvms"
ssh root@10.10.5.10 "uname -a"

# Proxmox VE
ssh root@10.10.5.20 "qm list"
ssh root@10.10.5.20 "qm stop 100"

# Docker Host
ssh root@10.10.5.40 "docker ps -a"
ssh root@10.10.5.40 "docker images"
```

### SNMPv1/v2c (`:161/udp`)

Enabled by default on `vmware_vcenter` and `proxmox_ve` (default community `public`). Serves MIB-II System and Interface tables (`vmk0` on ESXi, `vmbr0` on Proxmox), `HOST-RESOURCES-MIB`, `ENTITY-MIB`, and VMware enterprise OIDs (`1.3.6.1.4.1.6876.1.*` and `1.3.6.1.4.1.6876.2.1.1.*` for live VM names and power states).

```bash
snmpwalk -v2c -c public 10.10.5.10 1.3.6.1.2.1.1
snmpget -v2c -c public 10.10.5.10 1.3.6.1.4.1.6876.1.1.0
```

## Telemetry Events & Persistence

When attached to a Simverse `TelemetryBus`, the `compute` twin publishes structured events queryable via `GET /_admin/events` (see [Control Plane](../operate/control-plane.md)):

- **`audit`**: VMware VM power actions (`start`, `stop`, `reset`, `suspend`), Proxmox QEMU power actions (`start`, `stop`, `reboot`), Kubernetes namespace/pod/deployment mutations and node cordon/uncordon events, and Docker container lifecycle mutations (`create`, `start`, `stop`, `kill`, `delete`).
- **`security`**: Kubernetes Secret creation and deletion (`POST`/`DELETE /api/v1/namespaces/{ns}/secrets`).
- **`auth`**: vSphere session logins/deletions, Proxmox ticket issuance, SSH logins, and authentication failures across vSphere, Proxmox, Kubernetes, Kubelet, and SSH.

All mutable state is stored under `device:<id>` in the shared Simverse store (see [Persistence & Snapshots](../operate/persistence.md)). Calling `Reset` or restoring a snapshot deterministically reverts all VMs, sessions, tickets, Kubernetes objects, and Docker containers to baseline state.

See the [Twin Directory](index.md) for other infrastructure and SaaS twins.

# Enterprise Storage, NAS, S3 & Backup Twin (`storage`)

<div class="sv-banner" markdown="1">
The Enterprise Storage twin (`internal/twins/devices/storage`) simulates four classes of storage and data-protection infrastructure—**NetApp AFF A400 ONTAP 9.15**, **Synology DiskStation DS1821+ DSM 7.2**, **MinIO S3-Compatible Object Storage**, and **Veeam Backup & Replication 12.2**—across vendor REST/XML APIs, **SSH** (`:22/tcp`), **FTP** (`:21/tcp`), and **SNMPv1/v2c** (`:161/udp`).
</div>

<span class="sv-pill">Vendor: `storage`</span> <span class="sv-pill">Default Profile: `netapp_ontap`</span> <span class="sv-pill">Default Auth: `admin` / `simverse`</span>

All protocol surfaces share a single persisted state record in the Simverse store (`device:<id>`). A volume or snapshot created through the NetApp ONTAP REST API on `:443` immediately appears in ONTAP SSH CLI queries (`volume show`, `snapshot show`) and SNMP enterprise OIDs, while destructive actions—such as deleting an S3 object or attempting to purge an immutable Veeam backup restore point—emit structured telemetry events to the Simverse `TelemetryBus`.

## Protocols & Ports

Each profile exposes only the network listeners typical for that appliance class. Individual services can be enabled or disabled under `config.services`.

| Protocol | Port / Transport | Purpose |
| :--- | :--- | :--- |
| **HTTPS** | `:443/tcp` | Primary TLS API surface for all profiles (ONTAP REST, Synology DSM, MinIO S3, or Veeam REST) |
| **SSH** | `:22/tcp` | Interactive and exec CLI (`netapp_ontap` ONTAP CLI and `synology_nas` DSM shell) via `internal/sshserver` |
| **SNMPv1/v2c** | `:161/udp` | MIB-II, `ENTITY-MIB`, and vendor enterprise OIDs (NetApp `.1.3.6.1.4.1.789`, Synology `.1.3.6.1.4.1.6574`) |
| **FTP** | `:21/tcp` | RFC 959 FTP control session (`USER`, `PASS`, `SYST`, `PWD`, `CWD`, `TYPE`, `FEAT`, `NOOP`, `QUIT`) |
| **DSM HTTP / HTTPS** | `:5000/tcp`, `:5001/tcp` | Synology DSM Web API (`/webapi/query.cgi`, `/webapi/auth.cgi`, `/webapi/entry.cgi`) |
| **S3 HTTP** | `:9000/tcp` | MinIO S3-Compatible Object Storage API over plaintext HTTP |
| **Veeam API** | `:9419/tcp` | Veeam Backup & Replication 12.2 OAuth2 and `/api/v1/*` HTTPS REST API |

## Built-In Device Profiles

Set `config.profile` to select the emulated storage platform, active ports, default credentials behavior, and SNMP identity:

| Profile | Emulated Appliance | Active Ports | SNMP `sysObjectID` | Default Auth |
| :--- | :--- | :--- | :--- | :--- |
| `netapp_ontap` *(default)* | NetApp AFF A400 ONTAP 9.15 (`9.15.1P4`) | `:443/https`, `:22/tcp`, `:161/udp` *(optional `:21/tcp`)* | `.1.3.6.1.4.1.789.2.5` | HTTP Basic (`admin`/`simverse`) |
| `synology_nas` | Synology DiskStation DS1821+ DSM 7.2 (`7.2.2-72806`) | `:5000/http`, `:5001/https`, `:443/https`, `:21/tcp`, `:22/tcp`, `:161/udp` | `.1.3.6.1.4.1.6574.1` | DSM `_sid` (`admin`/`simverse`) |
| `minio_s3` | MinIO S3-Compatible Object Store | `:9000/http`, `:443/https` | `.1.3.6.1.4.1.54771.1.1` *(off by default)* | Open by default; optional AWS SigV4 / Bearer via `require_auth: true` |
| `veeam_backup` | Veeam Backup & Replication 12.2 (`12.2.0.334`) | `:9419/https`, `:443/https` | `.1.3.6.1.4.1.31023.1.1` *(off by default)* | OAuth2 Bearer (`admin`/`simverse`) |

## Minimal Scenario YAML

Declare one or more storage twins in a scenario file (see [Scenarios](../operate/scenarios.md)):

```yaml
devices:
  - id: san01
    vendor: storage
    ip: 10.10.4.10
    hostname: san01.net.simverse
    config:
      profile: netapp_ontap
      username: admin
      password: simverse
      community: public

  - id: nas01
    vendor: storage
    ip: 10.10.4.20
    hostname: nas01.net.simverse
    config:
      profile: synology_nas
      username: admin
      password: simverse

  - id: s3-01
    vendor: storage
    ip: 10.10.4.30
    hostname: s3-01.net.simverse
    config:
      profile: minio_s3
      require_auth: true
      access_key: minioadmin
      secret_key: simverse
      buckets:
        backups:
          db/dump.sql: "SELECT 1;"

  - id: vbr01
    vendor: storage
    ip: 10.10.4.40
    hostname: vbr01.net.simverse
    config:
      profile: veeam_backup
      username: admin
      password: simverse
```

## Configuration Options

All fields under `config` are optional; omitted fields inherit defaults from the selected `profile`.

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `profile` | `string` | `netapp_ontap` | Appliance profile (`netapp_ontap`, `synology_nas`, `minio_s3`, `veeam_backup`) |
| `hostname` | `string` | short device hostname | Short hostname reported across REST APIs, SSH prompts, FTP banners, and SNMP `sysName` |
| `manufacturer` | `string` | profile default | Hardware/software vendor name |
| `model` | `string` | profile default | Appliance model string |
| `software_version` | `string` | profile default | ONTAP, DSM, MinIO, or Veeam build version string |
| `serial` | `string` | deterministic per ID | Appliance serial number |
| `mac_address` | `string` | deterministic vendor OUI | Management interface MAC address |
| `location` | `string` | profile default | Physical rack/datacenter location (also sets SNMP `sysLocation`) |
| `username` / `password` | `string` | `admin` / `simverse` | Credentials for ONTAP Basic Auth, Synology DSM login, Veeam OAuth2, SSH, and FTP |
| `require_auth` | `bool` | `false` on `minio_s3`; `true` on others | Enforce authentication on the profile's API and protocol surfaces |
| `access_key` / `secret_key` | `string` | `minioadmin` / `simverse` | S3 AWS SigV4 (and Basic) credentials for `minio_s3` |
| `bearer_token` | `string` | `secret_key` | Optional static Bearer token accepted by `minio_s3` when `require_auth: true` |
| `region` | `string` | `us-east-1` | Default S3 signing region for `minio_s3` |
| `buckets` | `map` | seeded `backups`, `app-assets` | Initial S3 buckets and string object payloads (`bucket: { key: "content" }`) |
| `cluster_name` | `string` | `<hostname>-cluster` | NetApp ONTAP cluster name and SSH prompt prefix |
| `volumes` | `list` | 3 seeded FlexVols | Override initial NetApp ONTAP volumes (`name`, `svm_name`, `size_bytes`, `snapshots`, etc.) |
| `shares` | `list` | `homes`, `finance`, `backups` | Override initial Synology shared folders and files |
| `jobs` | `list` | 3 seeded backup jobs | Override initial Veeam backup jobs |
| `restore_points` | `list` | 3 seeded restore points | Override initial Veeam restore points (set `immutable: true` to test ransomware lock enforcement) |
| `community` | `string` | `public` | Shorthand for `snmp.community` |
| `ftp.allow_anonymous` | `bool` | `false` | Permit `USER anonymous` / `USER ftp` login on `:21/tcp` |
| `services` | `object` | profile defaults | Per-listener boolean toggles: `https`, `ssh`, `snmp`, `ftp`, `dsm_http`, `dsm_https`, `s3_http`, `veeam_api` |
| `tls.appliance_cert` | `bool` | `false` | Serve a self-signed appliance TLS certificate on HTTPS ports instead of the Simverse Root CA |

## Wire Protocols & API Reference

### S3-Compatible Object Storage API (`minio_s3`: `:9000/http`, `:443/https`)

Implements path-style S3 XML and raw object byte operations with MD5 `ETag` calculation and optional AWS Signature Version 4 (`AWS4-HMAC-SHA256`), `Bearer`, or Basic authentication when `config.require_auth: true`.

| Endpoint | Methods | Behavior |
| :--- | :--- | :--- |
| `/` | `GET` | Returns `ListAllMyBucketsResult` XML enumerating all buckets |
| `/{bucket}` | `PUT`, `HEAD`, `DELETE` | Create bucket, verify existence, or delete an empty bucket (`409 BucketNotEmpty` if populated) |
| `/{bucket}` | `GET` | Returns `ListBucketResult` v2 XML supporting `prefix`, `delimiter`, and `max-keys` |
| `/{bucket}/{key}` | `PUT`, `GET`, `HEAD`, `DELETE` | Store/retrieve exact object bytes with MD5 `ETag` and `X-Amz-Meta-*` headers; `DELETE` emits telemetry |
| `/minio/health/live`, `/minio/health/ready` | `GET` | Unauthenticated MinIO liveness and readiness probes |

```bash
# List all buckets (open access mode)
curl -s "http://10.10.4.30:9000/"

# Create a bucket, upload an object, list by prefix, and delete the object
curl -X PUT "http://10.10.4.30:9000/archive"
curl -X PUT "http://10.10.4.30:9000/archive/reports/q1.txt" --data-binary "quarterly ledger"
curl -s "http://10.10.4.30:9000/archive?list-type=2&prefix=reports/"
curl -I "http://10.10.4.30:9000/archive/reports/q1.txt"
curl -X DELETE "http://10.10.4.30:9000/archive/reports/q1.txt"
```

### NetApp ONTAP REST API (`netapp_ontap`: `:443/https`)

Authenticated via HTTP Basic Auth (`admin` / `simverse` by default). Returns ONTAP 9.15 JSON envelopes with `_links` and `records`.

| Endpoint | Methods | Behavior |
| :--- | :--- | :--- |
| `/api/cluster` | `GET` | Cluster UUID, name, ONTAP version, node hardware model, and management LIF |
| `/api/storage/volumes` | `GET`, `POST` | List FlexVol volumes (supports `?name=`, `?svm.name=`, `?state=`) or create a new volume |
| `/api/storage/volumes/{uuid}` | `GET`, `DELETE` | Inspect or delete a volume by UUID (or volume name) |
| `/api/storage/volumes/{uuid}/snapshots` | `GET`, `POST` | List or create snapshots on a volume |
| `/api/storage/volumes/{uuid}/snapshots/{snap}` | `GET`, `DELETE` | Inspect or delete a snapshot; SnapLock immutable snapshots return `403` and emit a `critical` alert |
| `/api/svm/svms` | `GET` | List Storage Virtual Machines (SVMs) and enabled protocols |
| `/api/protocols/cifs/shares` | `GET` | List CIFS/SMB shares and ACL summaries |
| `/api/protocols/nfs/export-policies` | `GET` | List NFS export policies and client access rules |

```bash
# Inspect cluster metadata and volumes
curl -k -u admin:simverse "https://10.10.4.10/api/cluster"
curl -k -u admin:simverse "https://10.10.4.10/api/storage/volumes"

# Create a volume and take a snapshot
curl -k -u admin:simverse -X POST "https://10.10.4.10/api/storage/volumes" \
  -H "Content-Type: application/json" \
  -d '{"name":"vol_hr","svm":{"name":"svm-corp"},"size":536870912000}'
```

### Synology DSM Web API (`synology_nas`: `:5000/http`, `:5001/https`, `:443/https`)

Follows Synology's CGI JSON envelope (`{"success": true, "data": ...}` or `{"success": false, "error": {"code": ...}}`).

| Endpoint | API / Methods | Behavior |
| :--- | :--- | :--- |
| `/webapi/query.cgi` | `SYNO.API.Info` (`query`) | Unauthenticated API discovery catalog |
| `/webapi/auth.cgi` | `SYNO.API.Auth` (`login`, `logout`) | Authenticates `account`/`passwd`, issues and tracks `_sid` session tokens |
| `/webapi/entry.cgi` | `SYNO.DSM.Info` (`getinfo`) | Model (`DS1821+`), RAM, serial, temperature, uptime, and DSM version |
| `/webapi/entry.cgi` | `SYNO.Core.System` (`info`) | CPU, firmware version, thermal status, and system metadata |
| `/webapi/entry.cgi` | `SYNO.FileStation.List` (`list_share`, `list`) | Enumerates shared folders and files under `folder_path` |

```bash
# Discover APIs and log in to obtain a session ID (_sid)
curl -s "http://10.10.4.20:5000/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=all"
SID=$(curl -s "http://10.10.4.20:5000/webapi/auth.cgi?api=SYNO.API.Auth&version=3&method=login&account=admin&passwd=simverse" \
  | jq -r '.data.sid')

# Query DSM hardware info and FileStation shares
curl -s "http://10.10.4.20:5000/webapi/entry.cgi?api=SYNO.DSM.Info&version=2&method=getinfo&_sid=${SID}"
curl -s "http://10.10.4.20:5000/webapi/entry.cgi?api=SYNO.FileStation.List&version=2&method=list_share&_sid=${SID}"
```

### Veeam Backup & Replication 12.2 REST API (`veeam_backup`: `:9419/https`, `:443/https`)

Uses OAuth2 password (and refresh token) grants issuing Bearer tokens for `/api/v1/*` endpoints.

| Endpoint | Methods | Behavior |
| :--- | :--- | :--- |
| `/api/oauth2/token` | `POST` | Password or refresh-token grant returning `access_token` and `refresh_token` |
| `/api/v1/serverInfo` | `GET` | VBR server ID, build version (`12.2.0.334`), database vendor, and platform |
| `/api/v1/jobs` | `GET` | List backup and backup-copy jobs with schedule and state |
| `/api/v1/jobs/{id}/start\|stop\|disable\|enable` | `POST` | Start, stop, disable, or re-enable a backup job (persisted across calls) |
| `/api/v1/backups` | `GET` | List backup chains and restore point counts |
| `/api/v1/restorePoints` | `GET` | List point-in-time restore points (supports `?backupId=` and `?name=`) |
| `/api/v1/restorePoints/{id}` | `GET`, `DELETE` | Inspect or delete a restore point; **rejects `immutable: true` with HTTP `403` and emits a `critical` `security` event** |

!!! warning "Immutable Backup Protection"
    Attempting `DELETE /api/v1/restorePoints/{id}` on any restore point with `immutable: true` (such as seeded `rp-dc-full-01` or `rp-sql-full-01`) fails with HTTP `403 Forbidden` (`ImmutableRestorePoint`), leaves the restore point intact, and immediately publishes a `critical` `security` `TelemetryEvent` to simulate hardened repository ransomware defense.

```bash
# Acquire an OAuth2 Bearer token
TOKEN=$(curl -k -s -X POST "https://10.10.4.40:9419/api/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=password&username=admin&password=simverse" | jq -r '.access_token')

# Inspect jobs and attempt deletion of an immutable restore point (returns HTTP 403)
curl -k -H "Authorization: Bearer ${TOKEN}" "https://10.10.4.40:9419/api/v1/jobs"
curl -k -i -X DELETE -H "Authorization: Bearer ${TOKEN}" \
  "https://10.10.4.40:9419/api/v1/restorePoints/rp-dc-full-01"
```

### FTP (`:21/tcp`)

Enabled by default on `synology_nas` and optionally enabled on `netapp_ontap` via `config.services.ftp: true`. Implements an RFC 959 control loop (`220`, `USER`, `PASS`, `SYST`, `FEAT`, `OPTS UTF8 ON`, `PWD`, `CWD`, `CDUP`, `TYPE`, `STAT`, `NOOP`, `QUIT`) backed by the appliance's shared folders or volume NAS paths.

```bash
printf 'USER admin\r\nPASS simverse\r\nSYST\r\nPWD\r\nCWD /finance\r\nPWD\r\nTYPE I\r\nQUIT\r\n' \
  | nc 10.10.4.20 21
```

### SSH (`:22/tcp`) & SNMPv1/v2c (`:161/udp`)

Enabled by default on `netapp_ontap` and `synology_nas`:

- **NetApp ONTAP SSH CLI**: Supports `cluster show`, `cluster identity show`, `vserver show`, `volume show`, `snapshot show`, `cifs share show`, `export-policy show`, `system node show`, and `version`.
- **Synology DSM SSH Shell**: Supports `uname -a`, `hostname`, `whoami`, `id`, `cat /etc.defaults/VERSION`, `df -h`, `ls /volume1`, `synoshare --enum all`, and `uptime`.
- **SNMPv1/v2c**: Serves MIB-II (`1.3.6.1.2.1.1.*`, `ifTable`), `ENTITY-MIB`, NetApp enterprise OIDs (`1.3.6.1.4.1.789.*`), and Synology enterprise OIDs (`1.3.6.1.4.1.6574.*`).

```bash
# Query NetApp ONTAP volumes over SSH
ssh admin@10.10.4.10 "volume show"

# Walk MIB-II and vendor enterprise OIDs over SNMPv2c
snmpwalk -v2c -c public 10.10.4.10 1.3.6.1.4.1.789
```

## Telemetry Events

When connected to a Simverse `TelemetryBus`, the `storage` twin publishes structured events queryable via `GET /_admin/events` (see [Control Plane](../operate/control-plane.md)):

- **`security` (`critical`)**: Blocked deletion attempts against immutable Veeam restore points (`DELETE /api/v1/restorePoints/{id}`) or SnapLock immutable ONTAP snapshots.
- **`security` (`warn`)**: Disabling Veeam backup jobs, deleting mutable Veeam restore points, or deleting NetApp ONTAP volumes and snapshots.
- **`audit` (`info`/`warn`)**: S3 bucket/object uploads and deletions (`DELETE /{bucket}/{key}` emits `warn`), ONTAP volume/snapshot creation, and Veeam job start/stop actions.
- **`auth` (`info`/`warn`)**: Authentication successes and failures across S3 SigV4/Bearer, ONTAP Basic Auth, Synology DSM login/SID checks, Veeam OAuth2, SSH, and FTP.

## Persistence & Snapshots

All mutable state—S3 buckets and object payloads, ONTAP volumes and snapshots, Synology shares and sessions, and Veeam jobs, restore points, and OAuth2 tokens—is persisted under `device:<id>` in the shared Simverse store (see [Persistence & Snapshots](../operate/persistence.md)). Calling `Reset` or rolling back a snapshot deterministically restores baseline state across every protocol surface.

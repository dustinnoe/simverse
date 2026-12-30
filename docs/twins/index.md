# Simulated Twins

<div class="sv-banner" markdown="1">
Simverse ships with **71 built-in twins** split into two categories: **50 SaaS & Control-Plane Twins** served over HTTP/HTTPS on `*.simverse` (all registered automatically at default boot), and **21 Device & Infrastructure Twins** (`paloalto`, `cisco_ios`, `f5_bigip`, `fortinet`, `juniper`, `arista`, `aruba`, `linux`, `windows`, `macos`, `iot`, `ics`, `bmc`, `printer`, `facility`, `database`, `ad_dc`, `netservices`, `compute`, `storage`, `webapp`) bound to dedicated virtual IP addresses inside `SIMVERSE_DEVICE_CIDR` (`10.10.0.0/16` by default).

Every twin boots with realistic defaults from a minimal declaration and accepts structured YAML/JSON overrides when seeded via `-scenario`, `POST /_admin/seed`, or the dynamic twin endpoints (`POST /_admin/twins/devices` and `POST /_admin/twins/saas`).
</div>

## SaaS & Control-Plane Twins at a Glance (All 50 Loaded at Startup)

### Productivity & Workspace Suites

| Twin | Key (Aliases) | Auth Scheme(s) | Hostnames (`*.simverse`) | Full Guide |
| :--- | :--- | :--- | :--- | :--- |
| **Google Workspace** | `google_workspace` (`google`, `gworkspace`, `gmail`, `gdrive`, `gsheets`, `gcalendar`, `gdocs`) | OAuth 2.0 Bearer (`/token`) & API Key | `google`, `oauth2.googleapis`, `gmail.googleapis`, `calendar.googleapis`, `sheets.googleapis`, `drive.googleapis`, `docs.googleapis`, `chat.googleapis`, `forms.googleapis`, `admin.googleapis` | [Google Workspace](google-workspace.md) |
| **Microsoft 365 (Graph)** | `microsoft365` (`m365`, `msgraph`, `graph`, `outlook`, `teams`, `entra`) | OAuth 2.0 Bearer (`/{tenant}/oauth2/v2.0/token`) | `microsoft365`, `graph`, `graph.microsoft`, `login.microsoftonline` | [Microsoft 365](microsoft365.md) |
| **Notion** | `notion` | Bearer + `Notion-Version`, OAuth 2.0 Basic | `notion`, `api.notion` | [Notion](notion.md) |
| **Airtable** | `airtable` | Bearer PAT & OAuth 2.0 | `airtable`, `api.airtable` | [Airtable](airtable.md) |
| **Confluence** | `confluence` | HTTP Basic (`email:token`) & OAuth 2.0 Bearer | `confluence` | [Confluence](confluence.md) |
| **Coda** | `coda` | Bearer API Token | `coda` | [Coda](coda.md) |
| **Smartsheet** | `smartsheet` | Bearer & OAuth 2.0 | `smartsheet`, `api.smartsheet` | [Smartsheet](smartsheet.md) |
| **Miro** | `miro` | Bearer & OAuth 2.0 | `miro`, `api.miro` | [Miro](miro.md) |
| **Calendly** | `calendly` | Bearer PAT & OAuth 2.0 | `calendly`, `api.calendly`, `auth.calendly` | [Calendly](calendly.md) |
| **Zoom** | `zoom` | Bearer & S2S/OAuth 2.0 | `zoom`, `api.zoom` | [Zoom](zoom.md) |
| **Dropbox** | `dropbox` | Bearer & OAuth 2.0 (`Dropbox-API-Arg`) | `dropbox`, `api.dropboxapi`, `content.dropboxapi` | [Dropbox](dropbox.md) |
| **Box** | `box` | Bearer & OAuth 2.0 | `box`, `api.box`, `upload.box` | [Box](box.md) |

### Project & Task Management

| Twin | Key (Aliases) | Auth Scheme(s) | Hostnames (`*.simverse`) | Full Guide |
| :--- | :--- | :--- | :--- | :--- |
| **Jira** | `jira` | Basic / Bearer | `jira` | [Jira](jira.md) |
| **Asana** | `asana` | Bearer PAT & OAuth 2.0 | `asana`, `app.asana` | [Asana](asana.md) |
| **Trello** | `trello` | `?key=&token=` & `Authorization: OAuth` | `trello`, `api.trello` | [Trello](trello.md) |
| **Linear** | `linear` | Raw API Key (`Authorization: lin_api_...`) & OAuth 2.0 Bearer | `linear`, `api.linear` | [Linear](linear.md) |
| **Monday.com** | `monday` (`monday.com`) | Raw Token / Bearer & OAuth 2.0 | `monday`, `api.monday` | [Monday.com](monday.md) |
| **ClickUp** | `clickup` | Raw PAT (`Authorization: pk_...`) & OAuth 2.0 Bearer | `clickup`, `api.clickup` | [ClickUp](clickup.md) |
| **Todoist** | `todoist` | Bearer & OAuth 2.0 | `todoist`, `api.todoist` | [Todoist](todoist.md) |

### Commerce, Billing, Shipping & Document Intake

| Twin | Key (Aliases) | Auth Scheme(s) | Hostnames (`*.simverse`) | Full Guide |
| :--- | :--- | :--- | :--- | :--- |
| **Stripe** | `stripe` | Bearer & Basic (`sk_test_...:`) | `stripe`, `api.stripe` | [Stripe](stripe.md) |
| **Shopify** | `shopify` | `X-Shopify-Access-Token` & OAuth 2.0 | `shopify`, `store.myshopify` | [Shopify](shopify.md) |
| **Xero** | `xero` | OAuth 2.0 Bearer + `Xero-Tenant-Id` | `xero`, `api.xero`, `identity.xero` | [Xero](xero.md) |
| **Shippo** | `shippo` (`goshippo`) | `Authorization: ShippoToken` & OAuth 2.0 Bearer | `shippo`, `api.goshippo` | [Shippo](shippo.md) |
| **DocuSign** | `docusign` | OAuth 2.0 Bearer / JWT Grant | `docusign`, `account.docusign`, `demo.docusign` | [DocuSign](docusign.md) |
| **Typeform** | `typeform` | Bearer PAT & OAuth 2.0 | `typeform`, `api.typeform` | [Typeform](typeform.md) |

### CRM, Marketing, CMS, Support & Messaging

| Twin | Key (Aliases) | Auth Scheme(s) | Hostnames (`*.simverse`) | Full Guide |
| :--- | :--- | :--- | :--- | :--- |
| **HubSpot** | `hubspot` | Bearer Private App & OAuth 2.0 | `hubspot`, `api.hubapi` | [HubSpot](hubspot.md) |
| **Salesforce** | `salesforce` (`sfdc`) | OAuth 2.0 Bearer (`/services/oauth2/token`) | `salesforce`, `login.salesforce` | [Salesforce](salesforce.md) |
| **Mailchimp** | `mailchimp` | Basic (`anystring:<key>-us1`) & OAuth 2.0 | `mailchimp`, `us1.api.mailchimp` | [Mailchimp](mailchimp.md) |
| **Contentful** | `contentful` | CMA Bearer, CDA/CPA Bearer or `?access_token=` | `contentful`, `api.contentful`, `cdn.contentful`, `preview.contentful` | [Contentful](contentful.md) |
| **Zendesk** | `zendesk` | Basic (`email/token:key`, `email:pass`) & OAuth 2.0 Bearer | `zendesk` | [Zendesk](zendesk.md) |
| **Intercom** | `intercom` | Bearer & OAuth 2.0 | `intercom`, `api.intercom` | [Intercom](intercom.md) |
| **Slack** | `slack` | Bearer | `slack`, `api.slack` | [Slack](slack.md) |
| **Discord** | `discord` | `Authorization: Bot`, OAuth 2.0 Bearer, Webhook URL Token | `discord` | [Discord](discord.md) |
| **Twilio** | `twilio` | HTTP Basic (`AccountSid:AuthToken` / `ApiKeySid:Secret`) | `twilio`, `api.twilio`, `verify.twilio` | [Twilio](twilio.md) |
| **SendGrid** | `sendgrid` | Bearer API Key (`SG....`) | `sendgrid`, `api.sendgrid` | [SendGrid](sendgrid.md) |

### People Ops, AI, DevOps, Edge & Identity

| Twin | Key (Aliases) | Auth Scheme(s) | Hostnames (`*.simverse`) | Full Guide |
| :--- | :--- | :--- | :--- | :--- |
| **BambooHR** | `bamboohr` (`bamboo`) | Basic (`<api_key>:x`) & OAuth 2.0 Bearer | `bamboohr`, `api.bamboohr` | [BambooHR](bamboohr.md) |
| **Greenhouse** | `greenhouse` | HTTP Basic (`<api_key>:`) + `On-Behalf-Of` | `greenhouse`, `harvest.greenhouse` | [Greenhouse](greenhouse.md) |
| **OpenAI** | `openai` | Bearer API Key (`sk-...`) | `openai`, `api.openai` | [OpenAI](openai.md) |
| **GitHub** | `github` | Bearer / Token | `github`, `api.github` | [GitHub](github.md) |
| **GitLab** | `gitlab` | `PRIVATE-TOKEN` & OAuth 2.0 Bearer | `gitlab` | [GitLab](gitlab.md) |
| **Vercel** | `vercel` | Bearer & OAuth 2.0 | `vercel`, `api.vercel` | [Vercel](vercel.md) |
| **Cloudflare** | `cloudflare` (`cf`) | Bearer API Token & `X-Auth-Email` + `X-Auth-Key` | `cloudflare`, `api.cloudflare` | [Cloudflare](cloudflare.md) |
| **PagerDuty** | `pagerduty` (`pd`) | `Token token=...`, OAuth 2.0 Bearer, Events v2 `routing_key` | `pagerduty`, `api.pagerduty`, `events.pagerduty` | [PagerDuty](pagerduty.md) |
| **Okta** | `okta` | `Authorization: SSWS` & OAuth 2.0 Bearer | `okta` | [Okta](okta.md) |

### Cloud IaaS, Security & IT Operations Control Planes

| Twin | Key (Aliases) | Auth Scheme(s) | Hostnames (`*.simverse`) | Full Guide |
| :--- | :--- | :--- | :--- | :--- |
| **AWS (Cloud IaaS)** | `aws` (`iam`, `ec2`, `imds`) | AWS SigV4, Bearer, `X-API-Key`, IMDSv2 token | `aws`, `sts.aws`, `iam.aws`, `ec2.aws`, `s3.aws`, `secretsmanager.aws`, `imds.aws` | [AWS](aws.md) |
| **SIEM (Splunk HEC & Search)** | `siem` (`splunk`, `hec`) | `Authorization: Splunk`, HTTP Basic, Bearer | `siem`, `splunk`, `hec.splunk` | [SIEM](siem.md) |
| **EDR / XDR (Falcon)** | `edr` (`xdr`, `falcon`, `crowdstrike`) | OAuth 2.0 Bearer (`/oauth2/token`) | `edr`, `falcon`, `api.crowdstrike` | [EDR](edr.md) |
| **ServiceNow (ITSM & CMDB)** | `servicenow` (`snow`, `itsm`, `cmdb`) | HTTP Basic & OAuth 2.0 Bearer (`/oauth_token.do`) | `servicenow`, `snow` | [ServiceNow](servicenow.md) |
| **HashiCorp Vault** | `vault` (`hashicorp_vault`, `secrets`) | `X-Vault-Token`, Bearer, AppRole | `vault`, `secrets` | [HashiCorp Vault](vault.md) |
| **Threat Intel (VT / AbuseIPDB)** | `threatintel` (`virustotal`, `vt`, `abuseipdb`, `ti`) | `x-apikey` (VT v3), `Key` (AbuseIPDB v2), Bearer | `threatintel`, `virustotal`, `abuseipdb` | [Threat Intel](threatintel.md) |

## Device Twins at a Glance

| Twin | Category | Key / Vendor Aliases | Protocols & Ports | Addressing | Loaded at Startup? | Full Guide |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Palo Alto PAN-OS** | Device | `paloalto` (`panos`) | XML API `:443`, SSH `:22`, HTTP `:80` | Virtual IP or localhost fallback | Yes (`fw01`, `10.10.0.1`) | [Palo Alto Twin](paloalto.md) |
| **Cisco IOS** | Device | `cisco_ios` (`cisco`, `ios`) | SSH `:22`, SNMPv2c `:161/udp`, HTTP `:80` | Virtual IP or localhost fallback | Yes (`sw01`, `10.10.0.2`) | [Cisco IOS Twin](cisco-ios.md) |
| **F5 BIG-IP / BIG-IQ** | Device | `f5_bigip` (`f5`, `bigip`, `bigiq`, `tmos`) | SSH `:22` (TMSH/Bash), HTTPS `:443` (TMUI + iControl REST), SNMPv1/v2c `:161/udp` | Virtual IP or localhost fallback | On demand | [F5 BIG-IP Twin](f5-bigip.md) |
| **Fortinet FortiOS** | Device | `fortinet` (`fortigate`, `fortios`, `fortimanager`, `fortianalyzer`, `fortiweb`, `fortiswitch`) | SSH `:22` (FortiOS CLI), HTTPS `:443` (WebUI + REST v2 + SSL VPN), SNMPv1/v2c `:161/udp` | Virtual IP or localhost fallback | On demand | [Fortinet Twin](fortinet.md) |
| **Juniper Junos OS** | Device | `juniper` (`junos`, `srx`, `mx`, `ex`, `qfx`) | SSH `:22` (Junos CLI), HTTPS `:443` (J-Web), SNMPv1/v2c `:161/udp` | Virtual IP or localhost fallback | On demand | [Juniper Twin](juniper.md) |
| **Arista EOS** | Device | `arista` (`arista_eos`, `eos`, `veos`, `ceos`) | SSH `:22` (EOS CLI / Bash), HTTPS `:443` (eAPI JSON-RPC), SNMPv1/v2c `:161/udp` | Virtual IP or localhost fallback | On demand | [Arista Twin](arista.md) |
| **HPE Aruba** | Device | `aruba` (`hpe_aruba`, `aruba_cx`, `arubaos`, `clearpass`, `cppm`) | SSH `:22` (CX / AOS-S / ArubaOS / CPPM CLI), HTTPS `:443` (WebUI), SNMPv1/v2c `:161/udp` | Virtual IP or localhost fallback | On demand | [HPE Aruba Twin](aruba.md) |
| **Linux Server** | Device | `linux` (`ubuntu`, `debian`, `rhel`, `centos`, `rocky`, `alpine`) | OpenSSH `:22` | Virtual IP or localhost fallback | On demand | [Linux Twin](linux.md) |
| **Windows Client / Server** | Device | `windows` (`win`, `win10`, `win11`, `windows_client`) | SMB2/3 + DCE/RPC `:445`, WMI/DCOM `:135`/`:49152`, WinRM `:5985`/`:5986`, OpenSSH `:22` *(optional)* | Dedicated virtual IP only | On demand | [Windows Twin](windows.md) |
| **macOS Endpoint** | Device | `macos` (`mac`, `osx`, `darwin`, `apple`, `macbook`) | OpenSSH `:22` (`zsh` + macOS tools), VNC/ARD `:5900`, optional SNMP `:161/udp` | Virtual IP or localhost fallback | On demand | [macOS Twin](macos.md) |
| **IoT & Smart-Building** | Device | `iot` (`axis`, `hikvision`, `mqtt`, `bacnet`, `bms`, `badge`) | MQTT `:1883`, RTSP `:554`, BACnet/IP `:47808/udp`, ONVIF/HTTP `:80`, HTTPS `:443`, SNMP `:161/udp` | Virtual IP or localhost fallback | On demand | [IoT Twin](iot.md) |
| **OT / ICS PLC & HMI** | Device | `ics` (`ot`, `plc`, `scada`, `modbus`, `siemens`, `rockwell`, `modicon`) | Modbus TCP `:502`, S7comm `:102`, OPC-UA `:4840`, EtherNet/IP `:44818`, HTTP `:80`, HTTPS `:443`, SNMP `:161/udp` | Virtual IP or localhost fallback | On demand | [OT / ICS Twin](ics.md) |
| **Bare-Metal BMC** | Device | `bmc` (`idrac`, `ilo`, `ipmi`, `redfish`, `supermicro`, `xcc`, `oob`) | Redfish REST `:443`/`:80`, IPMI/RMCP `:623/udp`, SSH `:22`, SNMP `:161/udp` | Virtual IP or localhost fallback | On demand | [BMC Twin](bmc.md) |
| **Network Printer / MFP** | Device | `printer` (`mfp`, `jetdirect`, `ipp`, `hp_printer`, `canon`, `ricoh`, `xerox`) | JetDirect/PJL `:9100`, IPP `:631`, HTTP `:80`, HTTPS `:443`, Printer-MIB SNMP `:161/udp` | Virtual IP or localhost fallback | On demand | [Printer Twin](printer.md) |
| **VoIP / UC & UPS / PDU** | Device | `facility` (`ups`, `pdu`, `apc`, `eaton`, `raritan`, `voip`, `sip`, `asterisk`, `cucm`, `poly`) | SIP `:5060/udp`/`:5060/tcp`, PowerNet/UPS-MIB SNMP `:161/udp`, SSH `:22`, HTTP `:80`, HTTPS `:443` | Virtual IP or localhost fallback | On demand | [Facility Twin](facility.md) |
| **Databases & Caches** | Device | `database` (`db`, `postgres`, `mysql`, `redis`, `elasticsearch`, `mssql`) | PostgreSQL `:5432`, MySQL `:3306`, Redis `:6379`, Elasticsearch `:9200`, MSSQL `:1433`, HTTPS `:443` | Virtual IP or localhost fallback | On demand | [Database Twin](database.md) |
| **Active Directory DC / LDAP** | Device | `ad_dc` (`ad`, `active_directory`, `dc`, `ldap`, `openldap`, `kerberos`) | LDAP `:389`, LDAPS `:636`, Kerberos KDC `:88/tcp`/`:88/udp`, ADCS/REST `:80`/`:443`, SNMP `:161/udp` | Virtual IP or localhost fallback | On demand | [AD DC Twin](ad-dc.md) |
| **Mail, Proxy, RADIUS & DDI** | Device | `netservices` (`mail`, `smtp`, `imap`, `proxy`, `squid`, `radius`, `tacacs`, `ipam`, `infoblox`) | SMTP `:25`/`:587`, IMAP `:143`, Squid Proxy `:3128`, RADIUS `:1812`/`:1813/udp`, TACACS+ `:49`, WAPI `:80`/`:443` | Virtual IP or localhost fallback | On demand | [NetServices Twin](netservices.md) |
| **Hypervisors & Kubernetes** | Device | `compute` (`hypervisor`, `vmware`, `vcenter`, `proxmox`, `kubernetes`, `k8s`, `docker`) | vSphere `:443`, Proxmox `:8006`, K8s API `:6443`, Kubelet `:10250`, Docker `:2375`/`:2376`, SSH `:22` | Virtual IP or localhost fallback | On demand | [Compute Twin](compute.md) |
| **Storage, NAS / S3 & Backup** | Device | `storage` (`nas`, `netapp`, `ontap`, `synology`, `minio`, `s3`, `backup`, `veeam`) | ONTAP REST `:443`, Synology DSM `:5000`/`:5001`, S3 `:9000`, Veeam `:9419`, FTP `:21`, SSH `:22`, SNMP `:161/udp` | Virtual IP or localhost fallback | On demand | [Storage Twin](storage.md) |
| **Web Apps & Middleware** | Device | `webapp` (`web`, `nginx`, `apache`, `iis`, `tomcat`, `grafana`, `jenkins`) | HTTP `:80`/`:3000`/`:8080`, HTTPS `:443` (custom routes, headers & TLS policy) | Virtual IP or localhost fallback | On demand | [WebApp Twin](webapp.md) |

## How Twins Are Started

There are three ways to start and configure twins in Simverse:

1. **Startup scenario file:** Pass `-scenario path/to/scenario.yaml` (or `SIMVERSE_SCENARIO`) to `simversed`.
2. **Live scenario seed:** `POST` a YAML or JSON scenario to `http://127.0.0.1:9090/_admin/seed`. Add `reset_first: true` to reset existing state or `prune_devices: true` to unload devices not listed in the scenario.
3. **Dynamic single-twin API:** Load or unload individual twins at runtime without restarting `simversed`:
   - Device twin: `POST /_admin/twins/devices` (or `PUT /_admin/twins/devices/{id}`) and `DELETE /_admin/twins/devices/{id}`.
   - SaaS twin: `POST /_admin/twins/saas` and `DELETE /_admin/twins/saas/{name}`.

For device twins, every specification uses the same top-level envelope:

```yaml
devices:
  - id: <unique-device-id>       # Required. Unique identifier (e.g., web01, fw01)
    vendor: <vendor-key>         # Required. paloalto | cisco_ios | f5_bigip | fortinet | juniper | arista | aruba | linux | windows (or alias)
    ip: <virtual-ipv4>           # Required. Must fall inside SIMVERSE_DEVICE_CIDR
    hostname: <fqdn>             # Optional. Defaults to <id>.net.<tld>
    config: { ... }              # Optional. Twin-specific overrides; omit for defaults
```

!!! note "Reserved Virtual IPs"
    Device IPs must fall inside `SIMVERSE_DEVICE_CIDR` (`10.10.0.0/16` by default) and cannot collide with another registered device, the subnet network/broadcast addresses, or the tunnel endpoints (`10.10.254.1` and `10.10.254.2` for the default `/16`).

---

## SaaS Twins

All **50 built-in SaaS & Control-Plane twins** are registered automatically when `simversed` starts with empty stores and enforce their respective documented authentication schemes (Bearer, OAuth 2.0 token endpoints, HTTP Basic, AWS SigV4, `X-Vault-Token`, `Authorization: Splunk`, API-key headers/query params, `SSWS`, `ShippoToken`, `X-Shopify-Access-Token`, etc.). You only need to include a twin in a scenario when seeding initial records or custom credentials, or call `POST /_admin/twins/saas` if a twin was previously unloaded. Refer to each twin's dedicated guide above for its exact endpoints, default credentials, and YAML seed keys.

### GitHub (`github`)

<span class="sv-pill">Hostnames: `github.simverse`, `api.github.simverse` &middot; [Full Reference](github.md)</span>

Emulates GitHub REST v3 (both `/` and `/api/v3/` prefixes) for repositories, issues, comments, pull requests, merges, collaborators, PAT revocation, and outbound webhook delivery.

**Minimal startup** (already running at boot; omit `config` to start empty if reloaded dynamically):

```yaml
saas:
  github: {}
```

```bash
curl -s -X POST http://127.0.0.1:9090/_admin/twins/saas \
  -H "Content-Type: application/json" \
  -d '{"name":"github"}'
```

**Supported custom configuration (`saas.github`):**

| Key | Type | Fields & Defaults |
| :--- | :--- | :--- |
| `repos` | `list` | `name`, `owner` *(default `acme`)*, `full_name` *(default `<owner>/<name>`)*, `description`, `private` *(bool)*, `default_branch` *(default `main`)*, `collaborators[]`, `next_number`, `id` |
| `issues` | `list` | `repo` (`owner/name`), `title`, `body`, `number` *(auto-incremented)*, `state` *(default `open`)*, `labels[]`, `assignee`, `comments[]` (`author`, `body`), `id` |
| `pull_requests` | `list` | `repo`, `title`, `body`, `head`, `base` *(default `main`)*, `number`, `state` *(default `open`)*, `merged` *(bool)*, `id` |
| `tokens` | `list` | `id`, `owner`, `token`, `scopes[]`, `revoked` *(bool)* |
| `webhooks` | `list` | `repo`, `url`, `events[]` (e.g. `["*"]`, `["issues"]`, `["pull_request"]`), `active` *(default `true`)*, `id` |

---

### Jira (`jira`)

<span class="sv-pill">Hostname: `jira.simverse` &middot; [Full Reference](jira.md)</span>

Emulates Jira REST API v3 (and `/rest/api/2/` aliases) with projects, issues, comments, workflow transitions, and JQL search.

**Minimal startup** (already running at boot):

```yaml
saas:
  jira: {}
```

```bash
curl -s -X POST http://127.0.0.1:9090/_admin/twins/saas \
  -H "Content-Type: application/json" \
  -d '{"name":"jira"}'
```

**Supported custom configuration (`saas.jira`):**

| Key | Type | Fields & Defaults |
| :--- | :--- | :--- |
| `projects` | `list` | `key` *(uppercased, required)*, `name`, `lead`, `next_number` *(default `1`)*, `id` |
| `issues` | `list` | `project_key` *(inferred from `key`, default `SEC`)*, `key` *(auto-generated `<PROJECT>-<N>` if omitted)*, `summary`, `description`, `issue_type` *(default `Task`)*, `status` *(default `To Do`)*, `priority` *(default `Medium`)*, `assignee`, `labels[]`, `comments[]` (`author`, `body`), `id` |

---

### Slack (`slack`)

<span class="sv-pill">Hostnames: `slack.simverse`, `api.slack.simverse` &middot; [Full Reference](slack.md)</span>

Emulates Slack Web API methods (`/api/conversations.*`, `/api/chat.*`, `/api/users.*`, `/api/admin.users.revoke`, `/api/events.list`) over JSON, form-encoded bodies, or query strings.

**Minimal startup** (already running at boot):

```yaml
saas:
  slack: {}
```

```bash
curl -s -X POST http://127.0.0.1:9090/_admin/twins/saas \
  -H "Content-Type: application/json" \
  -d '{"name":"slack"}'
```

**Supported custom configuration (`saas.slack`):**

| Key | Type | Fields & Defaults |
| :--- | :--- | :--- |
| `channels` | `list` | `name` *(leading `#` stripped)*, `id` *(auto-assigned `C00000001`, ...)*, `topic`, `is_private` *(bool)*, `is_archived` *(bool)* |
| `users` | `list` | `name`, `id` *(auto-assigned `U00000001`, ...)*, `real_name`, `email`, `deleted` *(bool)*, `session_revoked` *(bool)* |
| `messages` | `list` | `channel` *(channel ID or name)*, `text`, `user` *(default `U00000001`)*, `ts` *(auto-generated)*, `thread_ts` |

---

## Device Twins

### Palo Alto PAN-OS Firewall (`paloalto`)

<span class="sv-pill">Vendor: `paloalto` (`panos`) &middot; Ports: `:443` XML API, `:22` SSH, `:80` Status &middot; [Full Reference](paloalto.md)</span>

Emulates a PAN-OS firewall with synchronized candidate and running security policies shared between the XML API (`/api/`) and an interactive SSH CLI.

**Minimal startup** (boots as a `PA-3420` running PAN-OS `11.1.2-h3`, SSH `admin`/`simverse`, API key `SIMVERSE_PANOS_API_KEY`, two default allow rules, and address object `corp-net: 10.10.0.0/16`):

```yaml
devices:
  - id: fw01
    vendor: paloalto
    ip: 10.10.0.1
```

**Supported custom configuration (`config`):**

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `model` | `string` | `PA-3420` | Hardware model reported by `show system info` and XML API |
| `version` | `string` | `11.1.2-h3` | PAN-OS software version |
| `username` | `string` | `admin` | SSH and XML `type=keygen` username |
| `password` | `string` | `simverse` | SSH and XML `type=keygen` password |
| `api_key` | `string` | `SIMVERSE_PANOS_API_KEY` | XML API authentication key |
| `rules` | `list` | 2 default allow rules | Replaces baseline security policy rules (`name`, `from`, `to`, `source`, `destination`, `application`, `service`, `action` [`allow`\|`deny`\|`drop`], `description`) |
| `address_objects` | `map[string]string` | `{"corp-net": "10.10.0.0/16"}` | Named address objects merged into baseline objects |

---

### Cisco IOS Switch / Router (`cisco_ios`)

<span class="sv-pill">Vendor: `cisco_ios` (`cisco`, `ios`) &middot; Ports: `:22` SSH, `:161/udp` SNMPv2c, `:80` Status &middot; [Full Reference](cisco-ios.md)</span>

Emulates a Cisco IOS switch/router with an interactive SSH CLI wired directly to a live SNMPv2c MIB-II responder.

**Minimal startup** (boots as a `WS-C3850-24P` running IOS `15.2(7)E8`, SSH `admin`/`simverse`, SNMP community `public`, three `GigabitEthernet1/0/{1..3}` interfaces, and one default ACL):

```yaml
devices:
  - id: sw01
    vendor: cisco_ios
    ip: 10.10.0.2
```

**Supported custom configuration (`config`):**

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `model` | `string` | `WS-C3850-24P` | Hardware model shown in `show version` and SNMP `sysDescr` |
| `ios_version` | `string` | `15.2(7)E8` | IOS software release string |
| `username` | `string` | `admin` | SSH login username |
| `password` | `string` | `simverse` | SSH login password |
| `community` | `string` | `public` | SNMPv2c read community string |
| `interfaces` | `list` | `GigabitEthernet1/0/1`..`3` | Replaces baseline interfaces (`index`, `name`, `ip_address` *(default `unassigned`)*, `admin_up` *(bool)*, `description`) |
| `acls` | `list[string]` | `["permit ip 10.10.0.0 0.0.255.255 any"]` | Replaces `SIMVERSE-ACL` entries |

---

### Linux Server (`linux`)

<span class="sv-pill">Vendor: `linux` (`ubuntu`, `debian`, `rhel`, `centos`, `rocky`, `alpine`) &middot; Schema: `v1` &middot; Port: `:22` SSH &middot; [Full Reference](linux.md)</span>

Emulates a stateful Linux host over OpenSSH (`:22`) with versioned declarative configuration (`schema_version: v1`), built-in Ubuntu/Debian/RHEL OS profiles, bare-metal and cloud/hypervisor hardware presets, multi-NIC OS networking, storage mounts, security posture files, and POSIX/Bash shell execution.

**Minimal startup** (boots Ubuntu 24.04.1 LTS, `bare_metal` Dell PowerEdge R650 DMI, `Etc/UTC`, single `eth0` with `<ip>/16`, 40G `/` ext4 root disk, `root`/`simverse` and `ubuntu`/`simverse` accounts, `ssh`/`systemd-journald`/`cron` services, and 10 baseline packages):

```yaml
devices:
  - id: web01
    vendor: linux
    ip: 10.10.0.20
```

**Supported custom configuration (`config`, `schema_version: v1`):**

| Block / Key | Purpose |
| :--- | :--- |
| `schema_version` | Schema version string (`"v1"`, default when omitted) |
| `os_profile`, `os{}`, `hostname`, `kernel_release` | Built-in OS preset (`ubuntu_24_04`, `ubuntu_22_04`, `debian_12`, `rhel_9` / `rocky_9`) and field-level distro/kernel/SSH banner overrides |
| `hardware_profile`, `hardware{}` | Coherent DMI/SMBIOS, CPU, RAM/swap, virtualization, and UEFI/Secure Boot preset (`bare_metal`, `vmware`, `qemu`, `aws_ec2`, `azure`) plus field overrides |
| `clock{}`, `timezone` | IANA timezone, `time_offset`, `fixed_time` (RFC3339), `ntp_synced`, `ntp_service`, and `uptime` |
| `network{}` | Multi-NIC `interfaces[]` (`name`, `addresses[]`, `mac`, `mtu`, `state`), custom `routes[]`, and `dns` (`nameservers[]`, `search[]`, `options[]`) |
| `storage{}` | Block `disks[]` (with `partitions[]`) for `lsblk` and `mounts[]` for `/proc/mounts`, `mount`, `df`, and `find -fstype` |
| `security{}` | `sshd{}` directives, `sysctl{}` kernel parameters, `login_defs{}`, `selinux` mode, `kernel_modules[]`, and `reboot_required_pkgs[]` |
| `ssh_enabled`, `ssh_banner`, `allow_passwords` | SSH listener state, greeting banner override, and password auth toggle |
| `users[]`, `groups[]` | Local accounts (`username`, `password`, `uid`, `gid`, `home`, `shell`, `groups[]`, `authorized_keys[]`, `locked`) and explicit `/etc/group` entries |
| `services[]`, `processes[]`, `listening_ports[]` | `systemd` units (synced live with processes/ports on `systemctl start/stop`), extra `ps` entries, and extra `ss`/`netstat` sockets |
| `packages_mode`, `packages[]`, `remove_packages[]` | Merge into or replace profile packages, remove specific baseline packages, attach `files[]` and `cli_responses{}` |
| `files[]`, `env{}` | Custom virtual files (`path`, `content` or `content_base64`, `mode`, `owner`, `group`, `symlink`) and default shell environment variables |

See the [Linux Server Twin](linux.md) guide for the complete field-by-field `v1` reference and [linux-twin.v1.schema.json](https://github.com/dustinnoe/simverse/blob/main/schemas/linux-twin.v1.schema.json) for the JSON Schema.

---

### Windows Client / Server (`windows`)

<span class="sv-pill">Vendor: `windows` (`win`, `win10`, `win11`, `windows_client`) &middot; Dedicated Virtual IP Only &middot; [Full Reference](windows.md)</span>

Emulates a stateful Windows workstation or server across SMB2/3 + DCE/RPC (`:445`), WMI over DCOM (`:135`/`:49152`), WinRM (`:5985`/`:5986`), and optional OpenSSH for Windows (`:22`), sharing one virtual filesystem, registry, PE/JAR artifact generator, and `cmd.exe`/PowerShell engine.

**Minimal startup** (requires Tier 1 local routing, local TUN, or Tier 2 WireGuard—never binds localhost fallback ports; boots Windows 10 Pro 22H2 build `19045.3636`, `WORKGROUP`, `Administrator`/`Password123!`, SMB2/3 + WinRM + WMI enabled, OpenSSH uninstalled/closed):

```yaml
devices:
  - id: ws01
    vendor: windows
    ip: 10.10.0.10
```

**Supported custom configuration (`config`):**

| Block / Key | Default | Description |
| :--- | :--- | :--- |
| `os_profile` | `windows_10_22h2` | Preset OS (`windows_10_22h2`, `windows_11_23h2`, `windows_11_24h2`, `windows_server_2019`, `windows_server_2022`, `windows_server_2025`) |
| `product_name`, `build_number`, `ubr`, `display_version`, `architecture` | From `os_profile` | Field-level OS version and architecture (`x64` \| `x86`) overrides |
| `computer_name`, `domain`, `workgroup`, `dns_domain`, `registered_owner` | Hostname / `WORKGROUP` | NetBIOS/AD domain identity and registration metadata |
| `ssh{}` | `installed: false`, `running: false` | Toggle OpenSSH for Windows (`installed`, `running`, `enabled`, `startup_type`, `banner`, `default_shell` [`cmd`\|`powershell`], `allow_passwords`) |
| `smb{}` | `enabled: true`, `auto_share_wks: true` | SMB2/3 posture (`enabled`, `signing_required`, `smbv1_enabled`, `allow_null_session`, `auto_share_wks`, `uac_remote_filter`) and custom `shares[]` |
| `winrm{}` | `enabled: true`, HTTP & HTTPS on | WinRM toggles (`enabled`, `enable_http`, `enable_https`, `allow_basic`) |
| `wmi{}` | `enabled: true` | Toggle WMI over DCOM (`:135` and `:49152`) |
| `password_policy{}` | Min 8 chars, max 90 days | Local SAMR / `net accounts` policy (`min_length`, `max_age_days`, `min_age_days`, `lockout_threshold`, `history_length`, `complexity_required`) |
| `users[]`, `services[]` | `Administrator`, `Guest`; 8 core services | Local accounts (`username`, `password`, `rid`, `enabled`, `groups[]`, `authorized_keys[]`) and Windows SCM services |
| `hotfixes[]`, `software[]`, `appx_packages[]`, `scheduled_tasks[]` | `KB5031356`, 3 default AppX packages | Installed KBs, Uninstall registry entries + synthetic PE/JAR artifacts + per-package `cli_responses`, AppX packages, and Task Scheduler XML tasks |
| `files[]`, `registry[]`, `env_vars{}`, `cli_responses{}` | Baseline Windows filesystem & registry | Custom files (plain text, Base64, synthetic `pe`, `jar`, `archive`, `authenticode`), typed registry overrides, environment variables, and host-level CLI responses |

---

## Building Your Own Twin

Need to simulate an internal API or another appliance family? Implement `core.SaaSTwin` or `core.DeviceTwin` in Go—new twins automatically inherit dynamic TLS, Split-DNS, fault injection, snapshots/rollback, and `/_admin/audit` logging.

<div class="sv-card-grid" markdown="1">
<div class="sv-card" markdown="1">
### [Writing Custom Twins (Go API)](custom-twins.md)
Interface reference and step-by-step walkthrough for registering custom SaaS and Device twins.
</div>
<div class="sv-card" markdown="1">
### [Scenarios & Seeding](../operate/scenarios.md)
Combine multiple SaaS twins, devices, and fault rules into a single reusable YAML lab definition.
</div>
</div>

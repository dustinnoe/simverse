# Palo Alto PAN-OS Firewall Twin

<span class="sv-pill">Default Device: `fw01` &middot; `10.10.0.1` &middot; `fw01.net.simverse`</span>

The Palo Alto firewall twin emulates both the **PAN-OS XML API (`:443`)** and an interactive **PAN-OS SSH CLI (`:22`)** backed by the exact same persistent candidate/running configuration store.

A security rule pushed and committed over the XML API immediately shows up in `show running security-policy` over SSH—and a rule modified over SSH immediately appears in XML API queries.

## Default Credentials

- **SSH**: `admin` / `simverse`
- **XML API Key**: `SIMVERSE_PANOS_API_KEY` (or retrieve via `type=keygen`)

## XML API (`/api/`)

| Request Parameters | Behavior |
| :--- | :--- |
| `type=keygen&user=admin&password=simverse` | Returns the configured PAN-OS XML API key |
| `type=op&cmd=<show><system><info/></system></show>` | Returns hostname, IP, model (`PA-3420`), PAN-OS version, and serial |
| `type=op&cmd=<show><running><security-policy/></running></show>` | Returns committed running security policy rules as XML |
| `type=config&action=get` | Returns running security policy rules |
| `type=config&action=set&element=<entry name="...">...</entry>` | Stages or updates a security rule in candidate configuration |
| `type=config&action=delete&xpath=...@name='...'` | Deletes a named security rule from candidate configuration |
| `type=commit` | Commits candidate rules to running configuration and increments job counter |

### Example: Block a C2 IP via XML API

```bash
# 1. Stage deny rule in candidate config
curl --cacert simverse-ca.pem -G -X POST https://fw01.net.simverse/api/ \
  --data-urlencode "type=config" \
  --data-urlencode "action=set" \
  --data-urlencode "key=SIMVERSE_PANOS_API_KEY" \
  --data-urlencode 'element=<entry name="block-c2"><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>198.51.100.44</member></destination><action>deny</action></entry>'

# 2. Commit candidate config to running config
curl --cacert simverse-ca.pem -X POST \
  "https://fw01.net.simverse/api/?type=commit&key=SIMVERSE_PANOS_API_KEY"
```

## Mock SSH CLI (`:22`)

Connect via standard OpenSSH (over WireGuard on `10.10.0.1:22`, or via the localhost fallback port from `GET /_admin/twins`):

```bash
ssh admin@10.10.0.1 "show running security-policy"
```

Supported CLI commands (interactive or exec):

- `show system info`
- `show running security-policy`
- `configure`
- `set rulebase security rules <name> from <z> to <z> source <src> destination <dst> action <allow|deny>`
- `delete rulebase security rules <name>`
- `commit`
- `exit` / `quit`

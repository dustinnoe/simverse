# Single-Container Docker Deployment

<div class="sv-banner" markdown="1">
Simverse packages the static `simversed` binary, `iproute2`, and default scenarios into one minimal Alpine container—giving identical behavior on a developer laptop or a cloud VM.
</div>

## Reference `docker-compose.yml`

```yaml
services:
  simverse:
    build: .
    container_name: simversed
    cap_add:
      - NET_ADMIN                    # Enables 10.10.0.0/16 local route / WireGuard
    ports:
      - "80:8080"                    # HTTP SaaS twins
      - "443:8443"                   # HTTPS SaaS twins
      - "9090:9090"                  # /_admin control plane
      - "53:53/udp"                  # Embedded *.simverse DNS
      - "53:53/tcp"
      - "51820:51820/udp"            # Embedded WireGuard for 10.10.0.0/16 routing
    volumes:
      - ./scenarios:/etc/simverse/scenarios:ro
      - simverse-data:/var/lib/simverse
    environment:
      - SIMVERSE_TLD=simverse
      - SIMVERSE_DEVICE_CIDR=10.10.0.0/16
      - SIMVERSE_DSN=sqlite:///var/lib/simverse/state.db
      - SIMVERSE_DATA_DIR=/var/lib/simverse
      - SIMVERSE_SCENARIO=/etc/simverse/scenarios/default.yaml
      - SIMVERSE_DNS_INGRESS_IP=127.0.0.1
      - SIMVERSE_WG_ENDPOINT=127.0.0.1:51820

volumes:
  simverse-data:
```

## Persistent Volume (`/var/lib/simverse`)

Mounting a named volume at `/var/lib/simverse` preserves:

- `state.db` — SQLite WAL database (all twin state, snapshots, and audit logs)
- `ca.pem` & `ca-key.pem` — Stable Root CA so onboarded hosts do not need to re-trust certificates across restarts
- `wg-keys.json` — Stable WireGuard Curve25519 keypairs so imported WireGuard client profiles stay valid across restarts

## Moving from Local Docker to a Cloud VM

To offload Simverse to a remote VM (for example `203.0.113.10`):

1. Set two environment variables on the cloud container:
   - `SIMVERSE_DNS_INGRESS_IP=203.0.113.10`
   - `SIMVERSE_WG_ENDPOINT=203.0.113.10:51820`
2. Open TCP `80, 443, 9090` and UDP `53, 51820` in your cloud security group (restricted to your IP/VPN).
3. Update your workstation's NRPT rule and WireGuard endpoint to `203.0.113.10`.

None of your security playbooks, client configs (`github.simverse`, `jira.simverse`, `10.10.0.1`), or tests need a single line changed.

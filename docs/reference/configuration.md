# Configuration & Environment Variables

All settings can be supplied via `SIMVERSE_*` environment variables or overridden via `simversed` CLI flags.

| Environment Variable | CLI Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `SIMVERSE_TLD` | `-tld` | `simverse` | Custom top-level domain for SaaS & device hostnames |
| `SIMVERSE_DEVICE_CIDR` | `-device-cidr` | `10.10.0.0/16` | Virtual CIDR reserved for dedicated device IPs |
| `SIMVERSE_DSN` | `-dsn` | `sqlite://./var/simverse/state.db` | Database DSN (`sqlite://...` or `postgres://...`) |
| `SIMVERSE_DATA_DIR` | `-data-dir` | `./var/simverse` | Persistent directory for `ca.pem`, `ca-key.pem`, and `wg-keys.json` |
| `SIMVERSE_SCENARIO` | `-scenario` | *(empty)* | Optional path to a YAML/JSON scenario loaded on startup |
| `SIMVERSE_HTTP_ADDR` | `-http-addr` | `:8080` | HTTP Host-multiplexing listener address |
| `SIMVERSE_HTTPS_ADDR` | `-https-addr` | `:8443` | HTTPS SNI-multiplexing listener address |
| `SIMVERSE_ADMIN_ADDR` | `-admin-addr` | `:9090` | Control plane (`/_admin`) listener address |
| `SIMVERSE_DNS_ADDR` | `-dns-addr` | `:53` | Embedded Split-DNS listener address (UDP + TCP) |
| `SIMVERSE_DNS_INGRESS_IP` | `-dns-ingress-ip` | `127.0.0.1` | IPv4 A record returned for `*.<TLD>` SaaS twins |
| `SIMVERSE_DNS_UPSTREAM` | *(env only)* | *(empty)* | Optional upstream DNS forwarder for non-TLD queries |
| `SIMVERSE_ENABLE_DNS` | `-enable-dns` | `true` | Enable or disable embedded Split-DNS |
| `SIMVERSE_ENABLE_NET_ROUTE` | `-enable-net-route` | `true` | Attempt Tier 1 Linux `ip route add local` on startup |
| `SIMVERSE_ENABLE_WG` | `-enable-wg` | `true` | Enable Tier 2 embedded `wireguard-go` + gVisor netstack |
| `SIMVERSE_WG_PORT` | `-wg-port` | `51820` | WireGuard UDP listen port |
| `SIMVERSE_WG_ENDPOINT` | `-wg-endpoint` | `127.0.0.1:51820` | Public `host:port` written into `GET /_admin/wg-client.conf` |
| `SIMVERSE_ENABLE_TUN` | `-enable-tun` | `false` | Enable direct local OS TUN adapter (Wintun on Windows, `/dev/net/tun` on Linux, `utun` on macOS) so the host reaches `SIMVERSE_DEVICE_CIDR` natively with no WireGuard client (requires Administrator/root) |
| `SIMVERSE_TUN_NAME` | `-tun-name` | `simverse` | Interface name for direct local TUN mode (`utunN` auto-assigned on macOS) |
| `SIMVERSE_WINTUN_DLL` | `-wintun-dll` | *(auto)* | Optional explicit path to `wintun.dll` on Windows (auto-downloaded and SHA-256 verified into `SIMVERSE_DATA_DIR` if absent) |
| `SIMVERSE_DEVICE_BASE_PORT` | `-device-base-port` | `22000` | Base port for `127.0.0.1` fallback listeners when `NET_ADMIN` is absent |
| `SIMVERSE_LOG_LEVEL` | `-log-level` | `info` | Log verbosity (`debug`, `info`, `warn`, `error`) |
| *(CLI only)* | `-version` | `false` | Print build version, commit, and timestamp, then exit |

# Windows & Linux Host Onboarding

<div class="sv-banner" markdown="1">
Onboard your workstation in three clean steps so browsers, `curl`, Python/Go SDKs, `ssh`, and `snmpget` talk natively to `*.simverse` and `10.10.0.0/16` without polluting global DNS or host routing tables.
</div>

## Windows Host Onboarding

### Automated Script

Run the included PowerShell onboarding script (use an elevated PowerShell prompt for the NRPT Split-DNS rule):

```powershell
.\scripts\onboard-windows.ps1 -ServerIP 127.0.0.1 -TLD simverse
```

To remove the Split-DNS rule later:

```powershell
.\scripts\onboard-windows.ps1 -Uninstall -TLD simverse
```

### Manual Steps

1. **Split-DNS (Windows NRPT):** Route *only* `.simverse` queries to Simverse:
   ```powershell
   Add-DnsClientNrptRule -Namespace ".simverse" -NameServers "127.0.0.1"
   ```
2. **TLS Trust:** Download the auto-generated Root CA:
   ```powershell
   curl http://127.0.0.1:9090/_admin/ca.pem -o simverse-ca.pem
   ```
   Pass `SSL_CERT_FILE=simverse-ca.pem` to your automation tools, or import it into your Windows user Root store:
   ```powershell
   Import-Certificate -FilePath .\simverse-ca.pem -CertStoreLocation Cert:\CurrentUser\Root
   ```
3. **Virtual Device Subnet (`10.10.0.0/16`):** Download the WireGuard client profile and import it in WireGuard for Windows:
   ```powershell
   curl http://127.0.0.1:9090/_admin/wg-client.conf -o simverse-wg.conf
   ```
   Once activated, reach mock network devices directly on their dedicated IPs and standard ports:
   ```powershell
   ssh admin@10.10.0.1 "show system info"
   ```

## Linux Host Onboarding

1. **Split-DNS (`systemd-resolved`)**:
   ```bash
   sudo resolvectl dns lo 127.0.0.1
   sudo resolvectl domain lo ~simverse
   ```
2. **TLS Trust**:
   ```bash
   curl -s http://127.0.0.1:9090/_admin/ca.pem -o simverse-ca.pem
   export SSL_CERT_FILE="$PWD/simverse-ca.pem"
   ```
3. **Virtual Subnet (`10.10.0.0/16`)**:
   - Either import `GET /_admin/wg-client.conf` with `wg-quick up ./simverse-wg.conf`, or
   - When running `simversed` directly on Linux with `CAP_NET_ADMIN`, Tier 1 automatically installs `ip route add local 10.10.0.0/16 dev lo` so `10.10.0.1` and `10.10.0.2` are immediately reachable locally.

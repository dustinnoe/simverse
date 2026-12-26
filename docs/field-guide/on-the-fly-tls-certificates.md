# Dynamic Root CAs, SNI, and On-the-Fly TLS Certificates

<div class="sv-banner" markdown="1">
**Summary:** Production HTTP clients, SDKs, and browsers enforce strict TLS certificate validation. Simverse generates and persists a private **ECDSA P-256 Root CA** on first startup and uses **TLS SNI** to mint and cache valid leaf certificates on the fly for every `*.simverse` domain and `10.10.0.0/16` device IP.
</div>

## Why Disabling TLS Verification Breaks Realistic Testing

When developers first test scripts against a local HTTPS endpoint, they commonly hit `x509: certificate signed by unknown authority` or `SSL: CERTIFICATE_VERIFY_FAILED` and work around it by passing `curl -k`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, or Python `verify=False`.

That shortcut creates two real problems:

- **Test-vs-production drift:** Your test suite no longer exercises the same TLS configuration that runs in production. Worse, temporary `verify=False` flags frequently leak into production code.
- **Tool incompatibility:** Many security tools, Go binaries, browsers, and third-party SDKs do not expose an easy flag to skip certificate verification—or refuse to send credentials over insecure connections.

The clean operational solution is running a **private Certificate Authority (CA)** for your lab and letting your clients validate real X.509 certificate chains normally.

## How X.509 Trust Chains Work in Practice

During a TLS handshake, a client verifies two things about the server's **leaf certificate**:

1. **Identity match:** The hostname (or IP address) the client requested must appear in the certificate's **Subject Alternative Name (SAN)** extension.
2. **Cryptographic trust:** The leaf certificate must carry a valid digital signature produced by a **Root CA** (or intermediate CA) present in the client's trust store.

Public CAs like Let's Encrypt or DigiCert will never sign certificates for private domains like `github.simverse` or private RFC 1918 IP addresses like `10.10.0.1`. Instead, Simverse operates its own local Root CA inside `internal/core/ca.go`.

## Auto-Generated Root CA and On-the-Fly Minting

On first startup, `LoadOrCreateCA` checks `SIMVERSE_DATA_DIR` for an existing Root CA. If none is found, it generates a 10-year **ECDSA P-256** Root CA and persists two PEM files:

- `ca.pem` — the public Root CA certificate (served via `GET /_admin/ca.pem`).
- `ca-key.pem` — the private signing key (stored with `0600` permissions inside `SIMVERSE_DATA_DIR` and never exposed over HTTP).

Because Simverse hosts multiple domains (`github.simverse`, `jira.simverse`, `slack.simverse`, `admin.simverse`, `fw01.net.simverse`) and arbitrary custom twins behind a single HTTPS listener, pre-generating static certificates for every possible name would be brittle. Instead, Simverse mints leaf certificates dynamically during the TLS handshake using **SNI (Server Name Indication)**.

### TLS Handshake Flow with SNI

SNI is a TLS extension sent in the client's initial `ClientHello` message (before encryption begins) containing the exact hostname the client is connecting to. Go's `tls.Config.GetCertificate` callback receives that `ClientHelloInfo` and invokes Simverse's CA:

```mermaid
sequenceDiagram
    participant Client as HTTP Client / SDK
    participant Listener as Simverse HTTPS Listener
    participant CA as Simverse CA (internal/core/ca.go)

    Client->>Listener: TLS ClientHello (SNI = "jira.simverse")
    Listener->>CA: GetCertificate("jira.simverse")
    alt Cache miss (first request for this host)
        CA->>CA: Generate leaf key + X.509 cert with SAN "jira.simverse"
        CA->>CA: Sign leaf cert using persisted Root CA (ca-key.pem)
        CA->>CA: Store tls.Certificate in thread-safe memory cache
    end
    CA-->>Listener: Return signed tls.Certificate
    Listener-->>Client: Send leaf certificate
    Client->>Client: Verify signature against ca.pem + check SAN match
    Client<-->Listener: Encrypted HTTPS session established
```

The first handshake for a new hostname takes only a few milliseconds to sign and cache; every subsequent request for that hostname is served straight from the in-memory cache (`sync.RWMutex` map).

### Supporting Virtual Device IPs (IP SANs)

Network automation often connects to firewalls and management APIs by IP address (for example, `https://10.10.0.1/api/`) rather than hostname, and TLS does not send SNI for raw IP literals.

Simverse handles both cases: when minting a certificate for a virtual IP (such as inside the WireGuard netstack listener or for a registered `DeviceTwin`), Simverse populates the X.509 **IP SAN** field with the device's IP address (`10.10.0.1`) alongside its DNS SAN (`fw01.net.simverse`). Clients connecting by either name or IP pass strict verification.

## Scoping Trust Safely on Your Workstation

You have two ways to make clients trust `ca.pem` downloaded from `GET /_admin/ca.pem`:

- **Process-scoped trust (least privilege):** Point individual tools or CI jobs at the CA file without modifying your OS trust store:
  ```bash
  curl --cacert simverse-ca.pem https://github.simverse/repos
  export SSL_CERT_FILE="$PWD/simverse-ca.pem"
  ```
- **User/OS Root store:** Import `simverse-ca.pem` into your current user's certificate store (for example, `Cert:\CurrentUser\Root` on Windows) so browsers and system tools trust all `*.simverse` endpoints automatically.

Because every Simverse deployment generates a unique private key locally, your `ca.pem` never trusts any external third party.

## Key Takeaways

- Running a local Root CA eliminates the need for insecure `verify=False` or `curl -k` flags during integration testing.
- Simverse persists one ECDSA P-256 Root CA (`ca.pem` + `ca-key.pem`) and uses Go's `GetCertificate` hook with **TLS SNI** to mint and cache leaf certificates dynamically.
- Populating both DNS SANs and IP SANs allows strict HTTPS verification whether clients target `fw01.net.simverse` or `10.10.0.1`.

---

## Continue Reading

- **Previous:** [Split-DNS and Private Top-Level Domains (`*.simverse`)](split-dns-and-private-domains.md)
- **Next:** [Host/SNI Multiplexing, Shared Middleware, and Fallback Ports](ports-headers-and-routing.md)
- **Setup guide:** [Windows & Linux Host Onboarding](../learn/host-onboarding.md)

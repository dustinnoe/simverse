# Writing Custom Twins (Go API)

<div class="sv-banner" markdown="1">
Simverse twins are ordinary Go packages implementing either `core.SaaSTwin` or `core.DeviceTwin`. Once registered, every twin automatically inherits dynamic TLS certificates, Split-DNS resolution, chaos fault injection, unified snapshots/rollback, and `/_admin/audit` logging.
</div>

## The `SaaSTwin` Interface

Defined in `internal/core/registry.go`:

```go
// SaaSTwin handles HTTP/HTTPS traffic routed by hostname (e.g., "okta.simverse").
type SaaSTwin interface {
    Name() string
    Hostnames() []string
    Handler() http.Handler
    Seed(ctx context.Context, data map[string]any) error
    Reset(ctx context.Context) error
}
```

### Example: Minimal Custom Internal API Twin

*(Note: Okta, GitHub, AWS, SIEM, ServiceNow, Vault, and 44 other SaaS/control-plane twins are already built in—see [Simulated Twins](index.md). The snippet below shows how to add a custom internal service such as `billing.simverse`.)*

```go
package billing

import (
    "context"
    "encoding/json"
    "net/http"

    "github.com/dustinnoe/simverse/internal/store"
)

type Twin struct {
    tld  string
    repo *store.RecordRepository
}

func New(tld string, st *store.Store) *Twin {
    return &Twin{tld: tld, repo: st.NewRepository("billing")}
}

func (t *Twin) Name() string        { return "billing" }
func (t *Twin) Hostnames() []string { return []string{"billing." + t.tld} }
func (t *Twin) Reset(ctx context.Context) error { return t.repo.ClearTwin(ctx) }

func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
    // Decode and persist records via t.repo.Put(...)
    return nil
}

func (t *Twin) Handler() http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Content-Type", "application/json")
        _ = json.NewEncoder(w).Encode(map[string]any{"service": "simverse-billing", "ok": true})
    })
}
```

Register your twin in `internal/twins/saas/catalog.go` (or directly in `cmd/simversed/main.go`):

```go
_ = registry.RegisterSaaS(billing.New(cfg.TLD, st))
```

## The `DeviceTwin` Interface

```go
// DeviceTwin handles L4/L7 traffic bound to a specific IP in the virtual CIDR.
type DeviceTwin interface {
    ID() string
    Vendor() string
    IP() netip.Addr
    Hostname() string // Auto-registered in embedded DNS (e.g., fw01.net.simverse)
    HandleSSH(ctx context.Context, conn net.Conn) error
    HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error)
    HandleHTTP(w http.ResponseWriter, r *http.Request)
    Seed(ctx context.Context, data map[string]any) error
    Reset(ctx context.Context) error
}
```

Use `internal/sshserver.ServeConn` to implement interactive and single-command SSH CLIs in under 50 lines of Go, and store device state via `st.NewRepository("device:" + id)` so `POST /_admin/snapshot` and `POST /_admin/rollback` capture your device automatically.

To enable shell-authentic interactive tab completion and inline help on a custom SSH twin, optionally implement `sshserver.InteractiveSessionHandler` (choosing `CompletionBash`, `CompletionCisco`, `CompletionPANOS`, or `CompletionCycle`), `sshserver.HelpSessionHandler` (for immediate `?` help), and `sshserver.ControlKeyHandler` (for keys such as `Ctrl+Z`) on your `SessionHandler`.

## Optional Capabilities: Custom Ports & Live Telemetry

Beyond SSH, SNMP, and HTTPS, any `DeviceTwin` can declare arbitrary TCP, UDP, HTTP, or HTTPS ports (used by Simverse's IoT, OT/ICS, database, Active Directory, BMC, printer, VoIP, compute, storage, and web-app twins) by implementing `core.CustomPortsTwin` along with one or more transport handlers:

```go
type CustomPort struct {
    Name    string // Protocol identifier, e.g. "postgres", "mqtt", "modbus", "ldap"
    Network string // "tcp" | "udp" | "http" | "https"
    Port    uint16 // Standard virtual IP port (1..65535)
}

type CustomPortsTwin interface {
    CustomPorts() []CustomPort
}

type CustomTCPTwin interface {
    HandleCustomTCP(ctx context.Context, port uint16, conn net.Conn) error
}

type CustomUDPTwin interface {
    HandleCustomUDP(ctx context.Context, port uint16, remoteAddr net.Addr, pkt []byte) ([]byte, error)
}

type CustomHTTPTwin interface {
    HandleCustomHTTP(port uint16, w http.ResponseWriter, r *http.Request)
}
```

Every declared custom port is automatically bound across Tier 1 local routes, localhost fallback ports (`/_admin/twins`), WireGuard, and Local TUN—with L4/HTTP fault injection and `/_admin/audit` recording built in.

To publish or subscribe to live cross-twin events (exposed at `/_admin/events` and ingested automatically by the [SIEM twin](siem.md)), implement `core.TelemetryAware`:

```go
type TelemetryAware interface {
    SetTelemetryBus(bus *TelemetryBus)
}
```

`Registry` automatically invokes `SetTelemetryBus` when a `TelemetryAware` SaaS or Device twin is registered.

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

### Example: Minimal Okta Identity Twin

```go
package okta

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
    return &Twin{tld: tld, repo: st.NewRepository("okta")}
}

func (t *Twin) Name() string        { return "okta" }
func (t *Twin) Hostnames() []string { return []string{"okta." + t.tld} }
func (t *Twin) Reset(ctx context.Context) error { return t.repo.ClearTwin(ctx) }

func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
    // Decode and persist users/sessions via t.repo.Put(...)
    return nil
}

func (t *Twin) Handler() http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Content-Type", "application/json")
        _ = json.NewEncoder(w).Encode(map[string]any{"service": "simverse-okta", "ok": true})
    })
}
```

Register your twin in `cmd/simversed/main.go`:

```go
_ = registry.RegisterSaaS(okta.New(cfg.TLD, st))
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

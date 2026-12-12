package core

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// FaultRule configures fault injection for a twin or device.
type FaultRule struct {
	Twin        string  `json:"twin" yaml:"twin"`
	PathPrefix  string  `json:"path_prefix,omitempty" yaml:"path_prefix,omitempty"`
	LatencyMs   int     `json:"latency_ms,omitempty" yaml:"latency_ms,omitempty"`
	JitterMs    int     `json:"jitter_ms,omitempty" yaml:"jitter_ms,omitempty"`
	HTTPStatus  int     `json:"http_status,omitempty" yaml:"http_status,omitempty"`
	HTTPBody    string  `json:"http_body,omitempty" yaml:"http_body,omitempty"`
	DropPacket  bool    `json:"drop_packet,omitempty" yaml:"drop_packet,omitempty"`
	Probability float64 `json:"probability,omitempty" yaml:"probability,omitempty"` // 0 or 1.0 = always
}

// FaultEngine evaluates active chaos / fault-injection rules across HTTP and L4 twins.
type FaultEngine struct {
	mu    sync.RWMutex
	rules map[string]FaultRule // keyed by normalized twin + "|" + pathPrefix
}

// NewFaultEngine creates an empty fault injection engine.
func NewFaultEngine() *FaultEngine {
	return &FaultEngine{
		rules: make(map[string]FaultRule),
	}
}

func faultKey(twin, pathPrefix string) string {
	return strings.ToLower(strings.TrimSpace(twin)) + "|" + strings.TrimSpace(pathPrefix)
}

// Set adds or replaces a fault rule.
func (f *FaultEngine) Set(rule FaultRule) error {
	rule.Twin = strings.ToLower(strings.TrimSpace(rule.Twin))
	if rule.Twin == "" {
		return fmt.Errorf("fault rule twin must not be empty")
	}
	if rule.Probability < 0 || rule.Probability > 1 {
		return fmt.Errorf("fault probability must be between 0 and 1")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules[faultKey(rule.Twin, rule.PathPrefix)] = rule
	return nil
}

// Delete removes all fault rules for twin (or a specific pathPrefix if provided).
func (f *FaultEngine) Delete(twin, pathPrefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	twin = strings.ToLower(strings.TrimSpace(twin))
	removed := 0
	for k, r := range f.rules {
		if twin == "" || (r.Twin == twin && (pathPrefix == "" || r.PathPrefix == pathPrefix)) {
			delete(f.rules, k)
			removed++
		}
	}
	return removed
}

// Clear removes every active fault rule.
func (f *FaultEngine) Clear() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.rules)
}

// List returns all active fault rules in deterministic order.
func (f *FaultEngine) List() []FaultRule {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]FaultRule, 0, len(f.rules))
	for _, r := range f.rules {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Twin != out[j].Twin {
			return out[i].Twin < out[j].Twin
		}
		return out[i].PathPrefix < out[j].PathPrefix
	})
	return out
}

// Match returns the most specific matching FaultRule for a twin and request path.
func (f *FaultEngine) Match(twin, path string) (FaultRule, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	twin = strings.ToLower(strings.TrimSpace(twin))

	var best FaultRule
	matched := false
	bestLen := -1

	for _, r := range f.rules {
		if r.Twin != twin && r.Twin != "*" {
			continue
		}
		if r.PathPrefix != "" && !strings.HasPrefix(path, r.PathPrefix) {
			continue
		}
		score := len(r.PathPrefix)
		if r.Twin == twin {
			score += 1000
		}
		if score > bestLen {
			bestLen = score
			best = r
			matched = true
		}
	}
	return best, matched
}

// ApplyHTTP applies matching latency/error/drop rules to an HTTP request.
// Returns (handled, faultDescription). If handled is true, the caller must not invoke the twin handler.
func (f *FaultEngine) ApplyHTTP(ctx context.Context, twin string, w http.ResponseWriter, r *http.Request) (bool, string) {
	rule, ok := f.Match(twin, r.URL.Path)
	if !ok {
		return false, ""
	}
	if rule.Probability > 0 && rule.Probability < 1 && rand.Float64() > rule.Probability {
		return false, ""
	}

	var applied []string
	if delay := computeDelay(rule); delay > 0 {
		applied = append(applied, fmt.Sprintf("latency=%dms", delay.Milliseconds()))
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return true, strings.Join(applied, ",") + ",canceled"
		}
	}

	if rule.DropPacket {
		applied = append(applied, "drop_packet")
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return true, strings.Join(applied, ",")
			}
		}
		w.WriteHeader(http.StatusBadGateway)
		return true, strings.Join(applied, ",")
	}

	if rule.HTTPStatus > 0 {
		applied = append(applied, fmt.Sprintf("http_status=%d", rule.HTTPStatus))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Simverse-Fault", fmt.Sprintf("status=%d", rule.HTTPStatus))
		w.WriteHeader(rule.HTTPStatus)
		if rule.HTTPBody != "" {
			_, _ = w.Write([]byte(rule.HTTPBody))
		} else {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":   http.StatusText(rule.HTTPStatus),
				"status":  rule.HTTPStatus,
				"twin":    twin,
				"faulted": true,
			})
		}
		return true, strings.Join(applied, ",")
	}

	return false, strings.Join(applied, ",")
}

// ApplyL4 applies latency and packet/connection drop faults to non-HTTP device protocols (SSH/SNMP).
// Returns (shouldDrop, faultDescription).
func (f *FaultEngine) ApplyL4(ctx context.Context, twinID string) (bool, string) {
	rule, ok := f.Match(twinID, "")
	if !ok {
		return false, ""
	}
	if rule.Probability > 0 && rule.Probability < 1 && rand.Float64() > rule.Probability {
		return false, ""
	}
	var applied []string
	if delay := computeDelay(rule); delay > 0 {
		applied = append(applied, fmt.Sprintf("latency=%dms", delay.Milliseconds()))
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return true, "canceled"
		}
	}
	if rule.DropPacket {
		applied = append(applied, "drop_packet")
		return true, strings.Join(applied, ",")
	}
	return false, strings.Join(applied, ",")
}

func computeDelay(rule FaultRule) time.Duration {
	ms := rule.LatencyMs
	if rule.JitterMs > 0 {
		ms += rand.IntN(rule.JitterMs + 1)
	}
	if ms <= 0 {
		return 0
	}
	return time.Duration(ms) * time.Millisecond
}

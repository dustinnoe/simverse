package core

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TelemetryEvent represents an active outbound event emitted by any Simverse twin
// (e.g., syslog lines, SNMP traps, IoT sensor readings, PLC coil writes, auth logs, or SIEM alerts).
type TelemetryEvent struct {
	ID        string         `json:"id"`
	Timestamp time.Time      `json:"timestamp"`
	Source    string         `json:"source"`             // Twin ID or SaaS name (e.g. "fw01", "plc01", "ad01")
	Category  string         `json:"category"`           // syslog | snmp_trap | security | iot | ics | database | auth | audit
	Severity  string         `json:"severity"`           // debug | info | warn | error | critical
	Protocol  string         `json:"protocol,omitempty"` // Optional protocol identifier (e.g. "modbus", "ldap", "mqtt")
	Message   string         `json:"message"`
	Fields    map[string]any `json:"fields,omitempty"`
}

// TelemetryFilter narrows results returned by TelemetryBus.Query.
type TelemetryFilter struct {
	Source   string
	Category string
	Severity string
	Limit    int
}

// TelemetryAware is an optional interface implemented by DeviceTwin or SaaSTwin
// instances that publish or subscribe to live cross-twin telemetry events.
type TelemetryAware interface {
	SetTelemetryBus(bus *TelemetryBus)
}

type telemetrySub struct {
	id uint64
	fn func(TelemetryEvent)
}

// TelemetryBus provides an in-process bounded ring buffer and pub/sub fan-out
// for cross-twin telemetry, syslog, SNMP traps, and SIEM ingestion.
type TelemetryBus struct {
	maxEvents int

	mu     sync.RWMutex
	events []TelemetryEvent
	subs   []telemetrySub
	seq    atomic.Uint64
	subSeq atomic.Uint64
}

// NewTelemetryBus creates a new TelemetryBus retaining up to maxEvents most recent events.
func NewTelemetryBus(maxEvents int) *TelemetryBus {
	if maxEvents <= 0 {
		maxEvents = 2000
	}
	return &TelemetryBus{
		maxEvents: maxEvents,
		events:    make([]TelemetryEvent, 0, min(maxEvents, 256)),
	}
}

// Publish records an event into the ring buffer and delivers it to active subscribers.
func (b *TelemetryBus) Publish(ev TelemetryEvent) TelemetryEvent {
	if b == nil {
		return ev
	}
	if strings.TrimSpace(ev.ID) == "" {
		ev.ID = fmt.Sprintf("evt-%06d", b.seq.Add(1))
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if strings.TrimSpace(ev.Category) == "" {
		ev.Category = "telemetry"
	} else {
		ev.Category = strings.ToLower(strings.TrimSpace(ev.Category))
	}
	if strings.TrimSpace(ev.Severity) == "" {
		ev.Severity = "info"
	} else {
		ev.Severity = strings.ToLower(strings.TrimSpace(ev.Severity))
	}

	b.mu.Lock()
	if len(b.events) >= b.maxEvents {
		copy(b.events, b.events[1:])
		b.events[len(b.events)-1] = ev
	} else {
		b.events = append(b.events, ev)
	}
	subs := make([]func(TelemetryEvent), len(b.subs))
	for i, s := range b.subs {
		subs[i] = s.fn
	}
	b.mu.Unlock()

	for _, fn := range subs {
		if fn != nil {
			fn(ev)
		}
	}
	return ev
}

// Subscribe registers a callback invoked synchronously for every newly published event.
// Returns an unsubscribe function.
func (b *TelemetryBus) Subscribe(fn func(TelemetryEvent)) func() {
	if b == nil || fn == nil {
		return func() {}
	}
	id := b.subSeq.Add(1)
	b.mu.Lock()
	b.subs = append(b.subs, telemetrySub{id: id, fn: fn})
	b.mu.Unlock()

	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		for i, s := range b.subs {
			if s.id == id {
				b.subs = append(b.subs[:i], b.subs[i+1:]...)
				return
			}
		}
	}
}

// Query returns matching events ordered newest-first.
func (b *TelemetryBus) Query(filter TelemetryFilter) []TelemetryEvent {
	if b == nil {
		return nil
	}
	src := strings.ToLower(strings.TrimSpace(filter.Source))
	cat := strings.ToLower(strings.TrimSpace(filter.Category))
	sev := strings.ToLower(strings.TrimSpace(filter.Severity))
	limit := filter.Limit
	if limit <= 0 {
		limit = 200
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	out := make([]TelemetryEvent, 0, min(limit, len(b.events)))
	for i := len(b.events) - 1; i >= 0; i-- {
		ev := b.events[i]
		if src != "" && !strings.EqualFold(ev.Source, src) {
			continue
		}
		if cat != "" && !strings.EqualFold(ev.Category, cat) {
			continue
		}
		if sev != "" && !strings.EqualFold(ev.Severity, sev) {
			continue
		}
		out = append(out, ev)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// Clear removes all buffered telemetry events while preserving active subscribers.
func (b *TelemetryBus) Clear() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.events = b.events[:0]
	b.mu.Unlock()
}

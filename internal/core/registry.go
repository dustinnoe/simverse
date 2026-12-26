package core

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
)

// SaaSTwin handles HTTP/HTTPS traffic routed by hostname (e.g., "github.simverse").
type SaaSTwin interface {
	Name() string
	Hostnames() []string
	Handler() http.Handler
	Seed(ctx context.Context, data map[string]any) error
	Reset(ctx context.Context) error
}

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

// SMBTwin is an optional DeviceTwin capability for handling SMB2/3 (:445) connections.
type SMBTwin interface {
	HandleSMB(ctx context.Context, conn net.Conn) error
}

// WinRMTwin is an optional DeviceTwin capability for handling WinRM HTTP (:5985) and HTTPS (:5986).
type WinRMTwin interface {
	HandleWinRM(w http.ResponseWriter, r *http.Request)
}

// DCOMTwin is an optional DeviceTwin capability for handling MS-DCOM Endpoint Mapper (:135)
// and dynamic WMI/DCOM object server (:49152) connections.
type DCOMTwin interface {
	HandleDCOM(ctx context.Context, conn net.Conn, port int) error
}

// DedicatedIPTwin indicates that a device twin must only be exposed on its own dedicated
// virtual IP address (standard ports) and must never allocate localhost alternate fallback ports.
type DedicatedIPTwin interface {
	DedicatedIPOnly() bool
}

// PortPolicyTwin lets a DeviceTwin dynamically control which protocol listeners are active.
// Supported protocol names: "ssh", "snmp", "https", "smb", "winrm_http", "winrm_https".
type PortPolicyTwin interface {
	ServiceEnabled(proto string) bool
}

// ServiceChangeNotifier lets a DeviceTwin trigger listener re-synchronization whenever
// a service (such as OpenSSH sshd) is started, stopped, installed, or removed at runtime.
type ServiceChangeNotifier interface {
	SetServiceChangeHook(fn func())
}

// DeviceServiceEnabled returns whether dev should listen on the given protocol.
func DeviceServiceEnabled(dev DeviceTwin, proto string) bool {
	if pp, ok := dev.(PortPolicyTwin); ok {
		return pp.ServiceEnabled(proto)
	}
	switch proto {
	case "ssh", "snmp", "https":
		return true
	case "smb":
		_, ok := dev.(SMBTwin)
		return ok
	case "winrm_http", "winrm_https":
		_, ok := dev.(WinRMTwin)
		return ok
	case "dcom_epmap", "dcom_wmi":
		_, ok := dev.(DCOMTwin)
		return ok
	default:
		return false
	}
}

// IsDedicatedIPOnly reports whether dev refuses localhost alternate fallback ports.
func IsDedicatedIPOnly(dev DeviceTwin) bool {
	if d, ok := dev.(DedicatedIPTwin); ok {
		return d.DedicatedIPOnly()
	}
	return false
}

// DeviceSummary describes a registered DeviceTwin for /_admin/twins.
type DeviceSummary struct {
	ID            string            `json:"id"`
	Vendor        string            `json:"vendor"`
	IP            string            `json:"ip"`
	Hostname      string            `json:"hostname"`
	DedicatedIP   bool              `json:"dedicated_ip_only,omitempty"`
	ActivePorts   map[string]int    `json:"active_ports,omitempty"`
	FallbackPorts map[string]string `json:"fallback_ports,omitempty"`
}

// SaaSSummary describes a registered SaaSTwin for /_admin/twins.
type SaaSSummary struct {
	Name      string   `json:"name"`
	Hostnames []string `json:"hostnames"`
}

// Registry maintains all active SaaS and Device twins and provides thread-safe lookups.
type Registry struct {
	tld string

	mu            sync.RWMutex
	saasByName    map[string]SaaSTwin
	saasByHost    map[string]SaaSTwin
	devicesByID   map[string]DeviceTwin
	devicesByIP   map[netip.Addr]DeviceTwin
	devicesByHost map[string]DeviceTwin
	fallbackPorts map[string]map[string]string // deviceID -> proto -> "127.0.0.1:port"
	observers     []func()
}

// NewRegistry creates an empty twin registry bound to the configured TLD.
func NewRegistry(tld string) *Registry {
	return &Registry{
		tld:           strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tld), ".")),
		saasByName:    make(map[string]SaaSTwin),
		saasByHost:    make(map[string]SaaSTwin),
		devicesByID:   make(map[string]DeviceTwin),
		devicesByIP:   make(map[netip.Addr]DeviceTwin),
		devicesByHost: make(map[string]DeviceTwin),
		fallbackPorts: make(map[string]map[string]string),
	}
}

// TLD returns the configured custom top-level domain (e.g., "simverse").
func (r *Registry) TLD() string {
	return r.tld
}

// RegisterSaaS registers a SaaS twin and binds its hostnames.
func (r *Registry) RegisterSaaS(t SaaSTwin) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	name := strings.ToLower(strings.TrimSpace(t.Name()))
	if name == "" {
		return fmt.Errorf("saas twin name must not be empty")
	}
	r.saasByName[name] = t
	for _, h := range t.Hostnames() {
		norm := normalizeHost(h)
		if norm != "" {
			r.saasByHost[norm] = t
		}
	}
	return nil
}

// RegisterDevice registers or updates a network DeviceTwin by ID, IP, and Hostname.
func (r *Registry) RegisterDevice(d DeviceTwin) error {
	id := strings.ToLower(strings.TrimSpace(d.ID()))
	if id == "" {
		return fmt.Errorf("device twin id must not be empty")
	}
	if !d.IP().IsValid() {
		return fmt.Errorf("device twin %q has invalid IP", id)
	}

	r.mu.Lock()
	// Clean up previous IP/host mapping if replacing an existing ID.
	if prev, ok := r.devicesByID[id]; ok {
		delete(r.devicesByIP, prev.IP())
		delete(r.devicesByHost, normalizeHost(prev.Hostname()))
	}
	r.devicesByID[id] = d
	r.devicesByIP[d.IP()] = d
	if h := normalizeHost(d.Hostname()); h != "" {
		r.devicesByHost[h] = d
	}
	if notifier, ok := d.(ServiceChangeNotifier); ok {
		notifier.SetServiceChangeHook(r.NotifyDevicesChanged)
	}
	observers := slices.Clone(r.observers)
	r.mu.Unlock()

	for _, fn := range observers {
		fn()
	}
	return nil
}

// AddDeviceObserver registers a callback invoked whenever devices are added or toggle services.
func (r *Registry) AddDeviceObserver(fn func()) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.observers = append(r.observers, fn)
	r.mu.Unlock()
}

// NotifyDevicesChanged notifies all registered observers (e.g., NetRouter, WireGuardServer)
// to reconcile per-device listeners with current service state.
func (r *Registry) NotifyDevicesChanged() {
	r.mu.RLock()
	observers := slices.Clone(r.observers)
	r.mu.RUnlock()
	for _, fn := range observers {
		fn()
	}
}

// SetDeviceFallbackPort records a localhost fallback address for a device protocol.
func (r *Registry) SetDeviceFallbackPort(deviceID, proto, addr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := strings.ToLower(strings.TrimSpace(deviceID))
	if r.fallbackPorts[id] == nil {
		r.fallbackPorts[id] = make(map[string]string)
	}
	r.fallbackPorts[id][proto] = addr
}

// LookupSaaSByHost finds a SaaS twin matching an inbound Host / SNI header.
func (r *Registry) LookupSaaSByHost(host string) (SaaSTwin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.saasByHost[normalizeHost(host)]
	return t, ok
}

// LookupSaaSByName finds a SaaS twin by its canonical name.
func (r *Registry) LookupSaaSByName(name string) (SaaSTwin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.saasByName[strings.ToLower(strings.TrimSpace(name))]
	return t, ok
}

// LookupDeviceByIP returns the DeviceTwin assigned to ip.
func (r *Registry) LookupDeviceByIP(ip netip.Addr) (DeviceTwin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.devicesByIP[ip.Unmap()]
	return d, ok
}

// LookupDeviceByHost returns the DeviceTwin matching a DNS hostname or IP literal.
func (r *Registry) LookupDeviceByHost(host string) (DeviceTwin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	norm := normalizeHost(host)
	if d, ok := r.devicesByHost[norm]; ok {
		return d, true
	}
	if ip, err := netip.ParseAddr(norm); err == nil {
		d, ok := r.devicesByIP[ip.Unmap()]
		return d, ok
	}
	return nil, false
}

// LookupDeviceByID returns the DeviceTwin matching id.
func (r *Registry) LookupDeviceByID(id string) (DeviceTwin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.devicesByID[strings.ToLower(strings.TrimSpace(id))]
	return d, ok
}

// SaaSTwins returns all registered SaaS twins sorted by name.
func (r *Registry) SaaSTwins() []SaaSTwin {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]SaaSTwin, 0, len(r.saasByName))
	for _, t := range r.saasByName {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// DeviceTwins returns all registered device twins sorted by ID.
func (r *Registry) DeviceTwins() []DeviceTwin {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]DeviceTwin, 0, len(r.devicesByID))
	for _, d := range r.devicesByID {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

// Summaries returns JSON-ready summaries of all registered SaaS and Device twins.
func (r *Registry) Summaries() ([]SaaSSummary, []DeviceSummary) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	saas := make([]SaaSSummary, 0, len(r.saasByName))
	for _, t := range r.saasByName {
		hosts := append([]string(nil), t.Hostnames()...)
		sort.Strings(hosts)
		saas = append(saas, SaaSSummary{
			Name:      t.Name(),
			Hostnames: hosts,
		})
	}
	sort.Slice(saas, func(i, j int) bool { return saas[i].Name < saas[j].Name })

	devs := make([]DeviceSummary, 0, len(r.devicesByID))
	for _, d := range r.devicesByID {
		id := strings.ToLower(d.ID())
		var fb map[string]string
		if len(r.fallbackPorts[id]) > 0 {
			fb = make(map[string]string, len(r.fallbackPorts[id]))
			for k, v := range r.fallbackPorts[id] {
				fb[k] = v
			}
		}
		active := make(map[string]int)
		standardPorts := map[string]int{
			"ssh":         22,
			"dcom_epmap":  135,
			"snmp":        161,
			"https":       443,
			"smb":         445,
			"winrm_http":  5985,
			"winrm_https": 5986,
			"dcom_wmi":    49152,
		}
		for proto, port := range standardPorts {
			if DeviceServiceEnabled(d, proto) {
				active[proto] = port
			}
		}
		devs = append(devs, DeviceSummary{
			ID:            d.ID(),
			Vendor:        d.Vendor(),
			IP:            d.IP().String(),
			Hostname:      d.Hostname(),
			DedicatedIP:   IsDedicatedIPOnly(d),
			ActivePorts:   active,
			FallbackPorts: fb,
		})
	}
	sort.Slice(devs, func(i, j int) bool { return devs[i].ID < devs[j].ID })

	return saas, devs
}

// ResetAll resets every registered SaaS twin and Device twin.
func (r *Registry) ResetAll(ctx context.Context) error {
	for _, t := range r.SaaSTwins() {
		if err := t.Reset(ctx); err != nil {
			return fmt.Errorf("reset saas twin %s: %w", t.Name(), err)
		}
	}
	for _, d := range r.DeviceTwins() {
		if err := d.Reset(ctx); err != nil {
			return fmt.Errorf("reset device twin %s: %w", d.ID(), err)
		}
	}
	r.NotifyDevicesChanged()
	return nil
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	return strings.TrimSuffix(h, ".")
}

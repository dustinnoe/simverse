package cisco_ios

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/sshutil"
	"github.com/gosnmp/gosnmp"
)

// Interface models a Cisco IOS switch/router interface.
type Interface struct {
	Index       int    `json:"index" yaml:"index"`
	Name        string `json:"name" yaml:"name"`
	IPAddress   string `json:"ip_address" yaml:"ip_address"`
	AdminUp     bool   `json:"admin_up" yaml:"admin_up"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// DeviceState holds persistent Cisco IOS configuration and interface status.
type DeviceState struct {
	Hostname   string      `json:"hostname"`
	Model      string      `json:"model"`
	IOSVersion string      `json:"ios_version"`
	Username   string      `json:"username"`
	Password   string      `json:"password"`
	Community  string      `json:"community"`
	Interfaces []Interface `json:"interfaces"`
	ACLs       []string    `json:"acls"`
}

// Twin implements a Cisco IOS switch/router DeviceTwin (SSH CLI + SNMPv2c).
type Twin struct {
	id        string
	ip        netip.Addr
	hostname  string
	repo      *store.RecordRepository
	startedAt time.Time
	mu        sync.Mutex
}

// New creates a Cisco IOS network device twin.
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	t := &Twin{
		id:        id,
		ip:        ip,
		hostname:  hostname,
		repo:      st.NewRepository("device:" + id),
		startedAt: time.Now().UTC(),
	}
	_ = t.ensureBaseline(context.Background())
	return t
}

func (t *Twin) ID() string       { return t.id }
func (t *Twin) Vendor() string   { return "cisco_ios" }
func (t *Twin) IP() netip.Addr   { return t.ip }
func (t *Twin) Hostname() string { return t.hostname }

func (t *Twin) baselineState() DeviceState {
	shortHost := strings.SplitN(t.hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = t.id
	}
	return DeviceState{
		Hostname:   shortHost,
		Model:      "WS-C3850-24P",
		IOSVersion: "15.2(7)E8",
		Username:   "admin",
		Password:   "simverse",
		Community:  "public",
		Interfaces: []Interface{
			{Index: 1, Name: "GigabitEthernet1/0/1", IPAddress: t.ip.String(), AdminUp: true, Description: "Uplink-Core"},
			{Index: 2, Name: "GigabitEthernet1/0/2", IPAddress: "unassigned", AdminUp: true, Description: "Workstation-VLAN10"},
			{Index: 3, Name: "GigabitEthernet1/0/3", IPAddress: "unassigned", AdminUp: false, Description: "Spare-Port"},
		},
		ACLs: []string{
			"permit ip 10.10.0.0 0.0.255.255 any",
		},
	}
}

func (t *Twin) ensureBaseline(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var st DeviceState
	if err := t.repo.Get(ctx, "state", "current", &st); errors.Is(err, store.ErrNotFound) {
		return t.repo.Put(ctx, "state", "current", t.baselineState())
	}
	return nil
}

func (t *Twin) loadStateLocked(ctx context.Context) DeviceState {
	var st DeviceState
	if err := t.repo.Get(ctx, "state", "current", &st); err != nil {
		st = t.baselineState()
		_ = t.repo.Put(ctx, "state", "current", st)
	}
	return st
}

func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.repo.ClearTwin(ctx); err != nil {
		return err
	}
	return t.repo.Put(ctx, "state", "current", t.baselineState())
}

func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var seed struct {
		Model      string      `json:"model"`
		IOSVersion string      `json:"ios_version"`
		Username   string      `json:"username"`
		Password   string      `json:"password"`
		Community  string      `json:"community"`
		Interfaces []Interface `json:"interfaces"`
		ACLs       []string    `json:"acls"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode cisco_ios seed: %w", err)
	}

	st := t.baselineState()
	if seed.Model != "" {
		st.Model = seed.Model
	}
	if seed.IOSVersion != "" {
		st.IOSVersion = seed.IOSVersion
	}
	if seed.Username != "" {
		st.Username = seed.Username
	}
	if seed.Password != "" {
		st.Password = seed.Password
	}
	if seed.Community != "" {
		st.Community = seed.Community
	}
	if len(seed.Interfaces) > 0 {
		for i := range seed.Interfaces {
			if seed.Interfaces[i].Index == 0 {
				seed.Interfaces[i].Index = i + 1
			}
			if seed.Interfaces[i].IPAddress == "" {
				seed.Interfaces[i].IPAddress = "unassigned"
			}
		}
		st.Interfaces = seed.Interfaces
	}
	if len(seed.ACLs) > 0 {
		st.ACLs = seed.ACLs
	}
	return t.repo.Put(ctx, "state", "current", st)
}

// HandleHTTP serves a simple management status JSON endpoint for diagnostics.
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":          t.id,
		"vendor":      "cisco_ios",
		"ip":          t.ip.String(),
		"hostname":    t.hostname,
		"model":       st.Model,
		"ios_version": st.IOSVersion,
		"interfaces":  st.Interfaces,
		"acls":        st.ACLs,
	})
}

// HandleSSH serves a Cisco IOS CLI session sharing live state with SNMP.
func (t *Twin) HandleSSH(ctx context.Context, conn net.Conn) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	return sshutil.ServeConn(ctx, conn, st.Username, st.Password, func() sshutil.SessionHandler {
		return &iosSession{twin: t, host: st.Hostname, privileged: true}
	})
}

// HandleSNMP decodes an SNMPv2c GetRequest/GetNextRequest PDU and encodes a response
// backed by the device's live MIB-II table (reflecting interface shutdown state from SSH).
func (t *Twin) HandleSNMP(ctx context.Context, raw []byte) ([]byte, error) {
	helper := &gosnmp.GoSNMP{
		Version: gosnmp.Version2c,
	}
	pkt, err := helper.SnmpDecodePacket(raw)
	if err != nil {
		return nil, err
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	if st.Community != "" && pkt.Community != st.Community {
		return nil, nil
	}

	mib := t.buildMIB(st)
	oids := make([]string, 0, len(mib))
	for oid := range mib {
		oids = append(oids, oid)
	}
	sort.Slice(oids, func(i, j int) bool { return compareOID(oids[i], oids[j]) < 0 })

	respVars := make([]gosnmp.SnmpPDU, 0, len(pkt.Variables))
	for _, v := range pkt.Variables {
		reqOID := strings.TrimPrefix(v.Name, ".")
		switch pkt.PDUType {
		case gosnmp.GetRequest:
			if pdu, ok := mib[reqOID]; ok {
				respVars = append(respVars, pdu)
			} else {
				respVars = append(respVars, gosnmp.SnmpPDU{
					Name: "." + reqOID,
					Type: gosnmp.NoSuchObject,
				})
			}
		case gosnmp.GetNextRequest:
			found := false
			for _, candidate := range oids {
				if compareOID(candidate, reqOID) > 0 {
					respVars = append(respVars, mib[candidate])
					found = true
					break
				}
			}
			if !found {
				respVars = append(respVars, gosnmp.SnmpPDU{
					Name: "." + reqOID,
					Type: gosnmp.EndOfMibView,
				})
			}
		}
	}

	resp := &gosnmp.SnmpPacket{
		Version:   pkt.Version,
		Community: pkt.Community,
		PDUType:   gosnmp.GetResponse,
		RequestID: pkt.RequestID,
		Variables: respVars,
	}
	return resp.MarshalMsg()
}

func (t *Twin) buildMIB(st DeviceState) map[string]gosnmp.SnmpPDU {
	uptimeTicks := uint32(time.Since(t.startedAt).Milliseconds() / 10)
	mib := map[string]gosnmp.SnmpPDU{
		"1.3.6.1.2.1.1.1.0": {
			Name:  ".1.3.6.1.2.1.1.1.0",
			Type:  gosnmp.OctetString,
			Value: fmt.Sprintf("Cisco IOS Software, %s Software, Version %s (Simverse)", st.Model, st.IOSVersion),
		},
		"1.3.6.1.2.1.1.3.0": {
			Name:  ".1.3.6.1.2.1.1.3.0",
			Type:  gosnmp.TimeTicks,
			Value: uptimeTicks,
		},
		"1.3.6.1.2.1.1.5.0": {
			Name:  ".1.3.6.1.2.1.1.5.0",
			Type:  gosnmp.OctetString,
			Value: st.Hostname,
		},
		"1.3.6.1.2.1.2.1.0": {
			Name:  ".1.3.6.1.2.1.2.1.0",
			Type:  gosnmp.Integer,
			Value: len(st.Interfaces),
		},
	}

	for _, iface := range st.Interfaces {
		status := 2 // down
		if iface.AdminUp {
			status = 1 // up
		}
		descrOID := fmt.Sprintf("1.3.6.1.2.1.2.2.1.2.%d", iface.Index)
		adminOID := fmt.Sprintf("1.3.6.1.2.1.2.2.1.7.%d", iface.Index)
		operOID := fmt.Sprintf("1.3.6.1.2.1.2.2.1.8.%d", iface.Index)

		mib[descrOID] = gosnmp.SnmpPDU{Name: "." + descrOID, Type: gosnmp.OctetString, Value: iface.Name}
		mib[adminOID] = gosnmp.SnmpPDU{Name: "." + adminOID, Type: gosnmp.Integer, Value: status}
		mib[operOID] = gosnmp.SnmpPDU{Name: "." + operOID, Type: gosnmp.Integer, Value: status}
	}
	return mib
}

func compareOID(a, b string) int {
	pa := strings.Split(strings.TrimPrefix(a, "."), ".")
	pb := strings.Split(strings.TrimPrefix(b, "."), ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		na, _ := strconv.Atoi(pa[i])
		nb, _ := strconv.Atoi(pb[i])
		if na < nb {
			return -1
		}
		if na > nb {
			return 1
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}

type iosSession struct {
	twin       *Twin
	host       string
	privileged bool
	configMode bool
	curIface   string
}

func (s *iosSession) Banner() string {
	return fmt.Sprintf("Cisco IOS %s (Simverse Switch Twin %s)", s.host, s.twin.IP())
}

func (s *iosSession) Prompt() string {
	if s.curIface != "" {
		return fmt.Sprintf("%s(config-if)#", s.host)
	}
	if s.configMode {
		return fmt.Sprintf("%s(config)#", s.host)
	}
	if s.privileged {
		return fmt.Sprintf("%s#", s.host)
	}
	return fmt.Sprintf("%s>", s.host)
}

func (s *iosSession) Exec(ctx context.Context, line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", false
	}
	lower := strings.ToLower(line)

	switch {
	case lower == "enable":
		s.privileged = true
		return "", false
	case lower == "end":
		s.curIface = ""
		s.configMode = false
		return "", false
	case lower == "exit" || lower == "quit":
		if s.curIface != "" {
			s.curIface = ""
			return "", false
		}
		if s.configMode {
			s.configMode = false
			return "", false
		}
		return "Connection closed.", true
	case lower == "configure terminal" || lower == "conf t":
		s.configMode = true
		return "Enter configuration commands, one per line. End with CNTL/Z.", false
	case lower == "write memory" || lower == "wr":
		return "Building configuration...\n[OK]", false
	case lower == "show version":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		return fmt.Sprintf("Cisco IOS Software, %s, Version %s\n%s uptime is 1 day, 4 hours\nSystem image: flash:simverse-ios.bin",
			st.Model, st.IOSVersion, st.Hostname), false
	case lower == "show ip interface brief":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		var b strings.Builder
		b.WriteString("Interface                  IP-Address      OK? Method Status                Protocol\n")
		for _, iface := range st.Interfaces {
			status := "administratively down"
			proto := "down"
			if iface.AdminUp {
				status = "up"
				proto = "up"
			}
			fmt.Fprintf(&b, "%-26s %-15s YES manual %-21s %s\n", iface.Name, iface.IPAddress, status, proto)
		}
		return strings.TrimRight(b.String(), "\n"), false
	case lower == "show access-lists":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		var b strings.Builder
		b.WriteString("Extended IP access list SIMVERSE-ACL\n")
		for i, entry := range st.ACLs {
			fmt.Fprintf(&b, "    %d %s\n", (i+1)*10, entry)
		}
		return strings.TrimRight(b.String(), "\n"), false
	case lower == "show running-config":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		var b strings.Builder
		fmt.Fprintf(&b, "hostname %s\n!\n", st.Hostname)
		for _, iface := range st.Interfaces {
			fmt.Fprintf(&b, "interface %s\n", iface.Name)
			if iface.Description != "" {
				fmt.Fprintf(&b, " description %s\n", iface.Description)
			}
			if !iface.AdminUp {
				b.WriteString(" shutdown\n")
			}
			b.WriteString("!\n")
		}
		return strings.TrimRight(b.String(), "\n"), false
	case strings.HasPrefix(lower, "interface "):
		target := strings.TrimSpace(line[len("interface "):])
		s.configMode = true
		s.curIface = target
		return "", false
	case lower == "shutdown" && s.curIface != "":
		return s.setIfaceAdmin(ctx, s.curIface, false), false
	case lower == "no shutdown" && s.curIface != "":
		return s.setIfaceAdmin(ctx, s.curIface, true), false
	case strings.HasPrefix(lower, "description ") && s.curIface != "":
		desc := strings.TrimSpace(line[len("description "):])
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		for i := range st.Interfaces {
			if strings.EqualFold(st.Interfaces[i].Name, s.curIface) {
				st.Interfaces[i].Description = desc
			}
		}
		_ = s.twin.repo.Put(ctx, "state", "current", st)
		s.twin.mu.Unlock()
		return "", false
	case strings.HasPrefix(lower, "deny ") || strings.HasPrefix(lower, "permit "):
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		st.ACLs = append(st.ACLs, line)
		_ = s.twin.repo.Put(ctx, "state", "current", st)
		s.twin.mu.Unlock()
		return "", false
	default:
		return fmt.Sprintf("%% Invalid input detected: %s", line), false
	}
}

func (s *iosSession) setIfaceAdmin(ctx context.Context, name string, up bool) string {
	s.twin.mu.Lock()
	defer s.twin.mu.Unlock()
	st := s.twin.loadStateLocked(ctx)
	for i := range st.Interfaces {
		if strings.EqualFold(st.Interfaces[i].Name, name) {
			st.Interfaces[i].AdminUp = up
			_ = s.twin.repo.Put(ctx, "state", "current", st)
			if up {
				return fmt.Sprintf("%%LINK-3-UPDOWN: Interface %s, changed state to up", st.Interfaces[i].Name)
			}
			return fmt.Sprintf("%%LINK-5-CHANGED: Interface %s, changed state to administratively down", st.Interfaces[i].Name)
		}
	}
	return fmt.Sprintf("%% Interface %s not found", name)
}

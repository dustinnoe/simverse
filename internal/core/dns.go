package core

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// DNSServer provides embedded Split-DNS for *.simverse, virtual device A records,
// and reverse PTR records for traceroute hop resolution.
type DNSServer struct {
	addr      string
	tld       string
	ingressIP net.IP
	upstream  string
	registry  *Registry
	topology  *TopologyEngine
	logger    *slog.Logger

	mu         sync.Mutex
	udpServer  *dns.Server
	tcpServer  *dns.Server
	boundAddr  string
	udpConn    net.PacketConn
	tcpLn      net.Listener
}

// NewDNSServer constructs an embedded Split-DNS server.
func NewDNSServer(addr, tld, ingressIP, upstream string, registry *Registry, logger *slog.Logger) (*DNSServer, error) {
	ip := net.ParseIP(strings.TrimSpace(ingressIP))
	if ip == nil {
		ip = net.ParseIP("127.0.0.1")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &DNSServer{
		addr:      addr,
		tld:       strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tld), ".")),
		ingressIP: ip.To4(),
		upstream:  strings.TrimSpace(upstream),
		registry:  registry,
		logger:    logger,
	}, nil
}

// Start binds UDP and TCP DNS listeners and begins serving queries.
func (d *DNSServer) Start() error {
	handler := dns.HandlerFunc(d.handleQuery)

	pc, err := net.ListenPacket("udp", d.addr)
	if err != nil {
		return fmt.Errorf("listen DNS UDP %s: %w", d.addr, err)
	}
	actualAddr := pc.LocalAddr().String()

	ln, err := net.Listen("tcp", actualAddr)
	if err != nil {
		// If random port (:0) collided between UDP and TCP, try original addr.
		ln, err = net.Listen("tcp", d.addr)
		if err != nil {
			_ = pc.Close()
			return fmt.Errorf("listen DNS TCP %s: %w", d.addr, err)
		}
	}

	d.mu.Lock()
	d.udpConn = pc
	d.tcpLn = ln
	d.boundAddr = actualAddr
	d.udpServer = &dns.Server{PacketConn: pc, Handler: handler}
	d.tcpServer = &dns.Server{Listener: ln, Handler: handler}
	d.mu.Unlock()

	go func() {
		if err := d.udpServer.ActivateAndServe(); err != nil {
			d.logger.Debug("dns udp server stopped", "err", err)
		}
	}()
	go func() {
		if err := d.tcpServer.ActivateAndServe(); err != nil {
			d.logger.Debug("dns tcp server stopped", "err", err)
		}
	}()

	d.logger.Info("embedded split-dns listening", "addr", actualAddr, "tld", "*."+d.tld, "ingress_ip", d.ingressIP.String())
	return nil
}

// Addr returns the actual bound UDP socket address (useful for :0 in tests).
func (d *DNSServer) Addr() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.boundAddr
}

// Shutdown gracefully closes both UDP and TCP DNS listeners.
func (d *DNSServer) Shutdown(ctx context.Context) error {
	d.mu.Lock()
	udpSrv := d.udpServer
	tcpSrv := d.tcpServer
	d.mu.Unlock()

	var firstErr error
	if udpSrv != nil {
		if err := udpSrv.ShutdownContext(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if tcpSrv != nil {
		if err := tcpSrv.ShutdownContext(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (d *DNSServer) isInTLD(host string) bool {
	return host == d.tld || strings.HasSuffix(host, "."+d.tld)
}

// ResolveHost returns the IPv4 address for an active registered twin or admin host within
// the Simverse TLD. Unregistered and unloaded hostnames return (nil, false).
func (d *DNSServer) ResolveHost(qname string) (net.IP, bool) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	if host == "" || !d.isInTLD(host) {
		return nil, false
	}
	if d.registry != nil {
		if dev, ok := d.registry.LookupDeviceByHost(host); ok && dev.IP().Is4() {
			b := dev.IP().As4()
			return net.IPv4(b[0], b[1], b[2], b[3]), true
		}
		if host == "admin."+d.tld {
			return d.ingressIP, true
		}
		if _, ok := d.registry.LookupSaaSByHost(host); ok {
			return d.ingressIP, true
		}
		return nil, false
	}
	if host == "admin."+d.tld {
		return d.ingressIP, true
	}
	return nil, false
}

// SetTopology wires the active TopologyEngine so reverse PTR lookups resolve
// transit router and gateway interface IPs during traceroute.
func (d *DNSServer) SetTopology(t *TopologyEngine) {
	d.mu.Lock()
	d.topology = t
	d.mu.Unlock()
}

// ResolvePTR resolves an IPv4 in-addr.arpa query to a device or router FQDN.
func (d *DNSServer) ResolvePTR(qname string) (string, bool) {
	ip, ok := parseInAddrArpa(qname)
	if !ok {
		return "", false
	}
	d.mu.Lock()
	topo := d.topology
	d.mu.Unlock()
	if topo != nil {
		if host, found := topo.LookupHostnameByIP(ip); found && host != "" {
			return ensureFQDN(host), true
		}
	}
	if d.registry != nil {
		if dev, found := d.registry.LookupDeviceByIP(ip); found && dev.Hostname() != "" {
			return ensureFQDN(dev.Hostname()), true
		}
	}
	return "", false
}

func (d *DNSServer) handleQuery(w dns.ResponseWriter, r *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.Authoritative = true

	if len(r.Question) == 0 {
		_ = w.WriteMsg(resp)
		return
	}

	q := r.Question[0]
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(q.Name), "."))

	// Handle reverse DNS (PTR) queries for virtual device and router interface IPs.
	if (q.Qtype == dns.TypePTR || q.Qtype == dns.TypeANY) && strings.HasSuffix(host, ".in-addr.arpa") {
		if ptr, found := d.ResolvePTR(q.Name); found {
			resp.Answer = append(resp.Answer, &dns.PTR{
				Hdr: dns.RR_Header{
					Name:   q.Name,
					Rrtype: dns.TypePTR,
					Class:  dns.ClassINET,
					Ttl:    5,
				},
				Ptr: ptr,
			})
			_ = w.WriteMsg(resp)
			return
		}
	}

	if !d.isInTLD(host) {
		if d.upstream != "" {
			c := &dns.Client{Timeout: 2 * time.Second}
			if fwd, _, err := c.Exchange(r, d.upstream); err == nil && fwd != nil {
				_ = w.WriteMsg(fwd)
				return
			}
		}
		resp.SetRcode(r, dns.RcodeNameError)
		_ = w.WriteMsg(resp)
		return
	}

	ip, found := d.ResolveHost(q.Name)
	if !found {
		resp.SetRcode(r, dns.RcodeNameError)
		_ = w.WriteMsg(resp)
		return
	}

	switch q.Qtype {
	case dns.TypeA, dns.TypeANY:
		if ip != nil {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{
					Name:   q.Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    5,
				},
				A: ip,
			})
		}
	case dns.TypeAAAA:
		// Return NOERROR with empty Answer for AAAA so dual-stack clients cleanly use A.
	}

	_ = w.WriteMsg(resp)
}

func parseInAddrArpa(qname string) (netip.Addr, bool) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	const suffix = ".in-addr.arpa"
	if !strings.HasSuffix(name, suffix) {
		return netip.Addr{}, false
	}
	parts := strings.Split(strings.TrimSuffix(name, suffix), ".")
	if len(parts) != 4 {
		return netip.Addr{}, false
	}
	var octets [4]byte
	for i := 0; i < 4; i++ {
		v, err := strconv.Atoi(parts[3-i])
		if err != nil || v < 0 || v > 255 {
			return netip.Addr{}, false
		}
		octets[i] = byte(v)
	}
	return netip.AddrFrom4(octets), true
}

func ensureFQDN(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if !strings.HasSuffix(h, ".") {
		return h + "."
	}
	return h
}

package core

import (
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/tun"
)

func boolPtrTopo(v bool) *bool        { return &v }
func floatPtrTopo(v float64) *float64 { return &v }

func buildSampleEnterpriseSpec(latencyEnabled bool) (*NetworkTopologySpec, []DeviceNetMeta) {
	spec := &NetworkTopologySpec{
		Latency: LatencyConfig{
			Enabled:      boolPtrTopo(latencyEnabled),
			Scale:        floatPtrTopo(1.0),
			DefaultHopMs: 0.5,
		},
		Ingress: IngressSpec{
			Device:    "fw-edge01",
			Interface: "ethernet1/1",
			IP:        "10.10.254.1/24",
			LatencyMs: 0.5,
		},
		Routing: RoutingConfig{Mode: "auto"},
		Subnets: []SubnetSpec{
			{
				ID: "dmz", CIDR: "10.10.10.0/24", VLAN: 10, Zone: "dmz",
				Gateway: GatewaySpec{Device: "fw-edge01", Interface: "ethernet1/3", IP: "10.10.10.1"},
				Switch:  &SwitchAttachSpec{Device: "sw-dmz01", UplinkPort: "Gi1/0/1", LatencyMs: 0.3},
			},
			{
				ID: "corp-lan", CIDR: "10.10.20.0/24", VLAN: 20, Zone: "corp",
				Gateway: GatewaySpec{Device: "rtr-hq01", Interface: "Gi0/0/1", IP: "10.10.20.1"},
				Switch:  &SwitchAttachSpec{Device: "sw-corp01", UplinkPort: "Gi1/0/1", LatencyMs: 0.3},
			},
			{
				ID: "prod-app", CIDR: "10.10.30.0/24", VLAN: 30, Zone: "prod-app",
				Gateway: GatewaySpec{Device: "rtr-dc01", Interface: "Gi0/0/1", IP: "10.10.30.1"},
				Switch:  &SwitchAttachSpec{Device: "sw-app01", UplinkPort: "Eth1/1", LatencyMs: 0.2},
			},
			{
				ID: "prod-db", CIDR: "10.10.40.0/24", VLAN: 40, Zone: "prod-db",
				Gateway: GatewaySpec{Device: "rtr-dc01", Interface: "Gi0/0/2", IP: "10.10.40.1"},
				Switch:  &SwitchAttachSpec{Device: "sw-db01", UplinkPort: "Eth1/1", LatencyMs: 0.2},
			},
			{
				ID: "branch-west", CIDR: "10.10.50.0/24", VLAN: 50, Zone: "branch",
				Gateway: GatewaySpec{Device: "rtr-branch01", Interface: "Gi0/0/1", IP: "10.10.50.1"},
				Switch:  &SwitchAttachSpec{Device: "sw-branch01", UplinkPort: "port1", LatencyMs: 0.5},
			},
		},
		Links: []LinkSpec{
			{
				ID: "edge-to-core", CIDR: "10.10.250.0/30",
				A: LinkEndpointSpec{Device: "fw-edge01", Interface: "ethernet1/2", IP: "10.10.250.1"},
				B: LinkEndpointSpec{Device: "rtr-core01", Interface: "Gi0/0/0", IP: "10.10.250.2"},
				LatencyMs: 1, Cost: 10,
			},
			{
				ID: "core-to-hq", CIDR: "10.10.250.4/30",
				A: LinkEndpointSpec{Device: "rtr-core01", Interface: "Gi0/0/1", IP: "10.10.250.5"},
				B: LinkEndpointSpec{Device: "rtr-hq01", Interface: "Gi0/0/0", IP: "10.10.250.6"},
				LatencyMs: 1, Cost: 10,
			},
			{
				ID: "core-to-dcfw", CIDR: "10.10.250.8/30",
				A: LinkEndpointSpec{Device: "rtr-core01", Interface: "Gi0/0/2", IP: "10.10.250.9"},
				B: LinkEndpointSpec{Device: "fw-dc01", Interface: "port1", IP: "10.10.250.10"},
				LatencyMs: 1, Cost: 10,
			},
			{
				ID: "dcfw-to-dcrtr", CIDR: "10.10.250.12/30",
				A: LinkEndpointSpec{Device: "fw-dc01", Interface: "port2", IP: "10.10.250.13"},
				B: LinkEndpointSpec{Device: "rtr-dc01", Interface: "Gi0/0/0", IP: "10.10.250.14"},
				LatencyMs: 1, Cost: 10,
			},
			{
				ID: "core-to-wan", CIDR: "10.10.250.16/30",
				A: LinkEndpointSpec{Device: "rtr-core01", Interface: "Gi0/0/3", IP: "10.10.250.17"},
				B: LinkEndpointSpec{Device: "rtr-wan01", Interface: "Gi0/0/0/0", IP: "10.10.250.18"},
				LatencyMs: 6, Cost: 20,
			},
			{
				ID: "wan-to-branch", CIDR: "10.10.250.20/30",
				A: LinkEndpointSpec{Device: "rtr-wan01", Interface: "Te0/0/0/1", IP: "10.10.250.21"},
				B: LinkEndpointSpec{Device: "rtr-branch01", Interface: "Gi0/0/0", IP: "10.10.250.22"},
				LatencyMs: 22, Cost: 20,
			},
			{
				ID: "hq-to-wan-backup", CIDR: "10.10.250.24/30",
				A: LinkEndpointSpec{Device: "rtr-hq01", Interface: "Gi0/0/2", IP: "10.10.250.25"},
				B: LinkEndpointSpec{Device: "rtr-wan01", Interface: "Te0/0/0/2", IP: "10.10.250.26"},
				LatencyMs: 15, Cost: 100,
			},
		},
	}

	metas := []DeviceNetMeta{
		{ID: "fw-edge01", Vendor: "paloalto", Role: "firewall", Hostname: "fw-edge01.net.simverse", IP: netip.MustParseAddr("10.10.254.1")},
		{ID: "fw-dc01", Vendor: "fortinet", Role: "firewall", Hostname: "fw-dc01.net.simverse", IP: netip.MustParseAddr("10.10.250.10")},
		{ID: "rtr-core01", Vendor: "cisco_ios", Role: "router", Hostname: "rtr-core01.net.simverse", IP: netip.MustParseAddr("10.10.250.2")},
		{ID: "rtr-hq01", Vendor: "cisco_ios", Role: "router", Hostname: "rtr-hq01.net.simverse", IP: netip.MustParseAddr("10.10.250.6")},
		{ID: "rtr-dc01", Vendor: "cisco_ios", Role: "router", Hostname: "rtr-dc01.net.simverse", IP: netip.MustParseAddr("10.10.250.14")},
		{ID: "rtr-wan01", Vendor: "cisco_ios", Role: "router", Hostname: "rtr-wan01.isp.simverse", IP: netip.MustParseAddr("10.10.250.18")},
		{ID: "rtr-branch01", Vendor: "cisco_ios", Role: "router", Hostname: "rtr-branch01.net.simverse", IP: netip.MustParseAddr("10.10.250.22")},
		{ID: "sw-dmz01", Vendor: "cisco_ios", Role: "switch_l2", Subnet: "dmz", Hostname: "sw-dmz01.dmz.simverse", IP: netip.MustParseAddr("10.10.10.2")},
		{ID: "sw-corp01", Vendor: "cisco_ios", Role: "switch_l2", Subnet: "corp-lan", Hostname: "sw-corp01.corp.simverse", IP: netip.MustParseAddr("10.10.20.2")},
		{ID: "sw-app01", Vendor: "cisco_ios", Role: "switch_l2", Subnet: "prod-app", Hostname: "sw-app01.prod.simverse", IP: netip.MustParseAddr("10.10.30.2")},
		{ID: "sw-db01", Vendor: "cisco_ios", Role: "switch_l2", Subnet: "prod-db", Hostname: "sw-db01.prod.simverse", IP: netip.MustParseAddr("10.10.40.2")},
		{ID: "sw-branch01", Vendor: "fortinet", Role: "switch_l2", Subnet: "branch-west", Hostname: "sw-branch01.branch.simverse", IP: netip.MustParseAddr("10.10.50.2")},
		{ID: "web-dmz01", Vendor: "linux", Subnet: "dmz", Hostname: "web-dmz01.dmz.simverse", IP: netip.MustParseAddr("10.10.10.20")},
		{ID: "ws-corp01", Vendor: "windows", Subnet: "corp-lan", Hostname: "ws-corp01.corp.simverse", IP: netip.MustParseAddr("10.10.20.20")},
		{ID: "app01", Vendor: "linux", Subnet: "prod-app", Hostname: "app01.prod.simverse", IP: netip.MustParseAddr("10.10.30.20")},
		{ID: "db01", Vendor: "linux", Subnet: "prod-db", Hostname: "db01.prod.simverse", IP: netip.MustParseAddr("10.10.40.20")},
		{ID: "ws-branch01", Vendor: "windows", Subnet: "branch-west", Hostname: "ws-branch01.branch.simverse", IP: netip.MustParseAddr("10.10.50.20")},
	}
	return spec, metas
}

func makeICMPEchoPacket(src, dst netip.Addr, ttl uint8, id, seq uint16) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], seq)
	pkt[8] = ttl
	pkt[9] = 1 // ICMP
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))

	icmp := pkt[20:]
	icmp[0] = 8 // Echo Request
	icmp[1] = 0
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	binary.BigEndian.PutUint16(icmp[2:4], internetChecksum(icmp))
	return pkt
}

func makeUDPProbePacket(src, dst netip.Addr, ttl uint8, srcPort, dstPort uint16) []byte {
	payload := []byte("simverse-trace")
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], dstPort)
	pkt[8] = ttl
	pkt[9] = 17 // UDP
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))

	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)
	// UDP checksum 0 is valid for IPv4.
	return pkt
}

func TestTopology_RawTraceroute_ICMP_UDP_Failover_And_Latency(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	topo := NewTopologyEngine()
	spec, metas := buildSampleEnterpriseSpec(false) // Start with zero latency for fast deterministic checks
	if err := topo.Apply(spec, metas); err != nil {
		t.Fatalf("apply topology: %v", err)
	}

	reg := NewRegistry("simverse")
	db01 := &echoSSHTwin{
		id:       "db01",
		ip:       netip.MustParseAddr("10.10.40.20"),
		hostname: "db01.prod.simverse",
		banner:   "SSH-2.0-DB01-ROUTED\n",
	}
	wsCorp := &echoSSHTwin{
		id:       "ws-corp01",
		ip:       netip.MustParseAddr("10.10.20.20"),
		hostname: "ws-corp01.corp.simverse",
		banner:   "SSH-2.0-WSCORP01\n",
	}
	wsBranch := &echoSSHTwin{
		id:       "ws-branch01",
		ip:       netip.MustParseAddr("10.10.50.20"),
		hostname: "ws-branch01.branch.simverse",
		banner:   "SSH-2.0-WSBRANCH01\n",
	}
	for _, d := range []DeviceTwin{db01, wsCorp, wsBranch} {
		if err := reg.RegisterDevice(d); err != nil {
			t.Fatalf("register %s: %v", d.ID(), err)
		}
	}

	serverSideTUN, hostSideTUN := newPipeTUNPair()
	defer hostSideTUN.Close()

	tunSrv := NewTUNServer(TUNConfig{
		Enabled:    true,
		Name:       "simverse-topo0",
		DeviceCIDR: netip.MustParsePrefix("10.10.0.0/16"),
	}, reg, nil, nil, nil)
	tunSrv.SetTopology(topo)
	tunSrv.openTUN = func(_ context.Context, _ TUNConfig, _, _ netip.Addr) (tun.Device, string, error) {
		return serverSideTUN, "simverse-topo0", nil
	}
	if err := tunSrv.Start(ctx); err != nil {
		t.Fatalf("start TUNServer: %v", err)
	}
	defer tunSrv.Shutdown()

	hostIP := tunSrv.HostIP()
	readReply := func(t *testing.T) []byte {
		t.Helper()
		bufs := [][]byte{make([]byte, tunPacketOffset+tunMaxPacket)}
		sizes := []int{0}
		ch := make(chan []byte, 1)
		go func() {
			n, err := hostSideTUN.Read(bufs, sizes, tunPacketOffset)
			if err == nil && n > 0 && sizes[0] > 0 {
				ch <- append([]byte(nil), bufs[0][tunPacketOffset:tunPacketOffset+sizes[0]]...)
			}
		}()
		select {
		case pkt := <-ch:
			return pkt
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for reply packet")
			return nil
		}
	}
	sendPkt := func(t *testing.T, pkt []byte) {
		t.Helper()
		buf := make([]byte, tunPacketOffset+len(pkt))
		copy(buf[tunPacketOffset:], pkt)
		if _, err := hostSideTUN.Write([][]byte{buf}, tunPacketOffset); err != nil {
			t.Fatalf("write packet: %v", err)
		}
	}

	// 1. ICMP Traceroute (Windows tracert style) to db01 (10.10.40.20) -> 5 hops!
	wantDBHops := []string{
		"10.10.254.1", // Hop 1: fw-edge01
		"10.10.250.2", // Hop 2: rtr-core01
		"10.10.250.10", // Hop 3: fw-dc01
		"10.10.250.14", // Hop 4: rtr-dc01
		"10.10.40.20",  // Hop 5: db01 (via L2 switch sw-db01)
	}
	for ttl := 1; ttl <= len(wantDBHops); ttl++ {
		sendPkt(t, makeICMPEchoPacket(hostIP, netip.MustParseAddr("10.10.40.20"), uint8(ttl), 0x1234, uint16(ttl)))
		reply := readReply(t)
		gotSrc := netip.AddrFrom4([4]byte(reply[12:16])).String()
		if gotSrc != wantDBHops[ttl-1] {
			t.Fatalf("ICMP traceroute TTL=%d: got hop %s, want %s", ttl, gotSrc, wantDBHops[ttl-1])
		}
		if reply[9] != 1 {
			t.Fatalf("TTL=%d: expected ICMP protocol 1, got %d", ttl, reply[9])
		}
		if internetChecksum(reply[:20]) != 0 {
			t.Fatalf("TTL=%d: invalid outer IPv4 header checksum", ttl)
		}
		if internetChecksum(reply[20:]) != 0 {
			t.Fatalf("TTL=%d: invalid ICMP checksum", ttl)
		}
		icmpType := reply[20]
		if ttl < len(wantDBHops) {
			if icmpType != 11 || reply[21] != 0 {
				t.Fatalf("TTL=%d: expected ICMP Time Exceeded (11/0), got %d/%d", ttl, icmpType, reply[21])
			}
			// Verify original quoted IP destination is preserved in ICMP payload.
			quotedDst := netip.AddrFrom4([4]byte(reply[28+16 : 28+20])).String()
			if quotedDst != "10.10.40.20" {
				t.Fatalf("TTL=%d: quoted dst = %s, want 10.10.40.20", ttl, quotedDst)
			}
		} else {
			if icmpType != 0 {
				t.Fatalf("TTL=%d: expected ICMP Echo Reply (0), got %d", ttl, icmpType)
			}
			// Linux db01 initial TTL=64, decremented across 4 L3 return hops -> 60.
			if reply[8] != 60 {
				t.Fatalf("db01 reply TTL = %d, want 60 (64 - 4 L3 hops)", reply[8])
			}
		}
	}

	// 2. UDP Traceroute (Linux/macOS traceroute style) to db01 closed UDP port 33434.
	for ttl := 1; ttl <= len(wantDBHops); ttl++ {
		sendPkt(t, makeUDPProbePacket(hostIP, netip.MustParseAddr("10.10.40.20"), uint8(ttl), 45000, uint16(33433+ttl)))
		reply := readReply(t)
		gotSrc := netip.AddrFrom4([4]byte(reply[12:16])).String()
		if gotSrc != wantDBHops[ttl-1] {
			t.Fatalf("UDP traceroute TTL=%d: got hop %s, want %s", ttl, gotSrc, wantDBHops[ttl-1])
		}
		if ttl < len(wantDBHops) {
			if reply[20] != 11 || reply[21] != 0 {
				t.Fatalf("UDP TTL=%d: expected ICMP Time Exceeded (11/0), got %d/%d", ttl, reply[20], reply[21])
			}
		} else {
			if reply[20] != 3 || reply[21] != 3 {
				t.Fatalf("UDP TTL=%d: expected ICMP Port Unreachable (3/3), got %d/%d", ttl, reply[20], reply[21])
			}
		}
	}

	// 3. Verify Windows initial TTL (128 - 3 L3 return hops = 125 for ws-corp01).
	sendPkt(t, makeICMPEchoPacket(hostIP, netip.MustParseAddr("10.10.20.20"), 64, 0x2222, 1))
	winReply := readReply(t)
	if winReply[20] != 0 || winReply[8] != 125 {
		t.Fatalf("ws-corp01 reply type=%d ttl=%d, want type=0 ttl=125", winReply[20], winReply[8])
	}

	// 4. Unrouted destination returns ICMP Destination Network Unreachable (3/0) from fw-edge01.
	sendPkt(t, makeICMPEchoPacket(hostIP, netip.MustParseAddr("192.0.2.99"), 64, 0x3333, 1))
	unreach := readReply(t)
	if got := netip.AddrFrom4([4]byte(unreach[12:16])).String(); got != "10.10.254.1" {
		t.Fatalf("unrouted ICMP src = %s, want 10.10.254.1", got)
	}
	if unreach[20] != 3 || unreach[21] != 0 {
		t.Fatalf("unrouted ICMP = %d/%d, want 3/0", unreach[20], unreach[21])
	}

	// 5. Link Failover: bring core-to-wan DOWN and verify traceroute to ws-branch01 automatically
	//    reroutes via rtr-hq01 -> hq-to-wan-backup -> rtr-wan01 -> rtr-branch01!
	if _, err := topo.UpdateLink("core-to-wan", LinkUpdate{Up: boolPtrTopo(false)}); err != nil {
		t.Fatalf("bring down core-to-wan: %v", err)
	}
	wantFailoverHops := []string{
		"10.10.254.1",  // Hop 1: fw-edge01
		"10.10.250.2",  // Hop 2: rtr-core01
		"10.10.250.6",  // Hop 3: rtr-hq01 (backup path!)
		"10.10.250.26", // Hop 4: rtr-wan01 (backup link interface!)
		"10.10.250.22", // Hop 5: rtr-branch01
		"10.10.50.20",  // Hop 6: ws-branch01
	}
	for ttl := 1; ttl <= len(wantFailoverHops); ttl++ {
		sendPkt(t, makeICMPEchoPacket(hostIP, netip.MustParseAddr("10.10.50.20"), uint8(ttl), 0x4444, uint16(ttl)))
		reply := readReply(t)
		gotSrc := netip.AddrFrom4([4]byte(reply[12:16])).String()
		if gotSrc != wantFailoverHops[ttl-1] {
			t.Fatalf("failover traceroute TTL=%d: got hop %s, want %s", ttl, gotSrc, wantFailoverHops[ttl-1])
		}
	}

	// Restore core-to-wan link and verify Latency toggle:
	if _, err := topo.UpdateLink("core-to-wan", LinkUpdate{Up: boolPtrTopo(true)}); err != nil {
		t.Fatalf("restore core-to-wan: %v", err)
	}
	if _, err := topo.SetLatency(LatencyUpdate{Enabled: boolPtrTopo(true), Scale: floatPtrTopo(1.0)}); err != nil {
		t.Fatalf("enable latency: %v", err)
	}

	// WAN path one-way delay is 0.5 + 1 + 6 + 22 + 0.5 = 30ms -> RTT ~60ms.
	start := time.Now()
	sendPkt(t, makeICMPEchoPacket(hostIP, netip.MustParseAddr("10.10.50.20"), 64, 0x5555, 1))
	wanReply := readReply(t)
	elapsed := time.Since(start)
	if wanReply[20] != 0 {
		t.Fatalf("expected Echo Reply from ws-branch01, got type %d", wanReply[20])
	}
	if elapsed < 45*time.Millisecond {
		t.Fatalf("expected WAN RTT >= 45ms with latency enabled, got %v", elapsed)
	}

	// Disable latency live and verify immediate fast response.
	if _, err := topo.SetLatency(LatencyUpdate{Enabled: boolPtrTopo(false)}); err != nil {
		t.Fatalf("disable latency: %v", err)
	}
	startFast := time.Now()
	sendPkt(t, makeICMPEchoPacket(hostIP, netip.MustParseAddr("10.10.50.20"), 64, 0x5556, 2))
	_ = readReply(t)
	if fastElapsed := time.Since(startFast); fastElapsed > 25*time.Millisecond {
		t.Fatalf("expected fast RTT <= 25ms with latency disabled, got %v", fastElapsed)
	}
}

func TestTopology_EndToEndTCPAcrossFiveHops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	topo := NewTopologyEngine()
	spec, metas := buildSampleEnterpriseSpec(false)
	if err := topo.Apply(spec, metas); err != nil {
		t.Fatalf("apply topology: %v", err)
	}

	reg := NewRegistry("simverse")
	db01 := &echoSSHTwin{
		id:       "db01",
		ip:       netip.MustParseAddr("10.10.40.20"),
		hostname: "db01.prod.simverse",
		banner:   "HELLO-ROUTED-DB01\n",
	}
	if err := reg.RegisterDevice(db01); err != nil {
		t.Fatalf("register db01: %v", err)
	}

	serverSideTUN, hostSideTUN := newPipeTUNPair()
	defer hostSideTUN.Close()

	tunSrv := NewTUNServer(TUNConfig{
		Enabled:    true,
		Name:       "simverse-tcp0",
		DeviceCIDR: netip.MustParsePrefix("10.10.0.0/16"),
	}, reg, nil, nil, nil)
	tunSrv.SetTopology(topo)
	tunSrv.openTUN = func(_ context.Context, _ TUNConfig, _, _ netip.Addr) (tun.Device, string, error) {
		return serverSideTUN, "simverse-tcp0", nil
	}
	if err := tunSrv.Start(ctx); err != nil {
		t.Fatalf("start TUNServer: %v", err)
	}
	defer tunSrv.Shutdown()

	_, hostStack, err := createWGNet([]netip.Addr{tunSrv.HostIP()}, tunMTU)
	if err != nil {
		t.Fatalf("create host stack: %v", err)
	}
	defer hostStack.Close()

	go func() {
		bufs := [][]byte{make([]byte, tunPacketOffset+tunMaxPacket)}
		sizes := []int{0}
		for {
			n, err := hostStack.Read(bufs, sizes, tunPacketOffset)
			if err != nil {
				return
			}
			if n > 0 && sizes[0] > 0 {
				if _, err := hostSideTUN.Write([][]byte{bufs[0][:tunPacketOffset+sizes[0]]}, tunPacketOffset); err != nil {
					return
				}
			}
		}
	}()
	go func() {
		bufs := [][]byte{make([]byte, tunPacketOffset+tunMaxPacket)}
		sizes := []int{0}
		for {
			n, err := hostSideTUN.Read(bufs, sizes, tunPacketOffset)
			if err != nil {
				return
			}
			if n > 0 && sizes[0] > 0 {
				if _, err := hostStack.Write([][]byte{bufs[0][:tunPacketOffset+sizes[0]]}, tunPacketOffset); err != nil {
					return
				}
			}
		}
	}()

	dCtx, dCancel := context.WithTimeout(ctx, 3*time.Second)
	defer dCancel()
	conn, err := hostStack.DialContext(dCtx, "tcp", "10.10.40.20:22")
	if err != nil {
		t.Fatalf("TCP dial db01 across 5-hop topology failed: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read db01 banner: %v", err)
	}
	if string(raw) != "HELLO-ROUTED-DB01\n" {
		t.Fatalf("banner = %q, want %q", string(raw), "HELLO-ROUTED-DB01\n")
	}
}

func TestTopology_TransitPoolAutoAllocationAndStealthHop(t *testing.T) {
	topo := NewTopologyEngine()
	spec := &NetworkTopologySpec{
		Latency:     LatencyConfig{Enabled: boolPtrTopo(false)},
		TransitPool: "10.10.251.0/24",
		Ingress:     IngressSpec{Device: "fw01", IP: "10.10.254.1/24"},
		VirtualHops: []VirtualHopSpec{
			{ID: "isp-dark", Hostname: "dark.isp.simverse", RespondICMP: boolPtrTopo(false)},
		},
		Subnets: []SubnetSpec{
			{
				ID: "lan", CIDR: "10.10.10.0/24",
				Gateway: GatewaySpec{Device: "rtr01", IP: "10.10.10.1"},
			},
		},
		Links: []LinkSpec{
			{ID: "l1", A: LinkEndpointSpec{Device: "fw01"}, B: LinkEndpointSpec{Device: "isp-dark"}},
			{ID: "l2", A: LinkEndpointSpec{Device: "isp-dark"}, B: LinkEndpointSpec{Device: "rtr01"}},
		},
	}
	metas := []DeviceNetMeta{
		{ID: "fw01", Vendor: "paloalto", Hostname: "fw01.net.simverse", IP: netip.MustParseAddr("10.10.254.1")},
		{ID: "rtr01", Vendor: "cisco_ios", Hostname: "rtr01.net.simverse", IP: netip.MustParseAddr("10.10.10.1")},
		{ID: "srv01", Vendor: "linux", Hostname: "srv01.lan.simverse", IP: netip.MustParseAddr("10.10.10.20")},
	}
	if err := topo.Apply(spec, metas); err != nil {
		t.Fatalf("apply auto-allocated topology: %v", err)
	}

	trace := topo.Trace(netip.Addr{}, netip.MustParseAddr("10.10.10.20"))
	if !trace.Reachable || len(trace.Hops) != 4 {
		t.Fatalf("unexpected trace: reachable=%v hops=%+v", trace.Reachable, trace.Hops)
	}
	if !trace.Hops[1].Stealth || trace.Hops[1].IP != "10.10.251.2" {
		t.Fatalf("expected stealth hop at 10.10.251.2, got %+v", trace.Hops[1])
	}

	// TTL=2 hits stealth hop isp-dark and should be silently dropped (no ICMP Time Exceeded).
	res := topo.ForwardInbound(makeICMPEchoPacket(netip.MustParseAddr("10.10.254.2"), netip.MustParseAddr("10.10.10.20"), 2, 1, 1))
	if res.action != forwardActionDrop {
		t.Fatalf("expected stealth hop drop, got action=%d", res.action)
	}
}

func TestDNSServer_ReversePTRLookupWithTopology(t *testing.T) {
	reg := NewRegistry("simverse")
	topo := NewTopologyEngine()
	spec, metas := buildSampleEnterpriseSpec(false)
	if err := topo.Apply(spec, metas); err != nil {
		t.Fatalf("apply topology: %v", err)
	}

	dnsSrv, err := NewDNSServer("127.0.0.1:0", "simverse", "127.0.0.1", "", reg, nil)
	if err != nil {
		t.Fatalf("new dns server: %v", err)
	}
	dnsSrv.SetTopology(topo)
	if err := dnsSrv.Start(); err != nil {
		t.Fatalf("start dns server: %v", err)
	}
	defer dnsSrv.Shutdown(context.Background())

	c := &dns.Client{Timeout: 2 * time.Second}
	checkPTR := func(qname, want string) {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(qname, dns.TypePTR)
		r, _, err := c.Exchange(m, dnsSrv.Addr())
		if err != nil {
			t.Fatalf("PTR query %s failed: %v", qname, err)
		}
		if len(r.Answer) != 1 {
			t.Fatalf("PTR query %s: got %d answers, want 1", qname, len(r.Answer))
		}
		ptr, ok := r.Answer[0].(*dns.PTR)
		if !ok || ptr.Ptr != want {
			t.Fatalf("PTR query %s = %v, want %s", qname, r.Answer[0], want)
		}
	}

	// Transit interface IP on rtr-core01 (10.10.250.2) and gateway IP on rtr-dc01 (10.10.40.1)
	checkPTR("2.250.10.10.in-addr.arpa.", "rtr-core01.net.simverse.")
	checkPTR("1.40.10.10.in-addr.arpa.", "rtr-dc01.net.simverse.")
	checkPTR("20.40.10.10.in-addr.arpa.", "db01.prod.simverse.")
}

func TestPacketScheduler_PreservesPerFlowFIFOOrderUnderJitter(t *testing.T) {
	sched := newPacketScheduler()
	defer sched.Close()

	flow := flowTuple{
		src:   netip.MustParseAddr("10.10.254.2"),
		dst:   netip.MustParseAddr("10.10.50.20"),
		proto: 6,
		dir:   0,
	}

	const count = 20
	var mu sync.Mutex
	got := make([]int, 0, count)
	done := make(chan struct{})

	// Schedule alternating high/low delays on the same flow; FIFO clamping must prevent reordering.
	for i := 0; i < count; i++ {
		seq := i
		delay := 15 * time.Millisecond
		if i%2 == 1 {
			delay = 1 * time.Millisecond
		}
		sched.Schedule(flow, delay, func() {
			mu.Lock()
			got = append(got, seq)
			if len(got) == count {
				close(done)
			}
			mu.Unlock()
		})
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for scheduled packets")
	}

	for i := 0; i < count; i++ {
		if got[i] != i {
			t.Fatalf("packet order violated at index %d: got %v", i, got)
		}
	}
}

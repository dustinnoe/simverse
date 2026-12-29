package core

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const wgNICID tcpip.NICID = 1

// WGNet is a userspace gVisor TCP/IP network stack implementing wireguard-go's tun.Device
// with support for adding and removing local IP addresses in-place without restarting the tunnel.
type WGNet struct {
	ep             *channel.Endpoint
	stack          *stack.Stack
	events         chan tun.Event
	notifyHandle   *channel.NotificationHandle
	incomingPacket chan *buffer.View
	closedCh       chan struct{}
	closeOnce      sync.Once
	mtu            int

	topology  *TopologyEngine
	scheduler *packetScheduler

	injectMu sync.RWMutex
	closed   bool

	mu    sync.Mutex
	addrs map[netip.Addr]bool
	hasV4 bool
	hasV6 bool
}

func createWGNet(initialAddrs []netip.Addr, mtu int) (tun.Device, *WGNet, error) {
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6, icmp.NewProtocol4},
		HandleLocal:        true,
	}
	dev := &WGNet{
		ep:             channel.New(1024, uint32(mtu), ""),
		stack:          stack.New(opts),
		events:         make(chan tun.Event, 10),
		incomingPacket: make(chan *buffer.View, 256),
		closedCh:       make(chan struct{}),
		mtu:            mtu,
		scheduler:      newPacketScheduler(),
		addrs:          make(map[netip.Addr]bool),
	}

	sackEnabledOpt := tcpip.TCPSACKEnabled(true)
	if tcpipErr := dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sackEnabledOpt); tcpipErr != nil {
		return nil, nil, fmt.Errorf("enable TCP SACK: %v", tcpipErr)
	}

	dev.notifyHandle = dev.ep.AddNotify(dev)
	if tcpipErr := dev.stack.CreateNIC(wgNICID, dev.ep); tcpipErr != nil {
		return nil, nil, fmt.Errorf("CreateNIC: %v", tcpipErr)
	}

	for _, ip := range initialAddrs {
		if err := dev.AddAddr(ip); err != nil {
			_ = dev.Close()
			return nil, nil, err
		}
	}

	dev.events <- tun.EventUp
	return dev, dev, nil
}

// AddAddr assigns a virtual IP address to NIC 1 in-place without disrupting existing connections.
func (n *WGNet) AddAddr(ip netip.Addr) error {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return fmt.Errorf("invalid IP address")
	}

	n.mu.Lock()
	defer n.mu.Unlock()

	if n.addrs[ip] {
		return nil
	}

	var protoNumber tcpip.NetworkProtocolNumber
	if ip.Is4() {
		protoNumber = ipv4.ProtocolNumber
	} else {
		protoNumber = ipv6.ProtocolNumber
	}

	protoAddr := tcpip.ProtocolAddress{
		Protocol:          protoNumber,
		AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix(),
	}
	if tcpipErr := n.stack.AddProtocolAddress(wgNICID, protoAddr, stack.AddressProperties{}); tcpipErr != nil {
		return fmt.Errorf("AddProtocolAddress(%s): %v", ip.String(), tcpipErr)
	}

	if ip.Is4() && !n.hasV4 {
		n.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: wgNICID})
		n.hasV4 = true
	} else if ip.Is6() && !n.hasV6 {
		n.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: wgNICID})
		n.hasV6 = true
	}

	n.addrs[ip] = true
	return nil
}

// RemoveAddr removes a virtual IP address from NIC 1 in-place so the stack stops answering
// ICMP, TCP, and UDP traffic for that IP immediately.
func (n *WGNet) RemoveAddr(ip netip.Addr) error {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return nil
	}

	n.mu.Lock()
	defer n.mu.Unlock()

	if !n.addrs[ip] {
		return nil
	}

	addr := tcpip.AddrFromSlice(ip.AsSlice())
	if tcpipErr := n.stack.RemoveAddress(wgNICID, addr); tcpipErr != nil {
		if _, isBadLocal := tcpipErr.(*tcpip.ErrBadLocalAddress); !isBadLocal {
			return fmt.Errorf("RemoveAddress(%s): %v", ip.String(), tcpipErr)
		}
	}
	delete(n.addrs, ip)
	return nil
}

// HasAddr queries gVisor's NIC 1 directly to report whether ip is currently assigned locally.
func (n *WGNet) HasAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	want := tcpip.AddrFromSlice(ip.AsSlice())
	for _, pa := range n.stack.AllAddresses()[wgNICID] {
		if pa.AddressWithPrefix.Address == want {
			return true
		}
	}
	return false
}

// Addrs returns a sorted snapshot of all IP addresses currently assigned to NIC 1.
func (n *WGNet) Addrs() []netip.Addr {
	n.mu.Lock()
	out := make([]netip.Addr, 0, len(n.addrs))
	for ip := range n.addrs {
		out = append(out, ip)
	}
	n.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// --- tun.Device implementation ---

func (n *WGNet) Name() (string, error)    { return "go", nil }
func (n *WGNet) File() *os.File           { return nil }
func (n *WGNet) Events() <-chan tun.Event { return n.events }
func (n *WGNet) MTU() (int, error)        { return n.mtu, nil }
func (n *WGNet) BatchSize() int           { return 1 }

func (n *WGNet) Read(buf [][]byte, sizes []int, offset int) (int, error) {
	select {
	case view, ok := <-n.incomingPacket:
		if !ok {
			return 0, os.ErrClosed
		}
		written, err := view.Read(buf[0][offset:])
		if err != nil {
			return 0, err
		}
		sizes[0] = written
		return 1, nil
	case <-n.closedCh:
		return 0, os.ErrClosed
	}
}

// SetTopology attaches an optional multi-hop virtual TopologyEngine to intercept
// inbound and outbound L3 packets for TTL decrement, ICMP errors, and link latency.
func (n *WGNet) SetTopology(t *TopologyEngine) {
	n.injectMu.Lock()
	n.topology = t
	n.injectMu.Unlock()
}

func (n *WGNet) activeTopology() *TopologyEngine {
	n.injectMu.RLock()
	t := n.topology
	n.injectMu.RUnlock()
	return t
}

func (n *WGNet) injectRawPacket(packet []byte) error {
	if len(packet) == 0 {
		return nil
	}
	n.injectMu.RLock()
	defer n.injectMu.RUnlock()
	if n.closed {
		return os.ErrClosed
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
	switch packet[0] >> 4 {
	case 4:
		n.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
	case 6:
		n.ep.InjectInbound(header.IPv6ProtocolNumber, pkb)
	default:
		pkb.DecRef()
		return syscall.EAFNOSUPPORT
	}
	return nil
}

func (n *WGNet) enqueueOutboundView(view *buffer.View) {
	select {
	case n.incomingPacket <- view:
	case <-n.closedCh:
	}
}

func (n *WGNet) Write(bufs [][]byte, offset int) (int, error) {
	topo := n.activeTopology()
	for _, b := range bufs {
		packet := b[offset:]
		if len(packet) == 0 {
			continue
		}
		if topo != nil && topo.Active() {
			res := topo.ForwardInbound(packet)
			switch res.action {
			case forwardActionPass:
				if err := n.injectRawPacket(packet); err != nil {
					return 0, err
				}
			case forwardActionDeliver:
				p := res.packet
				n.scheduler.Schedule(res.flow, res.delay, func() {
					_ = n.injectRawPacket(p)
				})
			case forwardActionReply:
				reply := res.packet
				n.scheduler.Schedule(res.flow, res.delay, func() {
					n.enqueueOutboundView(buffer.NewViewWithData(reply))
				})
			case forwardActionDrop:
				// Packet dropped by topology (link down, packet loss, or stealth hop).
			}
			continue
		}

		if err := n.injectRawPacket(packet); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

func (n *WGNet) WriteNotify() {
	pkt := n.ep.Read()
	if pkt == nil {
		return
	}
	view := pkt.ToView()
	pkt.DecRef()

	topo := n.activeTopology()
	if topo != nil && topo.Active() {
		raw := view.AsSlice()
		res := topo.ForwardOutbound(raw)
		switch res.action {
		case forwardActionPass:
			n.enqueueOutboundView(view)
		case forwardActionDeliver:
			outPkt := res.packet
			n.scheduler.Schedule(res.flow, res.delay, func() {
				n.enqueueOutboundView(buffer.NewViewWithData(outPkt))
			})
		case forwardActionDrop:
			// Return path dropped (link down or loss).
		}
		return
	}

	n.enqueueOutboundView(view)
}

func (n *WGNet) Close() error {
	n.closeOnce.Do(func() {
		n.injectMu.Lock()
		n.closed = true
		n.injectMu.Unlock()
		if n.scheduler != nil {
			n.scheduler.Close()
		}
		close(n.closedCh)
		n.stack.RemoveNIC(wgNICID)
		n.stack.Close()
		n.ep.RemoveNotify(n.notifyHandle)
		n.ep.Close()
		close(n.events)
	})
	return nil
}

// --- Socket / Listener helpers ---

func wgFullAddr(ap netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	addr := ap.Addr().Unmap()
	var protoNumber tcpip.NetworkProtocolNumber
	if addr.Is4() {
		protoNumber = ipv4.ProtocolNumber
	} else {
		protoNumber = ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{
		NIC:  wgNICID,
		Addr: tcpip.AddrFromSlice(addr.AsSlice()),
		Port: ap.Port(),
	}, protoNumber
}

// ListenTCPAddrPort binds a TCP listener on the specified virtual IP and port with
// SO_REUSEADDR enabled so an IP can be unloaded and immediately reused without TIME_WAIT conflicts.
func (n *WGNet) ListenTCPAddrPort(addr netip.AddrPort) (*gonet.TCPListener, error) {
	fa, pn := wgFullAddr(addr)
	var wq waiter.Queue
	ep, tcpipErr := n.stack.NewEndpoint(tcp.ProtocolNumber, pn, &wq)
	if tcpipErr != nil {
		return nil, fmt.Errorf("wgnet tcp endpoint %s: %v", addr.String(), tcpipErr)
	}
	ep.SocketOptions().SetReuseAddress(true)
	if tcpipErr := ep.Bind(fa); tcpipErr != nil {
		ep.Close()
		return nil, fmt.Errorf("bind tcp %s: %v", addr.String(), tcpipErr)
	}
	if tcpipErr := ep.Listen(128); tcpipErr != nil {
		ep.Close()
		return nil, fmt.Errorf("listen tcp %s: %v", addr.String(), tcpipErr)
	}
	return gonet.NewTCPListener(n.stack, &wq, ep), nil
}

// ListenUDPAddrPort binds a UDP listener on the specified virtual IP and port.
func (n *WGNet) ListenUDPAddrPort(laddr netip.AddrPort) (*gonet.UDPConn, error) {
	return n.DialUDPAddrPort(laddr, netip.AddrPort{})
}

// DialContextTCPAddrPort dials a TCP endpoint on the userspace netstack.
func (n *WGNet) DialContextTCPAddrPort(ctx context.Context, addr netip.AddrPort) (*gonet.TCPConn, error) {
	fa, pn := wgFullAddr(addr)
	return gonet.DialContextTCP(ctx, n.stack, fa, pn)
}

// DialUDPAddrPort opens a UDP socket on the userspace netstack.
func (n *WGNet) DialUDPAddrPort(laddr, raddr netip.AddrPort) (*gonet.UDPConn, error) {
	var lfa, rfa *tcpip.FullAddress
	var pn tcpip.NetworkProtocolNumber
	if laddr.IsValid() || laddr.Port() > 0 {
		addr, p := wgFullAddr(laddr)
		lfa = &addr
		pn = p
	}
	if raddr.IsValid() || raddr.Port() > 0 {
		addr, p := wgFullAddr(raddr)
		rfa = &addr
		pn = p
	}
	return gonet.DialUDP(n.stack, lfa, rfa, pn)
}

// DialContext dials an IP:port TCP or UDP endpoint inside the userspace netstack.
func (n *WGNet) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, fmt.Errorf("wgnet dial %s %q: %w", network, address, err)
	}
	switch strings.ToLower(network) {
	case "tcp", "tcp4", "tcp6":
		return n.DialContextTCPAddrPort(ctx, ap)
	case "udp", "udp4", "udp6":
		return n.DialUDPAddrPort(netip.AddrPort{}, ap)
	default:
		return nil, fmt.Errorf("wgnet unsupported network %q", network)
	}
}

package core

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"sync/atomic"
	"time"
)

type forwardAction uint8

const (
	forwardActionPass    forwardAction = iota // No topology active: pass through untouched
	forwardActionDeliver                      // Deliver (possibly TTL-modified) packet after Delay
	forwardActionReply                        // Synthesized ICMP error packet to send back to sender after Delay
	forwardActionDrop                         // Drop packet silently (loss, stealth hop, blackhole)
)

type forwardResult struct {
	action forwardAction
	packet []byte
	delay  time.Duration
	flow   flowTuple
}

var icmpReplyIPID atomic.Uint32

// ForwardInbound processes a raw IP packet arriving from the host OS (TUN / WireGuard)
// through the active multi-hop topology before it enters WGNet's gVisor stack.
func (e *TopologyEngine) ForwardInbound(raw []byte) forwardResult {
	if e == nil {
		return forwardResult{action: forwardActionPass, packet: raw}
	}
	g := e.current.Load()
	if g == nil {
		return forwardResult{action: forwardActionPass, packet: raw}
	}
	if len(raw) < 20 || (raw[0]>>4) != 4 {
		// Pass IPv6 or malformed frames through to gVisor directly.
		return forwardResult{action: forwardActionPass, packet: raw}
	}

	ihl := int(raw[0]&0x0f) * 4
	if ihl < 20 || len(raw) < ihl {
		return forwardResult{action: forwardActionDrop}
	}

	srcIP := netip.AddrFrom4([4]byte(raw[12:16]))
	dstIP := netip.AddrFrom4([4]byte(raw[16:20]))
	proto := raw[9]
	ttl := raw[8]

	// Copy packet so we can safely mutate TTL/checksum without aliasing TUN buffers.
	pkt := make([]byte, len(raw))
	copy(pkt, raw)

	inFlow := flowTuple{src: srcIP, dst: dstIP, proto: proto, dir: 0}
	outFlow := flowTuple{src: dstIP, dst: srcIP, proto: 1, dir: 1}

	currID := g.ingressNode
	ingressIP := g.ingressIP
	forwardDelayMs := g.sampleDelayMs(g.ingressLatMs, g.ingressJitMs)

	const maxHops = 64
	for step := 0; step < maxHops; step++ {
		node := g.nodes[currID]
		if node == nil {
			return forwardResult{action: forwardActionDrop}
		}

		// 1. Addressed to one of this L3 node's own local interfaces (RFC 1812: deliver locally without decrementing TTL).
		if node.allIPs[dstIP] {
			setIPv4TTL(pkt, ttl)
			return forwardResult{
				action: forwardActionDeliver,
				packet: pkt,
				delay:  msToDuration(forwardDelayMs),
				flow:   inFlow,
			}
		}

		// 2. Packet must be forwarded further: check TTL expiration first!
		if ttl <= 1 {
			if !node.respondICMP || isICMPv4Error(pkt, ihl) {
				return forwardResult{action: forwardActionDrop}
			}
			retDelayMs, retHops, ok := g.returnPathFromL3(node.id, srcIP)
			if !ok {
				return forwardResult{action: forwardActionDrop}
			}
			replyTTL := decrementClampTTL(node.initialTTL, retHops)
			icmpPkt := buildICMPv4Error(ingressIP, srcIP, 11, 0, replyTTL, pkt)
			return forwardResult{
				action: forwardActionReply,
				packet: icmpPkt,
				delay:  msToDuration(forwardDelayMs + retDelayMs),
				flow:   outFlow,
			}
		}

		// 3. Directly attached subnet on this gateway?
		if sub := g.attachedSubnetFor(node.id, dstIP); sub != nil {
			if sub.switchNode != "" && !sub.switchUp {
				if !node.respondICMP || isICMPv4Error(pkt, ihl) {
					return forwardResult{action: forwardActionDrop}
				}
				retDelayMs, retHops, ok := g.returnPathFromL3(node.id, srcIP)
				if !ok {
					return forwardResult{action: forwardActionDrop}
				}
				replyTTL := decrementClampTTL(node.initialTTL, retHops)
				icmpPkt := buildICMPv4Error(ingressIP, srcIP, 3, 1, replyTTL, pkt)
				return forwardResult{
					action: forwardActionReply,
					packet: icmpPkt,
					delay:  msToDuration(forwardDelayMs + retDelayMs),
					flow:   outFlow,
				}
			}

			// Decrement TTL as the gateway forwards onto the local access subnet.
			ttl--
			setIPv4TTL(pkt, ttl)
			forwardDelayMs += g.sampleDelayMs(sub.switchLatMs, sub.switchJitMs)
			return forwardResult{
				action: forwardActionDeliver,
				packet: pkt,
				delay:  msToDuration(forwardDelayMs),
				flow:   inFlow,
			}
		}

		// 4. Route via this node's FIB (Longest Prefix Match).
		route, ok := node.lookupFIB(dstIP)
		if !ok || route.toHost || route.nextNode == "" {
			if !node.respondICMP || isICMPv4Error(pkt, ihl) {
				return forwardResult{action: forwardActionDrop}
			}
			retDelayMs, retHops, ok := g.returnPathFromL3(node.id, srcIP)
			if !ok {
				return forwardResult{action: forwardActionDrop}
			}
			replyTTL := decrementClampTTL(node.initialTTL, retHops)
			icmpPkt := buildICMPv4Error(ingressIP, srcIP, 3, 0, replyTTL, pkt)
			return forwardResult{
				action: forwardActionReply,
				packet: icmpPkt,
				delay:  msToDuration(forwardDelayMs + retDelayMs),
				flow:   outFlow,
			}
		}

		link := g.links[route.linkID]
		if link == nil || !link.up {
			if !node.respondICMP || isICMPv4Error(pkt, ihl) {
				return forwardResult{action: forwardActionDrop}
			}
			retDelayMs, retHops, ok := g.returnPathFromL3(node.id, srcIP)
			if !ok {
				return forwardResult{action: forwardActionDrop}
			}
			replyTTL := decrementClampTTL(node.initialTTL, retHops)
			icmpPkt := buildICMPv4Error(ingressIP, srcIP, 3, 0, replyTTL, pkt)
			return forwardResult{
				action: forwardActionReply,
				packet: icmpPkt,
				delay:  msToDuration(forwardDelayMs + retDelayMs),
				flow:   outFlow,
			}
		}

		if link.lossPct > 0 && rand.Float64()*100.0 < link.lossPct {
			return forwardResult{action: forwardActionDrop}
		}

		ttl--
		forwardDelayMs += g.sampleDelayMs(link.latencyMs, link.jitterMs)
		currID = route.nextNode
		ingressIP = route.nextHop
	}

	return forwardResult{action: forwardActionDrop}
}

// ForwardOutbound processes a raw IP packet emitted by WGNet (from a virtual twin back toward
// the host OS), stamping the source vendor's initial TTL and walking the return topology path.
func (e *TopologyEngine) ForwardOutbound(raw []byte) forwardResult {
	if e == nil {
		return forwardResult{action: forwardActionPass, packet: raw}
	}
	g := e.current.Load()
	if g == nil {
		return forwardResult{action: forwardActionPass, packet: raw}
	}
	if len(raw) < 20 || (raw[0]>>4) != 4 {
		return forwardResult{action: forwardActionPass, packet: raw}
	}

	srcIP := netip.AddrFrom4([4]byte(raw[12:16]))
	dstIP := netip.AddrFrom4([4]byte(raw[16:20]))
	proto := raw[9]

	pkt := make([]byte, len(raw))
	copy(pkt, raw)

	outFlow := flowTuple{src: srcIP, dst: dstIP, proto: proto, dir: 1}

	srcNode, ok := g.ipToNode[srcIP]
	if !ok {
		// Fallback for tunnel gateway or unmanaged IP: pass directly with ingress delay.
		return forwardResult{
			action: forwardActionDeliver,
			packet: pkt,
			delay:  msToDuration(g.sampleDelayMs(g.ingressLatMs, g.ingressJitMs)),
			flow:   outFlow,
		}
	}

	ttl := srcNode.initialTTL
	if ttl == 0 {
		ttl = pkt[8]
	}

	var returnDelayMs float64
	startL3 := srcNode.id
	hops := 0

	if !srcNode.isL3() {
		sub := g.subnets[srcNode.subnetID]
		if sub == nil {
			// Flat device inside a routed scenario without a subnet: deliver directly with ingress delay.
			setIPv4TTL(pkt, ttl)
			return forwardResult{
				action: forwardActionDeliver,
				packet: pkt,
				delay:  msToDuration(g.sampleDelayMs(g.ingressLatMs, g.ingressJitMs)),
				flow:   outFlow,
			}
		}
		if sub.switchNode != "" && !sub.switchUp {
			return forwardResult{action: forwardActionDrop}
		}
		returnDelayMs += g.sampleDelayMs(sub.switchLatMs, sub.switchJitMs)
		startL3 = sub.gatewayNode
		hops++ // Gateway decrements TTL when forwarding out of the subnet.
	}

	l3DelayMs, l3Hops, reachable := g.returnPathFromL3(startL3, dstIP)
	if !reachable {
		return forwardResult{action: forwardActionDrop}
	}

	totalHops := hops + l3Hops
	finalTTL := decrementClampTTL(ttl, totalHops)
	if finalTTL == 0 {
		return forwardResult{action: forwardActionDrop}
	}
	setIPv4TTL(pkt, finalTTL)

	return forwardResult{
		action: forwardActionDeliver,
		packet: pkt,
		delay:  msToDuration(returnDelayMs + l3DelayMs),
		flow:   outFlow,
	}
}

// returnPathFromL3 walks the FIBs from startNodeID back to the host egress on ingressNode,
// accumulating link delays, checking link loss/status, and counting L3 hops traversed.
func (g *compiledTopology) returnPathFromL3(startNodeID string, hostDst netip.Addr) (delayMs float64, hops int, ok bool) {
	currID := startNodeID
	const maxHops = 64

	for step := 0; step < maxHops; step++ {
		if currID == g.ingressNode {
			delayMs += g.sampleDelayMs(g.ingressLatMs, g.ingressJitMs)
			return delayMs, hops, true
		}
		node := g.nodes[currID]
		if node == nil {
			return 0, 0, false
		}
		route, found := node.lookupFIB(hostDst)
		if !found || route.nextNode == "" {
			return 0, 0, false
		}
		link := g.links[route.linkID]
		if link == nil || !link.up {
			return 0, 0, false
		}
		if link.lossPct > 0 && rand.Float64()*100.0 < link.lossPct {
			return 0, 0, false
		}
		delayMs += g.sampleDelayMs(link.latencyMs, link.jitterMs)
		hops++
		currID = route.nextNode
	}

	return 0, 0, false
}

func (g *compiledTopology) sampleDelayMs(baseMs, jitterMs float64) float64 {
	if !g.latencyEnabled || g.latencyScale <= 0 {
		return 0
	}
	ms := baseMs
	if jitterMs > 0 {
		// Symmetric uniform jitter in [-jitterMs, +jitterMs], clamped >= 0.
		ms += (rand.Float64()*2.0 - 1.0) * jitterMs
		if ms < 0 {
			ms = 0
		}
	}
	return ms * g.latencyScale
}

func msToDuration(ms float64) time.Duration {
	if ms <= 0 {
		return 0
	}
	return time.Duration(ms * float64(time.Millisecond))
}

func decrementClampTTL(initial uint8, hops int) uint8 {
	if hops <= 0 {
		return initial
	}
	if hops >= int(initial) {
		return 0
	}
	return initial - uint8(hops)
}

// isICMPv4Error returns true when the packet is an ICMPv4 error message (Types 3, 4, 5, 11, 12),
// preventing RFC 1812 ICMP-error-about-ICMP-error storms.
func isICMPv4Error(pkt []byte, ihl int) bool {
	if pkt[9] != 1 || len(pkt) < ihl+1 {
		return false
	}
	switch pkt[ihl] {
	case 3, 4, 5, 11, 12:
		return true
	default:
		return false
	}
}

// setIPv4TTL updates the IPv4 TTL field and recomputes the IPv4 header checksum.
func setIPv4TTL(pkt []byte, newTTL uint8) {
	if len(pkt) < 20 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return
	}
	if pkt[8] == newTTL {
		return
	}
	pkt[8] = newTTL
	pkt[10] = 0
	pkt[11] = 0
	csum := internetChecksum(pkt[:ihl])
	binary.BigEndian.PutUint16(pkt[10:12], csum)
}

// buildICMPv4Error constructs a complete IPv4 + ICMPv4 error packet (e.g., Type 11 Code 0
// Time Exceeded or Type 3 Code 0/1 Destination Unreachable) quoting the original IP header
// plus up to 8 bytes of its L4 payload per RFC 792.
func buildICMPv4Error(srcIP, dstIP netip.Addr, icmpType, icmpCode, ttl uint8, origPkt []byte) []byte {
	origIHL := int(origPkt[0]&0x0f) * 4
	if origIHL < 20 || origIHL > len(origPkt) {
		origIHL = min(20, len(origPkt))
	}
	quoteLen := min(len(origPkt), origIHL+8)

	const ipHdrLen = 20
	const icmpHdrLen = 8
	totalLen := ipHdrLen + icmpHdrLen + quoteLen

	out := make([]byte, totalLen)
	// Outer IPv4 Header
	out[0] = 0x45 // Version 4, IHL 5 (20 bytes)
	out[1] = 0x00 // DSCP/ECN
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	id := uint16(icmpReplyIPID.Add(1))
	binary.BigEndian.PutUint16(out[4:6], id)
	binary.BigEndian.PutUint16(out[6:8], 0) // Flags/FragOffset
	if ttl == 0 {
		ttl = 64
	}
	out[8] = ttl
	out[9] = 1 // Protocol: ICMP
	src4 := srcIP.Unmap().As4()
	dst4 := dstIP.Unmap().As4()
	copy(out[12:16], src4[:])
	copy(out[16:20], dst4[:])
	binary.BigEndian.PutUint16(out[10:12], internetChecksum(out[:ipHdrLen]))

	// ICMPv4 Header + Quoted Original Packet
	icmp := out[ipHdrLen:]
	icmp[0] = icmpType
	icmp[1] = icmpCode
	// icmp[2:4] checksum computed below; icmp[4:8] unused (0)
	copy(icmp[icmpHdrLen:], origPkt[:quoteLen])
	binary.BigEndian.PutUint16(icmp[2:4], internetChecksum(icmp))

	return out
}

// internetChecksum computes the RFC 1071 16-bit one's complement checksum.
func internetChecksum(data []byte) uint16 {
	var sum uint32
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(data[n-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

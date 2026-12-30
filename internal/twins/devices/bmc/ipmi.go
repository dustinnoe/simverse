package bmc

import (
	"context"
	"encoding/binary"
	"net"
)

const (
	rmcpVersion1   = 0x06
	rmcpClassASF   = 0x06
	rmcpClassIPMI  = 0x07
	asfIANANumber  = 0x000011be // 4542 (DMTF Alert Standard Format)
	asfPingType    = 0x80
	asfPongType    = 0x40
	ipmiNetFnApp   = 0x06
	ipmiCmdGetAuth = 0x38
)

// HandleCustomUDP implements core.CustomUDPTwin for IPMI v2.0 / RMCP on UDP port 623.
// Supports:
//   - RMCP ASF Presence Ping (0x06 0x00 0xff 0x06 ... 0x80) -> ASF Presence Pong (0x40) with IPMI supported flag
//   - IPMI v1.5 GetChannelAuthenticationCapabilities (NetFn=0x06, Cmd=0x38) -> valid response with auth capabilities and vendor enterprise ID
func (t *Twin) HandleCustomUDP(ctx context.Context, port uint16, _ net.Addr, pkt []byte) ([]byte, error) {
	if port != 623 || len(pkt) < 4 {
		return nil, nil
	}
	// RMCP v1.0 header check: Version=0x06, Reserved=0x00
	if pkt[0] != rmcpVersion1 || pkt[1] != 0x00 {
		return nil, nil
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	prof := st.effectiveProfile()

	switch pkt[3] {
	case rmcpClassASF:
		return handleASFPing(pkt, prof.EnterpriseID), nil
	case rmcpClassIPMI:
		return handleIPMIv15(pkt, prof.EnterpriseID), nil
	default:
		return nil, nil
	}
}

// handleASFPing decodes a 12-byte RMCP/ASF Presence Ping and returns a 28-byte
// ASF Presence Pong (message type 0x40) with bit 7 of Supported Entities set (IPMI supported).
func handleASFPing(pkt []byte, enterpriseID uint32) []byte {
	if len(pkt) < 12 {
		return nil
	}
	iana := binary.BigEndian.Uint32(pkt[4:8])
	if iana != asfIANANumber || pkt[8] != asfPingType {
		return nil
	}

	msgTag := pkt[9]
	resp := make([]byte, 28)
	// RMCP Header (4 bytes)
	resp[0] = rmcpVersion1
	resp[1] = 0x00
	resp[2] = 0xff // ASF sequence number
	resp[3] = rmcpClassASF
	// ASF Header (8 bytes)
	binary.BigEndian.PutUint32(resp[4:8], asfIANANumber)
	resp[8] = asfPongType
	resp[9] = msgTag
	resp[10] = 0x00
	resp[11] = 0x10 // 16 bytes of Pong payload
	// ASF Presence Pong payload (16 bytes)
	binary.BigEndian.PutUint32(resp[12:16], enterpriseID)
	// Bytes 16..19: OEM-defined (0x00000000)
	resp[20] = 0x81 // Supported Entities: bit 7 = IPMI supported, bits 3:0 = ASF 1.0
	resp[21] = 0x00 // Supported Interactions
	// Bytes 22..27: Reserved (zeroed)
	return resp
}

// handleIPMIv15 handles unauthenticated IPMI v1.5 LAN requests, specifically
// GetChannelAuthenticationCapabilities (NetFn=0x06, Cmd=0x38).
func handleIPMIv15(pkt []byte, enterpriseID uint32) []byte {
	// Minimum IPMI v1.5 wrapper: 4 (RMCP) + 1 (AuthType) + 4 (Seq) + 4 (SessionID) + 1 (MsgLen) = 14 bytes
	if len(pkt) < 14 {
		return nil
	}
	authType := pkt[4]
	if authType != 0x00 {
		// Only unauthenticated pre-session IPMI v1.5 messages (AuthType=None) are handled here.
		return nil
	}
	msgLen := int(pkt[13])
	if msgLen < 7 || len(pkt) < 14+msgLen {
		return nil
	}

	msg := pkt[14 : 14+msgLen]
	rsAddr := msg[0]
	netFn := msg[1] >> 2
	rsLUN := msg[1] & 0x03
	rqAddr := msg[3]
	rqSeq := msg[4] >> 2
	rqLUN := msg[4] & 0x03
	cmd := msg[5]

	if netFn != ipmiNetFnApp || cmd != ipmiCmdGetAuth {
		return nil
	}

	// Build IPMI LAN response payload (16 bytes):
	//   [0]  rqAddr
	//   [1]  ((NetFn+1) << 2) | rqLUN  (0x07 << 2 = 0x1c)
	//   [2]  chk1
	//   [3]  rsAddr
	//   [4]  (rqSeq << 2) | rsLUN
	//   [5]  cmd (0x38)
	//   [6]  completion code (0x00 = OK)
	//   [7]  channel number (0x01)
	//   [8]  authentication type support (0x94 = IPMI v2.0 + Straight Password + MD5)
	//   [9]  authentication status (0x04 = non-null usernames enabled)
	//   [10] extended capabilities (0x03 = IPMI v2.0 & v1.5 supported)
	//   [11..13] OEM ID (3-byte little-endian IANA enterprise number)
	//   [14] OEM auxiliary data (0x00)
	//   [15] chk2
	payload := make([]byte, 16)
	payload[0] = rqAddr
	payload[1] = ((ipmiNetFnApp + 1) << 2) | (rqLUN & 0x03)
	payload[2] = ipmiChecksum(payload[0:2])
	payload[3] = rsAddr
	payload[4] = (rqSeq << 2) | (rsLUN & 0x03)
	payload[5] = ipmiCmdGetAuth
	payload[6] = 0x00 // Completion Code: Normal
	payload[7] = 0x01 // Channel Number: LAN 1
	payload[8] = 0x94 // Auth Type Support: IPMI v2.0 (0x80) | Password (0x10) | MD5 (0x04)
	payload[9] = 0x04 // Auth Status: Non-null usernames enabled
	payload[10] = 0x03 // Extended Capabilities: IPMI v2.0 (0x02) + IPMI v1.5 (0x01)
	payload[11] = byte(enterpriseID & 0xff)
	payload[12] = byte((enterpriseID >> 8) & 0xff)
	payload[13] = byte((enterpriseID >> 16) & 0xff)
	payload[14] = 0x00 // OEM Auxiliary Data
	payload[15] = ipmiChecksum(payload[3:15])

	// Wrap in RMCP + IPMI v1.5 session header (14 bytes + 16 bytes = 30 bytes)
	resp := make([]byte, 14+len(payload))
	resp[0] = rmcpVersion1
	resp[1] = 0x00
	resp[2] = 0xff
	resp[3] = rmcpClassIPMI
	resp[4] = 0x00 // AuthType: None
	// Bytes 5..8: Session Sequence Number (0)
	// Bytes 9..12: Session ID (0)
	resp[13] = byte(len(payload))
	copy(resp[14:], payload)
	return resp
}

// ipmiChecksum computes the two's complement 8-bit checksum required by the IPMI specification.
func ipmiChecksum(data []byte) byte {
	var sum byte
	for _, b := range data {
		sum += b
	}
	return -sum
}

package ics

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

// ODVA EtherNet/IP Encapsulation Commands.
const (
	enipCmdListServices      uint16 = 0x0004
	enipCmdListIdentity      uint16 = 0x0063
	enipCmdRegisterSession   uint16 = 0x0065
	enipCmdUnregisterSession uint16 = 0x0066

	enipStatusSuccess        uint32 = 0x0000
	enipStatusInvalidCommand uint32 = 0x0001

	enipIdleTimeout = 30 * time.Second
)

func (t *Twin) handleEtherNetIPTCP(ctx context.Context, conn net.Conn) error {
	var hdr [24]byte
	var activeSession uint32 = 0x00010001

	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = conn.SetReadDeadline(time.Now().Add(enipIdleTimeout))
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil
			}
			return err
		}

		cmd := binary.LittleEndian.Uint16(hdr[0:2])
		dataLen := binary.LittleEndian.Uint16(hdr[2:4])
		sessionHandle := binary.LittleEndian.Uint32(hdr[4:8])
		var senderContext [8]byte
		copy(senderContext[:], hdr[12:20])

		if dataLen > 4096 {
			return nil
		}
		reqData := make([]byte, dataLen)
		if dataLen > 0 {
			if _, err := io.ReadFull(conn, reqData); err != nil {
				return nil
			}
		}

		var resp []byte
		switch cmd {
		case enipCmdListIdentity:
			t.mu.Lock()
			st := t.loadStateLocked(ctx)
			t.mu.Unlock()
			payload := t.buildENIPListIdentityPayload(st)
			resp = buildENIPEncapFrame(enipCmdListIdentity, sessionHandle, enipStatusSuccess, senderContext, payload)

		case enipCmdListServices:
			payload := buildENIPListServicesPayload()
			resp = buildENIPEncapFrame(enipCmdListServices, sessionHandle, enipStatusSuccess, senderContext, payload)

		case enipCmdRegisterSession:
			activeSession++
			payload := []byte{0x01, 0x00, 0x00, 0x00} // Protocol version 1, options flags 0
			resp = buildENIPEncapFrame(enipCmdRegisterSession, activeSession, enipStatusSuccess, senderContext, payload)

		case enipCmdUnregisterSession:
			return nil

		default:
			resp = buildENIPEncapFrame(cmd, sessionHandle, enipStatusInvalidCommand, senderContext, nil)
		}

		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write(resp); err != nil {
			return err
		}
	}
}

func buildENIPEncapFrame(cmd uint16, sessionHandle, status uint32, senderCtx [8]byte, payload []byte) []byte {
	frame := make([]byte, 24+len(payload))
	binary.LittleEndian.PutUint16(frame[0:2], cmd)
	binary.LittleEndian.PutUint16(frame[2:4], uint16(len(payload)))
	binary.LittleEndian.PutUint32(frame[4:8], sessionHandle)
	binary.LittleEndian.PutUint32(frame[8:12], status)
	copy(frame[12:20], senderCtx[:])
	binary.LittleEndian.PutUint32(frame[20:24], 0) // Options
	copy(frame[24:], payload)
	return frame
}

func (t *Twin) buildENIPListIdentityPayload(st DeviceState) []byte {
	p := st.effectiveProfile()
	prodName := p.ENIPProductName
	if prodName == "" {
		prodName = st.OrderNumber
	}
	if len(prodName) > 255 {
		prodName = prodName[:255]
	}

	var ip4 [4]byte
	if t.ip.Unmap().Is4() {
		ip4 = t.ip.Unmap().As4()
	}

	var statusWord uint16 = 0x0060 // Configured / Run
	switch st.effectiveMode() {
	case ModeStop:
		statusWord = 0x0000
	case ModeProgram:
		statusWord = 0x0030
	}

	// CIP Identity Item payload (Item Type 0x000C)
	var item []byte
	item = binary.LittleEndian.AppendUint16(item, 1) // Encapsulation protocol version
	// Socket address (16 bytes, network byte order / big-endian per ODVA spec)
	item = binary.BigEndian.AppendUint16(item, 2)              // sin_family = AF_INET
	item = binary.BigEndian.AppendUint16(item, PortEtherNetIP) // sin_port = 44818
	item = append(item, ip4[:]...)                             // sin_addr
	item = append(item, 0, 0, 0, 0, 0, 0, 0, 0)                // sin_zero
	// CIP Identity fields (little-endian)
	item = binary.LittleEndian.AppendUint16(item, p.ENIPVendorID)
	item = binary.LittleEndian.AppendUint16(item, p.ENIPDeviceType)
	item = binary.LittleEndian.AppendUint16(item, p.ENIPProductCode)
	item = append(item, p.MajorRev, p.MinorRev)
	item = binary.LittleEndian.AppendUint16(item, statusWord)
	item = binary.LittleEndian.AppendUint32(item, deterministicSerialUint32(t.id))
	item = append(item, byte(len(prodName)))
	item = append(item, []byte(prodName)...)
	item = append(item, 0x03) // State: Operational

	// Common Packet Format wrapper: ItemCount (1), TypeID (0x000C), Length, ItemData
	var cpf []byte
	cpf = binary.LittleEndian.AppendUint16(cpf, 1)
	cpf = binary.LittleEndian.AppendUint16(cpf, 0x000C)
	cpf = binary.LittleEndian.AppendUint16(cpf, uint16(len(item)))
	cpf = append(cpf, item...)
	return cpf
}

func buildENIPListServicesPayload() []byte {
	var item []byte
	item = binary.LittleEndian.AppendUint16(item, 1)      // Version
	item = binary.LittleEndian.AppendUint16(item, 0x0020) // Capability flags: CIP over TCP
	name := make([]byte, 16)
	copy(name, "Communications")
	item = append(item, name...)

	var cpf []byte
	cpf = binary.LittleEndian.AppendUint16(cpf, 1)
	cpf = binary.LittleEndian.AppendUint16(cpf, 0x0100) // Communications service
	cpf = binary.LittleEndian.AppendUint16(cpf, uint16(len(item)))
	cpf = append(cpf, item...)
	return cpf
}

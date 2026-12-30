package ics

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const s7IdleTimeout = 30 * time.Second

func (t *Twin) handleS7commTCP(ctx context.Context, conn net.Conn) error {
	var tpkt [4]byte
	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = conn.SetReadDeadline(time.Now().Add(s7IdleTimeout))
		if _, err := io.ReadFull(conn, tpkt[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil
			}
			return err
		}

		// TPKT version must be 0x03, reserved 0x00.
		if tpkt[0] != 0x03 || tpkt[1] != 0x00 {
			return nil
		}
		totalLen := int(binary.BigEndian.Uint16(tpkt[2:4]))
		if totalLen < 7 || totalLen > 4096 {
			return nil
		}

		payload := make([]byte, totalLen-4)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return nil
		}

		respPayload := t.processISOTPKTPayload(ctx, payload, remoteAddrString(conn))
		if len(respPayload) == 0 {
			continue
		}

		out := make([]byte, 4+len(respPayload))
		out[0] = 0x03
		out[1] = 0x00
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		copy(out[4:], respPayload)

		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write(out); err != nil {
			return err
		}
	}
}

func (t *Twin) processISOTPKTPayload(ctx context.Context, payload []byte, remote string) []byte {
	if len(payload) < 2 {
		return nil
	}
	cotpLI := int(payload[0])
	if 1+cotpLI > len(payload) {
		return nil
	}
	pduType := payload[1]

	switch pduType & 0xF0 {
	case 0xE0: // COTP Connection Request (CR) -> Connection Confirm (CC, 0xD0)
		return buildCOTPConfirm(payload[:1+cotpLI])

	case 0xF0: // COTP Data TPDU (DT) carrying S7comm PDU
		s7Offset := 1 + cotpLI
		if s7Offset >= len(payload) {
			return nil
		}
		s7Resp := t.processS7commPDU(ctx, payload[s7Offset:], remote)
		if len(s7Resp) == 0 {
			return nil
		}
		// Prepend COTP DT header (LI=2, PDU=0xF0, EOT=0x80).
		out := make([]byte, 3+len(s7Resp))
		out[0] = 0x02
		out[1] = 0xF0
		out[2] = 0x80
		copy(out[3:], s7Resp)
		return out

	default:
		return nil
	}
}

func buildCOTPConfirm(cr []byte) []byte {
	var srcRef [2]byte
	if len(cr) >= 6 {
		srcRef[0] = cr[4]
		srcRef[1] = cr[5]
	}

	srcTSAP := []byte{0x01, 0x00}
	dstTSAP := []byte{0x01, 0x02}
	tpduSize := byte(0x0A) // 1024 bytes

	// Parse optional COTP CR parameters starting at offset 7.
	for i := 7; i+2 <= len(cr); {
		code := cr[i]
		plen := int(cr[i+1])
		if i+2+plen > len(cr) {
			break
		}
		pval := cr[i+2 : i+2+plen]
		switch code {
		case 0xC0:
			if len(pval) == 1 && pval[0] > 0 {
				tpduSize = pval[0]
			}
		case 0xC1:
			if len(pval) > 0 {
				srcTSAP = append([]byte(nil), pval...)
			}
		case 0xC2:
			if len(pval) > 0 {
				dstTSAP = append([]byte(nil), pval...)
			}
		}
		i += 2 + plen
	}

	cc := []byte{
		0x00,      // placeholder for LI
		0xD0,      // COTP CC
		srcRef[0], // Destination reference = client's source reference
		srcRef[1],
		0x00, 0x01, // Server source reference
		0x00,             // Class 0
		0xC0, 0x01, tpduSize,
	}
	cc = append(cc, 0xC1, byte(len(srcTSAP)))
	cc = append(cc, srcTSAP...)
	cc = append(cc, 0xC2, byte(len(dstTSAP)))
	cc = append(cc, dstTSAP...)
	cc[0] = byte(len(cc) - 1)
	return cc
}

func (t *Twin) processS7commPDU(ctx context.Context, s7 []byte, remote string) []byte {
	if len(s7) < 10 || s7[0] != 0x32 {
		return nil
	}
	rosctr := s7[1]
	pduRef := binary.BigEndian.Uint16(s7[4:6])
	paramLen := int(binary.BigEndian.Uint16(s7[6:8]))
	dataLen := int(binary.BigEndian.Uint16(s7[8:10]))

	if 10+paramLen+dataLen > len(s7) {
		return nil
	}
	params := s7[10 : 10+paramLen]
	data := s7[10+paramLen : 10+paramLen+dataLen]

	switch rosctr {
	case 0x01: // Job
		if len(params) == 0 {
			return nil
		}
		switch params[0] {
		case 0xF0: // Setup Communication -> Ack-Data (0x32 0x03)
			negPDU := uint16(480)
			if len(params) >= 8 {
				reqPDU := binary.BigEndian.Uint16(params[6:8])
				if reqPDU > 0 && reqPDU < negPDU {
					negPDU = reqPDU
				}
			}
			resp := make([]byte, 12+8)
			resp[0] = 0x32
			resp[1] = 0x03 // Ack-Data
			binary.BigEndian.PutUint16(resp[4:6], pduRef)
			binary.BigEndian.PutUint16(resp[6:8], 8) // param len
			binary.BigEndian.PutUint16(resp[8:10], 0)
			// Error class & code = 0x00, 0x00
			resp[12] = 0xF0 // Setup Communication
			resp[13] = 0x00
			binary.BigEndian.PutUint16(resp[14:16], 1) // Max AmQ calling
			binary.BigEndian.PutUint16(resp[16:18], 1) // Max AmQ called
			binary.BigEndian.PutUint16(resp[18:20], negPDU)
			return resp

		case 0x29: // PLC Stop
			t.mu.Lock()
			st := t.loadStateLocked(ctx)
			prevMode := st.Mode
			st.Mode = ModeStop
			_ = t.saveStateLocked(ctx, st)
			t.mu.Unlock()

			t.emitTelemetry("ics", "warn", "s7comm",
				fmt.Sprintf("S7comm PLC Stop command received (mode %s -> STOP)", prevMode),
				map[string]any{
					"function":      "plc_stop",
					"previous_mode": prevMode,
					"new_mode":      ModeStop,
					"remote_addr":   remote,
				})
			resp := make([]byte, 13)
			resp[0] = 0x32
			resp[1] = 0x03
			binary.BigEndian.PutUint16(resp[4:6], pduRef)
			binary.BigEndian.PutUint16(resp[6:8], 1)
			resp[12] = 0x29
			return resp

		case 0x28: // PLC Control / PI Service
			resp := make([]byte, 13)
			resp[0] = 0x32
			resp[1] = 0x03
			binary.BigEndian.PutUint16(resp[4:6], pduRef)
			binary.BigEndian.PutUint16(resp[6:8], 1)
			resp[12] = 0x28
			return resp

		default:
			// Return Ack-Data with function not supported error class 0x81 / code 0x04.
			resp := make([]byte, 12)
			resp[0] = 0x32
			resp[1] = 0x03
			binary.BigEndian.PutUint16(resp[4:6], pduRef)
			resp[10] = 0x81
			resp[11] = 0x04
			return resp
		}

	case 0x07: // Userdata (Read SZL CPU info)
		return t.handleS7Userdata(ctx, pduRef, params, data)

	default:
		return nil
	}
}

func (t *Twin) handleS7Userdata(ctx context.Context, pduRef uint16, params, data []byte) []byte {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	p := st.effectiveProfile()
	seqNum := byte(0x00)
	if len(params) >= 8 {
		seqNum = params[7]
	}

	szlID := uint16(0x0011)
	szlIndex := uint16(0x0001)
	if len(data) >= 8 {
		szlID = binary.BigEndian.Uint16(data[4:6])
		szlIndex = binary.BigEndian.Uint16(data[6:8])
	}

	var recLen uint16
	var records [][]byte

	switch szlID {
	case 0x0011: // Module Identification (Order Number, HW, FW)
		recLen = 28
		records = [][]byte{
			buildSZL0011Record(0x0001, st.OrderNumber, uint16(p.MajorRev), uint16(p.MinorRev)),
			buildSZL0011Record(0x0006, st.OrderNumber, uint16(p.MajorRev), 0x0000),
			buildSZL0011Record(0x0007, st.OrderNumber, uint16(p.MajorRev), uint16(p.MinorRev)),
		}
	case 0x001C: // Component Identification (PLC Name, Module Name, Plant ID, Serial, Copyright)
		recLen = 34
		copyright := "Original Siemens Equipment"
		if st.Profile != ProfileSiemensS71500 {
			copyright = "Original " + st.VendorName + " Equipment"
		}
		records = [][]byte{
			buildSZL001CRecord(0x0001, st.Hostname),
			buildSZL001CRecord(0x0002, st.Model),
			buildSZL001CRecord(0x0003, st.PlantID),
			buildSZL001CRecord(0x0004, copyright),
			buildSZL001CRecord(0x0005, st.Serial),
			buildSZL001CRecord(0x0007, st.ProductCode),
			buildSZL001CRecord(0x000A, st.VendorName),
			buildSZL001CRecord(0x000B, st.SNMP.SysLocation),
		}
	default:
		recLen = 0
		records = nil
	}

	szlPayloadLen := 8 + int(recLen)*len(records)
	respData := make([]byte, 4+szlPayloadLen)
	respData[0] = 0xFF // Return code: Success
	respData[1] = 0x09 // Transport size: Octet string
	binary.BigEndian.PutUint16(respData[2:4], uint16(szlPayloadLen))
	binary.BigEndian.PutUint16(respData[4:6], szlID)
	binary.BigEndian.PutUint16(respData[6:8], szlIndex)
	binary.BigEndian.PutUint16(respData[8:10], recLen)
	binary.BigEndian.PutUint16(respData[10:12], uint16(len(records)))

	off := 12
	for _, rec := range records {
		copy(respData[off:], rec)
		off += len(rec)
	}

	respParams := []byte{
		0x00, 0x01, 0x12, // Parameter head
		0x08,   // Parameter length following
		0x12,   // Method: response
		0x84,   // Type=Response (8) | Group=CPU functions (4)
		0x01,   // Subfunction: Read SZL
		seqNum, // Sequence number
		0x00,   // Data unit reference number
		0x00,   // Last data unit (yes)
		0x00, 0x00, // Error code = 0
	}

	resp := make([]byte, 10+len(respParams)+len(respData))
	resp[0] = 0x32
	resp[1] = 0x07 // Userdata
	binary.BigEndian.PutUint16(resp[4:6], pduRef)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(respParams)))
	binary.BigEndian.PutUint16(resp[8:10], uint16(len(respData)))
	copy(resp[10:], respParams)
	copy(resp[10+len(respParams):], respData)
	return resp
}

func buildSZL0011Record(index uint16, orderNum string, major, minor uint16) []byte {
	rec := make([]byte, 28)
	binary.BigEndian.PutUint16(rec[0:2], index)
	// Order number field is 20 bytes, space-padded ASCII per S7comm SZL 0x0011.
	for i := 2; i < 22; i++ {
		rec[i] = ' '
	}
	copy(rec[2:22], []byte(orderNum))
	// Bytes 22..23 reserved (0x0000), bytes 24..25 major/bgtype, bytes 26..27 version
	binary.BigEndian.PutUint16(rec[24:26], major)
	binary.BigEndian.PutUint16(rec[26:28], minor)
	return rec
}

func buildSZL001CRecord(index uint16, text string) []byte {
	rec := make([]byte, 34)
	binary.BigEndian.PutUint16(rec[0:2], index)
	copy(rec[2:34], []byte(text))
	return rec
}

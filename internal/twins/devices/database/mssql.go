package database

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

const (
	tdsPacketSQLBatch  byte = 0x01
	tdsPacketResponse  byte = 0x04
	tdsPacketTDS7Login byte = 0x10
	tdsPacketPreLogin  byte = 0x12

	tdsStatusEOM byte = 0x01

	tdsPreLoginVersion    byte = 0x00
	tdsPreLoginEncryption byte = 0x01
	tdsPreLoginInstOpt    byte = 0x02
	tdsPreLoginThreadID   byte = 0x03
	tdsPreLoginMARS       byte = 0x04
	tdsPreLoginTerminator byte = 0xFF

	tdsEncryptNotSup byte = 0x02
)

func (t *Twin) handleMSSQLConn(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return nil
	}
	defer conn.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	for {
		pktType, payload, err := readTDSPacket(conn)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		switch pktType {
		case tdsPacketPreLogin:
			t.mu.Lock()
			st := t.loadStateLocked(ctx)
			ver := st.Version
			t.mu.Unlock()

			major, minor, build := parseMSSQLVersion(ver)
			resp := buildTDSPreLoginResponse(major, minor, build)
			if _, err := conn.Write(resp); err != nil {
				return err
			}

		case tdsPacketTDS7Login:
			// Basic TDS7 Login response: emit auth failure telemetry and return SQL Server error 18456
			// unless auth is disabled, so clients proceeding past Pre-Login receive a valid TDS error token.
			t.mu.Lock()
			st := t.loadStateLocked(ctx)
			authReq := st.isAuthRequired()
			serverName := st.Hostname
			t.mu.Unlock()

			_ = payload
			if authReq {
				t.emitEvent("warn", "mssql", "MSSQL TDS7 login rejected (error 18456)", map[string]any{
					"remote": connRemoteAddr(conn),
				})
				errPkt := buildTDSErrorResponse(18456, 1, 14, "Login failed for user.", serverName)
				_, _ = conn.Write(errPkt)
				return nil
			}
			donePkt := buildTDSDoneResponse(0x0000)
			if _, err := conn.Write(donePkt); err != nil {
				return err
			}

		default:
			return nil
		}
	}
}

func readTDSPacket(r io.Reader) (byte, []byte, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	pktType := hdr[0]
	pktLen := binary.BigEndian.Uint16(hdr[2:4])
	if pktLen < 8 {
		return 0, nil, fmt.Errorf("invalid TDS packet length %d", pktLen)
	}
	payload := make([]byte, int(pktLen)-8)
	if len(payload) > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return pktType, payload, nil
}

func parseMSSQLVersion(v string) (major, minor byte, build uint16) {
	major, minor, build = 16, 0, 1000
	parts := strings.Split(strings.TrimSpace(v), ".")
	if len(parts) >= 1 {
		if n, err := strconv.Atoi(parts[0]); err == nil && n >= 0 && n <= 255 {
			major = byte(n)
		}
	}
	if len(parts) >= 2 {
		if n, err := strconv.Atoi(parts[1]); err == nil && n >= 0 && n <= 255 {
			minor = byte(n)
		}
	}
	if len(parts) >= 3 {
		if n, err := strconv.Atoi(parts[2]); err == nil && n >= 0 && n <= 65535 {
			build = uint16(n)
		}
	}
	return major, minor, build
}

// buildTDSPreLoginResponse constructs a spec-compliant MS-TDS Pre-Login response packet
// advertising SQL Server version (default 16.0.1000 for SQL Server 2022).
func buildTDSPreLoginResponse(major, minor byte, build uint16) []byte {
	// 5 option headers (5 bytes each) + 1 terminator byte = 26 bytes before option data.
	const optHeaderLen = 5*5 + 1

	versionOff := uint16(optHeaderLen) // len 6
	encryptOff := versionOff + 6       // len 1
	instOptOff := encryptOff + 1       // len 1
	threadIDOff := instOptOff + 1      // len 0 (server sends 0-length THREADID per MS-TDS)
	marsOff := threadIDOff + 0         // len 1

	payloadLen := int(marsOff) + 1
	totalLen := 8 + payloadLen
	pkt := make([]byte, totalLen)

	// 8-byte TDS header.
	pkt[0] = tdsPacketResponse
	pkt[1] = tdsStatusEOM
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], 0) // SPID
	pkt[6] = 1                              // PacketID
	pkt[7] = 0                              // Window

	p := pkt[8:]
	writeOpt := func(idx int, tok byte, off, length uint16) {
		base := idx * 5
		p[base] = tok
		binary.BigEndian.PutUint16(p[base+1:base+3], off)
		binary.BigEndian.PutUint16(p[base+3:base+5], length)
	}

	writeOpt(0, tdsPreLoginVersion, versionOff, 6)
	writeOpt(1, tdsPreLoginEncryption, encryptOff, 1)
	writeOpt(2, tdsPreLoginInstOpt, instOptOff, 1)
	writeOpt(3, tdsPreLoginThreadID, threadIDOff, 0)
	writeOpt(4, tdsPreLoginMARS, marsOff, 1)
	p[25] = tdsPreLoginTerminator

	// VERSION payload: UL_VERSION (major, minor, build BE) + US_SUBBUILD (0x0000).
	p[versionOff] = major
	p[versionOff+1] = minor
	binary.BigEndian.PutUint16(p[versionOff+2:versionOff+4], build)
	binary.BigEndian.PutUint16(p[versionOff+4:versionOff+6], 0)

	// ENCRYPTION: ENCRYPT_NOT_SUP (0x02).
	p[encryptOff] = tdsEncryptNotSup
	// INSTOPT: empty NUL-terminated instance name.
	p[instOptOff] = 0x00
	// MARS: off.
	p[marsOff] = 0x00

	return pkt
}

func buildTDSErrorResponse(errNum uint32, state, class byte, msg, server string) []byte {
	msgUTF16 := encodeUTF16LE(msg)
	srvUTF16 := encodeUTF16LE(server)

	// ERROR token (0xAA) + uint16 LE length + body + DONE token (0xFD, 8 bytes).
	errBodyLen := 4 + 1 + 1 + 2 + len(msgUTF16) + 1 + len(srvUTF16) + 1 + 4
	payload := make([]byte, 0, 3+errBodyLen+9)
	payload = append(payload, 0xAA)
	payload = binary.LittleEndian.AppendUint16(payload, uint16(errBodyLen))
	payload = binary.LittleEndian.AppendUint32(payload, errNum)
	payload = append(payload, state, class)
	payload = binary.LittleEndian.AppendUint16(payload, uint16(len(msg)))
	payload = append(payload, msgUTF16...)
	payload = append(payload, byte(len(server)))
	payload = append(payload, srvUTF16...)
	payload = append(payload, 0) // proc name len = 0
	payload = binary.LittleEndian.AppendUint32(payload, 1)

	// DONE token (0xFD) with DONE_ERROR (0x0002).
	payload = append(payload, 0xFD)
	payload = binary.LittleEndian.AppendUint16(payload, 0x0002)
	payload = binary.LittleEndian.AppendUint16(payload, 0)
	payload = binary.LittleEndian.AppendUint32(payload, 0)

	return wrapTDSResponse(payload)
}

func buildTDSDoneResponse(status uint16) []byte {
	payload := make([]byte, 0, 9)
	payload = append(payload, 0xFD)
	payload = binary.LittleEndian.AppendUint16(payload, status)
	payload = binary.LittleEndian.AppendUint16(payload, 0)
	payload = binary.LittleEndian.AppendUint32(payload, 0)
	return wrapTDSResponse(payload)
}

func wrapTDSResponse(payload []byte) []byte {
	totalLen := 8 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = tdsPacketResponse
	pkt[1] = tdsStatusEOM
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[6] = 1
	copy(pkt[8:], payload)
	return pkt
}

func encodeUTF16LE(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for _, r := range s {
		out = binary.LittleEndian.AppendUint16(out, uint16(r))
	}
	return out
}

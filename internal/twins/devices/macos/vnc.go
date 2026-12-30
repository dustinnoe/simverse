package macos

import (
	"bytes"
	"context"
	"crypto/des"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
)

const (
	rfbServerVersion = "RFB 003.889\n"

	rfbSecNone    byte = 1
	rfbSecVNCAuth byte = 2
	rfbSecAppleDH byte = 30
)

// HandleCustomTCP handles Apple Remote Desktop / Screen Sharing (VNC) on TCP :5900.
func (t *Twin) HandleCustomTCP(ctx context.Context, port uint16, conn net.Conn) error {
	if port != 5900 {
		return conn.Close()
	}
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	if !st.VNCEnabled {
		return conn.Close()
	}
	return t.serveVNC(ctx, conn, st)
}

func (t *Twin) serveVNC(ctx context.Context, conn net.Conn, st DeviceState) error {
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

	remoteAddr := ""
	if conn.RemoteAddr() != nil {
		remoteAddr = conn.RemoteAddr().String()
	}

	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// 1. ProtocolVersion handshake: emit macOS Screen Sharing RFB 003.889 banner.
	if _, err := io.WriteString(conn, rfbServerVersion); err != nil {
		return err
	}

	clientVerBuf := make([]byte, 12)
	if _, err := io.ReadFull(conn, clientVerBuf); err != nil {
		// Banner grabbers often disconnect immediately after reading RFB 003.889.
		return nil
	}
	clientVer := string(clientVerBuf)
	if !strings.HasPrefix(clientVer, "RFB ") {
		return fmt.Errorf("invalid RFB client version %q", clientVer)
	}

	// Legacy RFB 3.3 uses a 4-byte server-selected security type rather than a client choice list.
	if strings.HasPrefix(clientVer, "RFB 003.003") {
		secType := uint32(rfbSecVNCAuth)
		if st.VNCAllowNone {
			secType = uint32(rfbSecNone)
		}
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], secType)
		if _, err := conn.Write(hdr[:]); err != nil {
			return err
		}
		if secType == uint32(rfbSecVNCAuth) {
			ok, err := t.handleVNCAuth(conn, st.VNCPassword, remoteAddr, false)
			if err != nil || !ok {
				return err
			}
		} else {
			t.emitTelemetry("auth", "info", "vnc", "VNC session authenticated (none)", map[string]any{
				"remote_addr": remoteAddr,
				"method":      "none",
			})
		}
		return t.handleVNCInit(conn, st)
	}

	// 2. Security handshake (RFB 3.7 / 3.8 / 3.889).
	secTypes := []byte{rfbSecAppleDH, rfbSecVNCAuth}
	if st.VNCAllowNone {
		secTypes = []byte{rfbSecNone, rfbSecVNCAuth, rfbSecAppleDH}
	}
	secMsg := make([]byte, 1+len(secTypes))
	secMsg[0] = byte(len(secTypes))
	copy(secMsg[1:], secTypes)
	if _, err := conn.Write(secMsg); err != nil {
		return err
	}

	var chosen [1]byte
	if _, err := io.ReadFull(conn, chosen[:]); err != nil {
		return nil
	}

	allowed := false
	for _, stype := range secTypes {
		if stype == chosen[0] {
			allowed = true
			break
		}
	}
	if !allowed {
		t.emitTelemetry("auth", "warn", "vnc", fmt.Sprintf("VNC unsupported security type %d", chosen[0]), map[string]any{
			"remote_addr":   remoteAddr,
			"security_type": int(chosen[0]),
		})
		_ = writeRFBSecurityFailure(conn, "Unsupported security type")
		return nil
	}

	switch chosen[0] {
	case rfbSecNone:
		if err := writeRFBSecurityOK(conn); err != nil {
			return err
		}
		t.emitTelemetry("auth", "info", "vnc", "VNC session authenticated (none)", map[string]any{
			"remote_addr": remoteAddr,
			"method":      "none",
		})
		return t.handleVNCInit(conn, st)

	case rfbSecVNCAuth:
		ok, err := t.handleVNCAuth(conn, st.VNCPassword, remoteAddr, true)
		if err != nil || !ok {
			return err
		}
		return t.handleVNCInit(conn, st)

	case rfbSecAppleDH:
		// Apple Diffie-Hellman (type 30): server sends generator (u16), keyLength (u16),
		// prime (keyLength bytes), and server public key (keyLength bytes).
		const keyLen = 128
		payload := make([]byte, 4+keyLen*2)
		binary.BigEndian.PutUint16(payload[0:2], 2)
		binary.BigEndian.PutUint16(payload[2:4], keyLen)
		_, _ = rand.Read(payload[4:])
		payload[4] |= 0x80
		payload[4+keyLen-1] |= 0x01
		if _, err := conn.Write(payload); err != nil {
			return err
		}
		// Read encrypted credentials + client public key (128 + keyLen bytes) if client proceeds.
		clientReply := make([]byte, 128+keyLen)
		if _, err := io.ReadFull(conn, clientReply); err != nil {
			return nil
		}
		t.emitTelemetry("auth", "warn", "vnc", "Apple Remote Desktop DH authentication failed", map[string]any{
			"remote_addr": remoteAddr,
			"method":      "apple_dh",
		})
		_ = writeRFBSecurityFailure(conn, "Authentication failed")
		return nil
	}

	return nil
}

func (t *Twin) handleVNCAuth(conn net.Conn, expectedPassword, remoteAddr string, includeReason bool) (bool, error) {
	var challenge [16]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return false, err
	}
	if _, err := conn.Write(challenge[:]); err != nil {
		return false, err
	}

	var response [16]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return false, nil
	}

	expected, err := vncDESEncrypt(challenge[:], expectedPassword)
	if err != nil {
		return false, err
	}
	if !bytes.Equal(response[:], expected) {
		t.emitTelemetry("auth", "warn", "vnc", "VNC password authentication failed", map[string]any{
			"remote_addr": remoteAddr,
			"method":      "vnc_auth",
		})
		if includeReason {
			_ = writeRFBSecurityFailure(conn, "Authentication failed")
		} else {
			var fail [4]byte
			binary.BigEndian.PutUint32(fail[:], 1)
			_, _ = conn.Write(fail[:])
		}
		return false, nil
	}

	if err := writeRFBSecurityOK(conn); err != nil {
		return false, err
	}
	t.emitTelemetry("auth", "info", "vnc", "VNC password authentication succeeded", map[string]any{
		"remote_addr": remoteAddr,
		"method":      "vnc_auth",
	})
	return true, nil
}

func (t *Twin) handleVNCInit(conn net.Conn, st DeviceState) error {
	// ClientInit: 1-byte shared flag.
	var clientInit [1]byte
	if _, err := io.ReadFull(conn, clientInit[:]); err != nil {
		return nil
	}

	desktopName := st.ComputerName
	if desktopName == "" {
		desktopName = st.Hostname
	}
	nameBytes := []byte(desktopName)

	// ServerInit: width(2) + height(2) + pixelFormat(16) + nameLen(4) + name.
	buf := make([]byte, 24+len(nameBytes))
	binary.BigEndian.PutUint16(buf[0:2], 1920)
	binary.BigEndian.PutUint16(buf[2:4], 1080)
	// PixelFormat: 32 bpp, depth 24, big-endian 0, true-color 1, R/G/B max 255, shifts 16/8/0.
	buf[4] = 32
	buf[5] = 24
	buf[6] = 0
	buf[7] = 1
	binary.BigEndian.PutUint16(buf[8:10], 255)
	binary.BigEndian.PutUint16(buf[10:12], 255)
	binary.BigEndian.PutUint16(buf[12:14], 255)
	buf[14] = 16
	buf[15] = 8
	buf[16] = 0
	binary.BigEndian.PutUint32(buf[20:24], uint32(len(nameBytes)))
	copy(buf[24:], nameBytes)

	if _, err := conn.Write(buf); err != nil {
		return err
	}
	return nil
}

func writeRFBSecurityOK(w io.Writer) error {
	var ok [4]byte
	_, err := w.Write(ok[:])
	return err
}

func writeRFBSecurityFailure(w io.Writer, reason string) error {
	msg := make([]byte, 8+len(reason))
	binary.BigEndian.PutUint32(msg[0:4], 1)
	binary.BigEndian.PutUint32(msg[4:8], uint32(len(reason)))
	copy(msg[8:], reason)
	_, err := w.Write(msg)
	return err
}

// vncDESEncrypt computes the RFB VNC Authentication DES-ECB response over a 16-byte challenge.
// RFB reverses the bit order of each byte in the 8-byte DES key.
func vncDESEncrypt(challenge []byte, password string) ([]byte, error) {
	var key [8]byte
	copy(key[:], []byte(password))
	for i := range key {
		key[i] = reverseBits(key[i])
	}
	block, err := des.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	block.Encrypt(out[0:8], challenge[0:8])
	block.Encrypt(out[8:16], challenge[8:16])
	return out, nil
}

func reverseBits(b byte) byte {
	var r byte
	for i := 0; i < 8; i++ {
		r = (r << 1) | (b & 1)
		b >>= 1
	}
	return r
}

// Ensure compile-time check against core.TelemetryEvent usage.
var _ core.TelemetryEvent

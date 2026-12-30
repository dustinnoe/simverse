package database

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

const (
	mysqlClientLongPassword       uint32 = 0x00000001
	mysqlClientFoundRows          uint32 = 0x00000002
	mysqlClientLongFlag           uint32 = 0x00000004
	mysqlClientConnectWithDB      uint32 = 0x00000008
	mysqlClientProtocol41         uint32 = 0x00000200
	mysqlClientTransactions       uint32 = 0x00002000
	mysqlClientSecureConnection   uint32 = 0x00008000
	mysqlClientPluginAuth         uint32 = 0x00080000
	mysqlClientPluginAuthLenEnc   uint32 = 0x00200000
	mysqlServerStatusAutocommit   uint16 = 0x0002
	mysqlTypeVarString            byte   = 0xFD
	mysqlCharsetUTF8GeneralCI     byte   = 0x21

	mysqlComQuit   byte = 0x01
	mysqlComInitDB byte = 0x02
	mysqlComQuery  byte = 0x03
	mysqlComPing   byte = 0x0E
)

func (t *Twin) handleMySQLConn(ctx context.Context, conn net.Conn) error {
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

	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	serverVersion := st.Version
	authRequired := st.isAuthRequired()
	expectedUser := st.Username
	expectedPass := st.Password
	currentDB := st.Database
	t.mu.Unlock()

	connID := t.connSeq.Add(1)
	salt := generateMySQLSalt()

	// 1. Send Initial Handshake v10 (seq = 0).
	handshake := buildMySQLHandshakeV10(serverVersion, connID, salt)
	if err := mysqlWritePacket(w, 0, handshake); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}

	// 2. Read HandshakeResponse41 (seq = 1).
	respPayload, seq, err := mysqlReadPacket(r)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			return nil
		}
		return err
	}
	resp, err := parseMySQLHandshakeResponse41(respPayload)
	if err != nil {
		_ = mysqlWriteERR(w, seq+1, 1043, "08S01", "Bad handshake")
		_ = w.Flush()
		return nil
	}
	if resp.Database != "" {
		currentDB = resp.Database
	}

	// 3. Validate credentials.
	if authRequired {
		userOK := expectedUser == "" || resp.Username == expectedUser
		passOK := verifyMySQLPassword(expectedPass, salt, resp.AuthResponse)
		if !userOK || !passOK {
			t.emitEvent("warn", "mysql", fmt.Sprintf("MySQL authentication failed for user %q", resp.Username), map[string]any{
				"user":     resp.Username,
				"database": currentDB,
				"remote":   connRemoteAddr(conn),
			})
			_ = mysqlWriteERR(w, seq+1, 1045, "28000", fmt.Sprintf("Access denied for user '%s'@'%s' (using password: YES)", resp.Username, connRemoteAddr(conn)))
			_ = w.Flush()
			return nil
		}
	}

	// Send OK packet to complete handshake.
	if err := mysqlWriteOK(w, seq+1, 0, 0); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}

	// 4. Command Phase loop.
	for {
		pkt, reqSeq, err := mysqlReadPacket(r)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if len(pkt) == 0 {
			continue
		}
		cmd := pkt[0]
		outSeq := reqSeq + 1

		switch cmd {
		case mysqlComQuit:
			return nil
		case mysqlComPing:
			if err := mysqlWriteOK(w, outSeq, 0, 0); err != nil {
				return err
			}
			if err := w.Flush(); err != nil {
				return err
			}
		case mysqlComInitDB:
			currentDB = strings.TrimSpace(string(pkt[1:]))
			if err := mysqlWriteOK(w, outSeq, 0, 0); err != nil {
				return err
			}
			if err := w.Flush(); err != nil {
				return err
			}
		case mysqlComQuery:
			query := string(pkt[1:])
			if err := t.handleMySQLQuery(ctx, w, outSeq, &currentDB, resp.Username, connRemoteAddr(conn), query); err != nil {
				return err
			}
		default:
			if err := mysqlWriteERR(w, outSeq, 1047, "08S01", fmt.Sprintf("Unknown command 0x%02x", cmd)); err != nil {
				return err
			}
			if err := w.Flush(); err != nil {
				return err
			}
		}
	}
}

func (t *Twin) handleMySQLQuery(ctx context.Context, w *bufio.Writer, seq byte, currentDB *string, user, remote, query string) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	res, execErr := executeSQL(&st, "mysql", *currentDB, query)
	if execErr == nil {
		if res.CommandTag == "USE" && st.Database != "" {
			*currentDB = st.Database
		}
		if res.Mutated {
			_ = t.saveStateLocked(ctx, st)
		}
	}
	t.mu.Unlock()

	if execErr != nil {
		code := uint16(1064)
		state := "42000"
		if strings.Contains(execErr.Error(), "does not exist") {
			code = 1146
			state = "42S02"
		}
		if err := mysqlWriteERR(w, seq, code, state, execErr.Error()); err != nil {
			return err
		}
		return w.Flush()
	}

	if res.Destructive {
		t.emitEvent("warn", "mysql", res.EventDetail, map[string]any{
			"user":     user,
			"database": *currentDB,
			"action":   res.EventAction,
			"table":    res.TableName,
			"rows":     res.AffectedRows,
			"remote":   remote,
		})
	} else if res.Mutated && res.EventAction == "create_table" {
		t.emitEvent("info", "mysql", res.EventDetail, map[string]any{
			"user":     user,
			"database": *currentDB,
			"action":   res.EventAction,
			"table":    res.TableName,
			"remote":   remote,
		})
	}

	if len(res.Columns) == 0 {
		if err := mysqlWriteOK(w, seq, res.AffectedRows, 0); err != nil {
			return err
		}
		return w.Flush()
	}

	// 1. Column count packet.
	var colCountBuf bytes.Buffer
	mysqlWriteLenEncInt(&colCountBuf, uint64(len(res.Columns)))
	if err := mysqlWritePacket(w, seq, colCountBuf.Bytes()); err != nil {
		return err
	}
	seq++

	// 2. Column definition packets.
	for _, col := range res.Columns {
		pkt := buildMySQLColumnDef(*currentDB, res.TableName, col)
		if err := mysqlWritePacket(w, seq, pkt); err != nil {
			return err
		}
		seq++
	}

	// 3. EOF packet after column definitions.
	if err := mysqlWriteEOF(w, seq); err != nil {
		return err
	}
	seq++

	// 4. Resultset rows.
	for _, row := range res.Rows {
		var rowBuf bytes.Buffer
		for _, cell := range row {
			if cell.Null {
				rowBuf.WriteByte(0xFB)
			} else {
				mysqlWriteLenEncString(&rowBuf, cell.Value)
			}
		}
		if err := mysqlWritePacket(w, seq, rowBuf.Bytes()); err != nil {
			return err
		}
		seq++
	}

	// 5. Trailing EOF packet.
	if err := mysqlWriteEOF(w, seq); err != nil {
		return err
	}
	return w.Flush()
}

func generateMySQLSalt() []byte {
	salt := make([]byte, 20)
	_, _ = rand.Read(salt)
	// Avoid null bytes in MySQL auth plugin data.
	for i := range salt {
		if salt[i] == 0 {
			salt[i] = 0x21 + byte(i)
		}
	}
	return salt
}

func buildMySQLHandshakeV10(serverVersion string, connID uint32, salt []byte) []byte {
	var buf bytes.Buffer
	caps := mysqlClientLongPassword |
		mysqlClientFoundRows |
		mysqlClientLongFlag |
		mysqlClientConnectWithDB |
		mysqlClientProtocol41 |
		mysqlClientTransactions |
		mysqlClientSecureConnection |
		mysqlClientPluginAuth

	// protocol_version = 10
	buf.WriteByte(0x0a)
	// server_version\0
	buf.WriteString(serverVersion)
	buf.WriteByte(0x00)
	// connection_id (uint32 LE)
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], connID)
	buf.Write(u32[:])
	// auth_plugin_data_part_1 (8 bytes)
	buf.Write(salt[:8])
	// filler
	buf.WriteByte(0x00)
	// capability_flags_1 (lower 2 bytes)
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], uint16(caps&0xFFFF))
	buf.Write(u16[:])
	// character_set
	buf.WriteByte(mysqlCharsetUTF8GeneralCI)
	// status_flags
	binary.LittleEndian.PutUint16(u16[:], mysqlServerStatusAutocommit)
	buf.Write(u16[:])
	// capability_flags_2 (upper 2 bytes)
	binary.LittleEndian.PutUint16(u16[:], uint16((caps>>16)&0xFFFF))
	buf.Write(u16[:])
	// auth_plugin_data_len (21 = 20 bytes salt + 1 NUL)
	buf.WriteByte(21)
	// reserved (10 zero bytes)
	buf.Write(make([]byte, 10))
	// auth_plugin_data_part_2 (12 bytes + 1 NUL)
	buf.Write(salt[8:20])
	buf.WriteByte(0x00)
	// auth_plugin_name
	buf.WriteString("mysql_native_password")
	buf.WriteByte(0x00)
	return buf.Bytes()
}

type mysqlHandshakeResp41 struct {
	ClientFlags  uint32
	MaxPacket    uint32
	Charset      byte
	Username     string
	AuthResponse []byte
	Database     string
	AuthPlugin   string
}

func parseMySQLHandshakeResponse41(data []byte) (mysqlHandshakeResp41, error) {
	var resp mysqlHandshakeResp41
	if len(data) < 32 {
		return resp, fmt.Errorf("short handshake response (%d bytes)", len(data))
	}
	resp.ClientFlags = binary.LittleEndian.Uint32(data[0:4])
	resp.MaxPacket = binary.LittleEndian.Uint32(data[4:8])
	resp.Charset = data[8]
	pos := 32 // skip 23 reserved bytes

	// Null-terminated username.
	nul := bytes.IndexByte(data[pos:], 0)
	if nul < 0 {
		return resp, fmt.Errorf("missing username terminator")
	}
	resp.Username = string(data[pos : pos+nul])
	pos += nul + 1

	// Auth response.
	if resp.ClientFlags&mysqlClientPluginAuthLenEnc != 0 {
		authLen, n := mysqlReadLenEncInt(data[pos:])
		pos += n
		if pos+int(authLen) > len(data) {
			return resp, fmt.Errorf("truncated auth response")
		}
		resp.AuthResponse = append([]byte(nil), data[pos:pos+int(authLen)]...)
		pos += int(authLen)
	} else if resp.ClientFlags&mysqlClientSecureConnection != 0 {
		if pos >= len(data) {
			return resp, fmt.Errorf("missing auth length byte")
		}
		authLen := int(data[pos])
		pos++
		if pos+authLen > len(data) {
			return resp, fmt.Errorf("truncated auth response")
		}
		resp.AuthResponse = append([]byte(nil), data[pos:pos+authLen]...)
		pos += authLen
	} else if pos < len(data) {
		nul = bytes.IndexByte(data[pos:], 0)
		if nul < 0 {
			resp.AuthResponse = append([]byte(nil), data[pos:]...)
			pos = len(data)
		} else {
			resp.AuthResponse = append([]byte(nil), data[pos:pos+nul]...)
			pos += nul + 1
		}
	}

	// Optional database.
	if resp.ClientFlags&mysqlClientConnectWithDB != 0 && pos < len(data) {
		nul = bytes.IndexByte(data[pos:], 0)
		if nul >= 0 {
			resp.Database = string(data[pos : pos+nul])
			pos += nul + 1
		}
	}

	// Optional auth plugin name.
	if resp.ClientFlags&mysqlClientPluginAuth != 0 && pos < len(data) {
		nul = bytes.IndexByte(data[pos:], 0)
		if nul >= 0 {
			resp.AuthPlugin = string(data[pos : pos+nul])
		} else {
			resp.AuthPlugin = string(data[pos:])
		}
	}
	return resp, nil
}

// mysqlNativePasswordScramble computes SHA1(password) XOR SHA1(salt || SHA1(SHA1(password))).
func mysqlNativePasswordScramble(password string, salt []byte) []byte {
	if password == "" {
		return nil
	}
	stage1 := sha1.Sum([]byte(password))
	stage2 := sha1.Sum(stage1[:])

	h := sha1.New()
	h.Write(salt)
	h.Write(stage2[:])
	scramble := h.Sum(nil)

	out := make([]byte, len(stage1))
	for i := range stage1 {
		out[i] = stage1[i] ^ scramble[i]
	}
	return out
}

func verifyMySQLPassword(expectedPass string, salt, supplied []byte) bool {
	if expectedPass == "" {
		return len(supplied) == 0
	}
	if len(supplied) == 0 {
		return false
	}
	// Accept standard mysql_native_password scramble or cleartext match.
	expectedScramble := mysqlNativePasswordScramble(expectedPass, salt)
	if bytes.Equal(supplied, expectedScramble) {
		return true
	}
	if string(bytes.TrimRight(supplied, "\x00")) == expectedPass {
		return true
	}
	return false
}

func buildMySQLColumnDef(schema, table, colName string) []byte {
	var buf bytes.Buffer
	mysqlWriteLenEncString(&buf, "def")
	mysqlWriteLenEncString(&buf, schema)
	mysqlWriteLenEncString(&buf, table)
	mysqlWriteLenEncString(&buf, table)
	mysqlWriteLenEncString(&buf, colName)
	mysqlWriteLenEncString(&buf, colName)
	buf.WriteByte(0x0c) // length of fixed-length fields
	// charset (utf8 = 0x21)
	buf.Write([]byte{mysqlCharsetUTF8GeneralCI, 0x00})
	// column length (uint32 LE = 255)
	buf.Write([]byte{0xFF, 0x00, 0x00, 0x00})
	// column type (MYSQL_TYPE_VAR_STRING)
	buf.WriteByte(mysqlTypeVarString)
	// flags (uint16 LE)
	buf.Write([]byte{0x00, 0x00})
	// decimals
	buf.WriteByte(0x00)
	// filler
	buf.Write([]byte{0x00, 0x00})
	return buf.Bytes()
}

func mysqlReadPacket(r io.Reader) ([]byte, byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, 0, err
	}
	length := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	seq := hdr[3]
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, seq, err
	}
	return payload, seq, nil
}

func mysqlWritePacket(w io.Writer, seq byte, payload []byte) error {
	length := len(payload)
	hdr := [4]byte{
		byte(length & 0xFF),
		byte((length >> 8) & 0xFF),
		byte((length >> 16) & 0xFF),
		seq,
	}
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func mysqlWriteOK(w io.Writer, seq byte, affectedRows, lastInsertID uint64) error {
	var buf bytes.Buffer
	buf.WriteByte(0x00) // OK header
	mysqlWriteLenEncInt(&buf, affectedRows)
	mysqlWriteLenEncInt(&buf, lastInsertID)
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], mysqlServerStatusAutocommit)
	buf.Write(u16[:])
	buf.Write([]byte{0x00, 0x00}) // warnings
	return mysqlWritePacket(w, seq, buf.Bytes())
}

func mysqlWriteEOF(w io.Writer, seq byte) error {
	pkt := [5]byte{0xFE, 0x00, 0x00, byte(mysqlServerStatusAutocommit & 0xFF), byte(mysqlServerStatusAutocommit >> 8)}
	return mysqlWritePacket(w, seq, pkt[:])
}

func mysqlWriteERR(w io.Writer, seq byte, code uint16, sqlState, message string) error {
	var buf bytes.Buffer
	buf.WriteByte(0xFF)
	var u16 [2]byte
	binary.LittleEndian.PutUint16(u16[:], code)
	buf.Write(u16[:])
	buf.WriteByte('#')
	if len(sqlState) != 5 {
		sqlState = "HY000"
	}
	buf.WriteString(sqlState)
	buf.WriteString(message)
	return mysqlWritePacket(w, seq, buf.Bytes())
}

func mysqlWriteLenEncInt(buf *bytes.Buffer, n uint64) {
	switch {
	case n < 251:
		buf.WriteByte(byte(n))
	case n < 1<<16:
		buf.WriteByte(0xFC)
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], uint16(n))
		buf.Write(b[:])
	case n < 1<<24:
		buf.WriteByte(0xFD)
		buf.Write([]byte{byte(n), byte(n >> 8), byte(n >> 16)})
	default:
		buf.WriteByte(0xFE)
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], n)
		buf.Write(b[:])
	}
}

func mysqlReadLenEncInt(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	switch b[0] {
	case 0xFC:
		if len(b) < 3 {
			return 0, len(b)
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), 3
	case 0xFD:
		if len(b) < 4 {
			return 0, len(b)
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4
	case 0xFE:
		if len(b) < 9 {
			return 0, len(b)
		}
		return binary.LittleEndian.Uint64(b[1:9]), 9
	default:
		return uint64(b[0]), 1
	}
}

func mysqlWriteLenEncString(buf *bytes.Buffer, s string) {
	mysqlWriteLenEncInt(buf, uint64(len(s)))
	buf.WriteString(s)
}

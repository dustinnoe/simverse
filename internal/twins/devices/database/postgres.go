package database

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

const (
	pgSSLRequestCode    uint32 = 80877103 // 0x04D2162F
	pgCancelRequestCode uint32 = 80877102 // 0x04D2162E
	pgProtocolV3        uint32 = 0x00030000
	pgTextOID           uint32 = 25
)

func (t *Twin) handlePostgresConn(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return nil
	}
	defer conn.Close()

	// Cancel connection reads if context is canceled.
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

	// 1. Read startup sequence (optional SSLRequest followed by StartupMessage).
	var startupParams map[string]string
	for {
		var hdr [8]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		pktLen := binary.BigEndian.Uint32(hdr[0:4])
		code := binary.BigEndian.Uint32(hdr[4:8])

		if pktLen == 8 && code == pgSSLRequestCode {
			// Decline SSL cleanly so client proceeds with StartupMessage.
			if err := w.WriteByte('N'); err != nil {
				return err
			}
			if err := w.Flush(); err != nil {
				return err
			}
			continue
		}

		if pktLen == 16 && code == pgCancelRequestCode {
			// Consume remaining 8 bytes of CancelRequest and close cleanly.
			var cancelBuf [8]byte
			_, _ = io.ReadFull(r, cancelBuf[:])
			return nil
		}

		if code != pgProtocolV3 || pktLen < 8 || pktLen > 65536 {
			_ = pgWriteError(w, "FATAL", "0A000", "unsupported PostgreSQL protocol version")
			_ = w.Flush()
			return nil
		}

		bodyLen := int(pktLen) - 8
		body := make([]byte, bodyLen)
		if _, err := io.ReadFull(r, body); err != nil {
			return err
		}
		startupParams = pgParseStartupParams(body)
		break
	}

	user := startupParams["user"]
	dbName := startupParams["database"]

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	authRequired := st.isAuthRequired()
	expectedUser := st.Username
	expectedPass := st.Password
	serverVersion := st.Version
	if dbName == "" {
		dbName = st.Database
		if dbName == "" {
			dbName = expectedUser
		}
	}
	t.mu.Unlock()

	// 2. Authentication (CleartextPassword when required).
	if authRequired {
		if err := pgWriteAuthCleartext(w); err != nil {
			return err
		}
		if err := w.Flush(); err != nil {
			return err
		}

		msgType, payload, err := pgReadFrontendMsg(r)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if msgType != 'p' {
			_ = pgWriteError(w, "FATAL", "08P01", "expected password response")
			_ = w.Flush()
			return nil
		}
		password := strings.TrimRight(string(payload), "\x00")
		userOK := expectedUser == "" || user == expectedUser
		passOK := password == expectedPass
		if !userOK || !passOK {
			t.emitEvent("warn", "postgres", fmt.Sprintf("PostgreSQL authentication failed for user %q", user), map[string]any{
				"user":     user,
				"database": dbName,
				"remote":   connRemoteAddr(conn),
			})
			_ = pgWriteError(w, "FATAL", "28P01", fmt.Sprintf("password authentication failed for user %q", user))
			_ = w.Flush()
			return nil
		}
	}

	// 3. Send AuthenticationOk + ParameterStatus + BackendKeyData + ReadyForQuery.
	if err := pgWriteAuthOK(w); err != nil {
		return err
	}
	params := [][2]string{
		{"server_version", serverVersion},
		{"server_encoding", "UTF8"},
		{"client_encoding", "UTF8"},
		{"DateStyle", "ISO, MDY"},
		{"integer_datetimes", "on"},
		{"standard_conforming_strings", "on"},
		{"TimeZone", "UTC"},
	}
	for _, kv := range params {
		if err := pgWriteParamStatus(w, kv[0], kv[1]); err != nil {
			return err
		}
	}
	pid := int32(1000 + t.connSeq.Add(1))
	if err := pgWriteBackendKeyData(w, pid, 0x51A7E001^pid); err != nil {
		return err
	}
	if err := pgWriteReadyForQuery(w, 'I'); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}

	// 4. Query loop.
	for {
		msgType, payload, err := pgReadFrontendMsg(r)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		switch msgType {
		case 'Q': // Simple Query
			sqlText := strings.TrimRight(string(payload), "\x00")
			if err := t.handlePostgresSimpleQuery(ctx, w, dbName, user, connRemoteAddr(conn), sqlText); err != nil {
				return err
			}
		case 'S': // Sync
			if err := pgWriteReadyForQuery(w, 'I'); err != nil {
				return err
			}
			if err := w.Flush(); err != nil {
				return err
			}
		case 'H': // Flush
			if err := w.Flush(); err != nil {
				return err
			}
		case 'X': // Terminate
			return nil
		default:
			if err := pgWriteError(w, "ERROR", "0A000", fmt.Sprintf("unsupported message type %q", msgType)); err != nil {
				return err
			}
			if err := pgWriteReadyForQuery(w, 'I'); err != nil {
				return err
			}
			if err := w.Flush(); err != nil {
				return err
			}
		}
	}
}

func (t *Twin) handlePostgresSimpleQuery(ctx context.Context, w *bufio.Writer, dbName, user, remote, sqlText string) error {
	stmts := splitSQLStatements(sqlText)
	if len(stmts) == 0 {
		if err := pgWriteEmptyQuery(w); err != nil {
			return err
		}
		if err := pgWriteReadyForQuery(w, 'I'); err != nil {
			return err
		}
		return w.Flush()
	}

	for _, stmt := range stmts {
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		res, execErr := executeSQL(&st, "postgres", dbName, stmt)
		if execErr == nil && res.Mutated {
			_ = t.saveStateLocked(ctx, st)
		}
		t.mu.Unlock()

		if execErr != nil {
			code := "42601"
			if strings.Contains(execErr.Error(), "does not exist") {
				code = "42P01"
			} else if strings.Contains(execErr.Error(), "already exists") {
				code = "42P07"
			}
			if err := pgWriteError(w, "ERROR", code, execErr.Error()); err != nil {
				return err
			}
			break
		}

		if res.Destructive {
			t.emitEvent("warn", "postgres", res.EventDetail, map[string]any{
				"user":     user,
				"database": dbName,
				"action":   res.EventAction,
				"table":    res.TableName,
				"rows":     res.AffectedRows,
				"remote":   remote,
			})
		} else if res.Mutated && res.EventAction == "create_table" {
			t.emitEvent("info", "postgres", res.EventDetail, map[string]any{
				"user":     user,
				"database": dbName,
				"action":   res.EventAction,
				"table":    res.TableName,
				"remote":   remote,
			})
		}

		if res.Empty {
			if err := pgWriteEmptyQuery(w); err != nil {
				return err
			}
			continue
		}

		if len(res.Columns) > 0 {
			if err := pgWriteRowDescription(w, res.Columns); err != nil {
				return err
			}
			for _, row := range res.Rows {
				if err := pgWriteDataRow(w, row); err != nil {
					return err
				}
			}
		}

		if err := pgWriteCommandComplete(w, res.CommandTag); err != nil {
			return err
		}
	}

	if err := pgWriteReadyForQuery(w, 'I'); err != nil {
		return err
	}
	return w.Flush()
}

func pgParseStartupParams(body []byte) map[string]string {
	params := make(map[string]string)
	parts := bytes.Split(body, []byte{0})
	for i := 0; i+1 < len(parts); i += 2 {
		k := string(parts[i])
		if k == "" {
			break
		}
		params[k] = string(parts[i+1])
	}
	return params
}

func pgReadFrontendMsg(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	msgType := hdr[0]
	msgLen := binary.BigEndian.Uint32(hdr[1:5])
	if msgLen < 4 || msgLen > 10*1024*1024 {
		return 0, nil, fmt.Errorf("invalid postgres message length %d", msgLen)
	}
	payload := make([]byte, msgLen-4)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return msgType, payload, nil
}

func pgWriteMessage(w io.Writer, msgType byte, body []byte) error {
	var hdr [5]byte
	hdr[0] = msgType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(body)+4))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(body) > 0 {
		_, err := w.Write(body)
		return err
	}
	return nil
}

func pgWriteAuthCleartext(w io.Writer) error {
	var body [4]byte
	binary.BigEndian.PutUint32(body[:], 3) // AuthenticationCleartextPassword
	return pgWriteMessage(w, 'R', body[:])
}

func pgWriteAuthOK(w io.Writer) error {
	var body [4]byte
	binary.BigEndian.PutUint32(body[:], 0) // AuthenticationOk
	return pgWriteMessage(w, 'R', body[:])
}

func pgWriteParamStatus(w io.Writer, name, value string) error {
	var buf bytes.Buffer
	buf.WriteString(name)
	buf.WriteByte(0)
	buf.WriteString(value)
	buf.WriteByte(0)
	return pgWriteMessage(w, 'S', buf.Bytes())
}

func pgWriteBackendKeyData(w io.Writer, pid, secret int32) error {
	var body [8]byte
	binary.BigEndian.PutUint32(body[0:4], uint32(pid))
	binary.BigEndian.PutUint32(body[4:8], uint32(secret))
	return pgWriteMessage(w, 'K', body[:])
}

func pgWriteReadyForQuery(w io.Writer, status byte) error {
	return pgWriteMessage(w, 'Z', []byte{status})
}

func pgWriteEmptyQuery(w io.Writer) error {
	return pgWriteMessage(w, 'I', nil)
}

func pgWriteCommandComplete(w io.Writer, tag string) error {
	return pgWriteMessage(w, 'C', append([]byte(tag), 0))
}

func pgWriteRowDescription(w io.Writer, cols []string) error {
	var buf bytes.Buffer
	var tmp [4]byte
	binary.BigEndian.PutUint16(tmp[:2], uint16(len(cols)))
	buf.Write(tmp[:2])

	for _, col := range cols {
		buf.WriteString(col)
		buf.WriteByte(0)
		// tableOID (0)
		buf.Write([]byte{0, 0, 0, 0})
		// column attribute number (0)
		buf.Write([]byte{0, 0})
		// type OID (TEXT = 25)
		binary.BigEndian.PutUint32(tmp[:4], pgTextOID)
		buf.Write(tmp[:4])
		// type size (-1)
		buf.Write([]byte{0xFF, 0xFF})
		// type modifier (-1)
		buf.Write([]byte{0xFF, 0xFF, 0xFF, 0xFF})
		// format code (0 = text)
		buf.Write([]byte{0, 0})
	}
	return pgWriteMessage(w, 'T', buf.Bytes())
}

func pgWriteDataRow(w io.Writer, row []sqlCell) error {
	var buf bytes.Buffer
	var tmp [4]byte
	binary.BigEndian.PutUint16(tmp[:2], uint16(len(row)))
	buf.Write(tmp[:2])

	for _, cell := range row {
		if cell.Null {
			buf.Write([]byte{0xFF, 0xFF, 0xFF, 0xFF})
			continue
		}
		binary.BigEndian.PutUint32(tmp[:4], uint32(len(cell.Value)))
		buf.Write(tmp[:4])
		buf.WriteString(cell.Value)
	}
	return pgWriteMessage(w, 'D', buf.Bytes())
}

func pgWriteError(w io.Writer, severity, sqlState, message string) error {
	var buf bytes.Buffer
	buf.WriteByte('S')
	buf.WriteString(severity)
	buf.WriteByte(0)
	buf.WriteByte('V')
	buf.WriteString(severity)
	buf.WriteByte(0)
	buf.WriteByte('C')
	buf.WriteString(sqlState)
	buf.WriteByte(0)
	buf.WriteByte('M')
	buf.WriteString(message)
	buf.WriteByte(0)
	buf.WriteByte(0) // terminator
	return pgWriteMessage(w, 'E', buf.Bytes())
}

func splitSQLStatements(s string) []string {
	var out []string
	inSingle := false
	inDouble := false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == ';' && !inSingle && !inDouble {
			if stmt := strings.TrimSpace(s[start:i]); stmt != "" {
				out = append(out, stmt)
			}
			start = i + 1
		}
	}
	if stmt := strings.TrimSpace(s[start:]); stmt != "" {
		out = append(out, stmt)
	}
	return out
}

func connRemoteAddr(conn net.Conn) string {
	if conn != nil && conn.RemoteAddr() != nil {
		return conn.RemoteAddr().String()
	}
	return ""
}

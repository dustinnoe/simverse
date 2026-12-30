package database

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
	"github.com/jackc/pgx/v5"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	dsn := "sqlite://" + t.TempDir() + "/database_test.db"
	st, err := store.Open(context.Background(), dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestProfilesCustomPortsAndIdentity(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("db01", netip.MustParseAddr("10.10.3.10"), "db01.net.simverse", st)

	if tw.Vendor() != "database" {
		t.Fatalf("expected vendor database, got %q", tw.Vendor())
	}
	if tw.ID() != "db01" || tw.IP().String() != "10.10.3.10" || tw.Hostname() != "db01.net.simverse" {
		t.Fatalf("unexpected identity: %s %s %s", tw.ID(), tw.IP(), tw.Hostname())
	}
	if tw.ServiceEnabled("ssh") {
		t.Fatalf("expected ssh disabled on database twin")
	}
	if !tw.ServiceEnabled("https") {
		t.Fatalf("expected https enabled by default")
	}

	hookCalls := 0
	tw.SetServiceChangeHook(func() { hookCalls++ })

	cases := []struct {
		profile     string
		wantPort    uint16
		wantNetwork string
		wantVersion string
	}{
		{"postgres", 5432, "tcp", "16.4"},
		{"mysql", 3306, "tcp", "8.0.39"},
		{"redis", 6379, "tcp", "7.4.1"},
		{"elasticsearch", 9200, "http", "8.15.2"},
		{"mssql", 1433, "tcp", "16.0.1000"},
	}

	for _, tc := range cases {
		if err := tw.Seed(ctx, map[string]any{"profile": tc.profile}); err != nil {
			t.Fatalf("seed profile %s: %v", tc.profile, err)
		}
		ports := tw.CustomPorts()
		if len(ports) != 1 {
			t.Fatalf("profile %s: expected 1 custom port, got %+v", tc.profile, ports)
		}
		if ports[0].Port != tc.wantPort || ports[0].Network != tc.wantNetwork {
			t.Fatalf("profile %s: got port %+v, want %d/%s", tc.profile, ports[0], tc.wantPort, tc.wantNetwork)
		}

		// Verify /api/v1/status reflects the profile version.
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://db01.net.simverse/api/v1/status", nil)
		tw.HandleHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("profile %s: /api/v1/status returned %d", tc.profile, rec.Code)
		}
		var status map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
			t.Fatalf("decode status: %v", err)
		}
		if status["version"] != tc.wantVersion {
			t.Fatalf("profile %s: got version %v, want %s", tc.profile, status["version"], tc.wantVersion)
		}
	}

	if hookCalls != len(cases) {
		t.Fatalf("expected %d service change hooks, got %d", len(cases), hookCalls)
	}
}

func TestPostgresWireProtocol(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := openTestStore(t)
	tw := New("pg01", netip.MustParseAddr("10.10.3.11"), "pg01.net.simverse", st)
	bus := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus)

	// Helper to open a piped Postgres TCP connection.
	dialPG := func() (net.Conn, <-chan error) {
		cConn, sConn := net.Pipe()
		errCh := make(chan error, 1)
		go func() {
			errCh <- tw.HandleCustomTCP(ctx, PortPostgres, sConn)
		}()
		return cConn, errCh
	}

	// 1. Auth failure with SSLRequest first.
	{
		c, errCh := dialPG()
		// Send SSLRequest (len=8, code=80877103).
		var sslReq [8]byte
		binary.BigEndian.PutUint32(sslReq[0:4], 8)
		binary.BigEndian.PutUint32(sslReq[4:8], pgSSLRequestCode)
		if _, err := c.Write(sslReq[:]); err != nil {
			t.Fatalf("write SSLRequest: %v", err)
		}
		var sslResp [1]byte
		if _, err := io.ReadFull(c, sslResp[:]); err != nil {
			t.Fatalf("read SSLResponse: %v", err)
		}
		if sslResp[0] != 'N' {
			t.Fatalf("expected 'N' SSL response, got %q", sslResp[0])
		}

		// Send StartupMessage v3.
		if _, err := c.Write(buildPGStartup("postgres", "appdb")); err != nil {
			t.Fatalf("write startup: %v", err)
		}
		// Expect AuthenticationCleartextPassword ('R', 3).
		msgType, body := readPGBackendMsg(t, c)
		if msgType != 'R' || binary.BigEndian.Uint32(body) != 3 {
			t.Fatalf("expected auth cleartext request, got %q %x", msgType, body)
		}
		// Send wrong password.
		if _, err := c.Write(buildPGPassword("wrong-pass")); err != nil {
			t.Fatalf("write wrong password: %v", err)
		}
		msgType, body = readPGBackendMsg(t, c)
		if msgType != 'E' || !strings.Contains(string(body), "28P01") {
			t.Fatalf("expected auth ErrorResponse 28P01, got %q %q", msgType, string(body))
		}
		_ = c.Close()
		<-errCh

		events := bus.Query(core.TelemetryFilter{Category: "database", Severity: "warn"})
		if len(events) == 0 || events[0].Protocol != "postgres" {
			t.Fatalf("expected postgres warn telemetry on auth failure, got %+v", events)
		}
	}

	// 2. Successful auth + queries + DDL/DML + Terminate.
	{
		c, errCh := dialPG()
		if _, err := c.Write(buildPGStartup("postgres", "appdb")); err != nil {
			t.Fatalf("write startup: %v", err)
		}
		msgType, body := readPGBackendMsg(t, c)
		if msgType != 'R' || binary.BigEndian.Uint32(body) != 3 {
			t.Fatalf("expected auth cleartext, got %q", msgType)
		}
		if _, err := c.Write(buildPGPassword("simverse")); err != nil {
			t.Fatalf("write password: %v", err)
		}

		// Expect AuthenticationOk, ParameterStatus*, BackendKeyData, ReadyForQuery.
		gotAuthOK, gotParamVer, gotBackendKey, gotReady := false, false, false, false
		for !gotReady {
			mt, b := readPGBackendMsg(t, c)
			switch mt {
			case 'R':
				if binary.BigEndian.Uint32(b) == 0 {
					gotAuthOK = true
				}
			case 'S':
				if strings.HasPrefix(string(b), "server_version\x0016.4\x00") {
					gotParamVer = true
				}
			case 'K':
				gotBackendKey = len(b) == 8
			case 'Z':
				if len(b) == 1 && b[0] == 'I' {
					gotReady = true
				}
			default:
				t.Fatalf("unexpected startup msg %q", mt)
			}
		}
		if !gotAuthOK || !gotParamVer || !gotBackendKey {
			t.Fatalf("missing startup messages: authOK=%v paramVer=%v key=%v", gotAuthOK, gotParamVer, gotBackendKey)
		}

		// SELECT version()
		cols, rows, tag := pgSimpleQuery(t, c, "SELECT version()")
		if len(cols) != 1 || len(rows) != 1 || !strings.Contains(rows[0][0], "PostgreSQL 16.4") {
			t.Fatalf("unexpected SELECT version(): cols=%v rows=%v tag=%s", cols, rows, tag)
		}

		// SELECT current_database()
		_, rows, _ = pgSimpleQuery(t, c, "SELECT current_database()")
		if len(rows) != 1 || rows[0][0] != "appdb" {
			t.Fatalf("unexpected current_database(): %v", rows)
		}

		// SHOW server_version
		_, rows, tag = pgSimpleQuery(t, c, "SHOW server_version")
		if len(rows) != 1 || rows[0][0] != "16.4" || tag != "SHOW" {
			t.Fatalf("unexpected SHOW server_version: rows=%v tag=%s", rows, tag)
		}

		// pg_tables & information_schema.tables
		_, rows, _ = pgSimpleQuery(t, c, "SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
		if len(rows) < 2 {
			t.Fatalf("expected seeded tables in pg_tables, got %v", rows)
		}
		_, rows, _ = pgSimpleQuery(t, c, "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")
		if len(rows) < 2 {
			t.Fatalf("expected seeded tables in information_schema.tables, got %v", rows)
		}

		// CREATE TABLE, INSERT, SELECT, DELETE
		_, _, tag = pgSimpleQuery(t, c, "CREATE TABLE widgets (id INT, name TEXT)")
		if tag != "CREATE TABLE" {
			t.Fatalf("expected CREATE TABLE tag, got %q", tag)
		}
		_, _, tag = pgSimpleQuery(t, c, "INSERT INTO widgets (id, name) VALUES (1, 'alpha'), (2, 'beta')")
		if tag != "INSERT 0 2" {
			t.Fatalf("expected INSERT 0 2, got %q", tag)
		}
		cols, rows, tag = pgSimpleQuery(t, c, "SELECT * FROM widgets WHERE id = 2")
		if len(cols) != 2 || len(rows) != 1 || rows[0][1] != "beta" || tag != "SELECT 1" {
			t.Fatalf("unexpected SELECT widgets: cols=%v rows=%v tag=%s", cols, rows, tag)
		}
		_, _, tag = pgSimpleQuery(t, c, "DELETE FROM widgets WHERE id = 1")
		if tag != "DELETE 1" {
			t.Fatalf("expected DELETE 1, got %q", tag)
		}

		// Verify DELETE emitted warn telemetry.
		events := bus.Query(core.TelemetryFilter{Category: "database", Severity: "warn"})
		foundDeleteEv := false
		for _, ev := range events {
			if ev.Protocol == "postgres" && strings.Contains(ev.Message, "DELETE 1") {
				foundDeleteEv = true
				break
			}
		}
		if !foundDeleteEv {
			t.Fatalf("expected warn telemetry for postgres DELETE, got %+v", events)
		}

		// Send Terminate ('X').
		if _, err := c.Write([]byte{'X', 0, 0, 0, 4}); err != nil {
			t.Fatalf("write Terminate: %v", err)
		}
		_ = c.Close()
		if err := <-errCh; err != nil {
			t.Fatalf("postgres handler error: %v", err)
		}
	}

	// 3. Verify persistence by loading a fresh Twin from the same store!
	tw2 := New("pg01", netip.MustParseAddr("10.10.3.11"), "pg01.net.simverse", st)
	rec := httptest.NewRecorder()
	tw2.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://pg01.net.simverse/api/v1/tables", nil))
	if !strings.Contains(rec.Body.String(), `"widgets"`) {
		t.Fatalf("expected persisted table widgets after reload, got %s", rec.Body.String())
	}
}

func TestMySQLWireProtocol(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := openTestStore(t)
	tw := New("mysql01", netip.MustParseAddr("10.10.3.12"), "mysql01.net.simverse", st)
	if err := tw.Seed(ctx, map[string]any{"profile": "mysql"}); err != nil {
		t.Fatalf("seed mysql: %v", err)
	}
	bus := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus)

	dialMySQL := func() (net.Conn, <-chan error) {
		cConn, sConn := net.Pipe()
		errCh := make(chan error, 1)
		go func() {
			errCh <- tw.HandleCustomTCP(ctx, PortMySQL, sConn)
		}()
		return cConn, errCh
	}

	// 1. Auth failure test.
	{
		c, errCh := dialMySQL()
		r := bufio.NewReader(c)
		pkt, seq, err := mysqlReadPacket(r)
		if err != nil {
			t.Fatalf("read handshake: %v", err)
		}
		if seq != 0 || pkt[0] != 0x0a {
			t.Fatalf("expected handshake v10 seq 0, got seq=%d ver=%d", seq, pkt[0])
		}
		ver, salt := parseTestMySQLHandshake(t, pkt)
		if ver != "8.0.39" {
			t.Fatalf("expected MySQL 8.0.39, got %q", ver)
		}

		// Send wrong password scramble.
		badResp := buildTestMySQLHandshakeResp("root", "wrongpass", "appdb", salt)
		if err := mysqlWritePacket(c, 1, badResp); err != nil {
			t.Fatalf("write bad handshake resp: %v", err)
		}
		errPkt, _, err := mysqlReadPacket(r)
		if err != nil {
			t.Fatalf("read ERR packet: %v", err)
		}
		if errPkt[0] != 0xFF || binary.LittleEndian.Uint16(errPkt[1:3]) != 1045 {
			t.Fatalf("expected ERR 1045, got %x", errPkt)
		}
		_ = c.Close()
		<-errCh

		events := bus.Query(core.TelemetryFilter{Category: "database", Severity: "warn"})
		if len(events) == 0 || events[0].Protocol != "mysql" {
			t.Fatalf("expected mysql auth failure telemetry, got %+v", events)
		}
	}

	// 2. Valid auth + COM_PING + COM_QUERY + COM_QUIT.
	{
		c, errCh := dialMySQL()
		r := bufio.NewReader(c)
		pkt, _, err := mysqlReadPacket(r)
		if err != nil {
			t.Fatalf("read handshake: %v", err)
		}
		_, salt := parseTestMySQLHandshake(t, pkt)

		resp := buildTestMySQLHandshakeResp("root", "simverse", "appdb", salt)
		if err := mysqlWritePacket(c, 1, resp); err != nil {
			t.Fatalf("write handshake resp: %v", err)
		}
		okPkt, _, err := mysqlReadPacket(r)
		if err != nil || okPkt[0] != 0x00 {
			t.Fatalf("expected OK packet, got err=%v pkt=%x", err, okPkt)
		}

		// COM_PING
		if err := mysqlWritePacket(c, 0, []byte{mysqlComPing}); err != nil {
			t.Fatalf("write COM_PING: %v", err)
		}
		pingResp, _, err := mysqlReadPacket(r)
		if err != nil || pingResp[0] != 0x00 {
			t.Fatalf("expected OK on COM_PING, got %v %x", err, pingResp)
		}

		// SELECT VERSION()
		cols, rows := mysqlTestQuery(t, c, r, "SELECT VERSION()")
		if len(cols) != 1 || len(rows) != 1 || rows[0][0] != "8.0.39" {
			t.Fatalf("unexpected SELECT VERSION(): cols=%v rows=%v", cols, rows)
		}

		// SHOW DATABASES
		_, rows = mysqlTestQuery(t, c, r, "SHOW DATABASES")
		foundAppDB := false
		for _, row := range rows {
			if row[0] == "appdb" {
				foundAppDB = true
			}
		}
		if !foundAppDB {
			t.Fatalf("expected appdb in SHOW DATABASES, got %v", rows)
		}

		// SHOW TABLES
		_, rows = mysqlTestQuery(t, c, r, "SHOW TABLES")
		if len(rows) < 2 {
			t.Fatalf("expected seeded tables in SHOW TABLES, got %v", rows)
		}

		// INSERT, SELECT, DELETE
		mysqlTestExec(t, c, r, "INSERT INTO users (id, username, email, role) VALUES (3, 'carol', 'carol@simverse.local', 'dba')")
		_, rows = mysqlTestQuery(t, c, r, "SELECT username, role FROM users WHERE id = 3")
		if len(rows) != 1 || rows[0][0] != "carol" || rows[0][1] != "dba" {
			t.Fatalf("unexpected SELECT after INSERT: %v", rows)
		}
		mysqlTestExec(t, c, r, "DELETE FROM users WHERE id = 3")

		// COM_QUIT
		_ = mysqlWritePacket(c, 0, []byte{mysqlComQuit})
		_ = c.Close()
		if err := <-errCh; err != nil {
			t.Fatalf("mysql handler error: %v", err)
		}
	}

	// 3. Open auth mode test.
	if err := tw.Seed(ctx, map[string]any{"profile": "mysql", "auth_required": false}); err != nil {
		t.Fatalf("seed open mysql: %v", err)
	}
	{
		c, errCh := dialMySQL()
		r := bufio.NewReader(c)
		pkt, _, _ := mysqlReadPacket(r)
		_, salt := parseTestMySQLHandshake(t, pkt)
		resp := buildTestMySQLHandshakeResp("anyuser", "", "appdb", salt)
		_ = mysqlWritePacket(c, 1, resp)
		okPkt, _, err := mysqlReadPacket(r)
		if err != nil || okPkt[0] != 0x00 {
			t.Fatalf("expected open-auth OK packet, got %v %x", err, okPkt)
		}
		_ = mysqlWritePacket(c, 0, []byte{mysqlComQuit})
		_ = c.Close()
		<-errCh
	}
}

func TestRedisRESP2Protocol(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := openTestStore(t)
	tw := New("redis01", netip.MustParseAddr("10.10.3.13"), "redis01.net.simverse", st)
	if err := tw.Seed(ctx, map[string]any{
		"profile":  "redis",
		"password": "s3cr3t",
	}); err != nil {
		t.Fatalf("seed redis: %v", err)
	}
	bus := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus)

	cConn, sConn := net.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- tw.HandleCustomTCP(ctx, PortRedis, sConn)
	}()

	r := bufio.NewReader(cConn)

	// 1. Unauthenticated inline command must return -NOAUTH.
	_, _ = io.WriteString(cConn, "PING\r\n")
	line, err := readRESPLine(r)
	if err != nil || !strings.HasPrefix(line, "-NOAUTH") {
		t.Fatalf("expected -NOAUTH, got %q (err=%v)", line, err)
	}

	// 2. Wrong AUTH emits warn telemetry.
	sendRESPArray(t, cConn, "AUTH", "badpass")
	line, _ = readRESPLine(r)
	if !strings.HasPrefix(line, "-WRONGPASS") {
		t.Fatalf("expected -WRONGPASS, got %q", line)
	}
	if evs := bus.Query(core.TelemetryFilter{Category: "database", Severity: "warn"}); len(evs) == 0 || evs[0].Protocol != "redis" {
		t.Fatalf("expected redis auth warn telemetry, got %+v", evs)
	}

	// 3. Valid AUTH succeeds.
	sendRESPArray(t, cConn, "AUTH", "s3cr3t")
	if got := readSimpleOrErr(t, r); got != "+OK" {
		t.Fatalf("expected +OK on AUTH, got %q", got)
	}

	// 4. Inline PING and INFO.
	_, _ = io.WriteString(cConn, "PING\r\n")
	if got := readSimpleOrErr(t, r); got != "+PONG" {
		t.Fatalf("expected +PONG, got %q", got)
	}
	sendRESPArray(t, cConn, "INFO")
	info := readBulk(t, r)
	if !strings.Contains(info, "redis_version:7.4.1") {
		t.Fatalf("expected redis_version:7.4.1 in INFO, got %q", info)
	}

	// 5. String SET / GET / EXISTS / INCR / DECR / KEYS / DEL.
	sendRESPArray(t, cConn, "SET", "counter", "10")
	if got := readSimpleOrErr(t, r); got != "+OK" {
		t.Fatalf("SET failed: %q", got)
	}
	sendRESPArray(t, cConn, "INCR", "counter")
	if got := readSimpleOrErr(t, r); got != ":11" {
		t.Fatalf("INCR expected :11, got %q", got)
	}
	sendRESPArray(t, cConn, "DECR", "counter")
	if got := readSimpleOrErr(t, r); got != ":10" {
		t.Fatalf("DECR expected :10, got %q", got)
	}
	sendRESPArray(t, cConn, "GET", "counter")
	if got := readBulk(t, r); got != "10" {
		t.Fatalf("GET expected 10, got %q", got)
	}
	sendRESPArray(t, cConn, "EXISTS", "counter", "nonexistent")
	if got := readSimpleOrErr(t, r); got != ":1" {
		t.Fatalf("EXISTS expected :1, got %q", got)
	}
	sendRESPArray(t, cConn, "KEYS", "count*")
	if arr := readArray(t, r); len(arr) != 1 || arr[0] != "counter" {
		t.Fatalf("KEYS expected [counter], got %v", arr)
	}
	sendRESPArray(t, cConn, "DEL", "counter")
	if got := readSimpleOrErr(t, r); got != ":1" {
		t.Fatalf("DEL expected :1, got %q", got)
	}

	// 6. Hash HSET / HGET / HGETALL.
	sendRESPArray(t, cConn, "HSET", "user:42", "name", "grace", "team", "secops")
	if got := readSimpleOrErr(t, r); got != ":2" {
		t.Fatalf("HSET expected :2, got %q", got)
	}
	sendRESPArray(t, cConn, "HGET", "user:42", "name")
	if got := readBulk(t, r); got != "grace" {
		t.Fatalf("HGET expected grace, got %q", got)
	}
	sendRESPArray(t, cConn, "HGETALL", "user:42")
	if arr := readArray(t, r); len(arr) != 4 || arr[0] != "name" || arr[1] != "grace" {
		t.Fatalf("HGETALL unexpected: %v", arr)
	}

	// 7. List LPUSH / LRANGE.
	sendRESPArray(t, cConn, "LPUSH", "tasks", "t1", "t2", "t3")
	if got := readSimpleOrErr(t, r); got != ":3" {
		t.Fatalf("LPUSH expected :3, got %q", got)
	}
	sendRESPArray(t, cConn, "LRANGE", "tasks", "0", "-1")
	if arr := readArray(t, r); len(arr) != 3 || arr[0] != "t3" || arr[2] != "t1" {
		t.Fatalf("LRANGE expected [t3 t2 t1], got %v", arr)
	}

	// 8. CONFIG GET & DBSIZE.
	sendRESPArray(t, cConn, "CONFIG", "GET", "requirepass")
	if arr := readArray(t, r); len(arr) != 2 || arr[0] != "requirepass" || arr[1] != "s3cr3t" {
		t.Fatalf("CONFIG GET unexpected: %v", arr)
	}
	sendRESPArray(t, cConn, "DBSIZE")
	if got := readSimpleOrErr(t, r); !strings.HasPrefix(got, ":") || got == ":0" {
		t.Fatalf("DBSIZE expected positive count, got %q", got)
	}

	// 9. FLUSHALL clears keys and emits warn telemetry!
	sendRESPArray(t, cConn, "FLUSHALL")
	if got := readSimpleOrErr(t, r); got != "+OK" {
		t.Fatalf("FLUSHALL expected +OK, got %q", got)
	}
	sendRESPArray(t, cConn, "DBSIZE")
	if got := readSimpleOrErr(t, r); got != ":0" {
		t.Fatalf("DBSIZE after FLUSHALL expected :0, got %q", got)
	}

	foundFlushEv := false
	for _, ev := range bus.Query(core.TelemetryFilter{Category: "database", Severity: "warn"}) {
		if ev.Protocol == "redis" && strings.Contains(ev.Message, "FLUSHALL") {
			foundFlushEv = true
		}
	}
	if !foundFlushEv {
		t.Fatalf("expected warn telemetry on Redis FLUSHALL")
	}

	// 10. QUIT closes cleanly.
	sendRESPArray(t, cConn, "QUIT")
	if got := readSimpleOrErr(t, r); got != "+OK" {
		t.Fatalf("QUIT expected +OK, got %q", got)
	}
	_ = cConn.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("redis handler error: %v", err)
	}
}

func TestElasticsearchRESTProtocol(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("es01", netip.MustParseAddr("10.10.3.14"), "es01.net.simverse", st)
	if err := tw.Seed(ctx, map[string]any{
		"profile":      "elasticsearch",
		"cluster_name": "prod-search",
		"username":     "elastic",
		"password":     "changeme",
	}); err != nil {
		t.Fatalf("seed es: %v", err)
	}
	bus := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus)

	doES := func(method, target, body, user, pass string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://es01.net.simverse:9200"+target, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if user != "" || pass != "" {
			req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
		}
		rec := httptest.NewRecorder()
		tw.HandleCustomHTTP(PortElasticsearch, rec, req)
		return rec
	}

	// 1. Auth failure returns 401 and emits warn telemetry.
	rec := doES(http.MethodGet, "/", "", "elastic", "wrong")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad basic auth, got %d", rec.Code)
	}
	if evs := bus.Query(core.TelemetryFilter{Category: "database", Severity: "warn"}); len(evs) == 0 || evs[0].Protocol != "elasticsearch" {
		t.Fatalf("expected elasticsearch auth warn telemetry, got %+v", evs)
	}

	// 2. GET / root cluster info.
	rec = doES(http.MethodGet, "/", "", "elastic", "changeme")
	if rec.Code != http.StatusOK || rec.Header().Get("X-Elastic-Product") != "Elasticsearch" {
		t.Fatalf("GET / failed: code=%d hdr=%s", rec.Code, rec.Header().Get("X-Elastic-Product"))
	}
	var root map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &root)
	if root["cluster_name"] != "prod-search" {
		t.Fatalf("unexpected cluster_name: %v", root["cluster_name"])
	}
	verMap := root["version"].(map[string]any)
	if verMap["number"] != "8.15.2" {
		t.Fatalf("expected ES 8.15.2, got %v", verMap["number"])
	}

	// 3. GET /_cluster/health & /_cat/indices.
	rec = doES(http.MethodGet, "/_cluster/health", "", "elastic", "changeme")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"green"`) {
		t.Fatalf("GET /_cluster/health failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doES(http.MethodGet, "/_cat/indices?v", "", "elastic", "changeme")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "logs-app") {
		t.Fatalf("GET /_cat/indices failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. PUT /{index}, PUT/POST doc, GET doc, _search (match/term/q), DELETE doc, DELETE index.
	rec = doES(http.MethodPut, "/alerts", "", "elastic", "changeme")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"acknowledged":true`) {
		t.Fatalf("PUT /alerts failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doES(http.MethodPut, "/alerts/_doc/a1", `{"severity":"critical","host":"fw01","message":"port scan detected"}`, "elastic", "changeme")
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT /alerts/_doc/a1 failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doES(http.MethodPost, "/alerts/_doc/a2", `{"severity":"low","host":"web01","message":"health check ok"}`, "elastic", "changeme")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /alerts/_doc/a2 failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doES(http.MethodGet, "/alerts/_doc/a1", "", "elastic", "changeme")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"found":true`) {
		t.Fatalf("GET /alerts/_doc/a1 failed: %d %s", rec.Code, rec.Body.String())
	}

	// Search by match
	rec = doES(http.MethodPost, "/alerts/_search", `{"query":{"match":{"message":"scan"}}}`, "elastic", "changeme")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"a1"`) || strings.Contains(rec.Body.String(), `"a2"`) {
		t.Fatalf("POST _search match failed: %d %s", rec.Code, rec.Body.String())
	}
	// Search by term
	rec = doES(http.MethodPost, "/alerts/_search", `{"query":{"term":{"severity":"low"}}}`, "elastic", "changeme")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"a2"`) || strings.Contains(rec.Body.String(), `"a1"`) {
		t.Fatalf("POST _search term failed: %d %s", rec.Code, rec.Body.String())
	}
	// Search by ?q=
	rec = doES(http.MethodGet, "/alerts/_search?q=host:fw01", "", "elastic", "changeme")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"a1"`) {
		t.Fatalf("GET _search?q= failed: %d %s", rec.Code, rec.Body.String())
	}

	// DELETE doc
	rec = doES(http.MethodDelete, "/alerts/_doc/a2", "", "elastic", "changeme")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"result":"deleted"`) {
		t.Fatalf("DELETE doc failed: %d %s", rec.Code, rec.Body.String())
	}

	// DELETE index -> emits warn telemetry!
	rec = doES(http.MethodDelete, "/alerts", "", "elastic", "changeme")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"acknowledged":true`) {
		t.Fatalf("DELETE index failed: %d %s", rec.Code, rec.Body.String())
	}
	foundDelIdx := false
	for _, ev := range bus.Query(core.TelemetryFilter{Category: "database", Severity: "warn"}) {
		if ev.Protocol == "elasticsearch" && strings.Contains(ev.Message, `"alerts" deleted`) {
			foundDelIdx = true
		}
	}
	if !foundDelIdx {
		t.Fatalf("expected warn telemetry on Elasticsearch DELETE /{index}")
	}
}

func TestMSSQLTDSPreLogin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := openTestStore(t)
	tw := New("mssql01", netip.MustParseAddr("10.10.3.15"), "mssql01.net.simverse", st)
	if err := tw.Seed(ctx, map[string]any{"profile": "mssql"}); err != nil {
		t.Fatalf("seed mssql: %v", err)
	}
	bus := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus)

	cConn, sConn := net.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- tw.HandleCustomTCP(ctx, PortMSSQL, sConn)
	}()

	// Send minimal TDS Pre-Login packet (0x12, EOM=0x01, len=9, payload=[0xFF]).
	preloginReq := []byte{0x12, 0x01, 0x00, 0x09, 0x00, 0x00, 0x01, 0x00, 0xFF}
	if _, err := cConn.Write(preloginReq); err != nil {
		t.Fatalf("write TDS Pre-Login: %v", err)
	}

	pktType, payload, err := readTDSPacket(cConn)
	if err != nil {
		t.Fatalf("read TDS Pre-Login response: %v", err)
	}
	if pktType != tdsPacketResponse {
		t.Fatalf("expected TDS response type 0x04, got 0x%02x", pktType)
	}

	// Parse option descriptors to verify VERSION == 16.0.1000.
	foundVer := false
	for i := 0; i < len(payload); {
		tok := payload[i]
		if tok == 0xFF {
			break
		}
		off := binary.BigEndian.Uint16(payload[i+1 : i+3])
		length := binary.BigEndian.Uint16(payload[i+3 : i+5])
		i += 5
		if tok == 0x00 && length == 6 {
			major := payload[off]
			minor := payload[off+1]
			build := binary.BigEndian.Uint16(payload[off+2 : off+4])
			if major != 16 || minor != 0 || build != 1000 {
				t.Fatalf("expected SQL Server 2022 16.0.1000, got %d.%d.%d", major, minor, build)
			}
			foundVer = true
		}
	}
	if !foundVer {
		t.Fatalf("VERSION token not found in TDS Pre-Login response: %x", payload)
	}

	// Send TDS7 Login packet (0x10) and verify ERROR 18456 + warn telemetry.
	loginPkt := []byte{0x10, 0x01, 0x00, 0x0C, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00}
	_, _ = cConn.Write(loginPkt)
	pktType, errPayload, err := readTDSPacket(cConn)
	if err != nil || pktType != tdsPacketResponse || len(errPayload) < 7 || errPayload[0] != 0xAA {
		t.Fatalf("expected TDS ERROR token 0xAA, got type=0x%02x err=%v payload=%x", pktType, err, errPayload)
	}
	errNum := binary.LittleEndian.Uint32(errPayload[3:7])
	if errNum != 18456 {
		t.Fatalf("expected SQL Server error 18456, got %d", errNum)
	}
	_ = cConn.Close()
	<-errCh

	if evs := bus.Query(core.TelemetryFilter{Category: "database", Severity: "warn"}); len(evs) == 0 || evs[0].Protocol != "mssql" {
		t.Fatalf("expected mssql login failure telemetry, got %+v", evs)
	}
}

func TestSeedResetPersistenceSNMPAndNilStore(t *testing.T) {
	ctx := context.Background()

	// 1. Nil-store twin works cleanly without panics.
	nilTwin := New("db-mem", netip.MustParseAddr("10.10.3.20"), "", nil)
	if nilTwin.Hostname() != "db-mem.net.simverse" {
		t.Fatalf("unexpected default hostname: %s", nilTwin.Hostname())
	}
	if err := nilTwin.Seed(ctx, map[string]any{
		"profile":    "redis",
		"redis_keys": map[string]any{"hello": "world"},
		"tls":        map[string]any{"appliance_cert": true},
	}); err != nil {
		t.Fatalf("nil-store Seed: %v", err)
	}
	tlsCfg := nilTwin.DeviceTLSConfig(nil)
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "db-mem.net.simverse"})
	if err != nil || cert == nil {
		t.Fatalf("expected self-signed appliance cert, got err=%v", err)
	}
	if err := nilTwin.Reset(ctx); err != nil {
		t.Fatalf("nil-store Reset: %v", err)
	}
	// Reset restores default profile (postgres).
	if ports := nilTwin.CustomPorts(); len(ports) != 1 || ports[0].Port != PortPostgres {
		t.Fatalf("expected reset to restore postgres default port, got %+v", ports)
	}

	// 2. Store-backed Seed -> mutate -> Reset restores baseline deterministically.
	st := openTestStore(t)
	tw := New("db-persist", netip.MustParseAddr("10.10.3.21"), "db-persist.net.simverse", st)
	if err := tw.Seed(ctx, map[string]any{
		"profile": "postgres",
		"tables": map[string]any{
			"custom_items": map[string]any{
				"columns": []string{"id", "label"},
				"rows":    []map[string]any{{"id": "10", "label": "seeded"}},
			},
		},
		"snmp": map[string]any{
			"enabled":   true,
			"community": "dbmon",
		},
	}); err != nil {
		t.Fatalf("seed db-persist: %v", err)
	}
	if !tw.ServiceEnabled("snmp") {
		t.Fatalf("expected snmp enabled after seed override")
	}

	// Test SNMP GetRequest for sysDescr.
	reqPkt := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "dbmon",
		PDUType:   gosnmp.GetRequest,
		RequestID: 1,
		Variables: []gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.Null}},
	}
	rawReq, err := reqPkt.MarshalMsg()
	if err != nil {
		t.Fatalf("marshal snmp request: %v", err)
	}
	rawResp, err := tw.HandleSNMP(ctx, rawReq)
	if err != nil || len(rawResp) == 0 {
		t.Fatalf("HandleSNMP failed: err=%v len=%d", err, len(rawResp))
	}

	// Test SSH disabled error.
	c1, c2 := net.Pipe()
	_ = c1.Close()
	if err := tw.HandleSSH(ctx, c2); err == nil {
		t.Fatalf("expected HandleSSH to return error")
	}

	// Verify Reset clears custom table and reverts SNMP to disabled.
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if tw.ServiceEnabled("snmp") {
		t.Fatalf("expected snmp disabled after Reset")
	}
	rec := httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://db-persist.net.simverse/api/v1/tables", nil))
	if strings.Contains(rec.Body.String(), "custom_items") {
		t.Fatalf("expected custom_items cleared after Reset, got %s", rec.Body.String())
	}
}

// --- Test wire helpers ---

func buildPGStartup(user, db string) []byte {
	var body bytes.Buffer
	var proto [4]byte
	binary.BigEndian.PutUint32(proto[:], pgProtocolV3)
	body.Write(proto[:])
	body.WriteString("user\x00" + user + "\x00")
	body.WriteString("database\x00" + db + "\x00")
	body.WriteByte(0)

	var out bytes.Buffer
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(body.Len()+4))
	out.Write(l[:])
	out.Write(body.Bytes())
	return out.Bytes()
}

func buildPGPassword(pass string) []byte {
	var out bytes.Buffer
	out.WriteByte('p')
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(pass)+5))
	out.Write(l[:])
	out.WriteString(pass)
	out.WriteByte(0)
	return out.Bytes()
}

func readPGBackendMsg(t *testing.T, r io.Reader) (byte, []byte) {
	t.Helper()
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		t.Fatalf("read PG backend header: %v", err)
	}
	l := binary.BigEndian.Uint32(hdr[1:5])
	body := make([]byte, l-4)
	if _, err := io.ReadFull(r, body); err != nil {
		t.Fatalf("read PG backend body: %v", err)
	}
	return hdr[0], body
}

func pgSimpleQuery(t *testing.T, c net.Conn, sql string) ([]string, [][]string, string) {
	t.Helper()
	var pkt bytes.Buffer
	pkt.WriteByte('Q')
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(sql)+5))
	pkt.Write(l[:])
	pkt.WriteString(sql)
	pkt.WriteByte(0)
	if _, err := c.Write(pkt.Bytes()); err != nil {
		t.Fatalf("write PG query %q: %v", sql, err)
	}

	var cols []string
	var rows [][]string
	var tag string
	for {
		mt, body := readPGBackendMsg(t, c)
		switch mt {
		case 'T':
			n := int(binary.BigEndian.Uint16(body[0:2]))
			pos := 2
			for i := 0; i < n; i++ {
				nul := bytes.IndexByte(body[pos:], 0)
				cols = append(cols, string(body[pos:pos+nul]))
				pos += nul + 1 + 18
			}
		case 'D':
			n := int(binary.BigEndian.Uint16(body[0:2]))
			pos := 2
			row := make([]string, n)
			for i := 0; i < n; i++ {
				clen := int32(binary.BigEndian.Uint32(body[pos : pos+4]))
				pos += 4
				if clen >= 0 {
					row[i] = string(body[pos : pos+int(clen)])
					pos += int(clen)
				}
			}
			rows = append(rows, row)
		case 'C':
			tag = strings.TrimRight(string(body), "\x00")
		case 'E':
			t.Fatalf("PG query %q returned error: %q", sql, string(body))
		case 'Z':
			return cols, rows, tag
		}
	}
}

func parseTestMySQLHandshake(t *testing.T, pkt []byte) (string, []byte) {
	t.Helper()
	nul := bytes.IndexByte(pkt[1:], 0)
	ver := string(pkt[1 : 1+nul])
	pos := 1 + nul + 1 + 4 // skip version\0 + connID(4)
	salt1 := pkt[pos : pos+8]
	pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10
	salt2 := pkt[pos : pos+12]
	salt := append(append([]byte(nil), salt1...), salt2...)
	return ver, salt
}

func buildTestMySQLHandshakeResp(user, pass, db string, salt []byte) []byte {
	var buf bytes.Buffer
	flags := mysqlClientProtocol41 | mysqlClientSecureConnection | mysqlClientConnectWithDB | mysqlClientPluginAuth
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], flags)
	buf.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], 16*1024*1024)
	buf.Write(u32[:])
	buf.WriteByte(mysqlCharsetUTF8GeneralCI)
	buf.Write(make([]byte, 23))
	buf.WriteString(user)
	buf.WriteByte(0)
	auth := mysqlNativePasswordScramble(pass, salt)
	buf.WriteByte(byte(len(auth)))
	buf.Write(auth)
	buf.WriteString(db)
	buf.WriteByte(0)
	buf.WriteString("mysql_native_password")
	buf.WriteByte(0)
	return buf.Bytes()
}

func mysqlTestExec(t *testing.T, c net.Conn, r *bufio.Reader, query string) {
	t.Helper()
	if err := mysqlWritePacket(c, 0, append([]byte{mysqlComQuery}, []byte(query)...)); err != nil {
		t.Fatalf("write mysql exec %q: %v", query, err)
	}
	resp, _, err := mysqlReadPacket(r)
	if err != nil || resp[0] != 0x00 {
		t.Fatalf("expected OK for %q, got err=%v pkt=%x", query, err, resp)
	}
}

func mysqlTestQuery(t *testing.T, c net.Conn, r *bufio.Reader, query string) ([]string, [][]string) {
	t.Helper()
	if err := mysqlWritePacket(c, 0, append([]byte{mysqlComQuery}, []byte(query)...)); err != nil {
		t.Fatalf("write mysql query %q: %v", query, err)
	}
	colCountPkt, _, err := mysqlReadPacket(r)
	if err != nil {
		t.Fatalf("read col count: %v", err)
	}
	if colCountPkt[0] == 0xFF {
		t.Fatalf("mysql query %q returned ERR: %q", query, string(colCountPkt))
	}
	colCount, _ := mysqlReadLenEncInt(colCountPkt)
	cols := make([]string, 0, colCount)
	for i := uint64(0); i < colCount; i++ {
		defPkt, _, err := mysqlReadPacket(r)
		if err != nil {
			t.Fatalf("read col def: %v", err)
		}
		cols = append(cols, parseTestMySQLColName(defPkt))
	}
	eof1, _, err := mysqlReadPacket(r)
	if err != nil || eof1[0] != 0xFE {
		t.Fatalf("expected column EOF, got %v %x", err, eof1)
	}

	var rows [][]string
	for {
		rowPkt, _, err := mysqlReadPacket(r)
		if err != nil {
			t.Fatalf("read row: %v", err)
		}
		if rowPkt[0] == 0xFE && len(rowPkt) < 9 {
			break
		}
		row := make([]string, 0, colCount)
		pos := 0
		for i := uint64(0); i < colCount; i++ {
			if rowPkt[pos] == 0xFB {
				row = append(row, "")
				pos++
				continue
			}
			slen, n := mysqlReadLenEncInt(rowPkt[pos:])
			pos += n
			row = append(row, string(rowPkt[pos:pos+int(slen)]))
			pos += int(slen)
		}
		rows = append(rows, row)
	}
	return cols, rows
}

func parseTestMySQLColName(def []byte) string {
	pos := 0
	var name string
	for i := 0; i < 5; i++ {
		l, n := mysqlReadLenEncInt(def[pos:])
		pos += n
		val := string(def[pos : pos+int(l)])
		pos += int(l)
		if i == 4 {
			name = val
		}
	}
	return name
}

func sendRESPArray(t *testing.T, w io.Writer, parts ...string) {
	t.Helper()
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "*%d\r\n", len(parts))
	for _, p := range parts {
		fmt.Fprintf(&buf, "$%d\r\n%s\r\n", len(p), p)
	}
	if _, err := w.Write(buf.Bytes()); err != nil {
		t.Fatalf("write RESP array: %v", err)
	}
}

func readSimpleOrErr(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	line, err := readRESPLine(r)
	if err != nil {
		t.Fatalf("read RESP line: %v", err)
	}
	return line
}

func readBulk(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	hdr, err := readRESPLine(r)
	if err != nil || !strings.HasPrefix(hdr, "$") {
		t.Fatalf("expected bulk header, got %q (err=%v)", hdr, err)
	}
	var n int
	_, _ = fmt.Sscanf(hdr[1:], "%d", &n)
	if n < 0 {
		return ""
	}
	buf := make([]byte, n+2)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatalf("read bulk body: %v", err)
	}
	return string(buf[:n])
}

func readArray(t *testing.T, r *bufio.Reader) []string {
	t.Helper()
	hdr, err := readRESPLine(r)
	if err != nil || !strings.HasPrefix(hdr, "*") {
		t.Fatalf("expected array header, got %q (err=%v)", hdr, err)
	}
	var count int
	_, _ = fmt.Sscanf(hdr[1:], "%d", &count)
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, readBulk(t, r))
	}
	return out
}

func TestHTTPSStatusHTMLAndEndpoints(t *testing.T) {
	ctx := context.Background()
	tw := New("db-web", netip.MustParseAddr("10.10.3.30"), "db-web.net.simverse", nil)
	_ = tw.Seed(ctx, map[string]any{"profile": "postgres"})

	for _, path := range []string{"/", "/healthz", "/status", "/api/v1/status", "/api/v1/tables", "/api/v1/keys", "/api/v1/indices"} {
		rec := httptest.NewRecorder()
		tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://db-web.net.simverse"+path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d: %s", path, rec.Code, rec.Body.String())
		}
	}

	// Ensure deadline helper doesn't linger in unused imports.
	_ = time.Second
}

func TestPostgresRealPgxClientIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	st := openTestStore(t)
	tw := New("pg-live", netip.MustParseAddr("10.10.3.40"), "pg-live.net.simverse", st)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_ = tw.HandleCustomTCP(ctx, PortPostgres, conn)
			}(c)
		}
	}()

	cfg, err := pgx.ParseConfig(fmt.Sprintf("postgres://postgres:simverse@%s/appdb?sslmode=disable", ln.Addr().String()))
	if err != nil {
		t.Fatalf("parse pgx config: %v", err)
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol

	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("pgx connect failed: %v", err)
	}
	defer conn.Close(ctx)

	var ver string
	if err := conn.QueryRow(ctx, "SELECT version()").Scan(&ver); err != nil {
		t.Fatalf("SELECT version(): %v", err)
	}
	if !strings.Contains(ver, "PostgreSQL 16.4") {
		t.Fatalf("unexpected version from pgx: %q", ver)
	}

	if _, err := conn.Exec(ctx, "CREATE TABLE tasks (id INT, title TEXT)"); err != nil {
		t.Fatalf("CREATE TABLE via pgx: %v", err)
	}
	if _, err := conn.Exec(ctx, "INSERT INTO tasks (id, title) VALUES (1, 'patch-db')"); err != nil {
		t.Fatalf("INSERT via pgx: %v", err)
	}
	var title string
	if err := conn.QueryRow(ctx, "SELECT title FROM tasks WHERE id = 1").Scan(&title); err != nil {
		t.Fatalf("SELECT via pgx: %v", err)
	}
	if title != "patch-db" {
		t.Fatalf("expected patch-db, got %q", title)
	}
	if _, err := conn.Exec(ctx, "UPDATE tasks SET title = 'patched' WHERE id = 1"); err != nil {
		t.Fatalf("UPDATE via pgx: %v", err)
	}
	if err := conn.QueryRow(ctx, "SELECT title FROM tasks WHERE id = 1").Scan(&title); err != nil {
		t.Fatalf("SELECT after UPDATE: %v", err)
	}
	if title != "patched" {
		t.Fatalf("expected patched, got %q", title)
	}
	if _, err := conn.Exec(ctx, "TRUNCATE TABLE tasks"); err != nil {
		t.Fatalf("TRUNCATE via pgx: %v", err)
	}
	var count string
	if err := conn.QueryRow(ctx, "SELECT COUNT(*) FROM tasks").Scan(&count); err != nil {
		t.Fatalf("SELECT COUNT(*): %v", err)
	}
	if count != "0" {
		t.Fatalf("expected 0 rows after TRUNCATE, got %q", count)
	}
	if _, err := conn.Exec(ctx, "DROP TABLE tasks"); err != nil {
		t.Fatalf("DROP TABLE via pgx: %v", err)
	}
}

func TestRedisAndElasticsearchPersistenceReload(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// Redis persistence across fresh Twin reload.
	r1 := New("redis-p", netip.MustParseAddr("10.10.3.41"), "redis-p.net.simverse", st)
	if err := r1.Seed(ctx, map[string]any{"profile": "redis"}); err != nil {
		t.Fatalf("seed redis: %v", err)
	}
	cConn, sConn := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- r1.HandleCustomTCP(ctx, PortRedis, sConn) }()
	rd := bufio.NewReader(cConn)
	sendRESPArray(t, cConn, "SET", "persist:k", "v42")
	_ = readSimpleOrErr(t, rd)
	sendRESPArray(t, cConn, "QUIT")
	_ = readSimpleOrErr(t, rd)
	_ = cConn.Close()
	<-done

	r2 := New("redis-p", netip.MustParseAddr("10.10.3.41"), "redis-p.net.simverse", st)
	c2, s2 := net.Pipe()
	go func() { _ = r2.HandleCustomTCP(ctx, PortRedis, s2) }()
	rd2 := bufio.NewReader(c2)
	sendRESPArray(t, c2, "GET", "persist:k")
	if got := readBulk(t, rd2); got != "v42" {
		t.Fatalf("expected persisted Redis key v42 after reload, got %q", got)
	}
	sendRESPArray(t, c2, "QUIT")
	_ = readSimpleOrErr(t, rd2)
	_ = c2.Close()

	// Elasticsearch persistence across fresh Twin reload (open auth default + HTTPS :443 access).
	e1 := New("es-p", netip.MustParseAddr("10.10.3.42"), "es-p.net.simverse", st)
	if err := e1.Seed(ctx, map[string]any{"profile": "elasticsearch"}); err != nil {
		t.Fatalf("seed es: %v", err)
	}
	rec := httptest.NewRecorder()
	e1.HandleCustomHTTP(PortElasticsearch, rec, httptest.NewRequest(http.MethodPut, "http://es-p.net.simverse:9200/docs/_doc/d1", strings.NewReader(`{"title":"runbook","env":"prod"}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT doc failed: %d %s", rec.Code, rec.Body.String())
	}

	e2 := New("es-p", netip.MustParseAddr("10.10.3.42"), "es-p.net.simverse", st)
	rec2 := httptest.NewRecorder()
	// Also verifies Elasticsearch profile serves ES endpoints over :443/https.
	e2.HandleHTTP(rec2, httptest.NewRequest(http.MethodGet, "https://es-p.net.simverse/docs/_doc/d1", nil))
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"runbook"`) {
		t.Fatalf("expected persisted ES doc after reload, got %d %s", rec2.Code, rec2.Body.String())
	}
}

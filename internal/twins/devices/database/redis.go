package database

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (t *Twin) handleRedisConn(ctx context.Context, conn net.Conn) error {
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
	authed := !st.isAuthRequired()
	t.mu.Unlock()

	for {
		args, err := readRESPCommand(r)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			_ = writeRESPError(w, "ERR protocol error: "+err.Error())
			_ = w.Flush()
			return nil
		}
		if len(args) == 0 {
			continue
		}

		cmd := strings.ToUpper(args[0])

		if cmd == "QUIT" {
			_ = writeRESPSimpleString(w, "OK")
			_ = w.Flush()
			return nil
		}

		if cmd == "AUTH" {
			if err := t.handleRedisAuth(ctx, w, args[1:], connRemoteAddr(conn), &authed); err != nil {
				return err
			}
			continue
		}

		if !authed {
			_ = writeRESPError(w, "NOAUTH Authentication required.")
			if err := w.Flush(); err != nil {
				return err
			}
			continue
		}

		if err := t.execRedisCommand(ctx, w, cmd, args[1:], connRemoteAddr(conn)); err != nil {
			return err
		}
	}
}

func (t *Twin) handleRedisAuth(ctx context.Context, w *bufio.Writer, args []string, remote string, authed *bool) error {
	if len(args) == 0 || len(args) > 2 {
		_ = writeRESPError(w, "ERR wrong number of arguments for 'auth' command")
		return w.Flush()
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	expectedUser := st.Username
	expectedPass := st.Password
	t.mu.Unlock()

	var user, pass string
	if len(args) == 1 {
		user = expectedUser
		pass = args[0]
	} else {
		user = args[0]
		pass = args[1]
	}

	if expectedPass == "" {
		_ = writeRESPError(w, "ERR Client sent AUTH, but no password is set")
		return w.Flush()
	}

	userOK := expectedUser == "" || user == expectedUser || user == "default"
	if userOK && pass == expectedPass {
		*authed = true
		_ = writeRESPSimpleString(w, "OK")
		return w.Flush()
	}

	t.emitEvent("warn", "redis", fmt.Sprintf("Redis AUTH failed for user %q", user), map[string]any{
		"user":   user,
		"remote": remote,
	})
	_ = writeRESPError(w, "WRONGPASS invalid username-password pair or user is disabled.")
	return w.Flush()
}

func (t *Twin) execRedisCommand(ctx context.Context, w *bufio.Writer, cmd string, args []string, remote string) error {
	switch cmd {
	case "PING":
		if len(args) > 0 {
			_ = writeRESPBulkString(w, args[0])
		} else {
			_ = writeRESPSimpleString(w, "PONG")
		}
		return w.Flush()

	case "ECHO":
		if len(args) != 1 {
			_ = writeRESPError(w, "ERR wrong number of arguments for 'echo' command")
		} else {
			_ = writeRESPBulkString(w, args[0])
		}
		return w.Flush()

	case "SELECT", "CLIENT":
		_ = writeRESPSimpleString(w, "OK")
		return w.Flush()

	case "INFO":
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		totalKeys := redisTotalKeys(&st.Redis)
		version := st.Version
		t.mu.Unlock()
		uptime := int64(time.Since(t.startedAt).Seconds())
		info := fmt.Sprintf(
			"# Server\r\nredis_version:%s\r\nredis_mode:standalone\r\nos:Linux 6.1.0 x86_64\r\ntcp_port:%d\r\nuptime_in_seconds:%d\r\n\r\n# Clients\r\nconnected_clients:1\r\n\r\n# Keyspace\r\ndb0:keys=%d,expires=0,avg_ttl=0\r\n",
			version, PortRedis, uptime, totalKeys,
		)
		_ = writeRESPBulkString(w, info)
		return w.Flush()

	case "GET":
		if len(args) != 1 {
			_ = writeRESPError(w, "ERR wrong number of arguments for 'get' command")
			return w.Flush()
		}
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		key := args[0]
		if _, isHash := st.Redis.Hashes[key]; isHash {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		if _, isList := st.Redis.Lists[key]; isList {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		val, ok := st.Redis.Strings[key]
		t.mu.Unlock()
		if !ok {
			_ = writeRESPNullBulk(w)
		} else {
			_ = writeRESPBulkString(w, val)
		}
		return w.Flush()

	case "SET":
		if len(args) < 2 {
			_ = writeRESPError(w, "ERR wrong number of arguments for 'set' command")
			return w.Flush()
		}
		key, val := args[0], args[1]
		nx, xx := false, false
		for i := 2; i < len(args); i++ {
			switch strings.ToUpper(args[i]) {
			case "NX":
				nx = true
			case "XX":
				xx = true
			}
		}
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		exists := redisKeyExists(&st.Redis, key)
		if (nx && exists) || (xx && !exists) {
			t.mu.Unlock()
			_ = writeRESPNullBulk(w)
			return w.Flush()
		}
		delete(st.Redis.Hashes, key)
		delete(st.Redis.Lists, key)
		st.Redis.Strings[key] = val
		_ = t.saveStateLocked(ctx, st)
		t.mu.Unlock()
		_ = writeRESPSimpleString(w, "OK")
		return w.Flush()

	case "DEL":
		if len(args) == 0 {
			_ = writeRESPError(w, "ERR wrong number of arguments for 'del' command")
			return w.Flush()
		}
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		var deleted int64
		for _, k := range args {
			removed := false
			if _, ok := st.Redis.Strings[k]; ok {
				delete(st.Redis.Strings, k)
				removed = true
			}
			if _, ok := st.Redis.Hashes[k]; ok {
				delete(st.Redis.Hashes, k)
				removed = true
			}
			if _, ok := st.Redis.Lists[k]; ok {
				delete(st.Redis.Lists, k)
				removed = true
			}
			if removed {
				deleted++
			}
		}
		if deleted > 0 {
			_ = t.saveStateLocked(ctx, st)
		}
		t.mu.Unlock()
		if deleted > 0 {
			t.emitEvent("info", "redis", fmt.Sprintf("Redis DEL removed %d key(s)", deleted), map[string]any{
				"action": "del",
				"keys":   args,
				"count":  deleted,
				"remote": remote,
			})
		}
		_ = writeRESPInteger(w, deleted)
		return w.Flush()

	case "EXISTS":
		if len(args) == 0 {
			_ = writeRESPError(w, "ERR wrong number of arguments for 'exists' command")
			return w.Flush()
		}
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		var count int64
		for _, k := range args {
			if redisKeyExists(&st.Redis, k) {
				count++
			}
		}
		t.mu.Unlock()
		_ = writeRESPInteger(w, count)
		return w.Flush()

	case "KEYS":
		if len(args) != 1 {
			_ = writeRESPError(w, "ERR wrong number of arguments for 'keys' command")
			return w.Flush()
		}
		pattern := args[0]
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		all := redisAllKeys(&st.Redis)
		t.mu.Unlock()

		matched := make([]string, 0, len(all))
		for _, k := range all {
			if redisMatchGlob(pattern, k) {
				matched = append(matched, k)
			}
		}
		_ = writeRESPArray(w, matched)
		return w.Flush()

	case "INCR", "DECR", "INCRBY", "DECRBY":
		var delta int64 = 1
		if cmd == "DECR" {
			delta = -1
		}
		if cmd == "INCR" || cmd == "DECR" {
			if len(args) != 1 {
				_ = writeRESPError(w, fmt.Sprintf("ERR wrong number of arguments for '%s' command", strings.ToLower(cmd)))
				return w.Flush()
			}
		} else {
			if len(args) != 2 {
				_ = writeRESPError(w, fmt.Sprintf("ERR wrong number of arguments for '%s' command", strings.ToLower(cmd)))
				return w.Flush()
			}
			d, err := strconv.ParseInt(args[1], 10, 64)
			if err != nil {
				_ = writeRESPError(w, "ERR value is not an integer or out of range")
				return w.Flush()
			}
			if cmd == "DECRBY" {
				delta = -d
			} else {
				delta = d
			}
		}
		key := args[0]
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		if _, isHash := st.Redis.Hashes[key]; isHash {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		if _, isList := st.Redis.Lists[key]; isList {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		var cur int64
		if raw, ok := st.Redis.Strings[key]; ok {
			v, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				t.mu.Unlock()
				_ = writeRESPError(w, "ERR value is not an integer or out of range")
				return w.Flush()
			}
			cur = v
		}
		cur += delta
		st.Redis.Strings[key] = strconv.FormatInt(cur, 10)
		_ = t.saveStateLocked(ctx, st)
		t.mu.Unlock()
		_ = writeRESPInteger(w, cur)
		return w.Flush()

	case "HSET":
		if len(args) < 3 || (len(args)-1)%2 != 0 {
			_ = writeRESPError(w, "ERR wrong number of arguments for 'hset' command")
			return w.Flush()
		}
		key := args[0]
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		if _, isStr := st.Redis.Strings[key]; isStr {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		if _, isList := st.Redis.Lists[key]; isList {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		h := st.Redis.Hashes[key]
		if h == nil {
			h = make(map[string]string)
			st.Redis.Hashes[key] = h
		}
		var added int64
		for i := 1; i < len(args); i += 2 {
			if _, existed := h[args[i]]; !existed {
				added++
			}
			h[args[i]] = args[i+1]
		}
		_ = t.saveStateLocked(ctx, st)
		t.mu.Unlock()
		_ = writeRESPInteger(w, added)
		return w.Flush()

	case "HGET":
		if len(args) != 2 {
			_ = writeRESPError(w, "ERR wrong number of arguments for 'hget' command")
			return w.Flush()
		}
		key, field := args[0], args[1]
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		if _, isStr := st.Redis.Strings[key]; isStr {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		if _, isList := st.Redis.Lists[key]; isList {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		h := st.Redis.Hashes[key]
		val, ok := h[field]
		t.mu.Unlock()
		if !ok {
			_ = writeRESPNullBulk(w)
		} else {
			_ = writeRESPBulkString(w, val)
		}
		return w.Flush()

	case "HGETALL":
		if len(args) != 1 {
			_ = writeRESPError(w, "ERR wrong number of arguments for 'hgetall' command")
			return w.Flush()
		}
		key := args[0]
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		if _, isStr := st.Redis.Strings[key]; isStr {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		if _, isList := st.Redis.Lists[key]; isList {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		h := st.Redis.Hashes[key]
		fields := make([]string, 0, len(h))
		for f := range h {
			fields = append(fields, f)
		}
		sort.Strings(fields)
		out := make([]string, 0, len(fields)*2)
		for _, f := range fields {
			out = append(out, f, h[f])
		}
		t.mu.Unlock()
		_ = writeRESPArray(w, out)
		return w.Flush()

	case "LPUSH", "RPUSH":
		if len(args) < 2 {
			_ = writeRESPError(w, fmt.Sprintf("ERR wrong number of arguments for '%s' command", strings.ToLower(cmd)))
			return w.Flush()
		}
		key := args[0]
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		if _, isStr := st.Redis.Strings[key]; isStr {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		if _, isHash := st.Redis.Hashes[key]; isHash {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		list := st.Redis.Lists[key]
		if cmd == "LPUSH" {
			for _, elem := range args[1:] {
				list = append([]string{elem}, list...)
			}
		} else {
			list = append(list, args[1:]...)
		}
		st.Redis.Lists[key] = list
		newLen := int64(len(list))
		_ = t.saveStateLocked(ctx, st)
		t.mu.Unlock()
		_ = writeRESPInteger(w, newLen)
		return w.Flush()

	case "LRANGE":
		if len(args) != 3 {
			_ = writeRESPError(w, "ERR wrong number of arguments for 'lrange' command")
			return w.Flush()
		}
		key := args[0]
		start, err1 := strconv.Atoi(args[1])
		stop, err2 := strconv.Atoi(args[2])
		if err1 != nil || err2 != nil {
			_ = writeRESPError(w, "ERR value is not an integer or out of range")
			return w.Flush()
		}
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		if _, isStr := st.Redis.Strings[key]; isStr {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		if _, isHash := st.Redis.Hashes[key]; isHash {
			t.mu.Unlock()
			_ = writeRESPError(w, "WRONGTYPE Operation against a key holding the wrong kind of value")
			return w.Flush()
		}
		list := st.Redis.Lists[key]
		n := len(list)
		if start < 0 {
			start = n + start
		}
		if stop < 0 {
			stop = n + stop
		}
		if start < 0 {
			start = 0
		}
		if stop >= n {
			stop = n - 1
		}
		var slice []string
		if n > 0 && start <= stop && start < n {
			slice = append([]string(nil), list[start:stop+1]...)
		}
		t.mu.Unlock()
		_ = writeRESPArray(w, slice)
		return w.Flush()

	case "LLEN":
		if len(args) != 1 {
			_ = writeRESPError(w, "ERR wrong number of arguments for 'llen' command")
			return w.Flush()
		}
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		n := int64(len(st.Redis.Lists[args[0]]))
		t.mu.Unlock()
		_ = writeRESPInteger(w, n)
		return w.Flush()

	case "TYPE":
		if len(args) != 1 {
			_ = writeRESPError(w, "ERR wrong number of arguments for 'type' command")
			return w.Flush()
		}
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		typ := "none"
		if _, ok := st.Redis.Strings[args[0]]; ok {
			typ = "string"
		} else if _, ok := st.Redis.Hashes[args[0]]; ok {
			typ = "hash"
		} else if _, ok := st.Redis.Lists[args[0]]; ok {
			typ = "list"
		}
		t.mu.Unlock()
		_ = writeRESPSimpleString(w, typ)
		return w.Flush()

	case "CONFIG":
		if len(args) < 2 || !strings.EqualFold(args[0], "GET") {
			_ = writeRESPError(w, "ERR unsupported CONFIG subcommand")
			return w.Flush()
		}
		pattern := args[1]
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		cfgMap := map[string]string{
			"bind":             "0.0.0.0",
			"port":             strconv.Itoa(int(PortRedis)),
			"requirepass":      st.Password,
			"maxmemory":        "0",
			"maxmemory-policy": "noeviction",
			"databases":        "16",
			"appendonly":       "no",
			"save":             "3600 1 300 100 60 10000",
		}
		t.mu.Unlock()
		keys := make([]string, 0, len(cfgMap))
		for k := range cfgMap {
			if redisMatchGlob(pattern, k) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		out := make([]string, 0, len(keys)*2)
		for _, k := range keys {
			out = append(out, k, cfgMap[k])
		}
		_ = writeRESPArray(w, out)
		return w.Flush()

	case "DBSIZE":
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		n := int64(redisTotalKeys(&st.Redis))
		t.mu.Unlock()
		_ = writeRESPInteger(w, n)
		return w.Flush()

	case "FLUSHALL", "FLUSHDB":
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		prevKeys := redisTotalKeys(&st.Redis)
		st.Redis.Strings = make(map[string]string)
		st.Redis.Hashes = make(map[string]map[string]string)
		st.Redis.Lists = make(map[string][]string)
		_ = t.saveStateLocked(ctx, st)
		t.mu.Unlock()

		t.emitEvent("warn", "redis", fmt.Sprintf("Redis %s executed (%d keys flushed)", cmd, prevKeys), map[string]any{
			"action":       strings.ToLower(cmd),
			"keys_flushed": prevKeys,
			"remote":       remote,
		})
		_ = writeRESPSimpleString(w, "OK")
		return w.Flush()

	default:
		_ = writeRESPError(w, fmt.Sprintf("ERR unknown command '%s'", cmd))
		return w.Flush()
	}
}

func redisKeyExists(d *RedisData, key string) bool {
	if _, ok := d.Strings[key]; ok {
		return true
	}
	if _, ok := d.Hashes[key]; ok {
		return true
	}
	if _, ok := d.Lists[key]; ok {
		return true
	}
	return false
}

func redisAllKeys(d *RedisData) []string {
	seen := make(map[string]struct{}, len(d.Strings)+len(d.Hashes)+len(d.Lists))
	for k := range d.Strings {
		seen[k] = struct{}{}
	}
	for k := range d.Hashes {
		seen[k] = struct{}{}
	}
	for k := range d.Lists {
		seen[k] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func redisTotalKeys(d *RedisData) int {
	return len(redisAllKeys(d))
}

func redisMatchGlob(pattern, name string) bool {
	if pattern == "*" {
		return true
	}
	ok, err := path.Match(pattern, name)
	if err != nil {
		return pattern == name
	}
	return ok
}

// readRESPCommand reads either a RESP2 array (*N\r\n$L\r\n...\r\n) or an inline text command.
func readRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := readRESPLine(r)
	if err != nil {
		return nil, err
	}
	if line == "" {
		return nil, nil
	}

	if line[0] != '*' {
		return splitInlineArgs(line), nil
	}

	count, err := strconv.Atoi(line[1:])
	if err != nil || count < 0 || count > 1024 {
		return nil, fmt.Errorf("invalid multibulk length")
	}
	args := make([]string, 0, count)
	for i := 0; i < count; i++ {
		hdr, err := readRESPLine(r)
		if err != nil {
			return nil, err
		}
		if len(hdr) == 0 || hdr[0] != '$' {
			return nil, fmt.Errorf("expected bulk string header")
		}
		strLen, err := strconv.Atoi(hdr[1:])
		if err != nil || strLen < -1 || strLen > 10*1024*1024 {
			return nil, fmt.Errorf("invalid bulk length")
		}
		if strLen == -1 {
			args = append(args, "")
			continue
		}
		buf := make([]byte, strLen+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:strLen]))
	}
	return args, nil
}

func readRESPLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func splitInlineArgs(line string) []string {
	var args []string
	var cur strings.Builder
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == ' ' || c == '\t' {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

func writeRESPSimpleString(w io.Writer, s string) error {
	_, err := fmt.Fprintf(w, "+%s\r\n", s)
	return err
}

func writeRESPError(w io.Writer, msg string) error {
	_, err := fmt.Fprintf(w, "-%s\r\n", msg)
	return err
}

func writeRESPInteger(w io.Writer, n int64) error {
	_, err := fmt.Fprintf(w, ":%d\r\n", n)
	return err
}

func writeRESPBulkString(w io.Writer, s string) error {
	_, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(s), s)
	return err
}

func writeRESPNullBulk(w io.Writer) error {
	_, err := io.WriteString(w, "$-1\r\n")
	return err
}

func writeRESPArray(w io.Writer, items []string) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(items)); err != nil {
		return err
	}
	for _, item := range items {
		if err := writeRESPBulkString(w, item); err != nil {
			return err
		}
	}
	return nil
}

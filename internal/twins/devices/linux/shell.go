package linux

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type shellToken struct {
	text       string
	quoted     bool
	wasAssign  bool
	assignName string
	assignVal  string
}

type shellRedir struct {
	fd     int    // 0=stdin, 1=stdout, 2=stderr, -1=both (&>)
	append bool   // >>
	dupFD  int    // >=0 when duplicating fd (e.g. 2>&1 -> fd=2, dupFD=1)
	target string // target path when dupFD < 0
}

type simpleCommand struct {
	env    map[string]string
	args   []shellToken
	redirs []shellRedir
}

type shellStmt struct {
	text       string
	background bool
}

type andOrItem struct {
	op     string // "" (first), "&&", "||"
	negate bool
	pipe   []string
}

func isWordBoundaryChar(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == ';' || c == '&' || c == '|' || c == '(' || c == ')' || c == '{' || c == '}'
}

func matchKeywordAt(s string, i int, kw string) bool {
	if i+len(kw) > len(s) || s[i:i+len(kw)] != kw {
		return false
	}
	if i > 0 && !isWordBoundaryChar(s[i-1]) {
		return false
	}
	if i+len(kw) < len(s) && !isWordBoundaryChar(s[i+len(kw)]) {
		return false
	}
	return true
}

// splitStatements splits a shell script on top-level ';', '\n', and single '&'
// boundaries while keeping compound blocks ({ ... }, ( ... ), if..fi, while/for..done) intact.
func splitStatements(input string) []shellStmt {
	var out []shellStmt
	var cur strings.Builder
	var quote byte
	atWordStart := true
	parenDepth := 0
	braceDepth := 0
	ifDepth := 0
	loopDepth := 0

	flush := func(bg bool) {
		s := strings.TrimSpace(cur.String())
		cur.Reset()
		if s != "" {
			out = append(out, shellStmt{text: s, background: bg})
		}
	}

	for i := 0; i < len(input); i++ {
		c := input[i]
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			}
			cur.WriteByte(c)
			atWordStart = false
			continue
		}
		if quote == '"' {
			if c == '\\' && i+1 < len(input) {
				cur.WriteByte(c)
				i++
				cur.WriteByte(input[i])
				continue
			}
			if c == '"' {
				quote = 0
			}
			cur.WriteByte(c)
			atWordStart = false
			continue
		}
		if c == '\\' && i+1 < len(input) {
			if input[i+1] == '\n' {
				i++
				continue
			}
			cur.WriteByte(c)
			i++
			cur.WriteByte(input[i])
			atWordStart = false
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			atWordStart = false
			continue
		}
		if c == '#' && atWordStart {
			for i < len(input) && input[i] != '\n' {
				i++
			}
			if parenDepth == 0 && braceDepth == 0 && ifDepth == 0 && loopDepth == 0 {
				flush(false)
			} else if i < len(input) {
				cur.WriteByte('\n')
			}
			atWordStart = true
			continue
		}

		// Track balanced delimiters and keywords outside quotes.
		switch c {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '{':
			if atWordStart || (i > 0 && (input[i-1] == ')' || input[i-1] == ' ' || input[i-1] == '\t' || input[i-1] == ';')) {
				braceDepth++
			}
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
		}

		if atWordStart {
			switch {
			case matchKeywordAt(input, i, "if"):
				ifDepth++
			case matchKeywordAt(input, i, "fi"):
				if ifDepth > 0 {
					ifDepth--
				}
			case matchKeywordAt(input, i, "for"), matchKeywordAt(input, i, "while"), matchKeywordAt(input, i, "until"):
				loopDepth++
			case matchKeywordAt(input, i, "done"):
				if loopDepth > 0 {
					loopDepth--
				}
			}
		}

		topLevel := parenDepth == 0 && braceDepth == 0 && ifDepth == 0 && loopDepth == 0
		if topLevel {
			if c == ';' || c == '\n' {
				flush(false)
				atWordStart = true
				continue
			}
			if c == '&' {
				prevIsRedir := i > 0 && (input[i-1] == '>' || input[i-1] == '<')
				nextIsAmp := i+1 < len(input) && input[i+1] == '&'
				nextIsGt := i+1 < len(input) && input[i+1] == '>'
				if !prevIsRedir && !nextIsAmp && !nextIsGt {
					flush(true)
					atWordStart = true
					continue
				}
			}
		}

		if c == '&' && i+1 < len(input) && input[i+1] == '&' {
			cur.WriteString("&&")
			i++
			atWordStart = true
			continue
		}
		cur.WriteByte(c)
		atWordStart = isWordBoundaryChar(c)
	}
	flush(false)
	return out
}

// parseAndOrList splits a statement into left-to-right '&&' / '||' items,
// each containing its '|' pipeline stages, respecting nested compound constructs.
func parseAndOrList(stmt string) []andOrItem {
	var items []andOrItem
	var cur strings.Builder
	var quote byte
	parenDepth, braceDepth, ifDepth, loopDepth := 0, 0, 0, 0
	atWordStart := true
	nextOp := ""

	flush := func(op string) {
		raw := strings.TrimSpace(cur.String())
		cur.Reset()
		if raw != "" {
			negate := false
			if strings.HasPrefix(raw, "! ") || strings.HasPrefix(raw, "!\t") {
				negate = true
				raw = strings.TrimSpace(raw[1:])
			}
			items = append(items, andOrItem{
				op:     nextOp,
				negate: negate,
				pipe:   splitPipeline(raw),
			})
		}
		nextOp = op
	}

	for i := 0; i < len(stmt); i++ {
		c := stmt[i]
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			}
			cur.WriteByte(c)
			atWordStart = false
			continue
		}
		if quote == '"' {
			if c == '\\' && i+1 < len(stmt) {
				cur.WriteByte(c)
				i++
				cur.WriteByte(stmt[i])
				continue
			}
			if c == '"' {
				quote = 0
			}
			cur.WriteByte(c)
			atWordStart = false
			continue
		}
		if c == '\\' && i+1 < len(stmt) {
			cur.WriteByte(c)
			i++
			cur.WriteByte(stmt[i])
			atWordStart = false
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			atWordStart = false
			continue
		}

		switch c {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '{':
			if atWordStart || (i > 0 && (stmt[i-1] == ')' || stmt[i-1] == ' ' || stmt[i-1] == '\t' || stmt[i-1] == ';')) {
				braceDepth++
			}
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
		}
		if atWordStart {
			switch {
			case matchKeywordAt(stmt, i, "if"):
				ifDepth++
			case matchKeywordAt(stmt, i, "fi"):
				if ifDepth > 0 {
					ifDepth--
				}
			case matchKeywordAt(stmt, i, "for"), matchKeywordAt(stmt, i, "while"), matchKeywordAt(stmt, i, "until"):
				loopDepth++
			case matchKeywordAt(stmt, i, "done"):
				if loopDepth > 0 {
					loopDepth--
				}
			}
		}

		topLevel := parenDepth == 0 && braceDepth == 0 && ifDepth == 0 && loopDepth == 0
		if topLevel {
			if c == '&' && i+1 < len(stmt) && stmt[i+1] == '&' {
				flush("&&")
				i++
				atWordStart = true
				continue
			}
			if c == '|' && i+1 < len(stmt) && stmt[i+1] == '|' {
				flush("||")
				i++
				atWordStart = true
				continue
			}
		}
		cur.WriteByte(c)
		atWordStart = isWordBoundaryChar(c)
	}
	flush("")
	return items
}

// splitPipeline splits an AND/OR element on single unquoted top-level '|' pipes.
func splitPipeline(s string) []string {
	var parts []string
	var cur strings.Builder
	var quote byte
	parenDepth, braceDepth, ifDepth, loopDepth := 0, 0, 0, 0
	atWordStart := true

	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			}
			cur.WriteByte(c)
			atWordStart = false
			continue
		}
		if quote == '"' {
			if c == '\\' && i+1 < len(s) {
				cur.WriteByte(c)
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == '"' {
				quote = 0
			}
			cur.WriteByte(c)
			atWordStart = false
			continue
		}
		if c == '\\' && i+1 < len(s) {
			cur.WriteByte(c)
			i++
			cur.WriteByte(s[i])
			atWordStart = false
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			atWordStart = false
			continue
		}

		switch c {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '{':
			if atWordStart || (i > 0 && (s[i-1] == ')' || s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == ';')) {
				braceDepth++
			}
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
		}
		if atWordStart {
			switch {
			case matchKeywordAt(s, i, "if"):
				ifDepth++
			case matchKeywordAt(s, i, "fi"):
				if ifDepth > 0 {
					ifDepth--
				}
			case matchKeywordAt(s, i, "for"), matchKeywordAt(s, i, "while"), matchKeywordAt(s, i, "until"):
				loopDepth++
			case matchKeywordAt(s, i, "done"):
				if loopDepth > 0 {
					loopDepth--
				}
			}
		}

		if parenDepth == 0 && braceDepth == 0 && ifDepth == 0 && loopDepth == 0 && c == '|' {
			if i+1 < len(s) && s[i+1] == '|' {
				cur.WriteString("||")
				i++
				atWordStart = true
				continue
			}
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
			atWordStart = true
			continue
		}
		cur.WriteByte(c)
		atWordStart = isWordBoundaryChar(c)
	}
	parts = append(parts, strings.TrimSpace(cur.String()))
	return parts
}

// findTopLevelKeyword finds the index of a top-level keyword outside quotes and nested blocks.
func findTopLevelKeyword(s string, kw string, start int) int {
	var quote byte
	parenDepth, braceDepth, ifDepth, loopDepth := 0, 0, 0, 0
	atWordStart := true

	for i := start; i < len(s); i++ {
		c := s[i]
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			}
			atWordStart = false
			continue
		}
		if quote == '"' {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '"' {
				quote = 0
			}
			atWordStart = false
			continue
		}
		if c == '\\' && i+1 < len(s) {
			i++
			atWordStart = false
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			atWordStart = false
			continue
		}
		switch c {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '{':
			braceDepth++
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
		}
		if atWordStart && parenDepth == 0 && braceDepth == 0 {
			if ifDepth == 0 && loopDepth == 0 && matchKeywordAt(s, i, kw) {
				return i
			}
			switch {
			case matchKeywordAt(s, i, "if"):
				ifDepth++
			case matchKeywordAt(s, i, "fi"):
				if ifDepth > 0 {
					ifDepth--
				}
			case matchKeywordAt(s, i, "for"), matchKeywordAt(s, i, "while"), matchKeywordAt(s, i, "until"):
				loopDepth++
			case matchKeywordAt(s, i, "done"):
				if loopDepth > 0 {
					loopDepth--
				}
			}
		}
		atWordStart = isWordBoundaryChar(c)
	}
	return -1
}

// parseFuncDef detects `name() { body }` or `function name { body }` definitions.
func parseFuncDef(raw string) (string, string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "function ")
	s = strings.TrimSpace(s)
	braceIdx := strings.IndexByte(s, '{')
	if braceIdx <= 0 || !strings.HasSuffix(s, "}") {
		return "", "", false
	}
	header := strings.TrimSpace(s[:braceIdx])
	name := strings.TrimSpace(strings.TrimSuffix(header, "()"))
	if !strings.HasSuffix(header, "()") && !strings.HasPrefix(strings.TrimSpace(raw), "function ") {
		return "", "", false
	}
	if !isValidShellIdent(name) {
		return "", "", false
	}
	body := strings.TrimSpace(s[braceIdx+1 : len(s)-1])
	return name, body, true
}

// evalArithmetic evaluates simple Bash `(( ... ))` expressions and updates env variables.
func evalArithmetic(expr string, env map[string]string) bool {
	e := strings.TrimSpace(expr)
	if e == "" {
		return false
	}
	getInt := func(tok string) int64 {
		tok = strings.TrimSpace(tok)
		tok = strings.TrimPrefix(tok, "$")
		if v, err := strconv.ParseInt(tok, 0, 64); err == nil {
			return v
		}
		if env != nil {
			if v, err := strconv.ParseInt(strings.TrimSpace(env[tok]), 0, 64); err == nil {
				return v
			}
		}
		return 0
	}

	// Compound assignment operators: +=, -=, *=, /=
	for _, op := range []string{"+=", "-=", "*=", "/="} {
		if idx := strings.Index(e, op); idx > 0 {
			lhs := strings.TrimSpace(e[:idx])
			rhs := getInt(e[idx+2:])
			cur := getInt(lhs)
			switch op {
			case "+=":
				cur += rhs
			case "-=":
				cur -= rhs
			case "*=":
				cur *= rhs
			case "/=":
				if rhs != 0 {
					cur /= rhs
				}
			}
			if isValidShellIdent(lhs) && env != nil {
				env[lhs] = strconv.FormatInt(cur, 10)
			}
			return cur != 0
		}
	}

	// Increment / decrement: i++, ++i, i--, --i
	if strings.HasSuffix(e, "++") || strings.HasPrefix(e, "++") {
		name := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(e, "++"), "++"))
		v := getInt(name) + 1
		if isValidShellIdent(name) && env != nil {
			env[name] = strconv.FormatInt(v, 10)
		}
		return v != 0
	}
	if strings.HasSuffix(e, "--") || strings.HasPrefix(e, "--") {
		name := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(e, "--"), "--"))
		v := getInt(name) - 1
		if isValidShellIdent(name) && env != nil {
			env[name] = strconv.FormatInt(v, 10)
		}
		return v != 0
	}

	// Comparisons: >=, <=, ==, !=, >, <
	for _, op := range []string{">=", "<=", "==", "!=", ">", "<"} {
		if idx := strings.Index(e, op); idx > 0 {
			a := getInt(e[:idx])
			b := getInt(e[idx+len(op):])
			switch op {
			case ">=":
				return a >= b
			case "<=":
				return a <= b
			case "==":
				return a == b
			case "!=":
				return a != b
			case ">":
				return a > b
			case "<":
				return a < b
			}
		}
	}

	// Simple assignment: i = expr
	if idx := strings.IndexByte(e, '='); idx > 0 {
		lhs := strings.TrimSpace(e[:idx])
		rhs := getInt(e[idx+1:])
		if isValidShellIdent(lhs) && env != nil {
			env[lhs] = strconv.FormatInt(rhs, 10)
		}
		return rhs != 0
	}

	return getInt(e) != 0
}

func isValidShellIdent(name string) bool {
	if len(name) == 0 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
				return false
			}
		} else {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
				return false
			}
		}
	}
	return true
}

func parseSimpleCommand(raw string, lookupEnv func(string) string, homeDir string) simpleCommand {
	sc := simpleCommand{
		env: make(map[string]string),
	}

	type rawPart struct {
		isRedir bool
		redir   shellRedir
		tok     shellToken
	}

	expandVar := func(s string, i int) (string, int) {
		if i+1 >= len(s) {
			return "$", i
		}
		next := s[i+1]
		switch next {
		case '?', '$', '!':
			return lookupEnv(string(next)), i + 1
		case '{':
			end := strings.IndexByte(s[i+2:], '}')
			if end < 0 {
				return "$", i
			}
			expr := s[i+2 : i+2+end]
			if idx := strings.Index(expr, ":-"); idx >= 0 {
				val := lookupEnv(expr[:idx])
				if val == "" {
					val = expr[idx+2:]
				}
				return val, i + 2 + end
			}
			return lookupEnv(expr), i + 2 + end
		default:
			if !((next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') || next == '_') {
				return "$", i
			}
			j := i + 1
			for j < len(s) && ((s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= '0' && s[j] <= '9') || s[j] == '_') {
				j++
			}
			return lookupEnv(s[i+1 : j]), j - 1
		}
	}

	readWord := func(s string, start int) (shellToken, int) {
		var cur strings.Builder
		var quote byte
		quoted := false
		unquotedEqIdx := -1
		i := start

		for i < len(s) {
			c := s[i]
			if quote == '\'' {
				if c == '\'' {
					quote = 0
				} else {
					cur.WriteByte(c)
				}
				i++
				continue
			}
			if quote == '"' {
				if c == '"' {
					quote = 0
					i++
					continue
				}
				if c == '\\' && i+1 < len(s) {
					nxt := s[i+1]
					if nxt == '"' || nxt == '\\' || nxt == '$' || nxt == '`' || nxt == '\n' {
						if nxt != '\n' {
							cur.WriteByte(nxt)
						}
						i += 2
						continue
					}
				}
				if c == '$' {
					val, newI := expandVar(s, i)
					cur.WriteString(val)
					i = newI + 1
					continue
				}
				cur.WriteByte(c)
				i++
				continue
			}

			// Unquoted mode.
			if c == ' ' || c == '\t' || c == '>' || c == '<' {
				break
			}
			if c == '&' && i+1 < len(s) && s[i+1] == '>' {
				break
			}
			if c == '$' && i+1 < len(s) && s[i+1] == '\'' {
				quoted = true
				i += 2
				for i < len(s) && s[i] != '\'' {
					if s[i] == '\\' && i+1 < len(s) {
						i++
						switch s[i] {
						case 'n':
							cur.WriteByte('\n')
						case 't':
							cur.WriteByte('\t')
						case 'r':
							cur.WriteByte('\r')
						case '\\':
							cur.WriteByte('\\')
						case '\'':
							cur.WriteByte('\'')
						default:
							cur.WriteByte(s[i])
						}
					} else {
						cur.WriteByte(s[i])
					}
					i++
				}
				if i < len(s) && s[i] == '\'' {
					i++
				}
				continue
			}
			if c == '\'' || c == '"' {
				quote = c
				quoted = true
				i++
				continue
			}
			if c == '\\' && i+1 < len(s) {
				quoted = true
				cur.WriteByte(s[i+1])
				i += 2
				continue
			}
			if c == '$' {
				val, newI := expandVar(s, i)
				cur.WriteString(val)
				i = newI + 1
				continue
			}
			if c == '~' && cur.Len() == 0 && !quoted && (i+1 == len(s) || s[i+1] == '/' || s[i+1] == ' ' || s[i+1] == '\t') {
				cur.WriteString(homeDir)
				i++
				continue
			}
			if c == '=' && unquotedEqIdx < 0 {
				unquotedEqIdx = cur.Len()
			}
			cur.WriteByte(c)
			i++
		}

		text := cur.String()
		tok := shellToken{text: text, quoted: quoted}
		if unquotedEqIdx > 0 && isValidShellIdent(text[:unquotedEqIdx]) {
			tok.wasAssign = true
			tok.assignName = text[:unquotedEqIdx]
			tok.assignVal = text[unquotedEqIdx+1:]
		}
		return tok, i
	}

	var parts []rawPart
	i := 0
	n := len(raw)
	for i < n {
		for i < n && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}

		fd := -2
		opStart := i
		if (raw[i] == '0' || raw[i] == '1' || raw[i] == '2') && i+1 < n && (raw[i+1] == '>' || raw[i+1] == '<') {
			fd = int(raw[i] - '0')
			opStart = i + 1
		} else if raw[i] == '&' && i+1 < n && raw[i+1] == '>' {
			fd = -1
			opStart = i + 1
		} else if raw[i] == '>' || raw[i] == '<' {
			if raw[i] == '<' {
				fd = 0
			} else {
				fd = 1
			}
			opStart = i
		}

		if fd != -2 {
			op := raw[opStart]
			j := opStart + 1
			redir := shellRedir{fd: fd, dupFD: -1}
			if op == '>' && j < n && raw[j] == '>' {
				redir.append = true
				j++
			} else if op == '>' && j < n && raw[j] == '&' {
				j++
				for j < n && (raw[j] == ' ' || raw[j] == '\t') {
					j++
				}
				if j < n && (raw[j] == '1' || raw[j] == '2') {
					redir.dupFD = int(raw[j] - '0')
					j++
					parts = append(parts, rawPart{isRedir: true, redir: redir})
					i = j
					continue
				}
			}
			for j < n && (raw[j] == ' ' || raw[j] == '\t') {
				j++
			}
			targetTok, nextI := readWord(raw, j)
			redir.target = targetTok.text
			parts = append(parts, rawPart{isRedir: true, redir: redir})
			i = nextI
			continue
		}

		tok, nextI := readWord(raw, i)
		parts = append(parts, rawPart{tok: tok})
		i = nextI
	}

	seenCmd := false
	for _, p := range parts {
		if p.isRedir {
			sc.redirs = append(sc.redirs, p.redir)
			continue
		}
		if !seenCmd && p.tok.wasAssign {
			sc.env[p.tok.assignName] = p.tok.assignVal
			continue
		}
		seenCmd = true
		sc.args = append(sc.args, p.tok)
	}
	return sc
}

// canonicalCommandPath returns the standard Linux path for a built-in/supported utility.
func canonicalCommandPath(st *DeviceState, name string) (string, bool) {
	switch name {
	case "bash", "sh", "dash":
		return "/bin/" + name, true
	case "cat", "chmod", "chown", "date", "df", "echo", "false", "grep", "egrep", "fgrep", "hostname", "kill", "ls", "lsblk", "mkdir", "mount", "netstat", "ps", "pwd", "readlink", "rm", "sed", "sleep", "ss", "stat", "touch", "true", "uname":
		return "/usr/bin/" + name, true
	case "awk", "basename", "cut", "dirname", "env", "file", "find", "free", "getent", "head", "hexdump", "id", "last", "od", "passwd", "printenv", "printf", "sort", "sudo", "systemctl", "tail", "test", "[", "timedatectl", "tr", "uniq", "uptime", "wc", "which", "whoami":
		return "/usr/bin/" + name, true
	case "ip", "ifconfig", "dmidecode", "getenforce", "lsmod", "sestatus", "sshd", "sysctl", "usermod":
		return "/usr/sbin/" + name, true
	case "dpkg", "dpkg-query", "apt", "apt-cache", "lsb_release":
		if st != nil && st.OS.PkgManager == "rpm" {
			return "", false
		}
		return "/usr/bin/" + name, true
	case "rpm":
		if st != nil && st.OS.PkgManager == "dpkg" {
			return "", false
		}
		return "/usr/bin/rpm", true
	}
	// Resolve binaries provided by installed packages (e.g. nginx, openssl, curl, python3).
	if st != nil {
		for _, p := range st.Packages {
			files := p.Files
			if len(files) == 0 {
				files = defaultPackageFiles(p.Name)
			}
			for _, f := range files {
				norm := NormalizePath("/", f)
				if !strings.HasPrefix(norm, "/etc/") && path.Base(norm) == name {
					return norm, true
				}
			}
		}
	}
	return "", false
}

// resolveBinName extracts the executable name if bin is either bare or under a standard PATH directory.
func resolveBinName(st *DeviceState, rawBin string) (string, bool) {
	if !strings.Contains(rawBin, "/") {
		return rawBin, false
	}
	dir := path.Dir(rawBin)
	base := path.Base(rawBin)
	switch dir {
	case "/bin", "/usr/bin", "/sbin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin":
		if _, ok := canonicalCommandPath(st, base); ok {
			return base, false
		}
	}
	return rawBin, true
}

// expandGlobs expands unquoted tokens containing '*' or '?' against the virtual filesystem.
func expandGlobs(st *DeviceState, cwd string, tokens []shellToken) []string {
	all := st.allFiles()
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if tok.quoted || (!strings.ContainsAny(tok.text, "*?")) {
			out = append(out, tok.text)
			continue
		}
		pattern := tok.text
		if !strings.HasPrefix(pattern, "/") {
			pattern = NormalizePath(cwd, pattern)
		}
		var matches []string
		for fp := range all {
			if ok, _ := path.Match(pattern, fp); ok {
				matches = append(matches, fp)
			}
		}
		// Also expand /proc/*/exe and /proc/*/cmdline against live processes.
		if strings.HasPrefix(pattern, "/proc/") {
			for _, proc := range st.Processes {
				for _, suffix := range []string{"exe", "cmdline", "comm", "status"} {
					cand := fmt.Sprintf("/proc/%d/%s", proc.PID, suffix)
					if ok, _ := path.Match(pattern, cand); ok {
						matches = append(matches, cand)
					}
				}
			}
		}
		if len(matches) == 0 {
			out = append(out, tok.text)
		} else {
			sort.Strings(matches)
			out = append(out, matches...)
		}
	}
	return out
}

// formatPOSIXDate renders time t using POSIX strftime specifiers (e.g., "+%Z %z").
func formatPOSIXDate(t time.Time, spec string) string {
	var b strings.Builder
	for i := 0; i < len(spec); i++ {
		if spec[i] != '%' || i+1 >= len(spec) {
			b.WriteByte(spec[i])
			continue
		}
		i++
		switch spec[i] {
		case '%':
			b.WriteByte('%')
		case 'Y':
			b.WriteString(t.Format("2006"))
		case 'y':
			b.WriteString(t.Format("06"))
		case 'm':
			b.WriteString(t.Format("01"))
		case 'd':
			b.WriteString(t.Format("02"))
		case 'e':
			b.WriteString(fmt.Sprintf("%2d", t.Day()))
		case 'H':
			b.WriteString(t.Format("15"))
		case 'I':
			b.WriteString(t.Format("03"))
		case 'M':
			b.WriteString(t.Format("04"))
		case 'S':
			b.WriteString(t.Format("05"))
		case 'Z':
			zone, _ := t.Zone()
			b.WriteString(zone)
		case 'z':
			b.WriteString(t.Format("-0700"))
		case 'a':
			b.WriteString(t.Format("Mon"))
		case 'A':
			b.WriteString(t.Format("Monday"))
		case 'b', 'h':
			b.WriteString(t.Format("Jan"))
		case 'B':
			b.WriteString(t.Format("January"))
		case 'F':
			b.WriteString(t.Format("2006-01-02"))
		case 'T':
			b.WriteString(t.Format("15:04:05"))
		case 'R':
			b.WriteString(t.Format("15:04"))
		case 's':
			b.WriteString(strconv.FormatInt(t.Unix(), 10))
		case 'c':
			b.WriteString(t.Format(time.ANSIC))
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'p':
			b.WriteString(t.Format("PM"))
		case 'u':
			w := int(t.Weekday())
			if w == 0 {
				w = 7
			}
			b.WriteString(strconv.Itoa(w))
		case 'w':
			b.WriteString(strconv.Itoa(int(t.Weekday())))
		default:
			b.WriteByte('%')
			b.WriteByte(spec[i])
		}
	}
	return b.String()
}

// execPrintf implements POSIX printf without adding a trailing newline.
func execPrintf(args []string) (string, string, uint32) {
	if len(args) == 0 {
		return "", "printf: usage: printf format [arguments]", 1
	}
	format := args[0]
	vals := args[1:]
	var b strings.Builder
	valIdx := 0

	nextArg := func() string {
		if valIdx < len(vals) {
			v := vals[valIdx]
			valIdx++
			return v
		}
		return ""
	}

	for {
		startIdx := valIdx
		for i := 0; i < len(format); i++ {
			c := format[i]
			if c == '\\' && i+1 < len(format) {
				i++
				switch format[i] {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case 'r':
					b.WriteByte('\r')
				case '\\':
					b.WriteByte('\\')
				case '"':
					b.WriteByte('"')
				case '\'':
					b.WriteByte('\'')
				case 'a':
					b.WriteByte('\a')
				case 'b':
					b.WriteByte('\b')
				case 'f':
					b.WriteByte('\f')
				case 'v':
					b.WriteByte('\v')
				case 'x':
					if i+2 < len(format) {
						if v, err := strconv.ParseUint(format[i+1:i+3], 16, 8); err == nil {
							b.WriteByte(byte(v))
							i += 2
							continue
						}
					}
					b.WriteString(`\x`)
				case '0':
					end := i + 1
					for end < len(format) && end < i+4 && format[end] >= '0' && format[end] <= '7' {
						end++
					}
					if v, err := strconv.ParseUint(format[i:end], 8, 8); err == nil {
						b.WriteByte(byte(v))
						i = end - 1
					} else {
						b.WriteByte(0)
					}
				default:
					b.WriteByte('\\')
					b.WriteByte(format[i])
				}
				continue
			}
			if c == '%' && i+1 < len(format) {
				i++
				if format[i] == '%' {
					b.WriteByte('%')
					continue
				}
				specStart := i - 1
				for i < len(format) && strings.ContainsRune("-+ #0123456789.", rune(format[i])) {
					i++
				}
				if i >= len(format) {
					b.WriteString(format[specStart:])
					break
				}
				verb := format[i]
				spec := format[specStart : i+1]
				arg := nextArg()
				switch verb {
				case 's', 'b':
					if verb == 'b' {
						arg = unescapeEcho(arg)
					}
					fmt.Fprintf(&b, strings.ReplaceAll(spec, "%b", "%s"), arg)
				case 'd', 'i':
					n, _ := strconv.ParseInt(strings.TrimSpace(arg), 0, 64)
					fmt.Fprintf(&b, strings.ReplaceAll(spec, "i", "d"), n)
				case 'u':
					n, _ := strconv.ParseUint(strings.TrimSpace(arg), 0, 64)
					fmt.Fprintf(&b, strings.ReplaceAll(spec, "u", "d"), n)
				case 'x', 'X', 'o':
					n, _ := strconv.ParseUint(strings.TrimSpace(arg), 0, 64)
					fmt.Fprintf(&b, spec, n)
				case 'c':
					if len(arg) > 0 {
						b.WriteByte(arg[0])
					}
				case 'f', 'e', 'g':
					f, _ := strconv.ParseFloat(strings.TrimSpace(arg), 64)
					fmt.Fprintf(&b, spec, f)
				default:
					b.WriteString(spec)
				}
				continue
			}
			b.WriteByte(c)
		}
		if valIdx >= len(vals) || valIdx == startIdx {
			break
		}
	}
	return b.String(), "", 0
}

func unescapeEcho(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '\\':
				b.WriteByte('\\')
			default:
				b.WriteByte('\\')
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// breToERE converts common POSIX Basic Regular Expression constructs to Go RE2 syntax.
func breToERE(pat string) string {
	var b strings.Builder
	inClass := false
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		if inClass {
			b.WriteByte(c)
			if c == ']' {
				inClass = false
			}
			continue
		}
		if c == '[' {
			inClass = true
			b.WriteByte(c)
			continue
		}
		if c == '\\' && i+1 < len(pat) {
			nxt := pat[i+1]
			switch nxt {
			case '(', ')', '|', '+', '?', '{', '}':
				b.WriteByte(nxt)
				i++
				continue
			default:
				b.WriteByte('\\')
				b.WriteByte(nxt)
				i++
				continue
			}
		}
		switch c {
		case '(', ')', '|', '+', '?', '{', '}':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func execGrep(st *DeviceState, cwd, bin string, rest []string, stdin string) (string, string, uint32) {
	ignoreCase := false
	extended := bin == "egrep"
	fixed := bin == "fgrep"
	invert := false
	quiet := false
	countOnly := false
	lineNumbers := false
	suppressErrors := false
	onlyMatching := false
	recursive := false
	afterContext := 0
	var patterns []string
	var files []string

	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "-V" || a == "--version" {
			return "grep (GNU grep) 3.11\n", "", 0
		}
		if a == "--" {
			if len(patterns) == 0 && i+1 < len(rest) {
				patterns = append(patterns, rest[i+1])
				files = append(files, rest[i+2:]...)
			} else {
				files = append(files, rest[i+1:]...)
			}
			break
		}
		if a == "-e" && i+1 < len(rest) {
			patterns = append(patterns, rest[i+1])
			i++
			continue
		}
		if a == "-A" && i+1 < len(rest) {
			if v, err := strconv.Atoi(rest[i+1]); err == nil && v >= 0 {
				afterContext = v
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-A") && len(a) > 2 {
			if v, err := strconv.Atoi(a[2:]); err == nil && v >= 0 {
				afterContext = v
			}
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			for _, ch := range a[1:] {
				switch ch {
				case 'i':
					ignoreCase = true
				case 'E':
					extended = true
				case 'F':
					fixed = true
				case 'v':
					invert = true
				case 'q':
					quiet = true
				case 'c':
					countOnly = true
				case 'n':
					lineNumbers = true
				case 's':
					suppressErrors = true
				case 'o':
					onlyMatching = true
				case 'R', 'r':
					recursive = true
				case 'a':
					// Treat input as text (default in virtual filesystem).
				}
			}
			continue
		}
		if len(patterns) == 0 {
			patterns = append(patterns, a)
		} else {
			files = append(files, a)
		}
	}

	if len(patterns) == 0 {
		return "", "usage: grep [options] pattern [file...]\n", 2
	}

	var compiled []*regexp.Regexp
	if !fixed {
		for _, p := range patterns {
			expr := p
			if !extended {
				expr = breToERE(p)
			}
			if ignoreCase {
				expr = "(?i)" + expr
			}
			re, err := regexp.Compile(expr)
			if err != nil {
				lit := regexp.QuoteMeta(p)
				if ignoreCase {
					lit = "(?i)" + lit
				}
				re = regexp.MustCompile(lit)
			}
			compiled = append(compiled, re)
		}
	}

	matchLine := func(line string) (bool, string) {
		if fixed {
			cmpLine := line
			if ignoreCase {
				cmpLine = strings.ToLower(line)
			}
			for _, p := range patterns {
				cmpPat := p
				if ignoreCase {
					cmpPat = strings.ToLower(p)
				}
				if strings.Contains(cmpLine, cmpPat) {
					return true, p
				}
			}
			return false, ""
		}
		for _, re := range compiled {
			if loc := re.FindString(line); loc != "" || re.MatchString(line) {
				return true, loc
			}
		}
		return false, ""
	}

	type inputSrc struct {
		name    string
		content string
	}
	var sources []inputSrc
	var errMsgs []string
	hadErr := false

	if len(files) == 0 {
		sources = append(sources, inputSrc{content: stdin})
	} else {
		all := st.allFiles()
		for _, f := range files {
			norm := NormalizePath(cwd, f)
			if st.isDir(norm) {
				if recursive {
					prefix := norm
					if prefix != "/" {
						prefix += "/"
					}
					var matchedPaths []string
					for fp := range all {
						if strings.HasPrefix(fp, prefix) {
							matchedPaths = append(matchedPaths, fp)
						}
					}
					sort.Strings(matchedPaths)
					for _, fp := range matchedPaths {
						sources = append(sources, inputSrc{name: fp, content: all[fp]})
					}
				} else if !suppressErrors {
					errMsgs = append(errMsgs, fmt.Sprintf("grep: %s: Is a directory", f))
					hadErr = true
				}
				continue
			}
			content, ok := st.readFile(norm)
			if !ok {
				hadErr = true
				if !suppressErrors {
					errMsgs = append(errMsgs, fmt.Sprintf("grep: %s: No such file or directory", f))
				}
				continue
			}
			sources = append(sources, inputSrc{name: f, content: content})
		}
	}

	multiFile := len(sources) > 1 || recursive
	var outLines []string
	matchedAny := false

	for _, src := range sources {
		if src.content == "" {
			continue
		}
		lines := strings.Split(strings.TrimSuffix(src.content, "\n"), "\n")
		count := 0
		remAfter := 0
		for idx, line := range lines {
			matched, frag := matchLine(line)
			if invert {
				matched = !matched
			}
			if !matched {
				if remAfter > 0 && !quiet && !countOnly {
					outLines = append(outLines, line)
					remAfter--
				}
				continue
			}
			matchedAny = true
			count++
			remAfter = afterContext
			if quiet {
				errOut := ""
				if len(errMsgs) > 0 {
					errOut = strings.Join(errMsgs, "\n") + "\n"
				}
				return "", errOut, 0
			}
			if countOnly {
				continue
			}
			val := line
			if onlyMatching && !invert {
				val = frag
			}
			prefix := ""
			if multiFile && src.name != "" {
				prefix += src.name + ":"
			}
			if lineNumbers {
				prefix += strconv.Itoa(idx+1) + ":"
			}
			outLines = append(outLines, prefix+val)
		}
		if countOnly {
			if multiFile && src.name != "" {
				outLines = append(outLines, fmt.Sprintf("%s:%d", src.name, count))
			} else {
				outLines = append(outLines, strconv.Itoa(count))
			}
		}
	}

	errOut := ""
	if len(errMsgs) > 0 {
		errOut = strings.Join(errMsgs, "\n") + "\n"
	}
	if quiet {
		if matchedAny {
			return "", errOut, 0
		}
		if hadErr {
			return "", errOut, 2
		}
		return "", errOut, 1
	}
	stdout := ""
	if len(outLines) > 0 {
		stdout = strings.Join(outLines, "\n") + "\n"
	}
	if hadErr && !matchedAny {
		return stdout, errOut, 2
	}
	if !matchedAny {
		return stdout, errOut, 1
	}
	return stdout, errOut, 0
}

// execAwk implements a practical awk subset: -F separator, /regex/ or field-comparison
// conditions, and {print ...} actions with string concatenation, $0..$N, $NF, NF, NR.
func execAwk(st *DeviceState, cwd string, rest []string, stdin string) (string, string, uint32) {
	sep := ""
	program := ""
	var files []string

	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "-F" && i+1 < len(rest) {
			sep = rest[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "-F") {
			sep = a[2:]
			continue
		}
		if a == "-v" && i+1 < len(rest) {
			i++
			continue
		}
		if program == "" {
			program = a
		} else {
			files = append(files, a)
		}
	}
	if program == "" {
		return "", "awk: missing program\n", 2
	}

	var content strings.Builder
	if len(files) == 0 {
		content.WriteString(stdin)
	} else {
		for _, f := range files {
			c, ok := st.readFile(NormalizePath(cwd, f))
			if !ok {
				return "", fmt.Sprintf("awk: cannot open %s for reading: No such file or directory\n", f), 2
			}
			content.WriteString(c)
		}
	}

	rawInput := content.String()
	if rawInput == "" {
		return "", "", 0
	}

	// Split condition (before '{') and action ('{...}').
	prog := strings.TrimSpace(program)
	condExpr := ""
	action := ""
	if brace := findUnquotedByte(prog, '{'); brace >= 0 {
		condExpr = strings.TrimSpace(prog[:brace])
		restProg := strings.TrimSpace(prog[brace:])
		if strings.HasPrefix(restProg, "{") && strings.HasSuffix(restProg, "}") {
			action = strings.TrimSpace(restProg[1 : len(restProg)-1])
		}
	} else {
		condExpr = prog
		action = "print $0"
	}

	lines := strings.Split(strings.TrimSuffix(rawInput, "\n"), "\n")
	var out []string

	for idx, line := range lines {
		var fields []string
		if sep == "" {
			fields = strings.Fields(line)
		} else {
			fields = strings.Split(line, sep)
		}
		nf := len(fields)
		nr := idx + 1

		if condExpr != "" && !evalAwkCond(condExpr, line, fields, nf, nr) {
			continue
		}

		if action == "" || action == "print" || action == "print $0" {
			out = append(out, line)
			continue
		}
		if strings.HasPrefix(action, "print ") {
			exprs := splitAwkPrintArgs(strings.TrimSpace(action[6:]))
			vals := make([]string, 0, len(exprs))
			for _, ex := range exprs {
				vals = append(vals, evalAwkConcatExpr(ex, line, fields, nf, nr))
			}
			out = append(out, strings.Join(vals, " "))
			continue
		}
		out = append(out, line)
	}

	if len(out) == 0 {
		return "", "", 0
	}
	return strings.Join(out, "\n") + "\n", "", 0
}

func findUnquotedByte(s string, target byte) int {
	var quote byte
	inRegex := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if inRegex {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '/' {
				inRegex = false
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '/' {
			inRegex = true
			continue
		}
		if c == target {
			return i
		}
	}
	return -1
}

func evalAwkCond(expr, line string, fields []string, nf, nr int) bool {
	expr = strings.TrimSpace(expr)
	// Strip outer balanced parens.
	for strings.HasPrefix(expr, "(") && strings.HasSuffix(expr, ")") && isOuterBalanced(expr) {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}
	// Top-level ||
	if idx := findTopLevelAwkOp(expr, "||"); idx >= 0 {
		return evalAwkCond(expr[:idx], line, fields, nf, nr) || evalAwkCond(expr[idx+2:], line, fields, nf, nr)
	}
	// Top-level &&
	if idx := findTopLevelAwkOp(expr, "&&"); idx >= 0 {
		return evalAwkCond(expr[:idx], line, fields, nf, nr) && evalAwkCond(expr[idx+2:], line, fields, nf, nr)
	}
	// /regex/
	if strings.HasPrefix(expr, "/") && strings.HasSuffix(expr, "/") && len(expr) >= 2 {
		re, err := regexp.Compile(expr[1 : len(expr)-1])
		return err == nil && re.MatchString(line)
	}
	// Regex match / non-match: $7!~/pat/ or $7~/pat/
	if idx := strings.Index(expr, "!~"); idx > 0 {
		lhs := evalAwkConcatExpr(expr[:idx], line, fields, nf, nr)
		pat := strings.Trim(strings.TrimSpace(expr[idx+2:]), "/")
		re, err := regexp.Compile(pat)
		return err == nil && !re.MatchString(lhs)
	}
	if idx := strings.IndexByte(expr, '~'); idx > 0 {
		lhs := evalAwkConcatExpr(expr[:idx], line, fields, nf, nr)
		pat := strings.Trim(strings.TrimSpace(expr[idx+1:]), "/")
		re, err := regexp.Compile(pat)
		return err == nil && re.MatchString(lhs)
	}
	// Comparisons
	for _, op := range []string{">=", "<=", "==", "!=", ">", "<"} {
		if idx := strings.Index(expr, op); idx > 0 {
			lhs := evalAwkConcatExpr(expr[:idx], line, fields, nf, nr)
			rhs := evalAwkConcatExpr(expr[idx+len(op):], line, fields, nf, nr)
			la, errL := strconv.ParseFloat(strings.TrimSpace(lhs), 64)
			rb, errR := strconv.ParseFloat(strings.TrimSpace(rhs), 64)
			numeric := errL == nil && errR == nil
			switch op {
			case "==":
				if numeric {
					return la == rb
				}
				return lhs == rhs
			case "!=":
				if numeric {
					return la != rb
				}
				return lhs != rhs
			case ">=":
				if numeric {
					return la >= rb
				}
				return lhs >= rhs
			case "<=":
				if numeric {
					return la <= rb
				}
				return lhs <= rhs
			case ">":
				if numeric {
					return la > rb
				}
				return lhs > rhs
			case "<":
				if numeric {
					return la < rb
				}
				return lhs < rhs
			}
		}
	}
	return evalAwkConcatExpr(expr, line, fields, nf, nr) != ""
}

func isOuterBalanced(s string) bool {
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 && i < len(s)-1 {
				return false
			}
		}
	}
	return depth == 0
}

func findTopLevelAwkOp(s, op string) int {
	depth := 0
	var quote byte
	for i := 0; i <= len(s)-len(op); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '(' {
			depth++
			continue
		}
		if c == ')' {
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 && s[i:i+len(op)] == op {
			return i
		}
	}
	return -1
}

func splitAwkPrintArgs(s string) []string {
	var parts []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == ',' {
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if strings.TrimSpace(cur.String()) != "" {
		parts = append(parts, strings.TrimSpace(cur.String()))
	}
	return parts
}

// evalAwkConcatExpr evaluates concatenated awk atoms such as `$1":"$6":"$7`.
func evalAwkConcatExpr(expr, line string, fields []string, nf, nr int) string {
	expr = strings.TrimSpace(expr)
	var b strings.Builder
	i := 0
	for i < len(expr) {
		for i < len(expr) && (expr[i] == ' ' || expr[i] == '\t') {
			i++
		}
		if i >= len(expr) {
			break
		}
		if expr[i] == '"' || expr[i] == '\'' {
			q := expr[i]
			i++
			start := i
			for i < len(expr) && expr[i] != q {
				i++
			}
			b.WriteString(unescapeEcho(expr[start:i]))
			if i < len(expr) {
				i++
			}
			continue
		}
		start := i
		if expr[i] == '$' {
			i++
			if i < len(expr) && expr[i] == '(' {
				for i < len(expr) && expr[i] != ')' {
					i++
				}
				if i < len(expr) {
					i++
				}
			} else {
				for i < len(expr) && ((expr[i] >= '0' && expr[i] <= '9') || (expr[i] >= 'A' && expr[i] <= 'Z') || (expr[i] >= 'a' && expr[i] <= 'z') || expr[i] == '_') {
					i++
				}
			}
			b.WriteString(evalAwkAtom(expr[start:i], line, fields, nf, nr))
			continue
		}
		for i < len(expr) && expr[i] != '"' && expr[i] != '\'' && expr[i] != '$' && expr[i] != ' ' && expr[i] != '\t' {
			i++
		}
		b.WriteString(evalAwkAtom(expr[start:i], line, fields, nf, nr))
	}
	return b.String()
}

func evalAwkAtom(expr, line string, fields []string, nf, nr int) string {
	expr = strings.TrimSpace(expr)
	switch expr {
	case "$0":
		return line
	case "NF":
		return strconv.Itoa(nf)
	case "NR":
		return strconv.Itoa(nr)
	case "$NF":
		if nf == 0 {
			return ""
		}
		return fields[nf-1]
	}
	if strings.HasPrefix(expr, "$(NF-") && strings.HasSuffix(expr, ")") {
		k, err := strconv.Atoi(expr[5 : len(expr)-1])
		if err == nil && nf-1-k >= 0 && nf-1-k < nf {
			return fields[nf-1-k]
		}
		return ""
	}
	if strings.HasPrefix(expr, "$") {
		n, err := strconv.Atoi(expr[1:])
		if err == nil {
			if n == 0 {
				return line
			}
			if n >= 1 && n <= nf {
				return fields[n-1]
			}
		}
		return ""
	}
	return expr
}

func execSed(st *DeviceState, cwd string, rest []string, stdin string) (string, string, uint32) {
	quiet := false
	extended := false
	var exprs []string
	var files []string

	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "-n" {
			quiet = true
			continue
		}
		if a == "-E" || a == "-r" {
			extended = true
			continue
		}
		if a == "-e" && i+1 < len(rest) {
			exprs = append(exprs, rest[i+1])
			i++
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.Contains(a, "n") {
				quiet = true
			}
			if strings.Contains(a, "E") || strings.Contains(a, "r") {
				extended = true
			}
			continue
		}
		if len(exprs) == 0 {
			exprs = append(exprs, a)
		} else {
			files = append(files, a)
		}
	}

	var content strings.Builder
	if len(files) == 0 {
		content.WriteString(stdin)
	} else {
		for _, f := range files {
			c, ok := st.readFile(NormalizePath(cwd, f))
			if !ok {
				return "", fmt.Sprintf("sed: can't read %s: No such file or directory\n", f), 2
			}
			content.WriteString(c)
		}
	}

	raw := content.String()
	if raw == "" {
		return "", "", 0
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	var out []string

	for _, line := range lines {
		cur := line
		deleted := false
		printed := false
		for _, expr := range exprs {
			e := strings.TrimSpace(expr)
			if strings.HasPrefix(e, "s") && len(e) >= 4 {
				delim := e[1]
				parts := splitSedDelim(e[2:], delim)
				if len(parts) >= 2 {
					pat := parts[0]
					rep := parts[1]
					flags := ""
					if len(parts) >= 3 {
						flags = parts[2]
					}
					rePat := pat
					if !extended {
						rePat = breToERE(pat)
					}
					if strings.Contains(flags, "i") {
						rePat = "(?i)" + rePat
					}
					if re, err := regexp.Compile(rePat); err == nil {
						if re.MatchString(cur) {
							if strings.Contains(flags, "g") {
								cur = re.ReplaceAllString(cur, rep)
							} else {
								loc := re.FindStringIndex(cur)
								if loc != nil {
									cur = cur[:loc[0]] + re.ReplaceAllString(cur[loc[0]:loc[1]], rep) + cur[loc[1]:]
								}
							}
							if strings.Contains(flags, "p") {
								out = append(out, cur)
								printed = true
							}
						}
					}
				}
			} else if strings.HasPrefix(e, "/") && strings.HasSuffix(e, "/d") && len(e) > 3 {
				pat := e[1 : len(e)-2]
				if !extended {
					pat = breToERE(pat)
				}
				if re, err := regexp.Compile(pat); err == nil && re.MatchString(cur) {
					deleted = true
					break
				}
			} else if strings.HasPrefix(e, "/") && strings.HasSuffix(e, "/p") && len(e) > 3 {
				pat := e[1 : len(e)-2]
				if !extended {
					pat = breToERE(pat)
				}
				if re, err := regexp.Compile(pat); err == nil && re.MatchString(cur) {
					out = append(out, cur)
					printed = true
				}
			}
		}
		if !deleted && !quiet {
			out = append(out, cur)
		} else if !deleted && quiet && printed {
			// Already appended above.
		}
	}

	if len(out) == 0 {
		return "", "", 0
	}
	return strings.Join(out, "\n") + "\n", "", 0
}

func splitSedDelim(s string, delim byte) []string {
	var parts []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == delim {
			cur.WriteByte(delim)
			i++
			continue
		}
		if s[i] == delim {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(s[i])
	}
	parts = append(parts, cur.String())
	return parts
}

func execCut(st *DeviceState, cwd string, rest []string, stdin string) (string, string, uint32) {
	delim := "\t"
	fieldsSpec := ""
	var files []string
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "-d" && i+1 < len(rest) {
			delim = rest[i+1]
			i++
		} else if strings.HasPrefix(a, "-d") {
			delim = a[2:]
		} else if a == "-f" && i+1 < len(rest) {
			fieldsSpec = rest[i+1]
			i++
		} else if strings.HasPrefix(a, "-f") {
			fieldsSpec = a[2:]
		} else if !strings.HasPrefix(a, "-") {
			files = append(files, a)
		}
	}
	var content strings.Builder
	if len(files) == 0 {
		content.WriteString(stdin)
	} else {
		for _, f := range files {
			c, ok := st.readFile(NormalizePath(cwd, f))
			if !ok {
				return "", fmt.Sprintf("cut: %s: No such file or directory\n", f), 1
			}
			content.WriteString(c)
		}
	}
	raw := content.String()
	if raw == "" || fieldsSpec == "" {
		return raw, "", 0
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	var out []string
	for _, line := range lines {
		cols := strings.Split(line, delim)
		var picked []string
		for _, seg := range strings.Split(fieldsSpec, ",") {
			if strings.Contains(seg, "-") {
				bounds := strings.SplitN(seg, "-", 2)
				start := 1
				end := len(cols)
				if bounds[0] != "" {
					if v, err := strconv.Atoi(bounds[0]); err == nil && v >= 1 {
						start = v
					}
				}
				if bounds[1] != "" {
					if v, err := strconv.Atoi(bounds[1]); err == nil && v < end {
						end = v
					}
				}
				for idx := start; idx <= end && idx <= len(cols); idx++ {
					picked = append(picked, cols[idx-1])
				}
			} else if v, err := strconv.Atoi(seg); err == nil && v >= 1 && v <= len(cols) {
				picked = append(picked, cols[v-1])
			}
		}
		out = append(out, strings.Join(picked, delim))
	}
	return strings.Join(out, "\n") + "\n", "", 0
}

func execTr(rest []string, stdin string) (string, string, uint32) {
	del := false
	squeeze := false
	var sets []string
	for _, a := range rest {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.Contains(a, "d") {
				del = true
			}
			if strings.Contains(a, "s") {
				squeeze = true
			}
			continue
		}
		sets = append(sets, expandTrSet(a))
	}
	if len(sets) == 0 {
		return stdin, "", 0
	}
	set1 := []rune(sets[0])
	var set2 []rune
	if len(sets) > 1 {
		set2 = []rune(sets[1])
	}
	var b strings.Builder
	var last rune
	hasLast := false
	for _, r := range stdin {
		idx := -1
		for i, c := range set1 {
			if c == r {
				idx = i
				break
			}
		}
		if del {
			if idx >= 0 {
				continue
			}
			b.WriteRune(r)
			continue
		}
		outR := r
		if idx >= 0 && len(set2) > 0 {
			if idx < len(set2) {
				outR = set2[idx]
			} else {
				outR = set2[len(set2)-1]
			}
		}
		if squeeze && hasLast && outR == last && (idx >= 0 || len(set2) > 0 && strings.ContainsRune(string(set2), outR)) {
			continue
		}
		b.WriteRune(outR)
		last = outR
		hasLast = true
	}
	return b.String(), "", 0
}

func expandTrSet(s string) string {
	s = strings.ReplaceAll(s, "[:lower:]", "abcdefghijklmnopqrstuvwxyz")
	s = strings.ReplaceAll(s, "[:upper:]", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	s = strings.ReplaceAll(s, "[:digit:]", "0123456789")
	s = strings.ReplaceAll(s, "[:space:]", " \t\n\r")
	s = unescapeEcho(s)
	var b strings.Builder
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		if i+2 < len(runes) && runes[i+1] == '-' && runes[i] <= runes[i+2] {
			for r := runes[i]; r <= runes[i+2]; r++ {
				b.WriteRune(r)
			}
			i += 2
			continue
		}
		b.WriteRune(runes[i])
	}
	return b.String()
}

func execSort(st *DeviceState, cwd string, rest []string, stdin string) (string, string, uint32) {
	unique := false
	reverse := false
	numeric := false
	var files []string
	for _, a := range rest {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.Contains(a, "u") {
				unique = true
			}
			if strings.Contains(a, "r") {
				reverse = true
			}
			if strings.Contains(a, "n") {
				numeric = true
			}
			continue
		}
		files = append(files, a)
	}
	var content strings.Builder
	if len(files) == 0 {
		content.WriteString(stdin)
	} else {
		for _, f := range files {
			c, ok := st.readFile(NormalizePath(cwd, f))
			if !ok {
				return "", fmt.Sprintf("sort: cannot read: %s: No such file or directory\n", f), 2
			}
			content.WriteString(c)
		}
	}
	raw := content.String()
	if raw == "" {
		return "", "", 0
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	sort.Slice(lines, func(i, j int) bool {
		var less bool
		if numeric {
			ai, _ := strconv.ParseFloat(strings.TrimSpace(lines[i]), 64)
			aj, _ := strconv.ParseFloat(strings.TrimSpace(lines[j]), 64)
			less = ai < aj
		} else {
			less = lines[i] < lines[j]
		}
		if reverse {
			return !less
		}
		return less
	})
	if unique {
		dedup := make([]string, 0, len(lines))
		for _, l := range lines {
			if len(dedup) == 0 || dedup[len(dedup)-1] != l {
				dedup = append(dedup, l)
			}
		}
		lines = dedup
	}
	return strings.Join(lines, "\n") + "\n", "", 0
}

func execUniq(rest []string, stdin string) (string, string, uint32) {
	count := false
	ignoreCase := false
	for _, a := range rest {
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "c") {
				count = true
			}
			if strings.Contains(a, "i") {
				ignoreCase = true
			}
		}
	}
	if stdin == "" {
		return "", "", 0
	}
	lines := strings.Split(strings.TrimSuffix(stdin, "\n"), "\n")
	var out []string
	for i := 0; i < len(lines); {
		j := i + 1
		for j < len(lines) {
			eq := lines[j] == lines[i]
			if ignoreCase {
				eq = strings.EqualFold(lines[j], lines[i])
			}
			if !eq {
				break
			}
			j++
		}
		if count {
			out = append(out, fmt.Sprintf("%7d %s", j-i, lines[i]))
		} else {
			out = append(out, lines[i])
		}
		i = j
	}
	return strings.Join(out, "\n") + "\n", "", 0
}

func execWC(st *DeviceState, cwd string, rest []string, stdin string) (string, string, uint32) {
	showL, showW, showC := false, false, false
	var files []string
	for _, a := range rest {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.Contains(a, "l") {
				showL = true
			}
			if strings.Contains(a, "w") {
				showW = true
			}
			if strings.Contains(a, "c") || strings.Contains(a, "m") {
				showC = true
			}
			continue
		}
		files = append(files, a)
	}
	if !showL && !showW && !showC {
		showL, showW, showC = true, true, true
	}
	data := stdin
	if len(files) > 0 {
		var b strings.Builder
		for _, f := range files {
			c, ok := st.readFile(NormalizePath(cwd, f))
			if !ok {
				return "", fmt.Sprintf("wc: %s: No such file or directory\n", f), 1
			}
			b.WriteString(c)
		}
		data = b.String()
	}
	lines := strings.Count(data, "\n")
	if len(data) > 0 && !strings.HasSuffix(data, "\n") {
		lines++
	}
	words := len(strings.Fields(data))
	bytes := len(data)
	var cols []string
	if showL {
		cols = append(cols, strconv.Itoa(lines))
	}
	if showW {
		cols = append(cols, strconv.Itoa(words))
	}
	if showC {
		cols = append(cols, strconv.Itoa(bytes))
	}
	if len(files) == 1 {
		cols = append(cols, files[0])
	}
	return strings.Join(cols, " ") + "\n", "", 0
}

func execTest(st *DeviceState, cwd string, args []string) uint32 {
	if len(args) > 0 && args[len(args)-1] == "]" {
		args = args[:len(args)-1]
	}
	if len(args) == 0 {
		return 1
	}
	negate := false
	for len(args) > 0 && args[0] == "!" {
		negate = !negate
		args = args[1:]
	}
	res := evalTestExpr(st, cwd, args)
	if negate {
		res = !res
	}
	if res {
		return 0
	}
	return 1
}

func evalTestExpr(st *DeviceState, cwd string, args []string) bool {
	if len(args) == 0 {
		return false
	}
	if len(args) == 1 {
		return args[0] != ""
	}
	if len(args) == 2 {
		op, val := args[0], args[1]
		norm := NormalizePath(cwd, val)
		switch op {
		case "-z":
			return val == ""
		case "-n":
			return val != ""
		case "-d":
			return st.isDir(norm)
		case "-f":
			if _, ok := st.readFile(norm); ok {
				return true
			}
			_, missing := resolveBinName(st, norm)
			return !missing && strings.Contains(norm, "/")
		case "-e", "-r":
			if st.isDir(norm) {
				return true
			}
			if _, ok := st.readFile(norm); ok {
				return true
			}
			_, missing := resolveBinName(st, norm)
			return !missing && strings.Contains(norm, "/")
		case "-x":
			if st.isDir(norm) {
				return true
			}
			if strings.Contains(norm, "/") {
				_, missing := resolveBinName(st, norm)
				if !missing {
					return true
				}
			}
			_, ok := st.readFile(norm)
			return ok && (strings.HasSuffix(norm, ".sh") || strings.HasPrefix(norm, "/bin/") || strings.HasPrefix(norm, "/usr/bin/"))
		case "-s":
			c, ok := st.readFile(norm)
			return ok && len(c) > 0
		case "-w":
			if st.isDir(norm) {
				return true
			}
			_, ok := st.readFile(norm)
			return ok
		case "-L", "-h":
			_, ok := st.readSymlink(norm)
			return ok
		}
	}
	if len(args) >= 3 {
		lhs, op, rhs := args[0], args[1], args[2]
		switch op {
		case "=", "==":
			return lhs == rhs
		case "!=":
			return lhs != rhs
		case "-eq", "-ne", "-lt", "-le", "-gt", "-ge":
			a, errA := strconv.ParseInt(lhs, 10, 64)
			b, errB := strconv.ParseInt(rhs, 10, 64)
			if errA != nil || errB != nil {
				return false
			}
			switch op {
			case "-eq":
				return a == b
			case "-ne":
				return a != b
			case "-lt":
				return a < b
			case "-le":
				return a <= b
			case "-gt":
				return a > b
			case "-ge":
				return a >= b
			}
		}
	}
	return false
}

func formatDMIDecode(st *DeviceState, rest []string) (string, string, uint32) {
	hw := st.effectiveHardware()
	for i := 0; i < len(rest); i++ {
		if (rest[i] == "-s" || rest[i] == "--string") && i+1 < len(rest) {
			key := strings.ToLower(rest[i+1])
			switch key {
			case "bios-vendor":
				return hw.BIOSVendor + "\n", "", 0
			case "bios-version":
				return hw.BIOSVersion + "\n", "", 0
			case "bios-release-date":
				return hw.BIOSDate + "\n", "", 0
			case "system-manufacturer":
				return hw.SysVendor + "\n", "", 0
			case "system-product-name":
				return hw.ProductName + "\n", "", 0
			case "system-version":
				return hw.ProductVersion + "\n", "", 0
			case "system-serial-number":
				return hw.ProductSerial + "\n", "", 0
			case "system-uuid":
				return hw.ProductUUID + "\n", "", 0
			case "baseboard-manufacturer":
				return hw.BoardVendor + "\n", "", 0
			case "baseboard-product-name":
				return hw.BoardName + "\n", "", 0
			case "chassis-type":
				return hw.ChassisType + "\n", "", 0
			case "chassis-asset-tag":
				return hw.AssetTag + "\n", "", 0
			case "chassis-manufacturer":
				return hw.SysVendor + "\n", "", 0
			case "chassis-serial-number":
				return hw.ProductSerial + "\n", "", 0
			case "processor-version":
				return hw.CPUModel + "\n", "", 0
			default:
				return "", fmt.Sprintf("Invalid string keyword: %s\n", rest[i+1]), 1
			}
		}
	}

	out := fmt.Sprintf(`# dmidecode 3.5
Getting SMBIOS data from sysfs.
SMBIOS 3.3.0 present.

Handle 0x0000, DMI type 0, 26 bytes
BIOS Information
	Vendor: %s
	Version: %s
	Release Date: %s
	Address: 0xF0000
	Runtime Size: 64 kB
	ROM Size: 16 MB

Handle 0x0100, DMI type 1, 27 bytes
System Information
	Manufacturer: %s
	Product Name: %s
	Version: %s
	Serial Number: %s
	UUID: %s
	Wake-up Type: Power Switch
	SKU Number: SKU=NotProvided;ModelName=%s
	Family: %s

Handle 0x0200, DMI type 2, 15 bytes
Base Board Information
	Manufacturer: %s
	Product Name: %s
	Version: A00
	Serial Number: %s

Handle 0x0300, DMI type 3, 22 bytes
Chassis Information
	Manufacturer: %s
	Type: %s
	Lock: Not Present
	Version: Not Specified
	Serial Number: %s
	Asset Tag: %s

Handle 0x0400, DMI type 4, 48 bytes
Processor Information
	Socket Designation: CPU1
	Type: Central Processor
	Manufacturer: Intel(R) Corporation
	Version: %s
	Core Count: %d
	Thread Count: %d
`,
		hw.BIOSVendor, hw.BIOSVersion, hw.BIOSDate,
		hw.SysVendor, hw.ProductName, hw.ProductVersion, hw.ProductSerial, hw.ProductUUID, hw.ProductName, hw.ProductName,
		hw.BoardVendor, hw.BoardName, hw.ProductSerial,
		hw.SysVendor, hw.ChassisType, hw.ProductSerial, hw.AssetTag,
		hw.CPUModel, hw.CPUs, hw.CPUs,
	)
	return out, "", 0
}

func formatNetstat(st *DeviceState, rest []string) string {
	showPrograms := false
	showRoute := false
	for _, a := range rest {
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "p") {
				showPrograms = true
			}
			if strings.Contains(a, "r") {
				showRoute = true
			}
		}
	}
	if showRoute {
		var b strings.Builder
		b.WriteString("Kernel IP routing table\nDestination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n")
		for _, r := range st.effectiveRoutes() {
			if strings.Contains(r.Destination, ":") || strings.Contains(r.Gateway, ":") {
				continue
			}
			dest := "0.0.0.0"
			genmask := "0.0.0.0"
			gw := r.Gateway
			flags := "U"
			if r.Destination == "default" {
				flags = "UG"
			} else if ip, _, mask, _, _, _, ok := ipv4PrefixDetails(r.Destination); ok {
				dest = ip
				genmask = mask
				if gw != "" {
					flags = "UG"
				}
			}
			if gw == "" {
				gw = "0.0.0.0"
			}
			fmt.Fprintf(&b, "%-15s %-15s %-15s %-7s 0 0          0 %s\n", dest, gw, genmask, flags, r.Dev)
		}
		return b.String()
	}

	var b strings.Builder
	b.WriteString("Active Internet connections (servers and established)\n")
	if showPrograms {
		b.WriteString("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	} else {
		b.WriteString("Proto Recv-Q Send-Q Local Address           Foreign Address         State\n")
	}
	for _, lp := range st.ListeningPorts {
		proto := strings.ToLower(lp.Proto)
		if proto == "" {
			proto = "tcp"
		}
		state := "LISTEN"
		if proto == "udp" || proto == "udp6" {
			state = ""
		}
		local := fmt.Sprintf("%s:%d", lp.Addr, lp.Port)
		if showPrograms {
			prog := "-"
			if lp.PID > 0 && lp.Process != "" {
				prog = fmt.Sprintf("%d/%s", lp.PID, lp.Process)
			} else if lp.Process != "" {
				prog = lp.Process
			}
			fmt.Fprintf(&b, "%-5s %6d %6d %-23s %-23s %-11s %s\n", proto, 0, 0, local, "0.0.0.0:*", state, prog)
		} else {
			fmt.Fprintf(&b, "%-5s %6d %6d %-23s %-23s %s\n", proto, 0, 0, local, "0.0.0.0:*", state)
		}
	}
	return b.String()
}

func formatSS(st *DeviceState, rest []string) string {
	var b strings.Builder
	b.WriteString("Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n")
	for _, lp := range st.ListeningPorts {
		proto := strings.ToLower(lp.Proto)
		if proto == "" {
			proto = "tcp"
		}
		state := "LISTEN"
		if proto == "udp" {
			state = "UNCONN"
		}
		local := fmt.Sprintf("%s:%d", lp.Addr, lp.Port)
		proc := ""
		if lp.Process != "" {
			proc = fmt.Sprintf(`users:((%q,pid=%d,fd=3))`, lp.Process, lp.PID)
		}
		fmt.Fprintf(&b, "%-5s %-6s 0      128    %-18s %-17s %s\n", proto, state, local, "0.0.0.0:*", proc)
	}
	return b.String()
}

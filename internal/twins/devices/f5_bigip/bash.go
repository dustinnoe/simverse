package f5_bigip

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// bashResult represents a POSIX command execution outcome with separate stdout/stderr streams.
type bashResult struct {
	stdout   string
	stderr   string
	exitCode uint32
	exit     bool
}

const (
	tmosKernelRelease = "3.10.0-862.14.4.el7.ve.x86_64"
	tmosKernelVersion = "#1 SMP Wed May 15 14:22:10 PDT 2024"
	defaultBashPath   = "/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin"
)

func (s *tmosSession) initBashEnv() {
	if s.vars != nil {
		return
	}
	user := s.user
	if user == "" {
		user = "root"
	}
	s.vars = map[string]string{
		"PATH":     defaultBashPath,
		"SHELL":    "/bin/bash",
		"HOME":     "/root",
		"USER":     user,
		"LOGNAME":  user,
		"HOSTNAME": s.host,
	}
}

// execBashScript evaluates a POSIX/Bash command line (supporting quote-aware ';', '&&', '||',
// pipelines '|', basic redirections such as '2>/dev/null' and '2>&1', variable assignments and
// POSIX expansion where unset variables expand to "", and standard F5 Advanced Shell utilities).
func (s *tmosSession) execBashScript(ctx context.Context, line string) (string, string, uint32, bool) {
	s.initBashEnv()
	clauses := splitBashClauses(line)
	var outBuf, errBuf strings.Builder
	var lastCode uint32
	for _, cl := range clauses {
		if cl.op == "&&" && lastCode != 0 {
			continue
		}
		if cl.op == "||" && lastCode == 0 {
			continue
		}
		res := s.execBashPipeline(ctx, cl.cmd)
		if res.stdout != "" {
			if outBuf.Len() > 0 && !strings.HasSuffix(outBuf.String(), "\n") {
				outBuf.WriteByte('\n')
			}
			outBuf.WriteString(res.stdout)
		}
		if res.stderr != "" {
			if errBuf.Len() > 0 && !strings.HasSuffix(errBuf.String(), "\n") {
				errBuf.WriteByte('\n')
			}
			errBuf.WriteString(res.stderr)
		}
		lastCode = res.exitCode
		s.lastExit = lastCode
		if res.exit {
			return outBuf.String(), errBuf.String(), lastCode, true
		}
	}
	return outBuf.String(), errBuf.String(), lastCode, false
}

type bashClause struct {
	op  string // "" | ";" | "&&" | "||"
	cmd string
}

func splitBashClauses(input string) []bashClause {
	var clauses []bashClause
	var cur strings.Builder
	var quote byte
	nextOp := ""

	flush := func(op string) {
		text := strings.TrimSpace(cur.String())
		cur.Reset()
		if text != "" {
			clauses = append(clauses, bashClause{op: nextOp, cmd: text})
		}
		nextOp = op
	}

	for i := 0; i < len(input); i++ {
		c := input[i]
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			}
			cur.WriteByte(c)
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
			continue
		}
		if c == '\\' && i+1 < len(input) {
			cur.WriteByte(c)
			i++
			cur.WriteByte(input[i])
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == ';' {
			flush(";")
			continue
		}
		if c == '&' && i+1 < len(input) && input[i+1] == '&' {
			flush("&&")
			i++
			continue
		}
		if c == '|' && i+1 < len(input) && input[i+1] == '|' {
			flush("||")
			i++
			continue
		}
		cur.WriteByte(c)
	}
	flush("")
	return clauses
}

func splitBashPipeline(input string) []string {
	var stages []string
	var cur strings.Builder
	var quote byte

	flush := func() {
		text := strings.TrimSpace(cur.String())
		cur.Reset()
		if text != "" {
			stages = append(stages, text)
		}
	}

	for i := 0; i < len(input); i++ {
		c := input[i]
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			}
			cur.WriteByte(c)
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
			continue
		}
		if c == '\\' && i+1 < len(input) {
			cur.WriteByte(c)
			i++
			cur.WriteByte(input[i])
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == '|' {
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return stages
}

func (s *tmosSession) execBashPipeline(ctx context.Context, raw string) bashResult {
	stages := splitBashPipeline(raw)
	if len(stages) == 0 {
		return bashResult{}
	}
	var stdin string
	var errBuf strings.Builder
	var res bashResult
	for i, stage := range stages {
		res = s.execBashSimple(ctx, stage, stdin, i > 0)
		if res.stderr != "" {
			if errBuf.Len() > 0 && !strings.HasSuffix(errBuf.String(), "\n") {
				errBuf.WriteByte('\n')
			}
			errBuf.WriteString(res.stderr)
		}
		stdin = res.stdout
		if res.exit {
			res.stderr = errBuf.String()
			return res
		}
	}
	res.stderr = errBuf.String()
	return res
}

func isVarChar(c byte, first bool) bool {
	if c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
		return true
	}
	return !first && (c >= '0' && c <= '9')
}

// lookupVar resolves a POSIX variable name; unset variables expand to "".
func (s *tmosSession) lookupVar(name string) string {
	if name == "?" {
		return fmt.Sprintf("%d", s.lastExit)
	}
	if v, ok := s.vars[name]; ok {
		return v
	}
	return ""
}

// tokenizeBash splits a single simple command into tokens while applying POSIX quote rules
// and expanding $VAR / ${VAR} / $? outside of single quotes.
func (s *tmosSession) tokenizeBash(input string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	inTok := false

	flush := func() {
		if inTok {
			tokens = append(tokens, cur.String())
			cur.Reset()
			inTok = false
		}
	}

	expandAt := func(i int) int {
		if i+1 >= len(input) {
			cur.WriteByte('$')
			return i
		}
		next := input[i+1]
		if next == '?' {
			cur.WriteString(s.lookupVar("?"))
			return i + 1
		}
		if next == '{' {
			end := strings.IndexByte(input[i+2:], '}')
			if end >= 0 {
				name := input[i+2 : i+2+end]
				cur.WriteString(s.lookupVar(name))
				return i + 2 + end
			}
			cur.WriteByte('$')
			return i
		}
		if isVarChar(next, true) {
			j := i + 1
			for j < len(input) && isVarChar(input[j], j == i+1) {
				j++
			}
			name := input[i+1 : j]
			cur.WriteString(s.lookupVar(name))
			return j - 1
		}
		cur.WriteByte('$')
		return i
	}

	for i := 0; i < len(input); i++ {
		c := input[i]
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if quote == '"' {
			if c == '\\' && i+1 < len(input) {
				i++
				cur.WriteByte(input[i])
			} else if c == '"' {
				quote = 0
			} else if c == '$' {
				i = expandAt(i)
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '\\' && i+1 < len(input) {
			i++
			cur.WriteByte(input[i])
			inTok = true
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			inTok = true
			continue
		}
		if c == '$' {
			inTok = true
			i = expandAt(i)
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			flush()
			continue
		}
		cur.WriteByte(c)
		inTok = true
	}
	flush()
	return tokens
}

func isValidVarName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if !isVarChar(name[i], i == 0) {
			return false
		}
	}
	return true
}

func (s *tmosSession) execBashSimple(ctx context.Context, raw, stdin string, hasStdin bool) bashResult {
	rawTokens := s.tokenizeBash(raw)
	if len(rawTokens) == 0 {
		return bashResult{}
	}

	// Parse redirections (2>/dev/null, >/dev/null, 2>&1) out of the token list.
	discardStdout := false
	discardStderr := false
	mergeStderrToStdout := false
	args := make([]string, 0, len(rawTokens))
	for i := 0; i < len(rawTokens); i++ {
		tok := rawTokens[i]
		switch {
		case tok == "2>/dev/null" || tok == "2>>/dev/null":
			discardStderr = true
			continue
		case tok == ">/dev/null" || tok == "1>/dev/null" || tok == ">>/dev/null":
			discardStdout = true
			continue
		case tok == "&>/dev/null":
			discardStdout = true
			discardStderr = true
			continue
		case tok == "2>&1":
			mergeStderrToStdout = true
			continue
		case tok == "2>" && i+1 < len(rawTokens):
			if rawTokens[i+1] == "/dev/null" {
				discardStderr = true
			}
			i++
			continue
		case (tok == ">" || tok == "1>" || tok == ">>") && i+1 < len(rawTokens):
			if rawTokens[i+1] == "/dev/null" {
				discardStdout = true
			}
			i++
			continue
		}
		args = append(args, tok)
	}

	// Consume leading variable assignments (e.g., RET=$? or LC_ALL=C cmd ...).
	for len(args) > 0 {
		eq := strings.IndexByte(args[0], '=')
		if eq > 0 && isValidVarName(args[0][:eq]) {
			s.vars[args[0][:eq]] = args[0][eq+1:]
			args = args[1:]
			continue
		}
		break
	}
	if len(args) == 0 {
		return bashResult{exitCode: 0}
	}

	res := s.dispatchBashCommand(ctx, args, stdin, hasStdin)

	if mergeStderrToStdout && res.stderr != "" {
		if res.stdout != "" && !strings.HasSuffix(res.stdout, "\n") {
			res.stdout += "\n"
		}
		res.stdout += res.stderr
		res.stderr = ""
	}
	if discardStdout {
		res.stdout = ""
	}
	if discardStderr {
		res.stderr = ""
	}
	return res
}

func (s *tmosSession) dispatchBashCommand(ctx context.Context, args []string, stdin string, hasStdin bool) bashResult {
	cmd := args[0]
	rest := args[1:]

	// Strip absolute path prefix for known appliance utilities (e.g., /usr/bin/file -> file).
	if strings.Contains(cmd, "/") {
		if isKnownBashBinaryPath(cmd) {
			cmd = cmd[strings.LastIndexByte(cmd, '/')+1:]
		}
	}

	// Unwrap "timeout [options] <duration> <command> [args...]"
	if cmd == "timeout" {
		idx := 0
		for idx < len(rest) && strings.HasPrefix(rest[idx], "-") {
			flag := rest[idx]
			idx++
			// Handle flags that take a separate argument (e.g., "-s 9", "-k 5").
			if (flag == "-s" || flag == "-k" || flag == "--signal" || flag == "--kill-after") && idx < len(rest) {
				idx++
			}
		}
		if idx < len(rest) {
			idx++ // skip duration (e.g., 240s)
		}
		if idx < len(rest) {
			return s.dispatchBashCommand(ctx, rest[idx:], stdin, hasStdin)
		}
		return bashResult{stderr: "timeout: missing operand", exitCode: 125}
	}

	switch cmd {
	case "exit", "logout":
		s.twin.mu.Lock()
		defaultBash := s.twin.loadStateLocked(ctx).effectiveShell() == "bash"
		s.twin.mu.Unlock()
		if !defaultBash {
			s.bashMode = false
			return bashResult{exitCode: 0}
		}
		return bashResult{exitCode: 0, exit: true}

	case "export":
		for _, a := range rest {
			if eq := strings.IndexByte(a, '='); eq > 0 && isValidVarName(a[:eq]) {
				s.vars[a[:eq]] = a[eq+1:]
			}
		}
		return bashResult{exitCode: 0}

	case "tmsh":
		if len(rest) == 0 {
			s.bashMode = false
			return bashResult{exitCode: 0}
		}
		out, errOut, code, exit := s.execTMSHDetailed(ctx, strings.Join(rest, " "))
		return bashResult{stdout: out, stderr: errOut, exitCode: code, exit: exit}

	case "uname":
		return bashResult{stdout: s.renderUname(ctx, rest), exitCode: 0}

	case "cat":
		if len(rest) == 0 {
			if hasStdin {
				return bashResult{stdout: stdin, exitCode: 0}
			}
			return bashResult{exitCode: 0}
		}
		var outB, errB strings.Builder
		var code uint32
		for _, target := range rest {
			switch target {
			case "/VERSION":
				outB.WriteString(s.renderDotVersionFile(ctx))
			case "/etc/redhat-release":
				outB.WriteString("CentOS Linux release 7.9.2009 (Core)")
			default:
				if errB.Len() > 0 {
					errB.WriteByte('\n')
				}
				fmt.Fprintf(&errB, "cat: %s: No such file or directory", target)
				code = 1
			}
		}
		return bashResult{stdout: outB.String(), stderr: errB.String(), exitCode: code}

	case "file":
		return execBashFile(rest)

	case "rpm":
		for _, a := range rest {
			if a == "-qa" || strings.Contains(a, "qa") {
				s.twin.mu.Lock()
				st := s.twin.loadStateLocked(ctx)
				s.twin.mu.Unlock()
				return bashResult{stdout: strings.Join(st.RPMPackages, "\n"), exitCode: 0}
			}
		}
		return bashResult{stderr: "rpm: unsupported query", exitCode: 1}

	case "id":
		return bashResult{stdout: fmt.Sprintf("uid=0(%s) gid=0(root) groups=0(root)", s.user), exitCode: 0}

	case "hostname":
		return bashResult{stdout: s.host, exitCode: 0}

	case "pwd":
		return bashResult{stdout: "/root", exitCode: 0}

	case "echo":
		return bashResult{stdout: strings.Join(rest, " "), exitCode: 0}

	case "true", ":":
		return bashResult{exitCode: 0}

	case "false":
		return bashResult{exitCode: 1}

	case "find":
		// A BIG-IP appliance has no user desktop applications installed under /home, /root, /opt, etc.
		return bashResult{stdout: "", exitCode: 0}

	case "ls":
		for _, a := range rest {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if a == "/VERSION" {
				return bashResult{stdout: "/VERSION", exitCode: 0}
			}
			return bashResult{stderr: fmt.Sprintf("ls: cannot access %s: No such file or directory", a), exitCode: 2}
		}
		return bashResult{stdout: "", exitCode: 0}

	case "grep", "egrep":
		return execBashGrep(rest, stdin, hasStdin)

	case "head":
		return execBashHeadTail(rest, stdin, false)

	case "tail":
		return execBashHeadTail(rest, stdin, true)

	case "wc":
		return execBashWC(rest, stdin)

	case "awk":
		return execBashAwk(rest, stdin, hasStdin)

	case "which":
		if len(rest) == 0 {
			return bashResult{exitCode: 1}
		}
		var found []string
		var missing []string
		for _, a := range rest {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if path, ok := knownBashBinary(a); ok {
				found = append(found, path)
			} else {
				missing = append(missing, fmt.Sprintf("which: no %s in (%s)", a, defaultBashPath))
			}
		}
		if len(found) > 0 && len(missing) == 0 {
			return bashResult{stdout: strings.Join(found, "\n"), exitCode: 0}
		}
		return bashResult{stdout: strings.Join(found, "\n"), stderr: strings.Join(missing, "\n"), exitCode: 1}

	case "command":
		if len(rest) >= 2 && rest[0] == "-v" {
			if path, ok := knownBashBinary(rest[1]); ok {
				return bashResult{stdout: path, exitCode: 0}
			}
			return bashResult{exitCode: 1}
		}
		return bashResult{exitCode: 1}

	case "test", "[":
		// Support basic existence checks (-f/-e/-d <path>).
		for i := 0; i < len(rest)-1; i++ {
			if rest[i] == "-f" || rest[i] == "-e" {
				if rest[i+1] == "/VERSION" || rest[i+1] == "/etc/redhat-release" || isKnownBashBinaryPath(rest[i+1]) {
					return bashResult{exitCode: 0}
				}
				return bashResult{exitCode: 1}
			}
		}
		return bashResult{exitCode: 1}

	default:
		return bashResult{stderr: fmt.Sprintf("bash: %s: command not found", cmd), exitCode: 127}
	}
}

// execBashFile implements GNU file(1) for the BIG-IP virtual filesystem.
// Missing files emit "<path>: cannot open `<path>' (No such file or directory)" on stdout,
// matching standard GNU file(1) behavior on Linux/TMOS.
func execBashFile(args []string) bashResult {
	var paths []string
	brief := false
	errExit := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			paths = append(paths, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.Contains(a, "b") {
				brief = true
			}
			if strings.Contains(a, "E") {
				errExit = true
			}
			continue
		}
		paths = append(paths, a)
	}
	if len(paths) == 0 {
		return bashResult{stderr: "Usage: file [OPTION...] [FILE...]", exitCode: 1}
	}
	var lines []string
	var code uint32
	for _, p := range paths {
		var desc string
		switch {
		case p == "/VERSION" || p == "/etc/redhat-release":
			desc = "ASCII text"
		case isKnownBashBinaryPath(p):
			desc = "ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked"
		default:
			desc = fmt.Sprintf("cannot open `%s' (No such file or directory)", p)
			if errExit {
				code = 1
			}
		}
		if brief {
			lines = append(lines, desc)
		} else {
			lines = append(lines, fmt.Sprintf("%s: %s", p, desc))
		}
	}
	return bashResult{stdout: strings.Join(lines, "\n"), exitCode: code}
}

func execBashGrep(args []string, stdin string, hasStdin bool) bashResult {
	var caseInsens, invert, quiet, countOnly bool
	var pattern string
	var files []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && len(a) > 1 && pattern == "" {
			if a == "-e" && i+1 < len(args) {
				i++
				pattern = args[i]
				continue
			}
			for _, ch := range a[1:] {
				switch ch {
				case 'i':
					caseInsens = true
				case 'v':
					invert = true
				case 'q':
					quiet = true
				case 'c':
					countOnly = true
				}
			}
			continue
		}
		if pattern == "" {
			pattern = a
		} else {
			files = append(files, a)
		}
	}
	if pattern == "" {
		return bashResult{exitCode: 2}
	}
	if len(files) > 0 {
		return bashResult{stderr: fmt.Sprintf("grep: %s: No such file or directory", files[0]), exitCode: 2}
	}
	if !hasStdin || stdin == "" {
		return bashResult{exitCode: 1}
	}
	expr := pattern
	if caseInsens {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	var matches []string
	for _, line := range strings.Split(strings.TrimSuffix(stdin, "\n"), "\n") {
		var ok bool
		if err == nil {
			ok = re.MatchString(line)
		} else if caseInsens {
			ok = strings.Contains(strings.ToLower(line), strings.ToLower(pattern))
		} else {
			ok = strings.Contains(line, pattern)
		}
		if invert {
			ok = !ok
		}
		if ok {
			matches = append(matches, line)
		}
	}
	if len(matches) == 0 {
		if countOnly {
			return bashResult{stdout: "0", exitCode: 1}
		}
		return bashResult{exitCode: 1}
	}
	if quiet {
		return bashResult{exitCode: 0}
	}
	if countOnly {
		return bashResult{stdout: strconv.Itoa(len(matches)), exitCode: 0}
	}
	return bashResult{stdout: strings.Join(matches, "\n"), exitCode: 0}
}

func execBashHeadTail(args []string, stdin string, isTail bool) bashResult {
	n := 10
	for i := 0; i < len(args); i++ {
		if args[i] == "-n" && i+1 < len(args) {
			if v, err := strconv.Atoi(args[i+1]); err == nil && v >= 0 {
				n = v
			}
			i++
		} else if strings.HasPrefix(args[i], "-n") {
			if v, err := strconv.Atoi(args[i][2:]); err == nil && v >= 0 {
				n = v
			}
		} else if strings.HasPrefix(args[i], "-") {
			if v, err := strconv.Atoi(args[i][1:]); err == nil && v >= 0 {
				n = v
			}
		}
	}
	if stdin == "" || n == 0 {
		return bashResult{exitCode: 0}
	}
	lines := strings.Split(strings.TrimSuffix(stdin, "\n"), "\n")
	if len(lines) > n {
		if isTail {
			lines = lines[len(lines)-n:]
		} else {
			lines = lines[:n]
		}
	}
	return bashResult{stdout: strings.Join(lines, "\n"), exitCode: 0}
}

func execBashWC(args []string, stdin string) bashResult {
	lines := 0
	if stdin != "" {
		lines = len(strings.Split(strings.TrimSuffix(stdin, "\n"), "\n"))
	}
	words := len(strings.Fields(stdin))
	for _, a := range args {
		if a == "-l" {
			return bashResult{stdout: strconv.Itoa(lines), exitCode: 0}
		}
		if a == "-w" {
			return bashResult{stdout: strconv.Itoa(words), exitCode: 0}
		}
		if a == "-c" {
			return bashResult{stdout: strconv.Itoa(len(stdin)), exitCode: 0}
		}
	}
	return bashResult{stdout: fmt.Sprintf("%d %d %d", lines, words, len(stdin)), exitCode: 0}
}

// execBashAwk handles common field-extraction awk invocations (e.g. awk -F'/' '{print $NF}').
func execBashAwk(args []string, stdin string, hasStdin bool) bashResult {
	sep := ""
	var prog string
	var files []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-F" && i+1 < len(args) {
			i++
			sep = args[i]
			continue
		}
		if strings.HasPrefix(a, "-F") && len(a) > 2 {
			sep = a[2:]
			continue
		}
		if prog == "" {
			prog = a
		} else {
			files = append(files, a)
		}
	}
	if len(files) > 0 {
		return bashResult{stderr: fmt.Sprintf("awk: fatal: cannot open file `%s' for reading (No such file or directory)", files[0]), exitCode: 2}
	}
	if !hasStdin || stdin == "" || prog == "" {
		return bashResult{exitCode: 0}
	}

	// Match simple `{print $NF}` or `{print $N}` programs.
	printRe := regexp.MustCompile(`\{\s*print\s+\$(NF|\d+)\s*\}`)
	m := printRe.FindStringSubmatch(prog)
	if len(m) != 2 {
		return bashResult{exitCode: 0}
	}
	target := m[1]
	var out []string
	for _, line := range strings.Split(strings.TrimSuffix(stdin, "\n"), "\n") {
		var fields []string
		if sep == "" {
			fields = strings.Fields(line)
		} else {
			fields = strings.Split(line, sep)
		}
		if len(fields) == 0 {
			continue
		}
		if target == "NF" {
			out = append(out, fields[len(fields)-1])
		} else if idx, err := strconv.Atoi(target); err == nil {
			if idx == 0 {
				out = append(out, line)
			} else if idx >= 1 && idx <= len(fields) {
				out = append(out, fields[idx-1])
			}
		}
	}
	return bashResult{stdout: strings.Join(out, "\n"), exitCode: 0}
}

func knownBashBinary(name string) (string, bool) {
	switch name {
	case "tmsh":
		return "/usr/bin/tmsh", true
	case "rpm":
		return "/usr/bin/rpm", true
	case "uname", "cat", "ls", "echo", "bash", "sh", "grep", "egrep":
		return "/bin/" + name, true
	case "find", "id", "timeout", "which", "file", "head", "tail", "wc", "awk":
		return "/usr/bin/" + name, true
	default:
		return "", false
	}
}

func isKnownBashBinaryPath(path string) bool {
	if !strings.HasPrefix(path, "/") {
		return false
	}
	idx := strings.LastIndexByte(path, '/')
	name := path[idx+1:]
	want, ok := knownBashBinary(name)
	return ok && (path == want || path == "/bin/"+name || path == "/usr/bin/"+name)
}

func (s *tmosSession) renderUname(ctx context.Context, flags []string) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if len(flags) == 0 {
		return "Linux"
	}
	var showAll, showS, showN, showR, showV, showM, showO bool
	for _, f := range flags {
		if !strings.HasPrefix(f, "-") {
			continue
		}
		for _, ch := range f[1:] {
			switch ch {
			case 'a':
				showAll = true
			case 's':
				showS = true
			case 'n':
				showN = true
			case 'r':
				showR = true
			case 'v':
				showV = true
			case 'm', 'p', 'i':
				showM = true
			case 'o':
				showO = true
			}
		}
	}
	if showAll {
		return fmt.Sprintf("Linux %s %s %s x86_64 x86_64 x86_64 GNU/Linux", st.Hostname, tmosKernelRelease, tmosKernelVersion)
	}
	var parts []string
	if showS {
		parts = append(parts, "Linux")
	}
	if showN {
		parts = append(parts, st.Hostname)
	}
	if showR {
		parts = append(parts, tmosKernelRelease)
	}
	if showV {
		parts = append(parts, tmosKernelVersion)
	}
	if showM {
		parts = append(parts, "x86_64")
	}
	if showO {
		parts = append(parts, "GNU/Linux")
	}
	if len(parts) == 0 {
		return "Linux"
	}
	return strings.Join(parts, " ")
}

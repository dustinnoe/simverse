package macos

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/sshserver"
)

var (
	_ sshserver.DetailedSessionHandler    = (*macosSession)(nil)
	_ sshserver.InteractiveSessionHandler = (*macosSession)(nil)
)

type macosSession struct {
	twin  *Twin
	user  string
	home  string
	cwd   string
	shell string
	env   map[string]string
}

func (s *macosSession) Banner() string {
	return fmt.Sprintf("Last login: %s on ttys000", time.Now().UTC().Format("Mon Jan  2 15:04:05"))
}

func (s *macosSession) Prompt() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()

	loc := s.cwd
	if loc == s.home {
		loc = "~"
	} else if loc != "/" {
		loc = path.Base(loc)
	}
	sigil := "%"
	if s.user == "root" {
		sigil = "#"
	}
	return fmt.Sprintf("%s@%s %s %s ", s.user, st.Hostname, loc, sigil)
}

func (s *macosSession) InteractiveProfile() sshserver.InteractiveProfile {
	return sshserver.InteractiveProfile{
		Mode:            sshserver.CompletionBash,
		BellOnAmbiguous: true,
	}
}

var macosCommands = []string{
	"awk", "brew", "cat", "cd", "csrutil", "cut", "date", "defaults", "dscl",
	"echo", "env", "exit", "export", "false", "fdesetup", "grep", "head",
	"help", "hostname", "id", "ifconfig", "launchctl", "logout", "ls",
	"pkgutil", "plutil", "printenv", "printf", "profiles", "ps", "pwd",
	"scutil", "sed", "socketfilterfw", "sort", "spctl", "sudo", "sw_vers",
	"sysctl", "system_profiler", "tail", "test", "tr", "true", "uname",
	"uniq", "unset", "uptime", "wc", "which", "whoami",
}

func (s *macosSession) Complete(ctx context.Context, line string, cursor int) sshserver.CompletionResult {
	runes := []rune(line)
	if cursor > len(runes) {
		cursor = len(runes)
	}
	prefix := string(runes[:cursor])
	start := len(runes)
	for i := cursor - 1; i >= 0; i-- {
		if runes[i] == ' ' || runes[i] == '\t' || runes[i] == ';' || runes[i] == '|' || runes[i] == '&' {
			start = i + 1
			break
		}
		if i == 0 {
			start = 0
		}
	}
	tok := string(runes[start:cursor])
	before := strings.TrimSpace(prefix[:len(prefix)-len(tok)])
	isCmdPos := before == "" || strings.HasSuffix(before, ";") || strings.HasSuffix(before, "|") || strings.HasSuffix(before, "&&") || strings.HasSuffix(before, "||") || before == "sudo"

	var cands []sshserver.CompletionCandidate
	if isCmdPos {
		for _, c := range macosCommands {
			if strings.HasPrefix(c, tok) {
				cands = append(cands, sshserver.CompletionCandidate{Value: c, AppendSuffix: " "})
			}
		}
	}
	return sshserver.CompletionResult{
		ReplaceStart: start,
		ReplaceEnd:   cursor,
		Candidates:   cands,
	}
}

func (s *macosSession) Exec(ctx context.Context, line string) (string, bool) {
	stdout, stderr, _, exit := s.ExecDetailed(ctx, line)
	if stderr != "" {
		if stdout != "" && !strings.HasSuffix(stdout, "\n") {
			stdout += "\n"
		}
		stdout += stderr
	}
	return stdout, exit
}

func (s *macosSession) ExecDetailed(ctx context.Context, line string) (string, string, uint32, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", "", 0, false
	}

	list := splitCommandList(trimmed)
	var outBuf, errBuf strings.Builder
	var lastCode uint32
	for _, item := range list {
		switch item.op {
		case "&&":
			if lastCode != 0 {
				continue
			}
		case "||":
			if lastCode == 0 {
				continue
			}
		}
		stdout, stderr, code, exit := s.execPipeline(ctx, item.cmd)
		if stdout != "" {
			if outBuf.Len() > 0 && !strings.HasSuffix(outBuf.String(), "\n") {
				outBuf.WriteByte('\n')
			}
			outBuf.WriteString(stdout)
		}
		if stderr != "" {
			if errBuf.Len() > 0 && !strings.HasSuffix(errBuf.String(), "\n") {
				errBuf.WriteByte('\n')
			}
			errBuf.WriteString(stderr)
		}
		lastCode = code
		if exit {
			return outBuf.String(), errBuf.String(), lastCode, true
		}
	}
	return outBuf.String(), errBuf.String(), lastCode, false
}

type listItem struct {
	op  string // "", ";", "&&", "||"
	cmd string
}

func splitCommandList(line string) []listItem {
	var items []listItem
	var cur strings.Builder
	pendingOp := ""
	inSingle := false
	inDouble := false
	escaped := false

	flush := func(nextOp string) {
		c := strings.TrimSpace(cur.String())
		if c != "" {
			items = append(items, listItem{op: pendingOp, cmd: c})
		}
		cur.Reset()
		pendingOp = nextOp
	}

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			cur.WriteByte(ch)
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
			continue
		}
		if !inSingle && !inDouble {
			if ch == ';' || ch == '\n' {
				flush(";")
				continue
			}
			if ch == '&' && i+1 < len(line) && line[i+1] == '&' {
				flush("&&")
				i++
				continue
			}
			if ch == '|' && i+1 < len(line) && line[i+1] == '|' {
				flush("||")
				i++
				continue
			}
		}
		cur.WriteByte(ch)
	}
	flush("")
	return items
}

func splitPipeline(cmd string) []string {
	var stages []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			cur.WriteByte(ch)
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
			continue
		}
		if !inSingle && !inDouble && ch == '|' {
			stages = append(stages, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		stages = append(stages, s)
	}
	return stages
}

func (s *macosSession) execPipeline(ctx context.Context, pipeline string) (string, string, uint32, bool) {
	stages := splitPipeline(pipeline)
	if len(stages) == 0 {
		return "", "", 0, false
	}

	var stdin string
	var combinedErr strings.Builder
	var lastCode uint32
	for _, stage := range stages {
		stdout, stderr, code, exit := s.execSimple(ctx, stage, stdin)
		if stderr != "" {
			if combinedErr.Len() > 0 && !strings.HasSuffix(combinedErr.String(), "\n") {
				combinedErr.WriteByte('\n')
			}
			combinedErr.WriteString(stderr)
		}
		stdin = stdout
		lastCode = code
		if exit {
			return stdin, combinedErr.String(), lastCode, true
		}
	}
	return stdin, combinedErr.String(), lastCode, false
}

func tokenizeShell(input string) []string {
	var tokens []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	inTok := false

	flush := func() {
		if inTok {
			tokens = append(tokens, cur.String())
			cur.Reset()
			inTok = false
		}
	}

	for i := 0; i < len(input); i++ {
		ch := input[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			inTok = true
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			inTok = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			inTok = true
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			inTok = true
			continue
		}
		if !inSingle && !inDouble {
			if ch == ' ' || ch == '\t' {
				flush()
				continue
			}
			// Handle inline redirections like >file, >>file, 2>/dev/null, 2>&1
			if ch == '>' {
				if cur.Len() > 0 && cur.String() != "1" && cur.String() != "2" && cur.String() != "&" {
					flush()
				}
				cur.WriteByte(ch)
				if i+1 < len(input) && input[i+1] == '>' {
					cur.WriteByte('>')
					i++
				} else if i+1 < len(input) && input[i+1] == '&' {
					cur.WriteByte('&')
					i++
				}
				inTok = true
				if cur.String() == ">" || cur.String() == ">>" || cur.String() == "2>" || cur.String() == "2>>" || cur.String() == "1>" || cur.String() == "&>" {
					flush()
				}
				continue
			}
		}
		cur.WriteByte(ch)
		inTok = true
	}
	flush()
	return tokens
}

func (s *macosSession) expandToken(tok string) string {
	if tok == "~" {
		return s.home
	}
	if strings.HasPrefix(tok, "~/") {
		return path.Clean(s.home + "/" + tok[2:])
	}
	if !strings.Contains(tok, "$") {
		return tok
	}
	var out strings.Builder
	for i := 0; i < len(tok); i++ {
		if tok[i] != '$' {
			out.WriteByte(tok[i])
			continue
		}
		if i+1 < len(tok) && tok[i+1] == '{' {
			end := strings.IndexByte(tok[i+2:], '}')
			if end >= 0 {
				name := tok[i+2 : i+2+end]
				out.WriteString(s.env[name])
				i = i + 2 + end
				continue
			}
		}
		j := i + 1
		for j < len(tok) && (tok[j] == '_' || (tok[j] >= 'A' && tok[j] <= 'Z') || (tok[j] >= 'a' && tok[j] <= 'z') || (tok[j] >= '0' && tok[j] <= '9')) {
			j++
		}
		if j > i+1 {
			out.WriteString(s.env[tok[i+1:j]])
			i = j - 1
		} else {
			out.WriteByte('$')
		}
	}
	return out.String()
}

type redirConfig struct {
	stdoutPath   string
	stdoutAppend bool
	stderrPath   string
	stderrToOut  bool
}

func parseRedirections(tokens []string) ([]string, redirConfig) {
	var args []string
	var r redirConfig
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch {
		case tok == "2>&1":
			r.stderrToOut = true
		case tok == "2>/dev/null":
			r.stderrPath = "/dev/null"
		case tok == ">/dev/null":
			r.stdoutPath = "/dev/null"
		case tok == ">" || tok == "1>":
			if i+1 < len(tokens) {
				i++
				r.stdoutPath = tokens[i]
				r.stdoutAppend = false
			}
		case tok == ">>" || tok == "1>>":
			if i+1 < len(tokens) {
				i++
				r.stdoutPath = tokens[i]
				r.stdoutAppend = true
			}
		case tok == "2>":
			if i+1 < len(tokens) {
				i++
				r.stderrPath = tokens[i]
			}
		case tok == "&>":
			if i+1 < len(tokens) {
				i++
				r.stdoutPath = tokens[i]
				r.stderrToOut = true
			}
		case strings.HasPrefix(tok, "2>"):
			r.stderrPath = strings.TrimPrefix(tok, "2>")
		case strings.HasPrefix(tok, ">>"):
			r.stdoutPath = strings.TrimPrefix(tok, ">>")
			r.stdoutAppend = true
		case strings.HasPrefix(tok, ">"):
			r.stdoutPath = strings.TrimPrefix(tok, ">")
			r.stdoutAppend = false
		default:
			args = append(args, tok)
		}
	}
	return args, r
}

func (s *macosSession) execSimple(ctx context.Context, rawCmd, stdin string) (string, string, uint32, bool) {
	rawTokens := tokenizeShell(rawCmd)
	if len(rawTokens) == 0 {
		return "", "", 0, false
	}
	expanded := make([]string, len(rawTokens))
	for i, tok := range rawTokens {
		expanded[i] = s.expandToken(tok)
	}
	args, redir := parseRedirections(expanded)
	if len(args) == 0 {
		return "", "", 0, false
	}

	// Support inline VAR=VAL assignments before command or standalone.
	for len(args) > 0 && strings.Contains(args[0], "=") && !strings.HasPrefix(args[0], "/") && !strings.HasPrefix(args[0], "-") {
		parts := strings.SplitN(args[0], "=", 2)
		if isValidEnvName(parts[0]) {
			s.env[parts[0]] = parts[1]
			args = args[1:]
			continue
		}
		break
	}
	if len(args) == 0 {
		return "", "", 0, false
	}

	// Handle sudo wrapper.
	if args[0] == "sudo" {
		args = args[1:]
		for len(args) > 0 && strings.HasPrefix(args[0], "-") {
			flag := args[0]
			args = args[1:]
			if (flag == "-u" || flag == "-g" || flag == "-p") && len(args) > 0 {
				args = args[1:]
			}
		}
		if len(args) == 0 {
			return "", "usage: sudo command [args ...]", 1, false
		}
	}

	stdout, stderr, code, exit := s.dispatchCommand(ctx, args[0], args[1:], stdin)

	if redir.stderrToOut && stderr != "" {
		if stdout != "" && !strings.HasSuffix(stdout, "\n") {
			stdout += "\n"
		}
		stdout += stderr
		stderr = ""
	}
	if redir.stderrPath == "/dev/null" {
		stderr = ""
	}
	if redir.stdoutPath != "" {
		if redir.stdoutPath != "/dev/null" {
			target := NormalizePath(s.cwd, redir.stdoutPath)
			s.twin.mu.Lock()
			st := s.twin.loadStateLocked(ctx)
			content := stdout
			if content != "" && !strings.HasSuffix(content, "\n") {
				content += "\n"
			}
			if redir.stdoutAppend {
				content = st.Files[target] + content
			}
			st.Files[target] = content
			_ = s.twin.saveStateLocked(ctx, st)
			s.twin.mu.Unlock()
			s.twin.emitTelemetry("audit", "info", "ssh", fmt.Sprintf("File written: %s", target), map[string]any{
				"user":   s.user,
				"path":   target,
				"append": redir.stdoutAppend,
			})
		}
		stdout = ""
	}
	return stdout, stderr, code, exit
}

func isValidEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 && c >= '0' && c <= '9' {
			return false
		}
		if !(c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func (s *macosSession) dispatchCommand(ctx context.Context, cmd string, args []string, stdin string) (string, string, uint32, bool) {
	// Normalize full paths for macOS system binaries.
	baseCmd := cmd
	if strings.HasPrefix(cmd, "/") {
		baseCmd = path.Base(cmd)
	}

	switch baseCmd {
	case "exit", "logout":
		return "", "", 0, true
	case "true":
		return "", "", 0, false
	case "false":
		return "", "", 1, false
	case "help":
		return "macOS zsh twin commands: sw_vers, uname, hostname, whoami, id, system_profiler, launchctl, dscl, profiles, brew, pkgutil, defaults, csrutil, fdesetup, spctl, /usr/libexec/ApplicationFirewall/socketfilterfw, ifconfig, scutil, ps, ls, cat, plutil, sysctl, exit", "", 0, false
	case "sw_vers":
		return s.cmdSwVers(ctx, args)
	case "uname":
		return s.cmdUname(ctx, args)
	case "hostname":
		return s.cmdHostname(ctx, args)
	case "whoami":
		return s.user, "", 0, false
	case "id":
		return s.cmdID(ctx, args)
	case "system_profiler":
		return s.cmdSystemProfiler(ctx, args)
	case "launchctl":
		return s.cmdLaunchctl(ctx, args)
	case "dscl":
		return s.cmdDscl(ctx, args)
	case "profiles":
		return s.cmdProfiles(ctx, args)
	case "brew":
		return s.cmdBrew(ctx, args)
	case "pkgutil":
		return s.cmdPkgutil(ctx, args)
	case "defaults":
		return s.cmdDefaults(ctx, args)
	case "csrutil":
		return s.cmdCsrutil(ctx, args)
	case "fdesetup":
		return s.cmdFdesetup(ctx, args)
	case "spctl":
		return s.cmdSpctl(ctx, args)
	case "socketfilterfw":
		return s.cmdSocketFilterFW(ctx, args)
	case "ifconfig":
		return s.cmdIfconfig(ctx, args)
	case "scutil":
		return s.cmdScutil(ctx, args)
	case "ps":
		return s.cmdPS(ctx, args)
	case "ls":
		return s.cmdLS(ctx, args)
	case "cat":
		return s.cmdCat(ctx, args, stdin)
	case "plutil":
		return s.cmdPlutil(ctx, args)
	case "sysctl":
		return s.cmdSysctl(ctx, args)
	case "pwd":
		return s.cwd, "", 0, false
	case "cd":
		target := s.home
		if len(args) > 0 {
			target = NormalizePath(s.cwd, args[0])
		}
		s.cwd = target
		s.env["PWD"] = target
		return "", "", 0, false
	case "echo":
		noNewline := false
		if len(args) > 0 && args[0] == "-n" {
			noNewline = true
			args = args[1:]
		}
		out := strings.Join(args, " ")
		if noNewline {
			return out, "", 0, false
		}
		return out, "", 0, false
	case "printf":
		if len(args) == 0 {
			return "", "", 0, false
		}
		format := strings.ReplaceAll(args[0], `\n`, "\n")
		format = strings.ReplaceAll(format, `\t`, "\t")
		if len(args) == 1 {
			return format, "", 0, false
		}
		vals := make([]any, len(args)-1)
		for i := range vals {
			vals[i] = args[i+1]
		}
		return fmt.Sprintf(format, vals...), "", 0, false
	case "env", "printenv":
		if len(args) > 0 {
			v, ok := s.env[args[0]]
			if !ok {
				return "", "", 1, false
			}
			return v, "", 0, false
		}
		keys := make([]string, 0, len(s.env))
		for k := range s.env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var lines []string
		for _, k := range keys {
			lines = append(lines, k+"="+s.env[k])
		}
		return strings.Join(lines, "\n"), "", 0, false
	case "export":
		for _, a := range args {
			if parts := strings.SplitN(a, "=", 2); len(parts) == 2 {
				s.env[parts[0]] = parts[1]
			}
		}
		return "", "", 0, false
	case "unset":
		for _, a := range args {
			delete(s.env, a)
		}
		return "", "", 0, false
	case "grep", "egrep", "fgrep":
		return s.cmdGrep(ctx, args, stdin)
	case "head":
		return s.cmdHead(ctx, args, stdin)
	case "tail":
		return s.cmdTail(ctx, args, stdin)
	case "wc":
		return s.cmdWC(ctx, args, stdin)
	case "cut":
		return s.cmdCut(ctx, args, stdin)
	case "sort":
		return s.cmdSort(ctx, args, stdin)
	case "uniq":
		return s.cmdUniq(ctx, args, stdin)
	case "tr":
		return s.cmdTr(args, stdin)
	case "awk":
		return s.cmdAwk(args, stdin)
	case "sed":
		return s.cmdSed(args, stdin)
	case "which":
		return s.cmdWhich(args)
	case "date":
		return time.Now().UTC().Format("Mon Jan  2 15:04:05 UTC 2006"), "", 0, false
	case "uptime":
		mins := int(time.Since(s.twin.startedAt).Minutes())
		if mins < 1 {
			mins = 1
		}
		return fmt.Sprintf("%s  up %d mins, 1 user, load averages: 1.42 1.28 1.19", time.Now().UTC().Format("15:04"), mins), "", 0, false
	default:
		return "", fmt.Sprintf("zsh: command not found: %s", cmd), 127, false
	}
}

// -----------------------------------------------------------------------------
// macOS Core Commands
// -----------------------------------------------------------------------------

func (s *macosSession) cmdSwVers(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	p := st.effectiveProfile()

	if len(args) == 0 {
		return fmt.Sprintf("ProductName:\t\t%s\nProductVersion:\t\t%s\nBuildVersion:\t\t%s",
			p.ProductName, p.ProductVersion, p.BuildVersion), "", 0, false
	}
	switch args[0] {
	case "-productName":
		return p.ProductName, "", 0, false
	case "-productVersion":
		return p.ProductVersion, "", 0, false
	case "-buildVersion":
		return p.BuildVersion, "", 0, false
	case "-productVersionExtra":
		return "", "", 0, false
	default:
		return "", fmt.Sprintf("sw_vers: unrecognized option `%s'", args[0]), 1, false
	}
}

func (s *macosSession) cmdUname(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	p := st.effectiveProfile()

	node := st.LocalHostName + ".local"
	if st.LocalHostName == "" {
		node = st.Hostname + ".local"
	}
	proc := p.Arch
	if proc == "x86_64" {
		proc = "i386"
	}

	if len(args) == 0 {
		return "Darwin", "", 0, false
	}
	var wantS, wantN, wantR, wantV, wantM, wantP bool
	for _, a := range args {
		if !strings.HasPrefix(a, "-") || a == "-" {
			return "", fmt.Sprintf("uname: illegal option -- %s", a), 1, false
		}
		for _, ch := range a[1:] {
			switch ch {
			case 'a':
				wantS, wantN, wantR, wantV, wantM = true, true, true, true, true
			case 's':
				wantS = true
			case 'n':
				wantN = true
			case 'r':
				wantR = true
			case 'v':
				wantV = true
			case 'm':
				wantM = true
			case 'p':
				wantP = true
			default:
				return "", fmt.Sprintf("uname: illegal option -- %c", ch), 1, false
			}
		}
	}
	var parts []string
	if wantS {
		parts = append(parts, "Darwin")
	}
	if wantN {
		parts = append(parts, node)
	}
	if wantR {
		parts = append(parts, p.DarwinRelease)
	}
	if wantV {
		parts = append(parts, p.DarwinVersion)
	}
	if wantM {
		parts = append(parts, p.Arch)
	}
	if wantP {
		parts = append(parts, proc)
	}
	return strings.Join(parts, " "), "", 0, false
}

func (s *macosSession) cmdHostname(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if len(args) > 0 && args[0] == "-s" {
		return st.Hostname, "", 0, false
	}
	if st.FQDN != "" {
		return st.FQDN, "", 0, false
	}
	return st.Hostname, "", 0, false
}

func macosGroupGID(name string) int {
	switch name {
	case "wheel":
		return 0
	case "daemon":
		return 1
	case "kmem":
		return 2
	case "sys":
		return 3
	case "tty":
		return 4
	case "operator":
		return 5
	case "everyone":
		return 12
	case "staff":
		return 20
	case "procview":
		return 29
	case "procmod":
		return 30
	case "localaccounts":
		return 61
	case "admin":
		return 80
	case "_appserverusr":
		return 79
	case "_appserveradm":
		return 81
	case "_lpadmin":
		return 98
	case "_developer":
		return 204
	case "com.apple.sharepoint.group.1":
		return 701
	default:
		return 500
	}
}

func (s *macosSession) cmdID(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	target := s.user
	flagU, flagG, flagBigG, flagN := false, false, false, false
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			for _, ch := range a[1:] {
				switch ch {
				case 'u':
					flagU = true
				case 'g':
					flagG = true
				case 'G':
					flagBigG = true
				case 'n':
					flagN = true
				}
			}
		} else {
			target = a
		}
	}

	u, _ := st.findUser(target)
	if u == nil {
		return "", fmt.Sprintf("id: %s: no such user", target), 1, false
	}
	primaryGroup := "staff"
	if u.GID == 0 {
		primaryGroup = "wheel"
	} else if len(u.Groups) > 0 {
		primaryGroup = u.Groups[0]
	}

	if flagU {
		if flagN {
			return u.Username, "", 0, false
		}
		return strconv.Itoa(u.UID), "", 0, false
	}
	if flagG {
		if flagN {
			return primaryGroup, "", 0, false
		}
		return strconv.Itoa(u.GID), "", 0, false
	}
	if flagBigG {
		if flagN {
			return strings.Join(u.Groups, " "), "", 0, false
		}
		var gids []string
		for _, g := range u.Groups {
			gids = append(gids, strconv.Itoa(macosGroupGID(g)))
		}
		return strings.Join(gids, " "), "", 0, false
	}

	var grpParts []string
	for _, g := range u.Groups {
		grpParts = append(grpParts, fmt.Sprintf("%d(%s)", macosGroupGID(g), g))
	}
	return fmt.Sprintf("uid=%d(%s) gid=%d(%s) groups=%s", u.UID, u.Username, u.GID, primaryGroup, strings.Join(grpParts, ",")), "", 0, false
}

func (s *macosSession) cmdSystemProfiler(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	p := st.effectiveProfile()

	asJSON := false
	var types []string
	for _, a := range args {
		if a == "-json" {
			asJSON = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		types = append(types, a)
	}
	if len(types) == 0 {
		types = []string{"SPSoftwareDataType", "SPHardwareDataType"}
	}

	if asJSON {
		payload := make(map[string]any, len(types))
		for _, dt := range types {
			switch dt {
			case "SPSoftwareDataType":
				sipStr := "sip_enabled"
				if !st.SIPEnabled {
					sipStr = "sip_disabled"
				}
				payload[dt] = []map[string]any{{
					"_name":                   "os_overview",
					"os_version":              fmt.Sprintf("%s %s (%s)", p.ProductName, p.ProductVersion, p.BuildVersion),
					"kernel_version":          fmt.Sprintf("Darwin %s", p.DarwinRelease),
					"local_host_name":         st.ComputerName,
					"system_integrity":        sipStr,
					"user_name":               s.user,
				}}
			case "SPHardwareDataType":
				hw := map[string]any{
					"_name":                   "hardware_overview",
					"machine_name":            p.ModelName,
					"machine_model":           p.ModelIdentifier,
					"physical_memory":         p.Memory,
					"serial_number":           st.SerialNumber,
					"platform_UUID":           st.HardwareUUID,
					"boot_rom_version":        p.BootROMVersion,
				}
				if p.Arch == "arm64" {
					hw["chip_type"] = p.Chip
					hw["number_processors"] = fmt.Sprintf("proc %d:%d:%d", p.CPUCores, p.PerfCores, p.EffCores)
				} else {
					hw["cpu_type"] = p.Chip
					hw["current_processor_speed"] = p.ProcessorSpeed
					hw["number_processors"] = p.CPUCores
				}
				payload[dt] = []map[string]any{hw}
			case "SPApplicationsDataType":
				apps := make([]map[string]any, 0, len(st.Applications))
				for _, app := range st.Applications {
					apps = append(apps, map[string]any{
						"_name":         app.Name,
						"version":       app.Version,
						"path":          app.Location,
						"obtained_from": app.ObtainedFrom,
						"arch_kind":     app.Arch,
					})
				}
				payload[dt] = apps
			}
		}
		b, _ := json.MarshalIndent(payload, "", "  ")
		return string(b), "", 0, false
	}

	var sections []string
	for _, dt := range types {
		switch dt {
		case "SPSoftwareDataType":
			sip := "Enabled"
			if !st.SIPEnabled {
				sip = "Disabled"
			}
			sec := strings.Join([]string{
				"Software:",
				"",
				"    System Software Overview:",
				"",
				fmt.Sprintf("      System Version: %s %s (%s)", p.ProductName, p.ProductVersion, p.BuildVersion),
				fmt.Sprintf("      Kernel Version: Darwin %s", p.DarwinRelease),
				"      Boot Volume: Macintosh HD",
				"      Boot Mode: Normal",
				fmt.Sprintf("      Computer Name: %s", st.ComputerName),
				fmt.Sprintf("      User Name: %s (%s)", s.user, s.user),
				"      Secure Virtual Memory: Enabled",
				fmt.Sprintf("      System Integrity Protection: %s", sip),
				fmt.Sprintf("      Time since boot: %s", time.Since(s.twin.startedAt).Round(time.Minute)),
			}, "\n")
			sections = append(sections, sec)

		case "SPHardwareDataType":
			lines := []string{
				"Hardware:",
				"",
				"    Hardware Overview:",
				"",
				fmt.Sprintf("      Model Name: %s", p.ModelName),
				fmt.Sprintf("      Model Identifier: %s", p.ModelIdentifier),
			}
			if p.Arch == "arm64" {
				lines = append(lines,
					fmt.Sprintf("      Chip: %s", p.Chip),
					fmt.Sprintf("      Total Number of Cores: %d (%d performance and %d efficiency)", p.CPUCores, p.PerfCores, p.EffCores),
				)
			} else {
				lines = append(lines,
					fmt.Sprintf("      Processor Name: %s", p.Chip),
					fmt.Sprintf("      Processor Speed: %s", p.ProcessorSpeed),
					"      Number of Processors: 1",
					fmt.Sprintf("      Total Number of Cores: %d", p.CPUCores),
				)
			}
			lines = append(lines,
				fmt.Sprintf("      Memory: %s", p.Memory),
				fmt.Sprintf("      System Firmware Version: %s", p.BootROMVersion),
				fmt.Sprintf("      Serial Number (system): %s", st.SerialNumber),
				fmt.Sprintf("      Hardware UUID: %s", st.HardwareUUID),
				"      Activation Lock Status: Disabled",
			)
			sections = append(sections, strings.Join(lines, "\n"))

		case "SPApplicationsDataType":
			lines := []string{"Applications:", ""}
			for _, app := range st.Applications {
				lines = append(lines,
					fmt.Sprintf("    %s:", app.Name),
					"",
					fmt.Sprintf("      Version: %s", app.Version),
					fmt.Sprintf("      Obtained from: %s", app.ObtainedFrom),
					fmt.Sprintf("      Kind: %s", app.Arch),
					fmt.Sprintf("      Signed by: %s", app.SignedBy),
					fmt.Sprintf("      Location: %s", app.Location),
					"",
				)
			}
			sections = append(sections, strings.TrimRight(strings.Join(lines, "\n"), "\n"))

		default:
			return "", fmt.Sprintf("system_profiler: unrecognized data type: %s", dt), 1, false
		}
	}
	return strings.Join(sections, "\n\n"), "", 0, false
}

func (s *macosSession) cmdLaunchctl(ctx context.Context, args []string) (string, string, uint32, bool) {
	if len(args) == 0 {
		return "usage: launchctl <subcommand> [arguments]", "", 1, false
	}

	sub := args[0]
	switch sub {
	case "list":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()

		if len(args) > 1 {
			d, _ := st.findDaemon(args[1])
			if d == nil {
				return "", fmt.Sprintf("Could not find service %q in domain for system", args[1]), 113, false
			}
			var b strings.Builder
			b.WriteString("{\n")
			fmt.Fprintf(&b, "\t\"Label\" = %q;\n", d.Label)
			if d.Running && d.PID > 0 {
				fmt.Fprintf(&b, "\t\"PID\" = %d;\n", d.PID)
			}
			fmt.Fprintf(&b, "\t\"LastExitStatus\" = %d;\n", d.Status)
			if d.Program != "" {
				fmt.Fprintf(&b, "\t\"Program\" = %q;\n", d.Program)
			}
			b.WriteString("};")
			return b.String(), "", 0, false
		}

		lines := []string{"PID\tStatus\tLabel"}
		for _, d := range st.LaunchDaemons {
			pidStr := "-"
			if d.Running && d.PID > 0 {
				pidStr = strconv.Itoa(d.PID)
			}
			lines = append(lines, fmt.Sprintf("%s\t%d\t%s", pidStr, d.Status, d.Label))
		}
		return strings.Join(lines, "\n"), "", 0, false

	case "start", "stop":
		if len(args) < 2 {
			return "", fmt.Sprintf("usage: launchctl %s <label>", sub), 1, false
		}
		label := strings.TrimPrefix(args[1], "system/")
		wantRunning := sub == "start"

		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		d, idx := st.findDaemon(label)
		if d == nil {
			s.twin.mu.Unlock()
			return "", fmt.Sprintf("Could not find service %q in domain for system", label), 113, false
		}
		serviceChanged := false
		if wantRunning {
			if !d.Running || d.PID == 0 {
				d.PID = st.NextPID
				st.NextPID++
			}
			d.Running = true
			d.Status = 0
		} else {
			d.Running = false
			d.PID = 0
			d.Status = 0
		}
		st.LaunchDaemons[idx] = *d

		// Sync live protocol listeners with corresponding macOS daemons.
		switch label {
		case "com.openssh.sshd":
			if st.SSHEnabled != wantRunning {
				st.SSHEnabled = wantRunning
				serviceChanged = true
			}
		case "com.apple.screensharing":
			if st.VNCEnabled != wantRunning {
				st.VNCEnabled = wantRunning
				serviceChanged = true
			}
		case "org.net-snmp.snmpd":
			if st.SNMPEnabled != wantRunning {
				st.SNMPEnabled = wantRunning
				serviceChanged = true
			}
		}

		_ = s.twin.saveStateLocked(ctx, st)
		newPID := d.PID
		s.twin.mu.Unlock()

		if serviceChanged {
			s.twin.notifyServiceChange()
		}
		s.twin.emitTelemetry("audit", "info", "ssh", fmt.Sprintf("launchctl %s %s", sub, label), map[string]any{
			"user":    s.user,
			"action":  sub,
			"daemon":  label,
			"running": wantRunning,
			"pid":     newPID,
		})
		return "", "", 0, false

	case "kickstart":
		var target string
		for _, a := range args[1:] {
			if !strings.HasPrefix(a, "-") {
				target = a
				break
			}
		}
		if target == "" {
			return "", "usage: launchctl kickstart [-k] <service-target>", 1, false
		}
		label := strings.TrimPrefix(target, "system/")
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		d, idx := st.findDaemon(label)
		if d == nil {
			s.twin.mu.Unlock()
			return "", fmt.Sprintf("Could not find service %q in domain for system", label), 113, false
		}
		d.Running = true
		d.PID = st.NextPID
		st.NextPID++
		d.Status = 0
		st.LaunchDaemons[idx] = *d
		_ = s.twin.saveStateLocked(ctx, st)
		newPID := d.PID
		s.twin.mu.Unlock()

		s.twin.emitTelemetry("audit", "info", "ssh", fmt.Sprintf("launchctl kickstart %s", label), map[string]any{
			"user":    s.user,
			"action":  "kickstart",
			"daemon":  label,
			"running": true,
			"pid":     newPID,
		})
		return "", "", 0, false

	case "print":
		if len(args) < 2 {
			return "", "usage: launchctl print <service-target>", 1, false
		}
		label := strings.TrimPrefix(args[1], "system/")
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		d, _ := st.findDaemon(label)
		if d == nil {
			return "", fmt.Sprintf("Could not find service %q in domain for system", label), 113, false
		}
		state := "not running"
		if d.Running {
			state = "running"
		}
		return fmt.Sprintf("system/%s = {\n\tstate = %s\n\tpid = %d\n\tprogram = %s\n\tpath = %s\n}",
			d.Label, state, d.PID, d.Program, d.Path), "", 0, false

	default:
		return "", fmt.Sprintf("Unrecognized subcommand: %s", sub), 1, false
	}
}

func (s *macosSession) cmdDscl(ctx context.Context, args []string) (string, string, uint32, bool) {
	// Expected patterns:
	// dscl . -list /Users [UniqueID]
	// dscl . -read /Users/<name> [Key...]
	// dscl . -list /Groups
	// dscl . -read /Groups/<name> [Key...]
	if len(args) < 3 {
		return "", "usage: dscl datasource -list|-read path [keys...]", 1, false
	}
	op := strings.TrimPrefix(args[1], "-")
	target := args[2]
	rest := args[3:]

	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	switch op {
	case "list":
		switch target {
		case "/Users":
			names := make([]string, 0, len(st.Users))
			for _, u := range st.Users {
				if len(rest) > 0 && rest[0] == "UniqueID" {
					names = append(names, fmt.Sprintf("%-20s %d", u.Username, u.UID))
				} else {
					names = append(names, u.Username)
				}
			}
			return strings.Join(names, "\n"), "", 0, false
		case "/Groups":
			groupSet := map[string]bool{"wheel": true, "staff": true, "admin": true, "everyone": true}
			for _, u := range st.Users {
				for _, g := range u.Groups {
					groupSet[g] = true
				}
			}
			groups := make([]string, 0, len(groupSet))
			for g := range groupSet {
				groups = append(groups, g)
			}
			sort.Strings(groups)
			return strings.Join(groups, "\n"), "", 0, false
		default:
			return "", fmt.Sprintf("eDSRecordNotFound: %s", target), 185, false
		}

	case "read":
		if strings.HasPrefix(target, "/Users/") {
			username := strings.TrimPrefix(target, "/Users/")
			u, _ := st.findUser(username)
			if u == nil {
				return "", fmt.Sprintf("<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)\n%s: record not found", target), 185, false
			}
			realName := u.RealName
			if realName == "" {
				realName = u.Username
			}
			attrs := map[string]string{
				"AppleMetaNodeLocation": "/Local/Default",
				"GeneratedUID":          deterministicUUID("user|" + u.Username),
				"NFSHomeDirectory":      u.Home,
				"PrimaryGroupID":        strconv.Itoa(u.GID),
				"RealName":              realName,
				"RecordName":            u.Username,
				"RecordType":            "dsRecTypeStandard:Users",
				"UniqueID":              strconv.Itoa(u.UID),
				"UserShell":             u.Shell,
			}
			if len(rest) > 0 {
				var lines []string
				for _, k := range rest {
					if v, ok := attrs[k]; ok {
						lines = append(lines, fmt.Sprintf("%s: %s", k, v))
					} else {
						return "", fmt.Sprintf("No such key: %s", k), 1, false
					}
				}
				return strings.Join(lines, "\n"), "", 0, false
			}
			keys := make([]string, 0, len(attrs))
			for k := range attrs {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var lines []string
			for _, k := range keys {
				lines = append(lines, fmt.Sprintf("%s: %s", k, attrs[k]))
			}
			return strings.Join(lines, "\n"), "", 0, false
		}
		if strings.HasPrefix(target, "/Groups/") {
			groupName := strings.TrimPrefix(target, "/Groups/")
			var members []string
			for _, u := range st.Users {
				for _, g := range u.Groups {
					if g == groupName {
						members = append(members, u.Username)
						break
					}
				}
			}
			attrs := map[string]string{
				"AppleMetaNodeLocation": "/Local/Default",
				"PrimaryGroupID":        strconv.Itoa(macosGroupGID(groupName)),
				"RecordName":            groupName,
				"RecordType":            "dsRecTypeStandard:Groups",
				"GroupMembership":       strings.Join(members, " "),
			}
			if len(rest) > 0 {
				var lines []string
				for _, k := range rest {
					if v, ok := attrs[k]; ok {
						lines = append(lines, fmt.Sprintf("%s: %s", k, v))
					} else {
						return "", fmt.Sprintf("No such key: %s", k), 1, false
					}
				}
				return strings.Join(lines, "\n"), "", 0, false
			}
			return fmt.Sprintf("AppleMetaNodeLocation: /Local/Default\nGroupMembership: %s\nPrimaryGroupID: %d\nRecordName: %s\nRecordType: dsRecTypeStandard:Groups",
				strings.Join(members, " "), macosGroupGID(groupName), groupName), "", 0, false
		}
		return "", fmt.Sprintf("<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)"), 185, false

	default:
		return "", fmt.Sprintf("dscl: unrecognized command %q", args[1]), 1, false
	}
}

func (s *macosSession) cmdProfiles(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if len(args) == 0 {
		return "usage: profiles status -type enrollment | profiles list", "", 1, false
	}
	switch args[0] {
	case "status":
		depStr := "No"
		if st.MDM.DEPEnrolled {
			depStr = "Yes"
		}
		mdmStr := "No"
		if st.MDM.Enrolled {
			if st.MDM.UserApproved {
				mdmStr = "Yes (User Approved)"
			} else {
				mdmStr = "Yes"
			}
		}
		lines := []string{
			fmt.Sprintf("Enrolled via DEP: %s", depStr),
			fmt.Sprintf("MDM enrollment: %s", mdmStr),
		}
		if st.MDM.Enrolled && st.MDM.ServerURL != "" {
			lines = append(lines, fmt.Sprintf("MDM server: %s", st.MDM.ServerURL))
		}
		if st.MDM.Enrolled && st.MDM.Organization != "" {
			lines = append(lines, fmt.Sprintf("Organization: %s", st.MDM.Organization))
		}
		return strings.Join(lines, "\n"), "", 0, false

	case "list", "show":
		if !st.MDM.Enrolled {
			return "There are no configuration profiles installed", "", 0, false
		}
		org := st.MDM.Organization
		if org == "" {
			org = "Simverse Corp"
		}
		return fmt.Sprintf("_computerlevel[1] attribute: profileIdentifier: com.simverse.mdm.enrollment\n_computerlevel[1] attribute: organization: %s\nThere are 1 configuration profiles installed", org), "", 0, false

	default:
		return "", fmt.Sprintf("profiles: unrecognized option %q", args[0]), 1, false
	}
}

func (s *macosSession) cmdBrew(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if len(args) == 0 {
		return "Example usage:\n  brew list [--versions]\n  brew --version", "", 0, false
	}
	if args[0] == "--version" || args[0] == "-v" {
		return "Homebrew 4.4.12", "", 0, false
	}
	if args[0] == "list" {
		versions := false
		onlyCask := false
		onlyFormula := false
		var filterNames []string
		for _, a := range args[1:] {
			switch a {
			case "--versions":
				versions = true
			case "--cask", "--casks":
				onlyCask = true
			case "--formula", "--formulae":
				onlyFormula = true
			default:
				if !strings.HasPrefix(a, "-") {
					filterNames = append(filterNames, a)
				}
			}
		}
		pkgs := make([]HomebrewPackage, len(st.Packages))
		copy(pkgs, st.Packages)
		sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Name < pkgs[j].Name })

		var lines []string
		for _, p := range pkgs {
			if onlyCask && !p.Cask {
				continue
			}
			if onlyFormula && p.Cask {
				continue
			}
			if len(filterNames) > 0 {
				matched := false
				for _, fn := range filterNames {
					if fn == p.Name {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
			}
			if versions {
				lines = append(lines, fmt.Sprintf("%s %s", p.Name, p.Version))
			} else {
				lines = append(lines, p.Name)
			}
		}
		if len(filterNames) > 0 && len(lines) == 0 {
			return "", fmt.Sprintf("Error: No such keg: /opt/homebrew/Cellar/%s", filterNames[0]), 1, false
		}
		return strings.Join(lines, "\n"), "", 0, false
	}
	return "", fmt.Sprintf("Error: Unknown command: brew %s", args[0]), 1, false
}

func (s *macosSession) cmdPkgutil(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if len(args) == 0 {
		return "Usage: pkgutil --pkgs | --pkg-info <package-id>", "", 1, false
	}
	switch {
	case args[0] == "--pkgs" || strings.HasPrefix(args[0], "--pkgs="):
		var pattern string
		if strings.HasPrefix(args[0], "--pkgs=") {
			pattern = strings.TrimPrefix(args[0], "--pkgs=")
		}
		var re *regexp.Regexp
		if pattern != "" {
			var err error
			re, err = regexp.Compile(pattern)
			if err != nil {
				return "", fmt.Sprintf("pkgutil: invalid regex: %v", err), 1, false
			}
		}
		pkgs := append([]string(nil), st.PkgutilPkgs...)
		sort.Strings(pkgs)
		var out []string
		for _, p := range pkgs {
			if re == nil || re.MatchString(p) {
				out = append(out, p)
			}
		}
		return strings.Join(out, "\n"), "", 0, false

	case args[0] == "--pkg-info":
		if len(args) < 2 {
			return "", "pkgutil: --pkg-info requires a package id", 1, false
		}
		target := args[1]
		for _, p := range st.PkgutilPkgs {
			if p == target {
				return fmt.Sprintf("package-id: %s\nversion: 1.0.0\nvolume: /\nlocation: /\ninstall-time: %d",
					p, s.twin.startedAt.Unix()), "", 0, false
			}
		}
		return "", fmt.Sprintf("No receipt for '%s' found at '/'.", target), 1, false

	default:
		return "", fmt.Sprintf("pkgutil: unrecognized option %s", args[0]), 1, false
	}
}

func normalizeDefaultsDomain(raw string) string {
	d := strings.TrimSpace(raw)
	if strings.HasPrefix(d, "/Library/Preferences/") {
		d = strings.TrimPrefix(d, "/Library/Preferences/")
	} else if strings.Contains(d, "/Library/Preferences/") {
		idx := strings.Index(d, "/Library/Preferences/")
		d = d[idx+len("/Library/Preferences/"):]
	}
	d = strings.TrimSuffix(d, ".plist")
	if d == "-g" || d == "-globalDomain" {
		return "NSGlobalDomain"
	}
	return d
}

func formatDefaultsVal(v any) string {
	switch tv := v.(type) {
	case bool:
		if tv {
			return "1"
		}
		return "0"
	case float64:
		if tv == float64(int64(tv)) {
			return strconv.FormatInt(int64(tv), 10)
		}
		return strconv.FormatFloat(tv, 'f', -1, 64)
	case int:
		return strconv.Itoa(tv)
	case int64:
		return strconv.FormatInt(tv, 10)
	case string:
		return tv
	default:
		return fmt.Sprintf("%v", v)
	}
}

func (s *macosSession) cmdDefaults(ctx context.Context, args []string) (string, string, uint32, bool) {
	if len(args) == 0 {
		return "Command line interface to a user's defaults.\nSyntax:\n  defaults read <domain> [key]\n  defaults write <domain> <key> <value>\n  defaults domains", "", 1, false
	}

	switch args[0] {
	case "domains":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		doms := make([]string, 0, len(st.Defaults))
		for d := range st.Defaults {
			doms = append(doms, d)
		}
		sort.Strings(doms)
		return strings.Join(doms, ", "), "", 0, false

	case "read":
		if len(args) < 2 {
			return "", "defaults read requires a domain", 1, false
		}
		dom := normalizeDefaultsDomain(args[1])
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()

		kv, ok := st.Defaults[dom]
		if !ok {
			return "", fmt.Sprintf("Domain %s does not exist", dom), 1, false
		}
		if len(args) >= 3 {
			key := args[2]
			val, exists := kv[key]
			if !exists {
				return "", fmt.Sprintf("The domain/default pair of (%s, %s) does not exist", dom, key), 1, false
			}
			return formatDefaultsVal(val), "", 0, false
		}
		keys := make([]string, 0, len(kv))
		for k := range kv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteString("{\n")
		for _, k := range keys {
			val := kv[k]
			switch tv := val.(type) {
			case string:
				fmt.Fprintf(&b, "    %s = %q;\n", k, tv)
			default:
				fmt.Fprintf(&b, "    %s = %s;\n", k, formatDefaultsVal(val))
			}
		}
		b.WriteString("}")
		return b.String(), "", 0, false

	case "write":
		if len(args) < 4 {
			return "", "usage: defaults write <domain> <key> [-bool|-int|-string] <value>", 1, false
		}
		dom := normalizeDefaultsDomain(args[1])
		key := args[2]
		var val any
		if len(args) >= 5 && strings.HasPrefix(args[3], "-") {
			switch args[3] {
			case "-bool", "-boolean":
				v := strings.ToLower(args[4])
				val = v == "true" || v == "yes" || v == "1"
			case "-int", "-integer":
				n, err := strconv.Atoi(args[4])
				if err != nil {
					return "", fmt.Sprintf("defaults: invalid integer %q", args[4]), 1, false
				}
				val = n
			default:
				val = args[4]
			}
		} else {
			raw := args[3]
			if n, err := strconv.Atoi(raw); err == nil {
				val = n
			} else if strings.EqualFold(raw, "true") || strings.EqualFold(raw, "false") {
				val = strings.EqualFold(raw, "true")
			} else {
				val = raw
			}
		}

		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		if st.Defaults[dom] == nil {
			st.Defaults[dom] = make(map[string]any)
		}
		st.Defaults[dom][key] = val
		_ = s.twin.saveStateLocked(ctx, st)
		s.twin.mu.Unlock()

		s.twin.emitTelemetry("audit", "info", "ssh", fmt.Sprintf("defaults write %s %s", dom, key), map[string]any{
			"user":   s.user,
			"domain": dom,
			"key":    key,
			"value":  val,
		})
		return "", "", 0, false

	default:
		return "", fmt.Sprintf("defaults: unrecognized command %q", args[0]), 1, false
	}
}

func (s *macosSession) cmdCsrutil(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if len(args) == 0 || args[0] == "status" {
		if st.SIPEnabled {
			return "System Integrity Protection status: enabled.", "", 0, false
		}
		return "System Integrity Protection status: disabled.", "", 0, false
	}
	return "", "csrutil: modifying SIP configuration requires Recovery OS", 1, false
}

func (s *macosSession) cmdFdesetup(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if len(args) == 0 || args[0] == "status" {
		if st.FileVaultEnabled {
			return "FileVault is On.", "", 0, false
		}
		return "FileVault is Off.", "", 0, false
	}
	return "", fmt.Sprintf("fdesetup: unsupported verb %q", args[0]), 1, false
}

func (s *macosSession) cmdSpctl(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	for _, a := range args {
		if a == "--status" {
			if st.GatekeeperEnabled {
				return "assessments enabled", "", 0, false
			}
			return "assessments disabled", "", 0, false
		}
	}
	return "usage: spctl --status", "", 1, false
}

func (s *macosSession) cmdSocketFilterFW(ctx context.Context, args []string) (string, string, uint32, bool) {
	if len(args) == 0 {
		return "usage: socketfilterfw [--getglobalstate|--setglobalstate on|off|--getstealthmode|--setstealthmode on|off]", "", 1, false
	}

	switch args[0] {
	case "--getglobalstate":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		if st.FirewallEnabled {
			return "Firewall is enabled. (State = 1)", "", 0, false
		}
		return "Firewall is disabled. (State = 0)", "", 0, false

	case "--getstealthmode":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		if st.FirewallStealthMode {
			return "Stealth mode enabled", "", 0, false
		}
		return "Stealth mode disabled", "", 0, false

	case "--setglobalstate":
		if len(args) < 2 {
			return "", "socketfilterfw: --setglobalstate requires on|off", 1, false
		}
		enable := strings.EqualFold(args[1], "on") || args[1] == "1"
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		st.FirewallEnabled = enable
		if st.Defaults["com.apple.alf"] == nil {
			st.Defaults["com.apple.alf"] = make(map[string]any)
		}
		if enable {
			st.Defaults["com.apple.alf"]["globalstate"] = 1
		} else {
			st.Defaults["com.apple.alf"]["globalstate"] = 0
		}
		_ = s.twin.saveStateLocked(ctx, st)
		s.twin.mu.Unlock()

		s.twin.emitTelemetry("security", "warn", "ssh", fmt.Sprintf("Application Firewall globalstate set to %v", enable), map[string]any{
			"user":    s.user,
			"setting": "globalstate",
			"enabled": enable,
		})
		if enable {
			return "Firewall is enabled. (State = 1)", "", 0, false
		}
		return "Firewall is disabled. (State = 0)", "", 0, false

	case "--setstealthmode":
		if len(args) < 2 {
			return "", "socketfilterfw: --setstealthmode requires on|off", 1, false
		}
		enable := strings.EqualFold(args[1], "on") || args[1] == "1"
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		st.FirewallStealthMode = enable
		if st.Defaults["com.apple.alf"] == nil {
			st.Defaults["com.apple.alf"] = make(map[string]any)
		}
		if enable {
			st.Defaults["com.apple.alf"]["stealthenabled"] = 1
		} else {
			st.Defaults["com.apple.alf"]["stealthenabled"] = 0
		}
		_ = s.twin.saveStateLocked(ctx, st)
		s.twin.mu.Unlock()

		s.twin.emitTelemetry("security", "warn", "ssh", fmt.Sprintf("Application Firewall stealthmode set to %v", enable), map[string]any{
			"user":    s.user,
			"setting": "stealthmode",
			"enabled": enable,
		})
		if enable {
			return "Stealth mode enabled", "", 0, false
		}
		return "Stealth mode disabled", "", 0, false

	default:
		return "", fmt.Sprintf("socketfilterfw: unknown option %s", args[0]), 1, false
	}
}

func (s *macosSession) cmdIfconfig(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	lo0 := strings.Join([]string{
		"lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384",
		"\toptions=1203<RXCSUM,TXCSUM,TXSTATUS,SW_TIMESTAMP>",
		"\tinet 127.0.0.1 netmask 0xff000000",
		"\tinet6 ::1 prefixlen 128",
		"\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1",
		"\tnd6 options=201<PERFORMNUD,DAD>",
	}, "\n")

	ll := deterministicLinkLocal(st.MACAddress)
	bcast := "10.10.255.255"
	if ipParts := strings.Split(st.IP, "."); len(ipParts) == 4 {
		bcast = ipParts[0] + "." + ipParts[1] + ".255.255"
	}
	en0 := strings.Join([]string{
		"en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500",
		"\toptions=6460<TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>",
		fmt.Sprintf("\tether %s", st.MACAddress),
		fmt.Sprintf("\tinet6 %s%%en0 prefixlen 64 secured scopeid 0x4", ll),
		fmt.Sprintf("\tinet %s netmask 0xffff0000 broadcast %s", st.IP, bcast),
		"\tnd6 options=201<PERFORMNUD,DAD>",
		"\tmedia: autoselect",
		"\tstatus: active",
	}, "\n")

	if len(args) > 0 && args[0] != "-a" {
		switch args[0] {
		case "lo0":
			return lo0, "", 0, false
		case "en0":
			return en0, "", 0, false
		default:
			return "", fmt.Sprintf("ifconfig: interface %s does not exist", args[0]), 1, false
		}
	}
	return lo0 + "\n" + en0, "", 0, false
}

func (s *macosSession) cmdScutil(ctx context.Context, args []string) (string, string, uint32, bool) {
	if len(args) < 2 {
		return "", "usage: scutil --get|--set ComputerName|LocalHostName|HostName [value]", 1, false
	}

	switch args[0] {
	case "--get":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		switch args[1] {
		case "ComputerName":
			return st.ComputerName, "", 0, false
		case "LocalHostName":
			return st.LocalHostName, "", 0, false
		case "HostName":
			if st.FQDN != "" {
				return st.FQDN, "", 0, false
			}
			return st.Hostname, "", 0, false
		default:
			return "", fmt.Sprintf("%s: not set", args[1]), 1, false
		}

	case "--set":
		if len(args) < 3 {
			return "", "usage: scutil --set ComputerName|LocalHostName|HostName <value>", 1, false
		}
		val := strings.Join(args[2:], " ")
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		switch args[1] {
		case "ComputerName":
			st.ComputerName = val
		case "LocalHostName":
			st.LocalHostName = strings.TrimSuffix(val, ".local")
		case "HostName":
			st.FQDN = val
			st.Hostname = strings.SplitN(val, ".", 2)[0]
		default:
			s.twin.mu.Unlock()
			return "", fmt.Sprintf("scutil: unknown preference %s", args[1]), 1, false
		}
		_ = s.twin.saveStateLocked(ctx, st)
		s.twin.mu.Unlock()

		s.twin.emitTelemetry("audit", "info", "ssh", fmt.Sprintf("scutil --set %s %s", args[1], val), map[string]any{
			"user":  s.user,
			"key":   args[1],
			"value": val,
		})
		return "", "", 0, false

	default:
		return "", fmt.Sprintf("scutil: unrecognized option %s", args[0]), 1, false
	}
}

func (s *macosSession) cmdPS(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	lines := []string{
		"USER               PID  %CPU %MEM      VSZ    RSS   TT  STAT STARTED      TIME COMMAND",
		"root                 1   0.1  0.1 41082412  28672   ??  Ss   10:00AM   0:14.21 /sbin/launchd",
	}
	for _, d := range st.LaunchDaemons {
		if !d.Running || d.PID <= 0 {
			continue
		}
		user := "root"
		if strings.Contains(d.Label, "WindowServer") {
			user = "_windowserver"
		} else if strings.Contains(d.Label, "mDNSResponder") {
			user = "_mdnsresponder"
		}
		prog := d.Program
		if prog == "" {
			prog = "/usr/libexec/" + d.Label
		}
		lines = append(lines, fmt.Sprintf("%-16s %5d   0.0  0.1 40821104  16384   ??  Ss   10:00AM   0:01.05 %s",
			user, d.PID, prog))
	}
	lines = append(lines, fmt.Sprintf("%-16s %5d   0.0  0.0 40792100   4096 s000  Ss   10:01AM   0:00.04 -zsh", s.user, st.NextPID+10))
	return strings.Join(lines, "\n"), "", 0, false
}

func (s *macosSession) cmdLS(ctx context.Context, args []string) (string, string, uint32, bool) {
	longFmt := false
	showAll := false
	var targets []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			for _, ch := range a[1:] {
				switch ch {
				case 'l':
					longFmt = true
				case 'a':
					showAll = true
				}
			}
		} else {
			targets = append(targets, a)
		}
	}
	if len(targets) == 0 {
		targets = []string{s.cwd}
	}

	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	files := st.synthesizedFiles()
	var outputs []string

	for _, rawTarget := range targets {
		target := NormalizePath(s.cwd, rawTarget)

		// Single file check.
		if content, ok := files[target]; ok {
			if longFmt {
				meta := st.FileMeta[target]
				modeStr := formatMode(meta.Mode, false)
				owner := meta.Owner
				if owner == "" {
					owner = "root"
				}
				grp := meta.Group
				if grp == "" {
					grp = "wheel"
				}
				outputs = append(outputs, fmt.Sprintf("%s  1 %-8s %-8s %6d Dec 29 10:00 %s",
					modeStr, owner, grp, len(content), rawTarget))
			} else {
				outputs = append(outputs, rawTarget)
			}
			continue
		}

		// Directory listing across synthesized directories and files.
		entries := map[string]bool{} // name -> isDir
		switch target {
		case "/":
			for _, d := range []string{"Applications", "Library", "System", "Users", "bin", "etc", "opt", "sbin", "tmp", "usr", "var"} {
				entries[d] = true
			}
		case "/Applications":
			for _, app := range st.sortedAppNames() {
				entries[app] = true
			}
			entries["Utilities"] = true
		case "/Users":
			entries["Shared"] = true
			for _, u := range st.Users {
				if strings.HasPrefix(u.Home, "/Users/") {
					entries[path.Base(u.Home)] = true
				}
			}
		}

		// Include children from all synthesized/seeded files.
		dirPrefix := target
		if dirPrefix != "/" {
			dirPrefix += "/"
		}
		for fpath := range files {
			if !strings.HasPrefix(fpath, dirPrefix) {
				continue
			}
			rel := strings.TrimPrefix(fpath, dirPrefix)
			if rel == "" {
				continue
			}
			if idx := strings.IndexByte(rel, '/'); idx >= 0 {
				entries[rel[:idx]] = true
			} else {
				entries[rel] = false
			}
		}

		// Include user home directories (e.g., /Users/admin) even if empty.
		isUserHome := false
		for _, u := range st.Users {
			if u.Home == target {
				isUserHome = true
				for _, d := range []string{"Desktop", "Documents", "Downloads", "Library"} {
					entries[d] = true
				}
				break
			}
		}

		if len(entries) == 0 && !isUserHome && target != "/tmp" && target != "/var" && target != "/Library/LaunchDaemons" {
			return "", fmt.Sprintf("ls: %s: No such file or directory", rawTarget), 1, false
		}

		names := make([]string, 0, len(entries))
		for n := range entries {
			if !showAll && strings.HasPrefix(n, ".") {
				continue
			}
			names = append(names, n)
		}
		sort.Strings(names)

		if longFmt {
			var lines []string
			lines = append(lines, fmt.Sprintf("total %d", len(names)*8))
			for _, n := range names {
				isDir := entries[n]
				full := path.Join(target, n)
				meta := st.FileMeta[full]
				size := 64
				if !isDir {
					size = len(files[full])
				}
				owner := meta.Owner
				if owner == "" {
					if strings.HasPrefix(target, "/Users/") {
						owner = path.Base(target)
					} else {
						owner = "root"
					}
				}
				grp := meta.Group
				if grp == "" {
					if owner == "root" {
						grp = "wheel"
					} else {
						grp = "staff"
					}
				}
				lines = append(lines, fmt.Sprintf("%s  1 %-8s %-8s %6d Dec 29 10:00 %s",
					formatMode(meta.Mode, isDir), owner, grp, size, n))
			}
			outputs = append(outputs, strings.Join(lines, "\n"))
		} else {
			outputs = append(outputs, strings.Join(names, "\n"))
		}
	}

	return strings.Join(outputs, "\n"), "", 0, false
}

func formatMode(mode uint32, isDir bool) string {
	if mode == 0 {
		if isDir {
			mode = 0o755
		} else {
			mode = 0o644
		}
	}
	var b [10]byte
	if isDir {
		b[0] = 'd'
	} else {
		b[0] = '-'
	}
	chars := "rwx"
	for i := 0; i < 9; i++ {
		if mode&(1<<uint(8-i)) != 0 {
			b[i+1] = chars[i%3]
		} else {
			b[i+1] = '-'
		}
	}
	return string(b[:])
}

func (s *macosSession) cmdCat(ctx context.Context, args []string, stdin string) (string, string, uint32, bool) {
	if len(args) == 0 {
		return stdin, "", 0, false
	}
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	files := st.synthesizedFiles()

	var out strings.Builder
	for _, a := range args {
		if a == "-" {
			out.WriteString(stdin)
			continue
		}
		p := NormalizePath(s.cwd, a)
		content, ok := files[p]
		if !ok {
			return out.String(), fmt.Sprintf("cat: %s: No such file or directory", a), 1, false
		}
		out.WriteString(content)
	}
	return out.String(), "", 0, false
}

// -----------------------------------------------------------------------------
// plutil (XML / JSON Property List lint, pretty-print, convert, extract)
// -----------------------------------------------------------------------------

func (s *macosSession) cmdPlutil(ctx context.Context, args []string) (string, string, uint32, bool) {
	if len(args) == 0 {
		return "plutil: [command_option] [other_options] file ...", "", 1, false
	}

	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	files := st.synthesizedFiles()

	mode := args[0]
	switch mode {
	case "-lint":
		if len(args) < 2 {
			return "", "plutil: -lint requires a file path", 1, false
		}
		var out []string
		for _, a := range args[1:] {
			p := NormalizePath(s.cwd, a)
			raw, ok := files[p]
			if !ok {
				return "", fmt.Sprintf("%s: file does not exist or is not readable", a), 1, false
			}
			if _, err := parsePlist(raw); err != nil {
				return "", fmt.Sprintf("%s: %v", a, err), 1, false
			}
			out = append(out, fmt.Sprintf("%s: OK", a))
		}
		return strings.Join(out, "\n"), "", 0, false

	case "-p":
		if len(args) < 2 {
			return "", "plutil: -p requires a file path", 1, false
		}
		p := NormalizePath(s.cwd, args[1])
		raw, ok := files[p]
		if !ok {
			return "", fmt.Sprintf("%s: file does not exist or is not readable", args[1]), 1, false
		}
		val, err := parsePlist(raw)
		if err != nil {
			return "", fmt.Sprintf("%s: %v", args[1], err), 1, false
		}
		return formatPlistPretty(val, 0), "", 0, false

	case "-convert":
		if len(args) < 3 {
			return "", "usage: plutil -convert json|xml1 [-o path|-] <file>", 1, false
		}
		fmtName := args[1]
		outPath := ""
		fileArg := ""
		for i := 2; i < len(args); i++ {
			if args[i] == "-o" && i+1 < len(args) {
				i++
				outPath = args[i]
			} else if !strings.HasPrefix(args[i], "-") {
				fileArg = args[i]
			}
		}
		if fileArg == "" {
			return "", "plutil: no input file specified", 1, false
		}
		p := NormalizePath(s.cwd, fileArg)
		raw, ok := files[p]
		if !ok {
			return "", fmt.Sprintf("%s: file does not exist or is not readable", fileArg), 1, false
		}
		val, err := parsePlist(raw)
		if err != nil {
			return "", fmt.Sprintf("%s: %v", fileArg, err), 1, false
		}
		var converted string
		switch fmtName {
		case "json":
			b, err := json.MarshalIndent(val, "", "  ")
			if err != nil {
				return "", err.Error(), 1, false
			}
			converted = string(b)
		case "xml1":
			converted = encodeXMLPlist(val)
		default:
			return "", fmt.Sprintf("plutil: unrecognized format %q", fmtName), 1, false
		}
		if outPath == "-" {
			return converted, "", 0, false
		}
		dest := p
		if outPath != "" {
			dest = NormalizePath(s.cwd, outPath)
		}
		s.twin.mu.Lock()
		cur := s.twin.loadStateLocked(ctx)
		cur.Files[dest] = converted + "\n"
		_ = s.twin.saveStateLocked(ctx, cur)
		s.twin.mu.Unlock()
		return "", "", 0, false

	case "-extract":
		if len(args) < 4 {
			return "", "usage: plutil -extract <keypath> raw [-o -] <file>", 1, false
		}
		keyPath := args[1]
		fileArg := args[len(args)-1]
		p := NormalizePath(s.cwd, fileArg)
		raw, ok := files[p]
		if !ok {
			return "", fmt.Sprintf("%s: file does not exist or is not readable", fileArg), 1, false
		}
		val, err := parsePlist(raw)
		if err != nil {
			return "", fmt.Sprintf("%s: %v", fileArg, err), 1, false
		}
		cur := val
		for _, part := range strings.Split(keyPath, ".") {
			m, ok := cur.(map[string]any)
			if !ok {
				return "", fmt.Sprintf("%s: Could not extract value, error: No value at that key path", fileArg), 1, false
			}
			next, exists := m[part]
			if !exists {
				return "", fmt.Sprintf("%s: Could not extract value, error: No value at that key path", fileArg), 1, false
			}
			cur = next
		}
		return fmt.Sprintf("%v", cur), "", 0, false

	default:
		return "", fmt.Sprintf("plutil: unrecognized option %s", mode), 1, false
	}
}

func parsePlist(raw string) (any, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("empty property list")
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var v any
		if err := json.Unmarshal([]byte(trimmed), &v); err != nil {
			return nil, fmt.Errorf("JSON Parse error: %w", err)
		}
		return v, nil
	}
	dec := xml.NewDecoder(strings.NewReader(trimmed))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("XML parser error: %w", err)
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "plist" {
			return parsePlistChild(dec)
		}
	}
}

func parsePlistChild(dec *xml.Decoder) (any, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if se, ok := tok.(xml.StartElement); ok {
			return parsePlistElement(dec, se)
		}
	}
}

func parsePlistElement(dec *xml.Decoder, start xml.StartElement) (any, error) {
	switch start.Name.Local {
	case "dict":
		m := make(map[string]any)
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.EndElement:
				if t.Name.Local == "dict" {
					return m, nil
				}
			case xml.StartElement:
				if t.Name.Local != "key" {
					return nil, fmt.Errorf("expected <key> inside <dict>, got <%s>", t.Name.Local)
				}
				var key string
				if err := dec.DecodeElement(&key, &t); err != nil {
					return nil, err
				}
				val, err := parsePlistChild(dec)
				if err != nil {
					return nil, err
				}
				m[key] = val
			}
		}
	case "array":
		var arr []any
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.EndElement:
				if t.Name.Local == "array" {
					return arr, nil
				}
			case xml.StartElement:
				v, err := parsePlistElement(dec, t)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
		}
	case "string", "date", "data":
		var str string
		if err := dec.DecodeElement(&str, &start); err != nil {
			return nil, err
		}
		return str, nil
	case "integer":
		var str string
		if err := dec.DecodeElement(&str, &start); err != nil {
			return nil, err
		}
		n, err := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		if err != nil {
			return nil, err
		}
		return n, nil
	case "real":
		var str string
		if err := dec.DecodeElement(&str, &start); err != nil {
			return nil, err
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(str), 64)
		if err != nil {
			return nil, err
		}
		return f, nil
	case "true":
		if err := dec.Skip(); err != nil {
			return nil, err
		}
		return true, nil
	case "false":
		if err := dec.Skip(); err != nil {
			return nil, err
		}
		return false, nil
	default:
		return nil, fmt.Errorf("unexpected plist tag <%s>", start.Name.Local)
	}
}

func formatPlistPretty(v any, indent int) string {
	pad := strings.Repeat("  ", indent)
	switch tv := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteString("{\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "%s  %q => %s\n", pad, k, formatPlistPretty(tv[k], indent+1))
		}
		fmt.Fprintf(&b, "%s}", pad)
		return b.String()
	case []any:
		var b strings.Builder
		b.WriteString("[\n")
		for i, item := range tv {
			fmt.Fprintf(&b, "%s  %d => %s\n", pad, i, formatPlistPretty(item, indent+1))
		}
		fmt.Fprintf(&b, "%s]", pad)
		return b.String()
	case string:
		return fmt.Sprintf("%q", tv)
	case bool:
		if tv {
			return "1"
		}
		return "0"
	default:
		return fmt.Sprintf("%v", tv)
	}
}

func encodeXMLPlist(v any) string {
	var b bytes.Buffer
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	b.WriteString("<plist version=\"1.0\">\n")
	writeXMLPlistValue(&b, v, 0)
	b.WriteString("</plist>")
	return b.String()
}

func writeXMLPlistValue(w io.Writer, v any, indent int) {
	pad := strings.Repeat("\t", indent)
	switch tv := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(w, "%s<dict>\n", pad)
		for _, k := range keys {
			fmt.Fprintf(w, "%s\t<key>%s</key>\n", pad, xmlEscape(k))
			writeXMLPlistValue(w, tv[k], indent+1)
		}
		fmt.Fprintf(w, "%s</dict>\n", pad)
	case []any:
		fmt.Fprintf(w, "%s<array>\n", pad)
		for _, item := range tv {
			writeXMLPlistValue(w, item, indent+1)
		}
		fmt.Fprintf(w, "%s</array>\n", pad)
	case string:
		fmt.Fprintf(w, "%s<string>%s</string>\n", pad, xmlEscape(tv))
	case bool:
		if tv {
			fmt.Fprintf(w, "%s<true/>\n", pad)
		} else {
			fmt.Fprintf(w, "%s<false/>\n", pad)
		}
	case int:
		fmt.Fprintf(w, "%s<integer>%d</integer>\n", pad, tv)
	case int64:
		fmt.Fprintf(w, "%s<integer>%d</integer>\n", pad, tv)
	case float64:
		if tv == float64(int64(tv)) {
			fmt.Fprintf(w, "%s<integer>%d</integer>\n", pad, int64(tv))
		} else {
			fmt.Fprintf(w, "%s<real>%v</real>\n", pad, tv)
		}
	default:
		fmt.Fprintf(w, "%s<string>%s</string>\n", pad, xmlEscape(fmt.Sprintf("%v", tv)))
	}
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// -----------------------------------------------------------------------------
// sysctl & Standard Pipe Utilities
// -----------------------------------------------------------------------------

func (s *macosSession) cmdSysctl(ctx context.Context, args []string) (string, string, uint32, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	p := st.effectiveProfile()

	values := map[string]string{
		"kern.ostype":              "Darwin",
		"kern.osrelease":           p.DarwinRelease,
		"kern.osversion":           p.BuildVersion,
		"kern.hostname":            st.FQDN,
		"hw.model":                 p.ModelIdentifier,
		"hw.machine":               p.Arch,
		"hw.ncpu":                  strconv.Itoa(p.CPUCores),
		"hw.memsize":               strconv.FormatInt(int64(p.MemoryKB)*1024, 10),
		"machdep.cpu.brand_string": p.Chip,
	}

	valOnly := false
	var keys []string
	for _, a := range args {
		if a == "-n" {
			valOnly = true
		} else if a == "-a" {
			for k := range values {
				keys = append(keys, k)
			}
			sort.Strings(keys)
		} else if !strings.HasPrefix(a, "-") {
			keys = append(keys, a)
		}
	}
	var out []string
	for _, k := range keys {
		v, ok := values[k]
		if !ok {
			return "", fmt.Sprintf("sysctl: unknown oid '%s'", k), 1, false
		}
		if valOnly {
			out = append(out, v)
		} else {
			out = append(out, fmt.Sprintf("%s: %s", k, v))
		}
	}
	return strings.Join(out, "\n"), "", 0, false
}

func (s *macosSession) readInputOrFiles(ctx context.Context, fileArgs []string, stdin string) (string, string, bool) {
	if len(fileArgs) == 0 {
		return stdin, "", true
	}
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	files := st.synthesizedFiles()
	var buf strings.Builder
	for _, fa := range fileArgs {
		p := NormalizePath(s.cwd, fa)
		c, ok := files[p]
		if !ok {
			return "", fmt.Sprintf("%s: No such file or directory", fa), false
		}
		buf.WriteString(c)
	}
	return buf.String(), "", true
}

func (s *macosSession) cmdGrep(ctx context.Context, args []string, stdin string) (string, string, uint32, bool) {
	caseInsensitive, invert, countOnly, quiet, lineNum := false, false, false, false, false
	var rest []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 && len(rest) == 0 {
			for _, ch := range a[1:] {
				switch ch {
				case 'i':
					caseInsensitive = true
				case 'v':
					invert = true
				case 'c':
					countOnly = true
				case 'q':
					quiet = true
				case 'n':
					lineNum = true
				case 'E', 'F':
				}
			}
		} else {
			rest = append(rest, a)
		}
	}
	if len(rest) == 0 {
		return "", "usage: grep [-ivcnqE] pattern [file ...]", 2, false
	}
	pattern := rest[0]
	if caseInsensitive {
		pattern = "(?i)" + pattern
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return "", fmt.Sprintf("grep: %v", err), 2, false
	}
	input, errMsg, ok := s.readInputOrFiles(ctx, rest[1:], stdin)
	if !ok {
		return "", "grep: " + errMsg, 2, false
	}
	var matched []string
	lines := strings.Split(strings.TrimSuffix(input, "\n"), "\n")
	if input == "" {
		lines = nil
	}
	for i, ln := range lines {
		hit := re.MatchString(ln)
		if invert {
			hit = !hit
		}
		if hit {
			if lineNum {
				matched = append(matched, fmt.Sprintf("%d:%s", i+1, ln))
			} else {
				matched = append(matched, ln)
			}
		}
	}
	if quiet {
		if len(matched) > 0 {
			return "", "", 0, false
		}
		return "", "", 1, false
	}
	if countOnly {
		code := uint32(0)
		if len(matched) == 0 {
			code = 1
		}
		return strconv.Itoa(len(matched)), "", code, false
	}
	if len(matched) == 0 {
		return "", "", 1, false
	}
	return strings.Join(matched, "\n"), "", 0, false
}

func (s *macosSession) cmdHead(ctx context.Context, args []string, stdin string) (string, string, uint32, bool) {
	n := 10
	var files []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-n" && i+1 < len(args) {
			i++
			if parsed, err := strconv.Atoi(args[i]); err == nil && parsed >= 0 {
				n = parsed
			}
		} else if strings.HasPrefix(args[i], "-") && len(args[i]) > 1 {
			if parsed, err := strconv.Atoi(args[i][1:]); err == nil && parsed >= 0 {
				n = parsed
			}
		} else {
			files = append(files, args[i])
		}
	}
	input, errMsg, ok := s.readInputOrFiles(ctx, files, stdin)
	if !ok {
		return "", "head: " + errMsg, 1, false
	}
	lines := strings.Split(strings.TrimSuffix(input, "\n"), "\n")
	if n > len(lines) {
		n = len(lines)
	}
	return strings.Join(lines[:n], "\n"), "", 0, false
}

func (s *macosSession) cmdTail(ctx context.Context, args []string, stdin string) (string, string, uint32, bool) {
	n := 10
	var files []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-n" && i+1 < len(args) {
			i++
			if parsed, err := strconv.Atoi(args[i]); err == nil && parsed >= 0 {
				n = parsed
			}
		} else if strings.HasPrefix(args[i], "-") && len(args[i]) > 1 {
			if parsed, err := strconv.Atoi(args[i][1:]); err == nil && parsed >= 0 {
				n = parsed
			}
		} else {
			files = append(files, args[i])
		}
	}
	input, errMsg, ok := s.readInputOrFiles(ctx, files, stdin)
	if !ok {
		return "", "tail: " + errMsg, 1, false
	}
	lines := strings.Split(strings.TrimSuffix(input, "\n"), "\n")
	if n > len(lines) {
		n = len(lines)
	}
	return strings.Join(lines[len(lines)-n:], "\n"), "", 0, false
}

func (s *macosSession) cmdWC(ctx context.Context, args []string, stdin string) (string, string, uint32, bool) {
	onlyL, onlyW, onlyC := false, false, false
	var files []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			for _, ch := range a[1:] {
				switch ch {
				case 'l':
					onlyL = true
				case 'w':
					onlyW = true
				case 'c':
					onlyC = true
				}
			}
		} else {
			files = append(files, a)
		}
	}
	input, errMsg, ok := s.readInputOrFiles(ctx, files, stdin)
	if !ok {
		return "", "wc: " + errMsg, 1, false
	}
	lines := 0
	if input != "" {
		lines = strings.Count(strings.TrimSuffix(input, "\n"), "\n") + 1
	}
	words := len(strings.Fields(input))
	bytesCnt := len(input)
	if onlyL && !onlyW && !onlyC {
		return strconv.Itoa(lines), "", 0, false
	}
	if onlyW && !onlyL && !onlyC {
		return strconv.Itoa(words), "", 0, false
	}
	if onlyC && !onlyL && !onlyW {
		return strconv.Itoa(bytesCnt), "", 0, false
	}
	return fmt.Sprintf("%8d %7d %7d", lines, words, bytesCnt), "", 0, false
}

func (s *macosSession) cmdCut(ctx context.Context, args []string, stdin string) (string, string, uint32, bool) {
	delim := "\t"
	fieldIdx := 1
	var files []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-d" && i+1 < len(args):
			i++
			delim = args[i]
		case strings.HasPrefix(args[i], "-d"):
			delim = args[i][2:]
		case args[i] == "-f" && i+1 < len(args):
			i++
			if n, err := strconv.Atoi(strings.SplitN(args[i], ",", 2)[0]); err == nil && n > 0 {
				fieldIdx = n
			}
		case strings.HasPrefix(args[i], "-f"):
			if n, err := strconv.Atoi(strings.SplitN(args[i][2:], ",", 2)[0]); err == nil && n > 0 {
				fieldIdx = n
			}
		default:
			files = append(files, args[i])
		}
	}
	input, errMsg, ok := s.readInputOrFiles(ctx, files, stdin)
	if !ok {
		return "", "cut: " + errMsg, 1, false
	}
	var out []string
	for _, ln := range strings.Split(strings.TrimSuffix(input, "\n"), "\n") {
		parts := strings.Split(ln, delim)
		if fieldIdx-1 < len(parts) {
			out = append(out, parts[fieldIdx-1])
		} else {
			out = append(out, "")
		}
	}
	return strings.Join(out, "\n"), "", 0, false
}

func (s *macosSession) cmdSort(ctx context.Context, args []string, stdin string) (string, string, uint32, bool) {
	rev, uniq := false, false
	var files []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			for _, ch := range a[1:] {
				switch ch {
				case 'r':
					rev = true
				case 'u':
					uniq = true
				}
			}
		} else {
			files = append(files, a)
		}
	}
	input, errMsg, ok := s.readInputOrFiles(ctx, files, stdin)
	if !ok {
		return "", "sort: " + errMsg, 1, false
	}
	lines := strings.Split(strings.TrimSuffix(input, "\n"), "\n")
	sort.Strings(lines)
	if rev {
		for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
			lines[i], lines[j] = lines[j], lines[i]
		}
	}
	if uniq {
		var dedup []string
		for _, ln := range lines {
			if len(dedup) == 0 || dedup[len(dedup)-1] != ln {
				dedup = append(dedup, ln)
			}
		}
		lines = dedup
	}
	return strings.Join(lines, "\n"), "", 0, false
}

func (s *macosSession) cmdUniq(ctx context.Context, args []string, stdin string) (string, string, uint32, bool) {
	input, errMsg, ok := s.readInputOrFiles(ctx, args, stdin)
	if !ok {
		return "", "uniq: " + errMsg, 1, false
	}
	var out []string
	for _, ln := range strings.Split(strings.TrimSuffix(input, "\n"), "\n") {
		if len(out) == 0 || out[len(out)-1] != ln {
			out = append(out, ln)
		}
	}
	return strings.Join(out, "\n"), "", 0, false
}

func (s *macosSession) cmdTr(args []string, stdin string) (string, string, uint32, bool) {
	if len(args) < 2 {
		return stdin, "", 0, false
	}
	if args[0] == "-d" {
		chars := args[1]
		return strings.Map(func(r rune) rune {
			if strings.ContainsRune(chars, r) {
				return -1
			}
			return r
		}, stdin), "", 0, false
	}
	src, dst := []rune(args[0]), []rune(args[1])
	return strings.Map(func(r rune) rune {
		for i, sr := range src {
			if r == sr {
				if i < len(dst) {
					return dst[i]
				}
				return dst[len(dst)-1]
			}
		}
		return r
	}, stdin), "", 0, false
}

func (s *macosSession) cmdAwk(args []string, stdin string) (string, string, uint32, bool) {
	sep := ""
	prog := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "-F" && i+1 < len(args) {
			i++
			sep = args[i]
		} else if strings.HasPrefix(args[i], "-F") {
			sep = args[i][2:]
		} else if prog == "" {
			prog = args[i]
		}
	}
	re := regexp.MustCompile(`\$(\d+)`)
	matches := re.FindAllStringSubmatch(prog, -1)
	if len(matches) == 0 {
		return stdin, "", 0, false
	}
	var out []string
	for _, ln := range strings.Split(strings.TrimSuffix(stdin, "\n"), "\n") {
		var fields []string
		if sep == "" {
			fields = strings.Fields(ln)
		} else {
			fields = strings.Split(ln, sep)
		}
		var parts []string
		for _, m := range matches {
			idx, _ := strconv.Atoi(m[1])
			if idx == 0 {
				parts = append(parts, ln)
			} else if idx-1 < len(fields) {
				parts = append(parts, fields[idx-1])
			}
		}
		out = append(out, strings.Join(parts, " "))
	}
	return strings.Join(out, "\n"), "", 0, false
}

func (s *macosSession) cmdSed(args []string, stdin string) (string, string, uint32, bool) {
	if len(args) == 0 {
		return stdin, "", 0, false
	}
	expr := args[0]
	if expr == "-e" && len(args) > 1 {
		expr = args[1]
	}
	if strings.HasPrefix(expr, "s/") {
		parts := strings.Split(expr, "/")
		if len(parts) >= 3 {
			re, err := regexp.Compile(parts[1])
			if err != nil {
				return "", fmt.Sprintf("sed: %v", err), 1, false
			}
			global := len(parts) >= 4 && strings.Contains(parts[3], "g")
			var out []string
			for _, ln := range strings.Split(strings.TrimSuffix(stdin, "\n"), "\n") {
				if global {
					out = append(out, re.ReplaceAllString(ln, parts[2]))
				} else {
					loc := re.FindStringIndex(ln)
					if loc != nil {
						ln = ln[:loc[0]] + parts[2] + ln[loc[1]:]
					}
					out = append(out, ln)
				}
			}
			return strings.Join(out, "\n"), "", 0, false
		}
	}
	return stdin, "", 0, false
}

func (s *macosSession) cmdWhich(args []string) (string, string, uint32, bool) {
	if len(args) == 0 {
		return "", "", 1, false
	}
	known := map[string]string{
		"brew":            "/opt/homebrew/bin/brew",
		"sw_vers":         "/usr/bin/sw_vers",
		"system_profiler": "/usr/sbin/system_profiler",
		"launchctl":       "/bin/launchctl",
		"dscl":            "/usr/bin/dscl",
		"profiles":        "/usr/bin/profiles",
		"pkgutil":         "/usr/sbin/pkgutil",
		"defaults":        "/usr/bin/defaults",
		"csrutil":         "/usr/bin/csrutil",
		"fdesetup":        "/usr/bin/fdesetup",
		"spctl":           "/usr/sbin/spctl",
		"socketfilterfw":  "/usr/libexec/ApplicationFirewall/socketfilterfw",
		"scutil":          "/usr/sbin/scutil",
		"plutil":          "/usr/bin/plutil",
		"ifconfig":        "/sbin/ifconfig",
		"sysctl":          "/usr/sbin/sysctl",
		"uname":           "/usr/bin/uname",
		"hostname":        "/bin/hostname",
		"whoami":          "/usr/bin/whoami",
		"id":              "/usr/bin/id",
		"ps":              "/bin/ps",
		"ls":              "/bin/ls",
		"cat":             "/bin/cat",
		"zsh":             "/bin/zsh",
	}
	var out []string
	for _, a := range args {
		if p, ok := known[a]; ok {
			out = append(out, p)
		} else {
			return "", fmt.Sprintf("%s not found", a), 1, false
		}
	}
	return strings.Join(out, "\n"), "", 0, false
}

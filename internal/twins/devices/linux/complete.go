package linux

import (
	"context"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/sshserver"
)

var linuxBuiltinCommands = []string{
	"apt", "awk", "basename", "bash", "cat", "cd", "chmod", "chown",
	"command", "cut", "date", "df", "dirname", "dmidecode", "dpkg",
	"dpkg-query", "echo", "env", "exit", "export", "false", "find",
	"free", "getent", "grep", "head", "help", "hostname", "id",
	"ifconfig", "ip", "kill", "logout", "ls", "lsb_release", "mkdir",
	"netstat", "passwd", "printf", "ps", "pwd", "readlink", "rm", "rpm",
	"sed", "sh", "sort", "ss", "sshd", "stat", "sudo", "systemctl",
	"tail", "test", "timedatectl", "touch", "tr", "true", "uname",
	"uniq", "unset", "uptime", "usermod", "wc", "which", "whoami",
}

var systemctlVerbs = []string{
	"disable", "enable", "is-active", "list-units", "restart", "start", "status", "stop",
}

type bashToken struct {
	text       string
	start      int
	end        int
	inSingleQ  bool
	quoteChar  rune
}

func (s *linuxSession) InteractiveProfile() sshserver.InteractiveProfile {
	return sshserver.InteractiveProfile{
		Mode:            sshserver.CompletionBash,
		BellOnAmbiguous: true,
	}
}

func (s *linuxSession) Complete(ctx context.Context, line string, cursor int) sshserver.CompletionResult {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	runes := []rune(line)
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(runes) {
		cursor = len(runes)
	}

	// Isolate the active command segment after the last unquoted ';', '&&', or '|'.
	segStart := findLastBashSegmentStart(runes[:cursor])
	segTokens, trailingSpace, isRedirTarget := tokenizeBashSegment(runes, segStart, cursor)

	var active bashToken
	var prior []bashToken
	if trailingSpace || len(segTokens) == 0 {
		prior = segTokens
		active = bashToken{start: cursor, end: cursor}
	} else {
		prior = segTokens[:len(segTokens)-1]
		active = segTokens[len(segTokens)-1]
	}

	// Output redirection target (`> file` or `>> file`): complete VFS paths.
	if isRedirTarget {
		return sshserver.CompletionResult{
			ReplaceStart: active.start,
			ReplaceEnd:   active.end,
			Candidates:   s.completeLinuxPaths(&st, active.text, false),
		}
	}

	// Environment variable completion ($VAR) outside single quotes.
	if strings.HasPrefix(active.text, "$") && !active.inSingleQ {
		return sshserver.CompletionResult{
			ReplaceStart: active.start,
			ReplaceEnd:   active.end,
			Candidates:   s.completeLinuxEnv(&st, active.text),
		}
	}

	// Unwrap leading `sudo` and any flags before the target command.
	if len(prior) > 0 && prior[0].text == "sudo" {
		idx := 1
		for idx < len(prior) && strings.HasPrefix(prior[idx].text, "-") {
			idx++
		}
		prior = prior[idx:]
	}

	// Command position.
	if len(prior) == 0 {
		if strings.Contains(active.text, "/") || strings.HasPrefix(active.text, ".") || strings.HasPrefix(active.text, "~") {
			return sshserver.CompletionResult{
				ReplaceStart: active.start,
				ReplaceEnd:   active.end,
				Candidates:   s.completeLinuxPaths(&st, active.text, false),
			}
		}
		return sshserver.CompletionResult{
			ReplaceStart: active.start,
			ReplaceEnd:   active.end,
			Candidates:   matchBashStrings(linuxBuiltinCommands, active.text, " "),
		}
	}

	bin := prior[0].text
	argsBefore := prior[1:]

	switch bin {
	case "cd":
		return sshserver.CompletionResult{
			ReplaceStart: active.start,
			ReplaceEnd:   active.end,
			Candidates:   s.completeLinuxPaths(&st, active.text, true),
		}

	case "systemctl":
		if len(argsBefore) == 0 {
			return sshserver.CompletionResult{
				ReplaceStart: active.start,
				ReplaceEnd:   active.end,
				Candidates:   matchBashStrings(systemctlVerbs, active.text, " "),
			}
		}
		if len(argsBefore) == 1 && argsBefore[0].text != "list-units" {
			units := make([]string, 0, len(st.Services))
			for _, svc := range st.Services {
				name := svc.Name
				if !strings.HasSuffix(name, ".service") {
					name += ".service"
				}
				units = append(units, name)
			}
			sort.Strings(units)
			return sshserver.CompletionResult{
				ReplaceStart: active.start,
				ReplaceEnd:   active.end,
				Candidates:   matchBashStrings(units, active.text, " "),
			}
		}
		return sshserver.CompletionResult{ReplaceStart: active.start, ReplaceEnd: active.end}

	case "usermod", "passwd":
		if strings.HasPrefix(active.text, "-") {
			return sshserver.CompletionResult{
				ReplaceStart: active.start,
				ReplaceEnd:   active.end,
				Candidates:   matchBashStrings([]string{"--lock", "--unlock", "-L", "-U"}, active.text, " "),
			}
		}
		return sshserver.CompletionResult{
			ReplaceStart: active.start,
			ReplaceEnd:   active.end,
			Candidates:   matchBashStrings(linuxUsernames(&st), active.text, " "),
		}

	case "id":
		return sshserver.CompletionResult{
			ReplaceStart: active.start,
			ReplaceEnd:   active.end,
			Candidates:   matchBashStrings(linuxUsernames(&st), active.text, " "),
		}

	case "rpm":
		if len(argsBefore) == 0 && (active.text == "" || strings.HasPrefix(active.text, "-")) {
			return sshserver.CompletionResult{
				ReplaceStart: active.start,
				ReplaceEnd:   active.end,
				Candidates:   matchBashStrings([]string{"-q", "-qa"}, active.text, " "),
			}
		}
		if len(argsBefore) == 1 && argsBefore[0].text == "-q" {
			pkgs := make([]string, 0, len(st.Packages))
			for _, p := range st.Packages {
				pkgs = append(pkgs, p.Name)
			}
			sort.Strings(pkgs)
			return sshserver.CompletionResult{
				ReplaceStart: active.start,
				ReplaceEnd:   active.end,
				Candidates:   matchBashStrings(pkgs, active.text, " "),
			}
		}
		return sshserver.CompletionResult{ReplaceStart: active.start, ReplaceEnd: active.end}

	case "dpkg", "dpkg-query":
		if strings.HasPrefix(active.text, "-") {
			return sshserver.CompletionResult{
				ReplaceStart: active.start,
				ReplaceEnd:   active.end,
				Candidates:   matchBashStrings([]string{"-W", "-l"}, active.text, " "),
			}
		}
		return sshserver.CompletionResult{ReplaceStart: active.start, ReplaceEnd: active.end}

	case "apt":
		if len(argsBefore) == 0 {
			return sshserver.CompletionResult{
				ReplaceStart: active.start,
				ReplaceEnd:   active.end,
				Candidates:   matchBashStrings([]string{"list"}, active.text, " "),
			}
		}
		return sshserver.CompletionResult{ReplaceStart: active.start, ReplaceEnd: active.end}

	case "ip":
		if len(argsBefore) == 0 {
			return sshserver.CompletionResult{
				ReplaceStart: active.start,
				ReplaceEnd:   active.end,
				Candidates:   matchBashStrings([]string{"addr", "route"}, active.text, " "),
			}
		}
		return sshserver.CompletionResult{ReplaceStart: active.start, ReplaceEnd: active.end}

	case "uname":
		return sshserver.CompletionResult{
			ReplaceStart: active.start,
			ReplaceEnd:   active.end,
			Candidates:   matchBashStrings([]string{"-a", "-m", "-n", "-o", "-p", "-r", "-s", "-v"}, active.text, " "),
		}

	case "hostname":
		return sshserver.CompletionResult{
			ReplaceStart: active.start,
			ReplaceEnd:   active.end,
			Candidates:   matchBashStrings([]string{"--all-ip-addresses", "--fqdn", "-I", "-f"}, active.text, " "),
		}

	case "kill":
		if strings.HasPrefix(active.text, "-") {
			return sshserver.CompletionResult{
				ReplaceStart: active.start,
				ReplaceEnd:   active.end,
				Candidates:   matchBashStrings([]string{"-9", "-15"}, active.text, " "),
			}
		}
		pids := make([]string, 0, len(st.Processes))
		for _, p := range st.Processes {
			pids = append(pids, strconv.Itoa(p.PID))
		}
		sort.Strings(pids)
		return sshserver.CompletionResult{
			ReplaceStart: active.start,
			ReplaceEnd:   active.end,
			Candidates:   matchBashStrings(pids, active.text, " "),
		}

	case "ls":
		if strings.HasPrefix(active.text, "-") {
			return sshserver.CompletionResult{
				ReplaceStart: active.start,
				ReplaceEnd:   active.end,
				Candidates:   matchBashStrings([]string{"-a", "-l", "-la"}, active.text, " "),
			}
		}
		return sshserver.CompletionResult{
			ReplaceStart: active.start,
			ReplaceEnd:   active.end,
			Candidates:   s.completeLinuxPaths(&st, active.text, false),
		}

	case "grep":
		if strings.HasPrefix(active.text, "-") {
			return sshserver.CompletionResult{
				ReplaceStart: active.start,
				ReplaceEnd:   active.end,
				Candidates:   matchBashStrings([]string{"-i"}, active.text, " "),
			}
		}
		return sshserver.CompletionResult{
			ReplaceStart: active.start,
			ReplaceEnd:   active.end,
			Candidates:   s.completeLinuxPaths(&st, active.text, false),
		}

	case "head", "tail":
		if strings.HasPrefix(active.text, "-") {
			return sshserver.CompletionResult{
				ReplaceStart: active.start,
				ReplaceEnd:   active.end,
				Candidates:   matchBashStrings([]string{"-n"}, active.text, " "),
			}
		}
		return sshserver.CompletionResult{
			ReplaceStart: active.start,
			ReplaceEnd:   active.end,
			Candidates:   s.completeLinuxPaths(&st, active.text, false),
		}

	default:
		return sshserver.CompletionResult{
			ReplaceStart: active.start,
			ReplaceEnd:   active.end,
			Candidates:   s.completeLinuxPaths(&st, active.text, false),
		}
	}
}

func (s *linuxSession) userHome(st *DeviceState) string {
	if acct, _ := st.findUser(s.user); acct != nil && acct.Home != "" {
		return acct.Home
	}
	if s.user == "root" {
		return "/root"
	}
	return "/home/" + s.user
}

func (s *linuxSession) completeLinuxEnv(st *DeviceState, typed string) []sshserver.CompletionCandidate {
	prefix := strings.TrimPrefix(typed, "$")
	seen := map[string]bool{
		"USER":     true,
		"HOME":     true,
		"HOSTNAME": true,
		"SHELL":    true,
	}
	for k := range st.Env {
		seen[k] = true
	}
	names := make([]string, 0, len(seen))
	for k := range seen {
		if strings.HasPrefix(k, prefix) {
			names = append(names, "$"+k)
		}
	}
	sort.Strings(names)
	out := make([]sshserver.CompletionCandidate, 0, len(names))
	for _, n := range names {
		out = append(out, sshserver.CompletionCandidate{
			Value:        n,
			AppendSuffix: " ",
		})
	}
	return out
}

func (s *linuxSession) completeLinuxPaths(st *DeviceState, typed string, dirsOnly bool) []sshserver.CompletionCandidate {
	home := s.userHome(st)
	if typed == "~" {
		return []sshserver.CompletionCandidate{
			{Value: "~", Display: "~/", AppendSuffix: "/"},
		}
	}

	var typedDirPrefix, basePrefix, resolveDir string
	if strings.HasPrefix(typed, "~/") {
		afterTilde := typed[2:]
		if idx := strings.LastIndexByte(afterTilde, '/'); idx >= 0 {
			typedDirPrefix = "~/" + afterTilde[:idx+1]
			basePrefix = afterTilde[idx+1:]
			resolveDir = NormalizePath("/", path.Join(home, afterTilde[:idx+1]))
		} else {
			typedDirPrefix = "~/"
			basePrefix = afterTilde
			resolveDir = NormalizePath("/", home)
		}
	} else if idx := strings.LastIndexByte(typed, '/'); idx >= 0 {
		typedDirPrefix = typed[:idx+1]
		basePrefix = typed[idx+1:]
		resolveDir = NormalizePath(s.cwd, typedDirPrefix)
	} else {
		typedDirPrefix = ""
		basePrefix = typed
		resolveDir = NormalizePath("/", s.cwd)
	}

	entries := collectDirEntries(st, resolveDir)
	names := make([]string, 0, len(entries))
	for name, isDir := range entries {
		if dirsOnly && !isDir {
			continue
		}
		if strings.HasPrefix(name, basePrefix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	out := make([]sshserver.CompletionCandidate, 0, len(names))
	for _, name := range names {
		isDir := entries[name]
		if isDir {
			out = append(out, sshserver.CompletionCandidate{
				Value:        typedDirPrefix + name,
				Display:      name + "/",
				AppendSuffix: "/",
			})
		} else {
			out = append(out, sshserver.CompletionCandidate{
				Value:        typedDirPrefix + name,
				Display:      name,
				AppendSuffix: " ",
			})
		}
	}
	return out
}

// collectDirEntries returns immediate child names of dir mapped to isDir.
func collectDirEntries(st *DeviceState, dir string) map[string]bool {
	dir = NormalizePath("/", dir)
	prefix := dir
	if prefix != "/" {
		prefix += "/"
	}

	entries := make(map[string]bool)
	registerPath := func(fullPath string, isFile bool) {
		norm := NormalizePath("/", fullPath)
		if !strings.HasPrefix(norm, prefix) || norm == dir {
			return
		}
		rel := strings.TrimPrefix(norm, prefix)
		if rel == "" {
			return
		}
		if idx := strings.IndexByte(rel, '/'); idx >= 0 {
			entries[rel[:idx]] = true
		} else {
			if existing, ok := entries[rel]; !ok || !existing {
				entries[rel] = !isFile
			}
		}
	}

	for fp := range st.allFiles() {
		registerPath(fp, true)
	}
	for _, d := range []string{"/etc", "/etc/ssh", "/home", "/proc", "/root", "/tmp", "/var", "/var/log"} {
		registerPath(d, false)
	}
	for _, u := range st.Users {
		if u.Home != "" {
			registerPath(u.Home, false)
		}
	}
	return entries
}

func linuxUsernames(st *DeviceState) []string {
	out := make([]string, 0, len(st.Users))
	for _, u := range st.Users {
		out = append(out, u.Username)
	}
	sort.Strings(out)
	return out
}

func matchBashStrings(items []string, prefix, suffix string) []sshserver.CompletionCandidate {
	var out []sshserver.CompletionCandidate
	for _, it := range items {
		if strings.HasPrefix(it, prefix) {
			out = append(out, sshserver.CompletionCandidate{
				Value:        it,
				AppendSuffix: suffix,
			})
		}
	}
	return out
}

func findLastBashSegmentStart(runes []rune) int {
	var quote rune
	start := 0
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if quote != 0 {
			if r == quote {
				quote = 0
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			continue
		}
		if r == ';' || r == '|' {
			start = i + 1
			continue
		}
		if r == '&' && i+1 < len(runes) && runes[i+1] == '&' {
			start = i + 2
			i++
		}
	}
	return start
}

func tokenizeBashSegment(runes []rune, segStart, cursor int) ([]bashToken, bool, bool) {
	var tokens []bashToken
	var cur strings.Builder
	var quote rune
	inTok := false
	tokStart := segStart
	tokInSingle := false
	isRedirTarget := false

	for i := segStart; i < cursor; i++ {
		r := runes[i]
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		if r == '\'' || r == '"' {
			if !inTok {
				tokStart = i
				inTok = true
				tokInSingle = (r == '\'')
			}
			quote = r
			continue
		}
		if r == '>' {
			if inTok {
				tokens = append(tokens, bashToken{text: cur.String(), start: tokStart, end: i, inSingleQ: tokInSingle})
				cur.Reset()
				inTok = false
				tokInSingle = false
			}
			if i+1 < cursor && runes[i+1] == '>' {
				i++
			}
			isRedirTarget = true
			continue
		}
		if r == ' ' || r == '\t' {
			if inTok {
				tokens = append(tokens, bashToken{text: cur.String(), start: tokStart, end: i, inSingleQ: tokInSingle})
				cur.Reset()
				inTok = false
				tokInSingle = false
				// Once a redirection filename token finishes, subsequent words are normal args.
				if isRedirTarget && len(tokens) > 0 {
					isRedirTarget = false
				}
			}
			continue
		}
		if !inTok {
			tokStart = i
			inTok = true
			tokInSingle = false
		}
		cur.WriteRune(r)
	}
	if inTok {
		tokens = append(tokens, bashToken{text: cur.String(), start: tokStart, end: cursor, inSingleQ: tokInSingle})
	}
	trailingSpace := cursor > segStart && !inTok && quote == 0 && (runes[cursor-1] == ' ' || runes[cursor-1] == '\t' || runes[cursor-1] == '>')
	return tokens, trailingSpace, isRedirTarget
}

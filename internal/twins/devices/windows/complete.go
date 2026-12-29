package windows

import (
	"context"
	"sort"
	"strings"

	"github.com/dustinnoe/simverse/internal/sshserver"
)

var cmdBuiltinCommands = []string{
	"cat", "cd", "certutil", "chdir", "cls", "copy", "del", "dir", "dism",
	"echo", "erase", "exit", "findstr", "help", "hostname", "ipconfig",
	"ls", "md", "mkdir", "more", "move", "net", "netstat", "powershell",
	"pwd", "quit", "rd", "reg", "ren", "rename", "rmdir", "sc", "set",
	"ssh", "systeminfo", "tasklist", "type", "ver", "wevtutil", "where",
	"whoami", "wmic",
}

var psCommands = []string{
	"Add-WindowsCapability",
	"ConvertTo-Json",
	"Format-List",
	"Format-Table",
	"Get-AppxPackage",
	"Get-AuthenticodeSignature",
	"Get-ChildItem",
	"Get-CimInstance",
	"Get-Content",
	"Get-FileHash",
	"Get-HotFix",
	"Get-ItemProperty",
	"Get-LocalGroup",
	"Get-LocalGroupMember",
	"Get-LocalUser",
	"Get-MpComputerStatus",
	"Get-Process",
	"Get-ScheduledTask",
	"Get-Service",
	"Get-SmbServerConfiguration",
	"Get-WinEvent",
	"Get-WindowsCapability",
	"Get-WmiObject",
	"Out-File",
	"Out-String",
	"Remove-WindowsCapability",
	"Select-Object",
	"Select-String",
	"Start-Service",
	"Stop-Service",
	"Test-Path",
	"Write-Output",
	// Common aliases & hybrid commands
	"cat", "cd", "cls", "dir", "echo", "exit", "fl", "ft", "gc", "gci",
	"gp", "gps", "gsv", "gwmi", "hostname", "ls", "ps", "pwd", "select",
	"sls", "whoami",
}

var psCmdletParams = map[string][]string{
	"get-childitem":             {"-File", "-Filter", "-Include", "-Path", "-Recurse"},
	"gci":                       {"-File", "-Filter", "-Include", "-Path", "-Recurse"},
	"dir":                       {"-File", "-Filter", "-Include", "-Path", "-Recurse"},
	"ls":                        {"-File", "-Filter", "-Include", "-Path", "-Recurse"},
	"get-content":               {"-Path"},
	"gc":                        {"-Path"},
	"cat":                       {"-Path"},
	"test-path":                 {"-Path"},
	"get-filehash":              {"-Algorithm", "-Path"},
	"get-authenticodesignature": {"-FilePath", "-Path"},
	"get-itemproperty":          {"-Name", "-Path"},
	"gp":                        {"-Name", "-Path"},
	"get-appxpackage":           {"-Name"},
	"get-service":               {"-Name"},
	"gsv":                       {"-Name"},
	"start-service":             {"-Name"},
	"stop-service":              {"-Name"},
	"get-windowscapability":     {"-Name", "-Online"},
	"add-windowscapability":     {"-Name", "-Online"},
	"remove-windowscapability":  {"-Name", "-Online"},
	"get-ciminstance":           {"-Class", "-ClassName"},
	"get-wmiobject":             {"-Class", "-ClassName"},
	"gwmi":                      {"-Class", "-ClassName"},
	"get-localgroupmember":      {"-Group", "-Name"},
	"get-process":               {"-Name"},
	"gps":                       {"-Name"},
	"ps":                        {"-Name"},
	"get-scheduledtask":         {"-TaskName"},
	"get-winevent":              {"-LogName"},
	"select-object":             {"-ExpandProperty", "-Property"},
	"select":                    {"-ExpandProperty", "-Property"},
	"select-string":             {"-Pattern"},
	"sls":                       {"-Pattern"},
	"out-file":                  {"-FilePath"},
}

type winTok struct {
	text      string
	start     int // rune index in full line (includes opening quote if quoted)
	end       int
	quoteChar rune
}

func (s *winSSHSession) isPowerShell() bool {
	return strings.EqualFold(s.defaultShell, "powershell")
}

func (s *winSSHSession) InteractiveProfile() sshserver.InteractiveProfile {
	return sshserver.InteractiveProfile{
		Mode:            sshserver.CompletionCycle,
		CtrlSpaceLists:  s.isPowerShell(),
		BellOnAmbiguous: true,
	}
}

func (s *winSSHSession) Complete(ctx context.Context, line string, cursor int) sshserver.CompletionResult {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if s.isPowerShell() {
		return s.completePowerShell(&st, line, cursor)
	}
	return s.completeCmd(&st, line, cursor)
}

func (s *winSSHSession) completeCmd(st *WindowsState, line string, cursor int) sshserver.CompletionResult {
	runes := []rune(line)
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(runes) {
		cursor = len(runes)
	}

	segStart := findLastWinSegmentStart(runes[:cursor], false)
	tokens, trailingSpace, isRedir := tokenizeWinSegment(runes, segStart, cursor)

	var prior []winTok
	var active winTok
	if trailingSpace || len(tokens) == 0 {
		prior = tokens
		active = winTok{start: cursor, end: cursor}
	} else {
		prior = tokens[:len(tokens)-1]
		active = tokens[len(tokens)-1]
	}

	if isRedir {
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			Candidates:      s.completeCmdPaths(st, active.text, false),
			CaseInsensitive: true,
		}
	}

	// Command position: check VFS matches first; fall back to built-in commands if non-path prefix has no VFS match.
	if len(prior) == 0 {
		vfsCands := s.completeCmdPaths(st, active.text, false)
		if len(vfsCands) > 0 || active.text == "" || strings.ContainsAny(active.text, `\/:`) {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      vfsCands,
				CaseInsensitive: true,
			}
		}
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			Candidates:      matchCaseInsensitiveList(cmdBuiltinCommands, active.text),
			CaseInsensitive: true,
		}
	}

	cmd := strings.ToLower(strings.TrimSuffix(prior[0].text, ".exe"))
	if idx := strings.LastIndexAny(cmd, `\/`); idx >= 0 {
		cmd = cmd[idx+1:]
	}
	argsBefore := prior[1:]

	switch cmd {
	case "cd", "chdir", "rmdir", "rd":
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			Candidates:      s.completeCmdPaths(st, active.text, true),
			CaseInsensitive: true,
		}

	case "sc":
		if len(argsBefore) == 0 {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList([]string{"qc", "query", "start", "stop"}, active.text),
				CaseInsensitive: true,
			}
		}
		if len(argsBefore) == 1 {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList(winServiceNames(st), active.text),
				CaseInsensitive: true,
			}
		}

	case "net":
		if len(argsBefore) == 0 {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList([]string{"accounts", "localgroup", "share", "start", "user"}, active.text),
				CaseInsensitive: true,
			}
		}
		if len(argsBefore) == 1 && strings.EqualFold(argsBefore[0].text, "localgroup") {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList(winGroupNames(st), active.text),
				CaseInsensitive: true,
			}
		}

	case "reg":
		if len(argsBefore) == 0 {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList([]string{"add", "query"}, active.text),
				CaseInsensitive: true,
			}
		}
		if len(argsBefore) == 1 {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      completeRegistryPaths(st, active.text, false),
				CaseInsensitive: true,
			}
		}

	case "wmic":
		if len(argsBefore) == 0 {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList([]string{"os", "product", "qfe", "service"}, active.text),
				CaseInsensitive: true,
			}
		}

	case "certutil":
		if len(argsBefore) == 0 {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList([]string{"-hashfile"}, active.text),
				CaseInsensitive: true,
			}
		}
		if len(argsBefore) == 2 {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList([]string{"MD5", "SHA1", "SHA256"}, active.text),
				CaseInsensitive: true,
			}
		}

	case "wevtutil":
		if len(argsBefore) == 0 {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList([]string{"qe", "query-events"}, active.text),
				CaseInsensitive: true,
			}
		}
		if len(argsBefore) == 1 {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList([]string{"Application", "Security", "Setup", "System"}, active.text),
				CaseInsensitive: true,
			}
		}

	case "whoami":
		if strings.HasPrefix(active.text, "/") || active.text == "" {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList([]string{"/all", "/groups", "/priv"}, active.text),
				CaseInsensitive: true,
			}
		}

	case "dism":
		if strings.HasPrefix(active.text, "/") || active.text == "" {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList([]string{"/get-packages", "/online"}, active.text),
				CaseInsensitive: true,
			}
		}
	}

	return sshserver.CompletionResult{
		ReplaceStart:    active.start,
		ReplaceEnd:      active.end,
		Candidates:      s.completeCmdPaths(st, active.text, false),
		CaseInsensitive: true,
	}
}

func (s *winSSHSession) completePowerShell(st *WindowsState, line string, cursor int) sshserver.CompletionResult {
	runes := []rune(line)
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(runes) {
		cursor = len(runes)
	}

	segStart := findLastWinSegmentStart(runes[:cursor], true)
	tokens, trailingSpace, isRedir := tokenizeWinSegment(runes, segStart, cursor)

	var prior []winTok
	var active winTok
	if trailingSpace || len(tokens) == 0 {
		prior = tokens
		active = winTok{start: cursor, end: cursor}
	} else {
		prior = tokens[:len(tokens)-1]
		active = tokens[len(tokens)-1]
	}

	quoteChar := active.quoteChar
	if quoteChar == 0 {
		quoteChar = '\''
	}

	if isRedir {
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			Candidates:      s.completePSPaths(st, active.text, false, quoteChar),
			CaseInsensitive: true,
		}
	}

	// Command position.
	if len(prior) == 0 {
		if strings.HasPrefix(active.text, `.\`) || strings.HasPrefix(active.text, `./`) ||
			strings.HasPrefix(active.text, `..\`) || strings.ContainsAny(active.text, `\/:`) {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      s.completePSPaths(st, active.text, false, quoteChar),
				CaseInsensitive: true,
			}
		}
		cands := matchCaseInsensitiveList(psCommands, active.text)
		if len(cands) > 0 {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      cands,
				CaseInsensitive: true,
			}
		}
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			Candidates:      s.completePSPaths(st, active.text, false, quoteChar),
			CaseInsensitive: true,
		}
	}

	cmd := strings.ToLower(prior[0].text)
	argsBefore := prior[1:]

	// Parameter completion (-Param).
	if strings.HasPrefix(active.text, "-") {
		if params, ok := psCmdletParams[cmd]; ok {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList(params, active.text),
				CaseInsensitive: true,
			}
		}
	}

	prevFlag := ""
	if len(argsBefore) > 0 && strings.HasPrefix(argsBefore[len(argsBefore)-1].text, "-") {
		prevFlag = strings.ToLower(argsBefore[len(argsBefore)-1].text)
	}

	switch cmd {
	case "cd", "chdir", "set-location", "sl":
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			Candidates:      s.completePSPaths(st, active.text, true, quoteChar),
			CaseInsensitive: true,
		}

	case "get-service", "gsv", "start-service", "stop-service":
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			Candidates:      matchCaseInsensitiveList(winServiceNames(st), active.text),
			CaseInsensitive: true,
		}

	case "get-process", "gps", "ps":
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			Candidates:      matchCaseInsensitiveList(winProcessNames(st), active.text),
			CaseInsensitive: true,
		}

	case "get-localgroupmember":
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			Candidates:      matchCaseInsensitiveList(winGroupNames(st), active.text),
			CaseInsensitive: true,
		}

	case "get-scheduledtask":
		names := make([]string, 0, len(st.ScheduledTasks))
		for _, task := range st.ScheduledTasks {
			if task.TaskName != "" {
				names = append(names, task.TaskName)
			}
		}
		sort.Strings(names)
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			Candidates:      matchCaseInsensitiveList(names, active.text),
			CaseInsensitive: true,
		}

	case "get-filehash":
		if prevFlag == "-algorithm" {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      matchCaseInsensitiveList([]string{"MD5", "SHA1", "SHA256"}, active.text),
				CaseInsensitive: true,
			}
		}

	case "get-winevent":
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			Candidates:      matchCaseInsensitiveList([]string{"Application", "Security", "Setup", "System"}, active.text),
			CaseInsensitive: true,
		}

	case "get-ciminstance", "get-wmiobject", "gwmi":
		classes := []string{
			"Win32_ComputerSystem",
			"Win32_LogicalDisk",
			"Win32_OperatingSystem",
			"Win32_Process",
			"Win32_Product",
			"Win32_QuickFixEngineering",
			"Win32_Service",
		}
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			Candidates:      matchCaseInsensitiveList(classes, active.text),
			CaseInsensitive: true,
		}

	case "get-windowscapability", "add-windowscapability", "remove-windowscapability":
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			Candidates:      matchCaseInsensitiveList([]string{"OpenSSH.Server~~~~0.0.1.0"}, active.text),
			CaseInsensitive: true,
		}

	case "get-itemproperty", "gp", "test-path":
		upper := strings.ToUpper(active.text)
		if strings.HasPrefix(upper, "HK") {
			return sshserver.CompletionResult{
				ReplaceStart:    active.start,
				ReplaceEnd:      active.end,
				Candidates:      completeRegistryPaths(st, active.text, true),
				CaseInsensitive: true,
			}
		}
	}

	return sshserver.CompletionResult{
		ReplaceStart:    active.start,
		ReplaceEnd:      active.end,
		Candidates:      s.completePSPaths(st, active.text, false, quoteChar),
		CaseInsensitive: true,
	}
}

func (s *winSSHSession) completeCmdPaths(st *WindowsState, typed string, dirsOnly bool) []sshserver.CompletionCandidate {
	normTyped := strings.ReplaceAll(typed, "/", `\`)
	dirPrefix, basePrefix, resolveDir := splitWinTypedPath(st, s.cwd, normTyped)
	children, err := st.ListDir(resolveDir, "*")
	if err != nil {
		return nil
	}
	lowBase := strings.ToLower(basePrefix)
	var out []sshserver.CompletionCandidate
	for _, n := range children {
		if dirsOnly && !n.IsDir {
			continue
		}
		name := BaseWinName(n.Path)
		if !strings.HasPrefix(strings.ToLower(name), lowBase) {
			continue
		}
		full := dirPrefix + name
		display := full
		if strings.ContainsRune(full, ' ') {
			full = `"` + full + `"`
		}
		out = append(out, sshserver.CompletionCandidate{
			Value:   full,
			Display: display,
		})
	}
	return out
}

func (s *winSSHSession) completePSPaths(st *WindowsState, typed string, dirsOnly bool, quoteChar rune) []sshserver.CompletionCandidate {
	normTyped := strings.ReplaceAll(typed, "/", `\`)
	dirPrefix, basePrefix, resolveDir := splitWinTypedPath(st, s.cwd, normTyped)

	// PowerShell formats bare relative paths with leading ".\"
	if dirPrefix == "" && !strings.HasPrefix(normTyped, `\`) && !(len(normTyped) >= 2 && normTyped[1] == ':') {
		dirPrefix = `.\`
	}

	children, err := st.ListDir(resolveDir, "*")
	if err != nil {
		return nil
	}
	lowBase := strings.ToLower(basePrefix)
	var out []sshserver.CompletionCandidate
	for _, n := range children {
		if dirsOnly && !n.IsDir {
			continue
		}
		name := BaseWinName(n.Path)
		if !strings.HasPrefix(strings.ToLower(name), lowBase) {
			continue
		}
		full := dirPrefix + name
		if n.IsDir {
			full += `\`
		}
		display := name
		if n.IsDir {
			display += `\`
		}
		val := full
		if strings.ContainsRune(val, ' ') {
			q := string(quoteChar)
			val = q + val + q
		}
		out = append(out, sshserver.CompletionCandidate{
			Value:   val,
			Display: display,
		})
	}
	return out
}

func splitWinTypedPath(st *WindowsState, cwd, normTyped string) (dirPrefix, basePrefix, resolveDir string) {
	// Handle drive root like "C:" without trailing backslash.
	if len(normTyped) == 2 && normTyped[1] == ':' {
		drive := strings.ToUpper(normTyped[:1]) + `:\`
		return drive, "", drive
	}
	if idx := strings.LastIndexByte(normTyped, '\\'); idx >= 0 {
		dirPart := normTyped[:idx+1]
		basePrefix = normTyped[idx+1:]
		resolved, _ := ResolveWinPath(cwd, dirPart)
		if node, ok := st.GetNode(resolved); ok {
			resolved = node.Path
		}
		// Preserve canonical drive/directory casing when user typed an absolute path.
		if len(dirPart) >= 2 && dirPart[1] == ':' {
			if !strings.HasSuffix(resolved, `\`) {
				dirPrefix = resolved + `\`
			} else {
				dirPrefix = resolved
			}
		} else {
			dirPrefix = dirPart
		}
		return dirPrefix, basePrefix, resolved
	}
	resolved, _ := NormalizeWinPath(cwd)
	return "", normTyped, resolved
}

func completeRegistryPaths(st *WindowsState, typed string, psStyle bool) []sshserver.CompletionCandidate {
	norm := strings.ReplaceAll(typed, "/", `\`)
	hives := []string{"HKLM", "HKCU"}
	if psStyle {
		hives = []string{`HKLM:\`, `HKCU:\`}
	}
	if !strings.Contains(norm, `\`) {
		low := strings.ToLower(norm)
		var out []sshserver.CompletionCandidate
		for _, h := range hives {
			if strings.HasPrefix(strings.ToLower(h), low) {
				val := h
				if !psStyle {
					val += `\`
				}
				out = append(out, sshserver.CompletionCandidate{Value: val})
			}
		}
		return out
	}

	idx := strings.LastIndexByte(norm, '\\')
	parentTyped := norm[:idx]
	basePrefix := norm[idx+1:]
	queryParent := parentTyped
	if strings.HasSuffix(queryParent, ":") {
		queryParent = strings.TrimSuffix(queryParent, ":")
	}
	subkeys, ok := st.RegListSubkeys(queryParent)
	if !ok {
		return nil
	}
	dispParent, _ := NormalizeRegPath(queryParent)
	if psStyle {
		if bIdx := strings.IndexByte(dispParent, '\\'); bIdx >= 0 {
			dispParent = dispParent[:bIdx] + `:\` + dispParent[bIdx+1:]
		} else {
			dispParent += ":"
		}
	}
	lowBase := strings.ToLower(basePrefix)
	var out []sshserver.CompletionCandidate
	for _, sk := range subkeys {
		if !strings.HasPrefix(strings.ToLower(sk), lowBase) {
			continue
		}
		full := dispParent + `\` + sk
		val := full
		if strings.ContainsRune(val, ' ') {
			if psStyle {
				val = `'` + val + `'`
			} else {
				val = `"` + val + `"`
			}
		}
		out = append(out, sshserver.CompletionCandidate{
			Value:   val,
			Display: sk,
		})
	}
	return out
}

func winServiceNames(st *WindowsState) []string {
	out := make([]string, 0, len(st.Services))
	for _, svc := range st.Services {
		out = append(out, svc.Name)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out
}

func winProcessNames(st *WindowsState) []string {
	seen := make(map[string]bool)
	var out []string
	for _, p := range st.Processes {
		name := strings.TrimSuffix(p.Name, ".exe")
		low := strings.ToLower(name)
		if !seen[low] {
			seen[low] = true
			out = append(out, name)
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out
}

func winGroupNames(st *WindowsState) []string {
	seen := map[string]string{
		"administrators":          "Administrators",
		"guests":                  "Guests",
		"remote desktop users":    "Remote Desktop Users",
		"remote management users": "Remote Management Users",
		"users":                   "Users",
	}
	for _, u := range st.Users {
		for _, g := range u.Groups {
			low := strings.ToLower(g)
			if _, ok := seen[low]; !ok {
				seen[low] = g
			}
		}
	}
	out := make([]string, 0, len(seen))
	for _, v := range seen {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out
}

func matchCaseInsensitiveList(items []string, prefix string) []sshserver.CompletionCandidate {
	low := strings.ToLower(prefix)
	var out []sshserver.CompletionCandidate
	for _, it := range items {
		if strings.HasPrefix(strings.ToLower(it), low) {
			val := it
			if strings.ContainsRune(val, ' ') {
				val = `"` + val + `"`
			}
			out = append(out, sshserver.CompletionCandidate{
				Value:   val,
				Display: it,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Display) < strings.ToLower(out[j].Display)
	})
	return out
}

func findLastWinSegmentStart(runes []rune, isPS bool) int {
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
		if r == '"' || r == '\'' {
			quote = r
			continue
		}
		if r == '|' {
			start = i + 1
			continue
		}
		if isPS && r == ';' {
			start = i + 1
			continue
		}
		if !isPS && r == '&' {
			if i > 0 && runes[i-1] == '>' {
				continue
			}
			if i+1 < len(runes) && runes[i+1] == '&' {
				start = i + 2
				i++
			} else {
				start = i + 1
			}
		}
	}
	return start
}

func tokenizeWinSegment(runes []rune, segStart, cursor int) ([]winTok, bool, bool) {
	var tokens []winTok
	var cur strings.Builder
	var quote rune
	inTok := false
	tokStart := segStart
	tokQuote := rune(0)
	isRedir := false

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
		if r == '"' || r == '\'' {
			if !inTok {
				tokStart = i
				inTok = true
				tokQuote = r
			}
			quote = r
			continue
		}
		if r == '>' {
			if inTok {
				tokens = append(tokens, winTok{text: cur.String(), start: tokStart, end: i, quoteChar: tokQuote})
				cur.Reset()
				inTok = false
				tokQuote = 0
			}
			if i+1 < cursor && runes[i+1] == '>' {
				i++
			}
			isRedir = true
			continue
		}
		if r == ' ' || r == '\t' {
			if inTok {
				tokens = append(tokens, winTok{text: cur.String(), start: tokStart, end: i, quoteChar: tokQuote})
				cur.Reset()
				inTok = false
				tokQuote = 0
				if isRedir && len(tokens) > 0 {
					isRedir = false
				}
			}
			continue
		}
		if !inTok {
			tokStart = i
			inTok = true
			tokQuote = 0
		}
		cur.WriteRune(r)
	}
	if inTok {
		tokens = append(tokens, winTok{text: cur.String(), start: tokStart, end: cursor, quoteChar: tokQuote})
	}
	trailingSpace := cursor > segStart && !inTok && quote == 0 && (runes[cursor-1] == ' ' || runes[cursor-1] == '\t' || runes[cursor-1] == '>')
	return tokens, trailingSpace, isRedir
}

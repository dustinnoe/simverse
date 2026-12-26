package windows

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"
)

// CmdResult captures the structured output of executing a Windows cmd.exe or PowerShell command.
type CmdResult struct {
	Stdout         string
	Stderr         string
	ExitCode       uint32
	NewCWD         string
	ExitSession    bool
	ServiceChanged bool
}

// ExecuteCommand executes a Windows command line (cmd.exe or PowerShell) against the twin's live state,
// handling environment variable expansion, stdout/stderr file redirection (> / >> / 2>&1), and chaining.
func (t *Twin) ExecuteCommand(ctx context.Context, user, cwd, rawCmd string) CmdResult {
	if cwd == "" {
		if user != "" {
			cwd = `C:\Users\` + user
		} else {
			cwd = `C:\Windows\System32`
		}
	}
	if user == "" {
		user = "Administrator"
	}

	line := strings.TrimSpace(rawCmd)
	if line == "" {
		return CmdResult{NewCWD: cwd}
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	res := t.execLineLocked(ctx, &st, user, cwd, line)
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	if res.ServiceChanged {
		t.notifyServiceChange()
	}
	return res
}

func (t *Twin) execLineLocked(ctx context.Context, st *WindowsState, user, cwd, line string) CmdResult {
	// Expand Windows %ENV% variables before parsing.
	line = expandWindowsEnv(st, user, line)

	// Unwrap leading `cmd.exe /c ...` or `cmd /c ...` (common in svcctl, WMI & SSH exec).
	line = unwrapCmdWrapper(line)

	// Split chained commands on top-level `&&` or `&` (outside quotes, braces, and `2>&1`) BEFORE
	// parsing redirection so remote execution chains like
	// `<cmd> > C:\Windows\TEMP\x.TMP 2>&1 & ren C:\Windows\TEMP\x.TMP x.TXT`
	// redirect segment 1 to the .TMP file and then rename/move it in segment 2.
	segments := splitCmdChain(line)
	if len(segments) > 1 {
		var allOut, allErr strings.Builder
		curCWD := cwd
		var lastCode uint32
		var svcChanged, exitSess bool
		for _, seg := range segments {
			segCmd, redirFile, redirAppend, mergeStderr := parseRedirection(seg.cmd)
			r := t.execSingleLocked(ctx, st, user, curCWD, segCmd)
			r = applyRedirection(st, r.NewCWD, r, redirFile, redirAppend, mergeStderr)
			if r.Stdout != "" {
				if allOut.Len() > 0 && !strings.HasSuffix(allOut.String(), "\n") {
					allOut.WriteString("\r\n")
				}
				allOut.WriteString(r.Stdout)
			}
			if r.Stderr != "" {
				if allErr.Len() > 0 && !strings.HasSuffix(allErr.String(), "\n") {
					allErr.WriteString("\r\n")
				}
				allErr.WriteString(r.Stderr)
			}
			curCWD = r.NewCWD
			lastCode = r.ExitCode
			svcChanged = svcChanged || r.ServiceChanged
			exitSess = exitSess || r.ExitSession
			if exitSess || (seg.op == "&&" && r.ExitCode != 0) {
				break
			}
		}
		return CmdResult{
			Stdout:         allOut.String(),
			Stderr:         allErr.String(),
			ExitCode:       lastCode,
			NewCWD:         curCWD,
			ExitSession:    exitSess,
			ServiceChanged: svcChanged,
		}
	}

	cmdPart, redirFile, redirAppend, mergeStderr := parseRedirection(line)
	res := t.execSingleLocked(ctx, st, user, cwd, cmdPart)
	return applyRedirection(st, res.NewCWD, res, redirFile, redirAppend, mergeStderr)
}

func applyRedirection(st *WindowsState, cwd string, res CmdResult, redirFile string, appendMode, mergeStderr bool) CmdResult {
	if redirFile == "" {
		return res
	}
	targetDisp, _ := ResolveWinPath(cwd, redirFile)
	content := res.Stdout
	if mergeStderr && res.Stderr != "" {
		if content != "" && !strings.HasSuffix(content, "\n") {
			content += "\r\n"
		}
		content += res.Stderr
		res.Stderr = ""
	}
	if appendMode {
		if existing, ok := st.GetNode(targetDisp); ok && !existing.IsDir {
			content = string(existing.NodeBytes()) + content
		}
	}
	st.PutFile(targetDisp, []byte(content))
	res.Stdout = ""
	return res
}

func (t *Twin) execSingleLocked(ctx context.Context, st *WindowsState, user, cwd, line string) CmdResult {
	_ = ctx
	line = strings.TrimSpace(line)
	if line == "" {
		return CmdResult{NewCWD: cwd}
	}

	// Check for PowerShell invocation: `powershell.exe ...` / `powershell ...` / `pwsh ...`
	if looksLikePowerShellInvocation(line) {
		psScript, err := extractPowerShellScript(line)
		if err != nil {
			return CmdResult{Stderr: err.Error(), ExitCode: 1, NewCWD: cwd}
		}
		return t.execPowerShellLocked(st, user, cwd, psScript)
	}

	// Direct PowerShell cmdlet invocation (when user's SSH shell is PowerShell or direct cmdlet call).
	if looksLikePowerShellCmdlet(line) {
		return t.execPowerShellLocked(st, user, cwd, line)
	}

	args := tokenizeWinArgs(line)
	if len(args) == 0 {
		return CmdResult{NewCWD: cwd}
	}
	rawCmdToken := strings.ToLower(strings.TrimSuffix(args[0], ".exe"))
	// Support Windows cmd.exe shorthand without spaces: `cd..`, `cd\`, `cd\Windows`, `cd/d`.
	if strings.HasPrefix(rawCmdToken, "cd") && len(rawCmdToken) > 2 && (rawCmdToken[2] == '.' || rawCmdToken[2] == '\\' || rawCmdToken[2] == '/') {
		suffix := args[0][2:]
		args = append([]string{"cd", suffix}, args[1:]...)
		rawCmdToken = "cd"
	}
	cmd := rawCmdToken
	// Handle full path binary invocations like C:\Windows\System32\whoami.exe
	if idx := strings.LastIndexAny(cmd, `\/`); idx >= 0 {
		cmd = cmd[idx+1:]
	}
	rest := args[1:]

	// Drive switch (e.g., `C:`).
	if len(cmd) == 2 && cmd[1] == ':' && ((cmd[0] >= 'a' && cmd[0] <= 'z') || (cmd[0] >= 'A' && cmd[0] <= 'Z')) {
		if strings.EqualFold(cmd, "c:") {
			return CmdResult{NewCWD: cwd}
		}
		return CmdResult{Stderr: "The system cannot find the drive specified.", ExitCode: 1, NewCWD: cwd}
	}

	switch cmd {
	case "exit", "quit":
		return CmdResult{NewCWD: cwd, ExitSession: true}

	case "cls", "clear":
		return CmdResult{Stdout: "\x1b[2J\x1b[H", NewCWD: cwd}

	case "pwd":
		return CmdResult{Stdout: cwd, NewCWD: cwd}

	case "help":
		return CmdResult{
			Stdout: strings.Join([]string{
				"Supported simulated Windows commands:",
				"  CD / CHDIR    Displays or changes the current directory.",
				"  CLS           Clears the screen.",
				"  COPY          Copies a file to another location.",
				"  DEL / ERASE   Deletes a file.",
				"  DIR / LS      Displays a list of files and subdirectories (/s, /b).",
				"  ECHO          Displays messages.",
				"  EXIT          Quits the command interpreter.",
				"  FINDSTR       Searches for strings in files (/s, /i, /m, /c:).",
				"  HOSTNAME      Prints the computer name.",
				"  IPCONFIG      Displays Windows IP configuration.",
				"  MKDIR / MD    Creates a directory.",
				"  MOVE          Moves or renames a file or directory.",
				"  NET           Manages users, groups, shares, accounts, and services.",
				"  NETSTAT       Displays active listening ports.",
				"  REG           Queries or modifies the simulated registry.",
				"  REN / RENAME  Renames a file or directory.",
				"  RMDIR / RD    Removes a directory (/s, /q).",
				"  SC            Queries, starts, or stops Windows services.",
				"  SET           Displays environment variables.",
				"  SYSTEMINFO    Displays OS configuration and installed hotfixes.",
				"  TASKLIST      Displays running processes.",
				"  TYPE / MORE   Displays the contents of a text file.",
				"  VER           Displays the Windows version.",
				"  WHERE         Locates files matching a pattern (/r).",
				"  WHOAMI        Displays user, group, and privilege information.",
				"  WMIC          Queries simulated WMI aliases (os, qfe, product, service).",
				"  PowerShell    Supports powershell -Command / -EncodedCommand and common Get-* cmdlets.",
			}, "\r\n"),
			NewCWD: cwd,
		}

	case "hostname":
		return CmdResult{Stdout: st.ComputerName, NewCWD: cwd}

	case "ver":
		return CmdResult{
			Stdout: fmt.Sprintf("\r\nMicrosoft Windows [Version %s]", st.OS.FullVersionString()),
			NewCWD: cwd,
		}

	case "whoami":
		return execWhoami(st, user, cwd, rest)

	case "cd", "chdir":
		return execCD(st, cwd, line, args)

	case "echo":
		rawRest := strings.TrimSpace(line[len(args[0]):])
		if strings.EqualFold(rawRest, "on") || strings.EqualFold(rawRest, "off") {
			return CmdResult{NewCWD: cwd}
		}
		return CmdResult{Stdout: rawRest, NewCWD: cwd}

	case "set":
		return execSet(st, user, cwd, rest)

	case "dir", "ls":
		return execDir(st, cwd, rest)

	case "where":
		return execWhere(st, cwd, rest)

	case "findstr":
		return execFindstr(st, cwd, rest)

	case "type", "more", "cat":
		if len(rest) == 0 {
			return CmdResult{Stderr: "The syntax of the command is incorrect.", ExitCode: 1, NewCWD: cwd}
		}
		disp, _ := ResolveWinPath(cwd, rest[0])
		node, ok := st.GetNode(disp)
		if !ok || node.IsDir {
			return CmdResult{Stderr: "The system cannot find the file specified.", ExitCode: 1, NewCWD: cwd}
		}
		return CmdResult{Stdout: string(node.NodeBytes()), NewCWD: cwd}

	case "mkdir", "md":
		if len(rest) == 0 {
			return CmdResult{Stderr: "The syntax of the command is incorrect.", ExitCode: 1, NewCWD: cwd}
		}
		disp, _ := ResolveWinPath(cwd, rest[0])
		st.EnsureDir(disp)
		return CmdResult{NewCWD: cwd}

	case "rmdir", "rd":
		return execRmdir(st, cwd, rest)

	case "del", "erase":
		return execDel(st, cwd, rest)

	case "ren", "rename":
		return execRename(st, cwd, rest, false)

	case "move":
		return execRename(st, cwd, rest, true)

	case "copy":
		if len(rest) < 2 {
			return CmdResult{Stderr: "The syntax of the command is incorrect.", ExitCode: 1, NewCWD: cwd}
		}
		srcDisp, _ := ResolveWinPath(cwd, rest[0])
		dstDisp, _ := ResolveWinPath(cwd, rest[1])
		srcNode, ok := st.GetNode(srcDisp)
		if !ok || srcNode.IsDir {
			return CmdResult{Stderr: "The system cannot find the file specified.", ExitCode: 1, NewCWD: cwd}
		}
		st.PutFile(dstDisp, srcNode.NodeBytes())
		return CmdResult{Stdout: "        1 file(s) copied.", NewCWD: cwd}

	case "certutil":
		return execCertutil(st, cwd, rest)

	case "systeminfo":
		return execSysteminfo(st, t.ip.String(), cwd)

	case "ipconfig":
		return execIPConfig(st, t.ip.String(), cwd, rest)

	case "netstat":
		return execNetstat(st, t.ip.String(), cwd)

	case "tasklist":
		return execTasklist(st, cwd)

	case "reg":
		return execReg(st, cwd, rest)

	case "sc":
		return execSC(st, cwd, rest)

	case "net":
		return execNet(st, cwd, rest)

	case "wmic":
		return execWMIC(st, cwd, rest)

	case "dism":
		return execDISM(st, cwd, rest)

	case "wevtutil":
		return execWevtutil(st, cwd, rest)

	case "ssh":
		if !st.SSH.Installed {
			return CmdResult{Stderr: "'ssh' is not recognized as an internal or external command.", ExitCode: 1, NewCWD: cwd}
		}
		return CmdResult{Stderr: st.SSH.Banner, NewCWD: cwd}

	case "java":
		if custom, ok := execCustomCLIBinary(st, cwd, args[0], cmd, rest); ok {
			return custom
		}
		for _, sw := range st.Software {
			if strings.Contains(strings.ToLower(sw.Name), "java") || strings.Contains(strings.ToLower(sw.Name), "jdk") || strings.Contains(strings.ToLower(sw.Name), "jre") {
				return CmdResult{Stderr: fmt.Sprintf("java version \"%s\"\r\nJava(TM) SE Runtime Environment", sw.Version), NewCWD: cwd}
			}
		}
		return CmdResult{Stderr: "'java' is not recognized as an internal or external command.", ExitCode: 1, NewCWD: cwd}

	default:
		if custom, ok := execCustomCLIBinary(st, cwd, args[0], cmd, rest); ok {
			return custom
		}
		return CmdResult{
			Stderr:   fmt.Sprintf("'%s' is not recognized as an internal or external command,\r\noperable program or batch file.", args[0]),
			ExitCode: 1,
			NewCWD:   cwd,
		}
	}
}

func execCustomCLIBinary(st *WindowsState, cwd, rawArg0, baseCmd string, rest []string) (CmdResult, bool) {
	argStr := strings.ToLower(strings.TrimSpace(strings.Join(rest, " ")))
	exeName := strings.ToLower(baseCmd)
	exeWithExt := exeName + ".exe"

	// 1. Host-level declarative CLI responses (`cli_responses` in scenario YAML).
	if len(st.CLIResponses) > 0 {
		bestLen := -1
		bestVal := ""
		fullInv := strings.TrimSpace(exeName + " " + argStr)
		fullInvExe := strings.TrimSpace(exeWithExt + " " + argStr)
		for pat, out := range st.CLIResponses {
			lp := strings.ToLower(strings.TrimSpace(pat))
			if lp == "" {
				continue
			}
			matched := lp == exeName || lp == exeWithExt || lp == fullInv || lp == fullInvExe
			if !matched && (strings.HasPrefix(lp, exeName+" ") || strings.HasPrefix(lp, exeWithExt+" ")) {
				sub := strings.TrimSpace(lp[strings.IndexByte(lp, ' ')+1:])
				if sub == "*" || (sub != "" && strings.Contains(argStr, sub)) {
					matched = true
				}
			}
			if matched && len(lp) > bestLen {
				bestLen = len(lp)
				bestVal = out
			}
		}
		if bestLen >= 0 {
			return CmdResult{Stdout: bestVal, NewCWD: cwd}, true
		}
	}

	// 2. Per-software declarative CLI responses (`software[].cli_responses`).
	for _, sw := range st.Software {
		if len(sw.CLIResponses) == 0 {
			continue
		}
		swExe := strings.ToLower(strings.TrimSuffix(BaseWinName(sw.PEBinary), ".exe"))
		if swExe == "" {
			swExe = strings.ToLower(strings.ReplaceAll(sw.Name, " ", ""))
		}
		if exeName != swExe {
			continue
		}
		bestLen := -1
		bestVal := ""
		for pat, out := range sw.CLIResponses {
			lp := strings.ToLower(strings.TrimSpace(pat))
			if lp == "*" || lp == "" || lp == argStr || (argStr != "" && strings.Contains(argStr, lp)) {
				score := len(lp)
				if lp == "*" {
					score = 0
				}
				if score > bestLen {
					bestLen = score
					bestVal = out
				}
			}
		}
		if bestLen >= 0 {
			return CmdResult{Stdout: bestVal, NewCWD: cwd}, true
		}
	}

	// 3. Automatic version-flag fallback for any seeded PE binary in VFS or SoftwareEntry.
	isVersionFlag := false
	for _, a := range rest {
		la := strings.ToLower(strings.TrimSpace(a))
		if la == "--version" || la == "-version" || la == "-v" || la == "/version" {
			isVersionFlag = true
			break
		}
	}
	if isVersionFlag {
		disp, _ := ResolveWinPath(cwd, rawArg0)
		if node, ok := st.GetNode(disp); ok && !node.IsDir && node.PE != nil {
			prod := node.PE.ProductName
			if prod == "" {
				prod = BaseWinName(node.Path)
			}
			ver := node.PE.ProductVersion
			if ver == "" {
				ver = node.PE.FileVersion
			}
			return CmdResult{Stdout: fmt.Sprintf("%s %s", prod, ver), NewCWD: cwd}, true
		}
		for _, sw := range st.Software {
			swExe := strings.ToLower(strings.TrimSuffix(BaseWinName(sw.PEBinary), ".exe"))
			if swExe != "" && swExe == exeName {
				return CmdResult{Stdout: fmt.Sprintf("%s %s", sw.Name, sw.Version), NewCWD: cwd}, true
			}
		}
	}

	return CmdResult{}, false
}

func execWhoami(st *WindowsState, user, cwd string, args []string) CmdResult {
	acct := fmt.Sprintf("%s\\%s", strings.ToLower(st.ComputerName), strings.ToLower(user))
	if len(args) == 0 {
		return CmdResult{Stdout: acct, NewCWD: cwd}
	}
	flag := strings.ToLower(args[0])
	switch flag {
	case "/groups":
		var b strings.Builder
		b.WriteString("GROUP INFORMATION\r\n-----------------\r\nGroup Name                             Type             SID\r\n")
		if u, ok := st.FindUser(user); ok {
			for _, g := range u.Groups {
				fmt.Fprintf(&b, "BUILTIN\\%-30s Alias            S-1-5-32-544\r\n", g)
			}
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}
	case "/priv", "/all":
		var b strings.Builder
		fmt.Fprintf(&b, "USER INFORMATION\r\n----------------\r\nUser Name      SID\r\n%s   %s-500\r\n", acct, st.MachineSID)
		if st.IsAdmin(user) {
			b.WriteString("\r\nPRIVILEGES INFORMATION\r\n----------------------\r\n")
			b.WriteString("SeDebugPrivilege              Debug programs                 Enabled\r\n")
			b.WriteString("SeImpersonatePrivilege        Impersonate a client           Enabled\r\n")
			b.WriteString("SeBackupPrivilege             Back up files and directories  Enabled\r\n")
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}
	default:
		return CmdResult{Stdout: acct, NewCWD: cwd}
	}
}

func execSet(st *WindowsState, user, cwd string, args []string) CmdResult {
	env := map[string]string{
		"COMPUTERNAME":           st.ComputerName,
		"OS":                     "Windows_NT",
		"PROCESSOR_ARCHITECTURE": archEnv(st.OS.Architecture),
		"SystemDrive":            "C:",
		"SystemRoot":             `C:\Windows`,
		"TEMP":                   `C:\Windows\Temp`,
		"TMP":                    `C:\Windows\Temp`,
		"USERDOMAIN":             st.Domain,
		"USERNAME":               user,
		"USERPROFILE":            `C:\Users\` + user,
		"windir":                 `C:\Windows`,
	}
	for k, v := range st.EnvVars {
		env[k] = v
	}
	prefix := ""
	if len(args) > 0 {
		prefix = strings.ToUpper(args[0])
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		if prefix == "" || strings.HasPrefix(strings.ToUpper(k), prefix) {
			fmt.Fprintf(&b, "%s=%s\r\n", k, env[k])
		}
	}
	return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}
}

func execCD(st *WindowsState, cwd, rawLine string, args []string) CmdResult {
	rest := args[1:]
	if len(rest) == 0 {
		return CmdResult{Stdout: cwd, NewCWD: cwd}
	}

	// Preserve unquoted spaces in directory names (e.g. `cd Program Files`), like real cmd.exe.
	target := ""
	lowerLine := strings.ToLower(strings.TrimSpace(rawLine))
	switch {
	case strings.HasPrefix(lowerLine, "chdir "):
		target = strings.TrimSpace(rawLine[len("chdir "):])
	case strings.HasPrefix(lowerLine, "cd "):
		target = strings.TrimSpace(rawLine[len("cd "):])
	default:
		target = strings.Join(rest, " ")
	}
	if len(target) >= 2 && strings.EqualFold(target[:2], "/d") && (len(target) == 2 || target[2] == ' ' || target[2] == '\t') {
		target = strings.TrimSpace(target[2:])
	}
	target = strings.Trim(target, `"`)
	if target == "" {
		return CmdResult{Stdout: cwd, NewCWD: cwd}
	}

	disp, _ := ResolveWinPath(cwd, target)
	if node, ok := st.GetNode(disp); ok && node.IsDir {
		return CmdResult{NewCWD: node.Path}
	}
	return CmdResult{Stderr: "The system cannot find the path specified.", ExitCode: 1, NewCWD: cwd}
}

func execRmdir(st *WindowsState, cwd string, args []string) CmdResult {
	recursive := false
	target := ""
	for _, a := range args {
		low := strings.ToLower(a)
		if low == "/s" {
			recursive = true
		} else if low == "/q" {
			// quiet flag accepted
		} else if !strings.HasPrefix(a, "/") && target == "" {
			target = a
		}
	}
	if target == "" {
		return CmdResult{Stderr: "The syntax of the command is incorrect.", ExitCode: 1, NewCWD: cwd}
	}
	disp, _ := ResolveWinPath(cwd, target)
	node, ok := st.GetNode(disp)
	if !ok {
		return CmdResult{Stderr: "The system cannot find the file specified.", ExitCode: 1, NewCWD: cwd}
	}
	if !node.IsDir {
		return CmdResult{Stderr: "The directory name is invalid.", ExitCode: 1, NewCWD: cwd}
	}
	if !recursive {
		children, _ := st.ListDir(disp, "*")
		if len(children) > 0 {
			return CmdResult{Stderr: "The directory is not empty.", ExitCode: 1, NewCWD: cwd}
		}
	}
	if err := st.DeleteNode(disp); err != nil {
		return CmdResult{Stderr: "The system cannot find the path specified.", ExitCode: 1, NewCWD: cwd}
	}
	return CmdResult{NewCWD: cwd}
}

func execRename(st *WindowsState, cwd string, args []string, allowMove bool) CmdResult {
	filtered := make([]string, 0, len(args))
	for _, a := range args {
		if allowMove && (strings.EqualFold(a, "/y") || strings.EqualFold(a, "/-y")) {
			continue
		}
		filtered = append(filtered, a)
	}
	if len(filtered) < 2 {
		return CmdResult{Stderr: "The syntax of the command is incorrect.", ExitCode: 1, NewCWD: cwd}
	}
	srcDisp, _ := ResolveWinPath(cwd, filtered[0])
	srcNode, ok := st.GetNode(srcDisp)
	if !ok {
		return CmdResult{Stderr: "The system cannot find the file specified.", ExitCode: 1, NewCWD: cwd}
	}
	dstArg := filtered[1]
	var dstDisp string
	if !allowMove && !strings.ContainsAny(dstArg, `\/:`) {
		parent, _ := ParentWinPath(srcDisp)
		dstDisp, _ = ResolveWinPath(parent, dstArg)
	} else {
		dstDisp, _ = ResolveWinPath(cwd, dstArg)
		if allowMove {
			if dstNode, exists := st.GetNode(dstDisp); exists && dstNode.IsDir {
				dstDisp, _ = ResolveWinPath(dstNode.Path, BaseWinName(srcNode.Path))
			}
		}
	}
	if err := st.RenameNode(srcDisp, dstDisp, allowMove); err != nil {
		return CmdResult{Stderr: "A duplicate file name exists, or the file cannot be found.", ExitCode: 1, NewCWD: cwd}
	}
	if allowMove {
		if srcNode.IsDir {
			return CmdResult{Stdout: "        1 dir(s) moved.", NewCWD: cwd}
		}
		return CmdResult{Stdout: "        1 file(s) moved.", NewCWD: cwd}
	}
	return CmdResult{NewCWD: cwd}
}

func execDir(st *WindowsState, cwd string, args []string) CmdResult {
	recursive := false
	bare := false
	target := ""
	for _, a := range args {
		low := strings.ToLower(a)
		switch {
		case low == "/s":
			recursive = true
		case low == "/b":
			bare = true
		case strings.HasPrefix(low, "/a"), strings.HasPrefix(low, "/o"), low == "/q":
			// accepted flags
		default:
			if target == "" {
				target = a
			}
		}
	}

	rootPath := cwd
	pattern := "*"
	explicitWildcard := false
	if target != "" {
		if strings.ContainsAny(target, "*?") {
			explicitWildcard = true
			// Split into directory + wildcard pattern (e.g., C:\*.jar or C:\opt\*.dll)
			cleaned := strings.ReplaceAll(target, "/", `\`)
			idx := strings.LastIndex(cleaned, `\`)
			if idx >= 0 {
				dirPart := cleaned[:idx+1]
				pattern = cleaned[idx+1:]
				rootPath, _ = ResolveWinPath(cwd, dirPart)
			} else {
				pattern = cleaned
			}
		} else {
			disp, _ := ResolveWinPath(cwd, target)
			if node, ok := st.GetNode(disp); ok {
				if node.IsDir {
					rootPath = node.Path
				} else {
					rootPath, _ = ParentWinPath(node.Path)
					pattern = BaseWinName(node.Path)
					explicitWildcard = true
				}
			} else {
				return CmdResult{Stderr: "File Not Found", ExitCode: 1, NewCWD: cwd}
			}
		}
	}

	rootNode, rootOK := st.GetNode(rootPath)
	if !rootOK {
		return CmdResult{Stderr: "File Not Found", ExitCode: 1, NewCWD: cwd}
	}

	nodes := st.WalkFiles(rootPath, pattern, recursive, false)
	if len(nodes) == 0 {
		if explicitWildcard || recursive || !rootNode.IsDir {
			return CmdResult{Stderr: "File Not Found", ExitCode: 1, NewCWD: cwd}
		}
		if bare {
			return CmdResult{NewCWD: cwd}
		}
	}

	var b strings.Builder
	if bare {
		for _, n := range nodes {
			if recursive {
				fmt.Fprintf(&b, "%s\r\n", n.Path)
			} else {
				fmt.Fprintf(&b, "%s\r\n", BaseWinName(n.Path))
			}
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}
	}

	fmt.Fprintf(&b, " Volume in drive C has no label.\r\n Directory of %s\r\n\r\n", rootPath)
	fileCount := 0
	dirCount := 0
	var totalBytes int64
	if !recursive && !explicitWildcard && len(rootPath) > 3 {
		ts := rootNode.ModTime.Format("01/02/2006  03:04 PM")
		fmt.Fprintf(&b, "%s    <DIR>          .\r\n", ts)
		fmt.Fprintf(&b, "%s    <DIR>          ..\r\n", ts)
		dirCount += 2
	}
	for _, n := range nodes {
		ts := n.ModTime.Format("01/02/2006  03:04 PM")
		name := BaseWinName(n.Path)
		if recursive {
			name = n.Path
		}
		if n.IsDir {
			dirCount++
			fmt.Fprintf(&b, "%s    <DIR>          %s\r\n", ts, name)
		} else {
			fileCount++
			sz := int64(len(n.NodeBytes()))
			totalBytes += sz
			fmt.Fprintf(&b, "%s    %14d %s\r\n", ts, sz, name)
		}
	}
	fmt.Fprintf(&b, "               %d File(s) %14d bytes\r\n               %d Dir(s)", fileCount, totalBytes, dirCount)
	return CmdResult{Stdout: b.String(), NewCWD: cwd}
}

func execWhere(st *WindowsState, cwd string, args []string) CmdResult {
	root := `C:\Windows\System32`
	recursive := false
	pattern := ""
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], "/r") && i+1 < len(args) {
			recursive = true
			root, _ = ResolveWinPath(cwd, args[i+1])
			i++
		} else if pattern == "" {
			pattern = args[i]
		}
	}
	if pattern == "" {
		return CmdResult{Stderr: "ERROR: Invalid syntax.", ExitCode: 1, NewCWD: cwd}
	}
	nodes := st.WalkFiles(root, pattern, recursive, true)
	if len(nodes) == 0 {
		return CmdResult{Stderr: "INFO: Could not find files for the given pattern(s).", ExitCode: 1, NewCWD: cwd}
	}
	var b strings.Builder
	for _, n := range nodes {
		fmt.Fprintf(&b, "%s\r\n", n.Path)
	}
	return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}
}

func execFindstr(st *WindowsState, cwd string, args []string) CmdResult {
	recursive := false
	caseInsensitive := false
	namesOnly := false
	needle := ""
	target := ""

	for _, a := range args {
		low := strings.ToLower(a)
		switch {
		case low == "/s":
			recursive = true
		case low == "/i":
			caseInsensitive = true
		case low == "/m":
			namesOnly = true
		case strings.HasPrefix(low, "/c:"):
			needle = a[3:]
		case strings.HasPrefix(low, "/"):
			// ignore other flags like /n, /p
		default:
			if needle == "" {
				needle = a
			} else if target == "" {
				target = a
			}
		}
	}
	if needle == "" {
		return CmdResult{Stderr: "FINDSTR: Bad command line", ExitCode: 1, NewCWD: cwd}
	}

	root := cwd
	pattern := "*"
	if target != "" {
		cleaned := strings.ReplaceAll(target, "/", `\`)
		if strings.ContainsAny(cleaned, "*?") {
			if idx := strings.LastIndex(cleaned, `\`); idx >= 0 {
				root, _ = ResolveWinPath(cwd, cleaned[:idx+1])
				pattern = cleaned[idx+1:]
			} else {
				pattern = cleaned
			}
		} else {
			disp, _ := ResolveWinPath(cwd, cleaned)
			if node, ok := st.GetNode(disp); ok {
				if node.IsDir {
					root = node.Path
				} else {
					root, _ = ParentWinPath(node.Path)
					pattern = BaseWinName(node.Path)
				}
			}
		}
	}

	nodes := st.WalkFiles(root, pattern, recursive, true)
	var b strings.Builder
	found := false
	for _, n := range nodes {
		matches := searchNodeContent(n, needle, caseInsensitive)
		if len(matches) == 0 {
			continue
		}
		found = true
		if namesOnly {
			fmt.Fprintf(&b, "%s\r\n", n.Path)
		} else {
			for _, m := range matches {
				fmt.Fprintf(&b, "%s:%s\r\n", n.Path, m)
			}
		}
	}
	if !found {
		return CmdResult{ExitCode: 1, NewCWD: cwd}
	}
	return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}
}

// searchNodeContent searches a VFS file (including inside ZIP/JAR entries!) for needle.
func searchNodeContent(n *VFSNode, needle string, caseInsensitive bool) []string {
	raw := n.NodeBytes()
	if len(raw) == 0 {
		return nil
	}
	check := func(haystack string) bool {
		if caseInsensitive {
			return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
		}
		return strings.Contains(haystack, needle)
	}

	// If this is a ZIP/JAR file (PK\x03\x04), search entry names and entry contents too!
	if len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K' && raw[2] == 0x03 && raw[3] == 0x04 {
		if zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw))); err == nil {
			var hits []string
			for _, f := range zr.File {
				if check(f.Name) {
					hits = append(hits, f.Name)
					continue
				}
				if rc, err := f.Open(); err == nil {
					content, _ := io.ReadAll(io.LimitReader(rc, 64*1024))
					_ = rc.Close()
					if check(string(content)) {
						hits = append(hits, f.Name+": "+strings.TrimSpace(string(content)))
					}
				}
			}
			if len(hits) > 0 {
				return hits
			}
		}
	}

	var hits []string
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if check(line) {
			hits = append(hits, line)
		}
	}
	return hits
}

func execDel(st *WindowsState, cwd string, args []string) CmdResult {
	target := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "/") {
			target = a
			break
		}
	}
	if target == "" {
		return CmdResult{Stderr: "The syntax of the command is incorrect.", ExitCode: 1, NewCWD: cwd}
	}
	disp, _ := ResolveWinPath(cwd, target)
	if err := st.DeleteNode(disp); err != nil {
		return CmdResult{Stderr: "Could Not Find " + disp, ExitCode: 1, NewCWD: cwd}
	}
	return CmdResult{NewCWD: cwd}
}

func execCertutil(st *WindowsState, cwd string, args []string) CmdResult {
	if len(args) < 2 || !strings.EqualFold(args[0], "-hashfile") {
		return CmdResult{Stderr: "CertUtil: unsupported arguments", ExitCode: 1, NewCWD: cwd}
	}
	disp, _ := ResolveWinPath(cwd, args[1])
	node, ok := st.GetNode(disp)
	if !ok || node.IsDir {
		return CmdResult{Stderr: "CertUtil: -hashfile command FAILED: file not found", ExitCode: 1, NewCWD: cwd}
	}
	algo := "SHA256"
	if len(args) >= 3 {
		algo = strings.ToUpper(args[2])
	}
	data := node.NodeBytes()
	var sum string
	switch algo {
	case "MD5":
		h := md5.Sum(data)
		sum = hex.EncodeToString(h[:])
	case "SHA1":
		h := sha1.Sum(data)
		sum = hex.EncodeToString(h[:])
	default:
		algo = "SHA256"
		h := sha256.Sum256(data)
		sum = hex.EncodeToString(h[:])
	}
	out := fmt.Sprintf("%s hash of %s:\r\n%s\r\nCertUtil: -hashfile command completed successfully.", algo, node.Path, sum)
	return CmdResult{Stdout: out, NewCWD: cwd}
}

func execSysteminfo(st *WindowsState, ipStr, cwd string) CmdResult {
	var b strings.Builder
	fmt.Fprintf(&b, "Host Name:                 %s\r\n", st.ComputerName)
	fmt.Fprintf(&b, "OS Name:                   Microsoft %s\r\n", st.OS.ProductName)
	fmt.Fprintf(&b, "OS Version:                %d.%d.%d N/A Build %d\r\n", st.OS.MajorVersion, st.OS.MinorVersion, st.OS.BuildNumber, st.OS.BuildNumber)
	fmt.Fprintf(&b, "OS Manufacturer:           Microsoft Corporation\r\n")
	fmt.Fprintf(&b, "Registered Owner:          %s\r\n", st.RegisteredOwner)
	fmt.Fprintf(&b, "System Type:               %s-based PC\r\n", st.OS.Architecture)
	fmt.Fprintf(&b, "Windows Directory:         C:\\Windows\r\n")
	fmt.Fprintf(&b, "System Directory:          C:\\Windows\\system32\r\n")
	fmt.Fprintf(&b, "Domain:                    %s\r\n", st.Domain)
	fmt.Fprintf(&b, "Hotfix(s):                 %d Hotfix(s) Installed.\r\n", len(st.Hotfixes))
	for i, hf := range st.Hotfixes {
		fmt.Fprintf(&b, "                           [%02d]: %s\r\n", i+1, hf.KB)
	}
	fmt.Fprintf(&b, "Network Card(s):           1 NIC(s) Installed.\r\n")
	fmt.Fprintf(&b, "                           [01]: Simverse Virtual Ethernet Adapter\r\n")
	fmt.Fprintf(&b, "                                 IP address(es)\r\n")
	fmt.Fprintf(&b, "                                 [01]: %s", ipStr)
	return CmdResult{Stdout: b.String(), NewCWD: cwd}
}

func execIPConfig(st *WindowsState, ipStr, cwd string, _ []string) CmdResult {
	out := fmt.Sprintf(
		"Windows IP Configuration\r\n\r\n   Host Name . . . . . . . . . . . . : %s\r\n   Primary Dns Suffix  . . . . . . . : %s\r\n\r\nEthernet adapter Ethernet0:\r\n\r\n   IPv4 Address. . . . . . . . . . . : %s\r\n   Subnet Mask . . . . . . . . . . . : 255.255.0.0",
		st.ComputerName, st.DNSDomain, ipStr,
	)
	return CmdResult{Stdout: out, NewCWD: cwd}
}

func execNetstat(st *WindowsState, ipStr, cwd string) CmdResult {
	var b strings.Builder
	b.WriteString("Active Connections\r\n\r\n  Proto  Local Address          Foreign Address        State           PID\r\n")
	if st.WMI.Enabled {
		fmt.Fprintf(&b, "  TCP    %s:135          0.0.0.0:0              LISTENING       892\r\n", ipStr)
	}
	if st.SMB.Enabled {
		fmt.Fprintf(&b, "  TCP    %s:445          0.0.0.0:0              LISTENING       4\r\n", ipStr)
	}
	if st.SSH.Installed && st.SSH.Running {
		fmt.Fprintf(&b, "  TCP    %s:22           0.0.0.0:0              LISTENING       2122\r\n", ipStr)
	}
	if st.WinRM.Enabled && st.WinRM.EnableHTTP {
		fmt.Fprintf(&b, "  TCP    %s:5985         0.0.0.0:0              LISTENING       1208\r\n", ipStr)
	}
	if st.WinRM.Enabled && st.WinRM.EnableHTTPS {
		fmt.Fprintf(&b, "  TCP    %s:5986         0.0.0.0:0              LISTENING       1208\r\n", ipStr)
	}
	if st.WMI.Enabled {
		fmt.Fprintf(&b, "  TCP    %s:49152        0.0.0.0:0              LISTENING       892\r\n", ipStr)
	}
	return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}
}

func execTasklist(st *WindowsState, cwd string) CmdResult {
	var b strings.Builder
	b.WriteString("Image Name                     PID Session Name        Mem Usage\r\n")
	b.WriteString("========================= ======== ================ ============\r\n")
	for _, p := range st.Processes {
		fmt.Fprintf(&b, "%-25s %8d %-16s %9d K\r\n", p.Name, p.PID, p.Session, p.MemKB)
	}
	return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}
}

func execReg(st *WindowsState, cwd string, args []string) CmdResult {
	if len(args) < 2 {
		return CmdResult{Stderr: "ERROR: Invalid syntax.", ExitCode: 1, NewCWD: cwd}
	}
	action := strings.ToLower(args[0])
	keyPath := args[1]

	switch action {
	case "query":
		valName := ""
		recursive := false
		for i := 2; i < len(args); i++ {
			if strings.EqualFold(args[i], "/v") && i+1 < len(args) {
				valName = args[i+1]
				i++
			} else if strings.EqualFold(args[i], "/s") {
				recursive = true
			}
		}
		if valName != "" {
			rv, ok := st.RegGetValue(keyPath, valName)
			if !ok {
				return CmdResult{Stderr: "ERROR: The system was unable to find the specified registry key or value.", ExitCode: 1, NewCWD: cwd}
			}
			disp, _ := NormalizeRegPath(keyPath)
			return CmdResult{
				Stdout: fmt.Sprintf("%s\r\n    %s    %s    %s", disp, rv.Name, RegTypeName(rv.Type), FormatRegValueText(rv)),
				NewCWD: cwd,
			}
		}
		var b strings.Builder
		if !dumpRegKey(st, keyPath, recursive, &b) {
			return CmdResult{Stderr: "ERROR: The system was unable to find the specified registry key or value.", ExitCode: 1, NewCWD: cwd}
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}

	case "add":
		var valName, valType, valData string
		for i := 2; i < len(args); i++ {
			switch strings.ToLower(args[i]) {
			case "/v":
				if i+1 < len(args) {
					valName = args[i+1]
					i++
				}
			case "/t":
				if i+1 < len(args) {
					valType = args[i+1]
					i++
				}
			case "/d":
				if i+1 < len(args) {
					valData = args[i+1]
					i++
				}
			}
		}
		st.RegSetOverride(keyPath, valName, ParseRegTypeName(valType), valData)
		return CmdResult{Stdout: "The operation completed successfully.", NewCWD: cwd}

	default:
		return CmdResult{Stderr: "ERROR: Unsupported reg subcommand.", ExitCode: 1, NewCWD: cwd}
	}
}

func dumpRegKey(st *WindowsState, keyPath string, recursive bool, b *strings.Builder) bool {
	vals, ok := st.RegListValues(keyPath)
	if !ok {
		return false
	}
	disp, _ := NormalizeRegPath(keyPath)
	fmt.Fprintf(b, "%s\r\n", disp)
	for _, rv := range vals {
		fmt.Fprintf(b, "    %s    %s    %s\r\n", rv.Name, RegTypeName(rv.Type), FormatRegValueText(rv))
	}
	subkeys, _ := st.RegListSubkeys(keyPath)
	for _, sk := range subkeys {
		child := disp + `\` + sk
		if recursive {
			b.WriteString("\r\n")
			dumpRegKey(st, child, true, b)
		} else {
			fmt.Fprintf(b, "%s\r\n", child)
		}
	}
	return true
}

func execSC(st *WindowsState, cwd string, args []string) CmdResult {
	if len(args) == 0 {
		return CmdResult{Stderr: "DESCRIPTION: SC is a command line program used for communicating with the Service Control Manager.", NewCWD: cwd}
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "query":
		var b strings.Builder
		filter := ""
		if len(args) > 1 && !strings.HasPrefix(args[1], "state=") {
			filter = args[1]
		}
		found := false
		for _, svc := range st.Services {
			if filter != "" && !strings.EqualFold(svc.Name, filter) {
				continue
			}
			found = true
			stateNum, stateLabel := 1, "STOPPED"
			if strings.EqualFold(svc.State, "running") {
				stateNum, stateLabel = 4, "RUNNING"
			}
			fmt.Fprintf(&b, "SERVICE_NAME: %s\r\nDISPLAY_NAME: %s\r\n        TYPE               : 10  WIN32_OWN_PROCESS\r\n        STATE              : %d  %s\r\n\r\n",
				svc.Name, svc.DisplayName, stateNum, stateLabel)
		}
		if filter != "" && !found {
			return CmdResult{Stderr: "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\r\nThe specified service does not exist as an installed service.", ExitCode: 1060, NewCWD: cwd}
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}

	case "qc":
		if len(args) < 2 {
			return CmdResult{Stderr: "ERROR: Missing service name.", ExitCode: 1, NewCWD: cwd}
		}
		svc, ok := st.FindService(args[1])
		if !ok {
			return CmdResult{Stderr: "[SC] OpenService FAILED 1060: The specified service does not exist.", ExitCode: 1060, NewCWD: cwd}
		}
		out := fmt.Sprintf("SERVICE_NAME: %s\r\n        TYPE               : 10  WIN32_OWN_PROCESS\r\n        START_TYPE         : %d   %s\r\n        BINARY_PATH_NAME   : %s\r\n        DISPLAY_NAME       : %s\r\n        SERVICE_START_NAME : %s",
			svc.Name, serviceStartToDWORD(svc.StartType), strings.ToUpper(svc.StartType), svc.ImagePath, svc.DisplayName, svc.Account)
		return CmdResult{Stdout: out, NewCWD: cwd}

	case "start":
		if len(args) < 2 {
			return CmdResult{Stderr: "ERROR: Missing service name.", ExitCode: 1, NewCWD: cwd}
		}
		svc, ok := st.FindService(args[1])
		if !ok {
			return CmdResult{Stderr: "[SC] OpenService FAILED 1060: The specified service does not exist.", ExitCode: 1060, NewCWD: cwd}
		}
		svc.State = "running"
		changed := applyServiceSideEffects(st, svc.Name, true)
		return CmdResult{Stdout: fmt.Sprintf("SERVICE_NAME: %s\r\n        STATE              : 4  RUNNING", svc.Name), NewCWD: cwd, ServiceChanged: changed}

	case "stop":
		if len(args) < 2 {
			return CmdResult{Stderr: "ERROR: Missing service name.", ExitCode: 1, NewCWD: cwd}
		}
		svc, ok := st.FindService(args[1])
		if !ok {
			return CmdResult{Stderr: "[SC] OpenService FAILED 1060: The specified service does not exist.", ExitCode: 1060, NewCWD: cwd}
		}
		svc.State = "stopped"
		changed := applyServiceSideEffects(st, svc.Name, false)
		return CmdResult{Stdout: fmt.Sprintf("SERVICE_NAME: %s\r\n        STATE              : 1  STOPPED", svc.Name), NewCWD: cwd, ServiceChanged: changed}

	default:
		return CmdResult{Stderr: "Unsupported sc subcommand: " + sub, ExitCode: 1, NewCWD: cwd}
	}
}

func applyServiceSideEffects(st *WindowsState, svcName string, running bool) bool {
	switch strings.ToLower(svcName) {
	case "sshd":
		if st.SSH.Installed {
			st.SSH.Running = running
			st.syncServiceCoherence()
			return true
		}
	case "winrm":
		st.WinRM.Enabled = running
		st.syncServiceCoherence()
		return true
	case "lanmanserver":
		st.SMB.Enabled = running
		st.syncServiceCoherence()
		return true
	case "winmgmt":
		st.WMI.Enabled = running
		st.syncServiceCoherence()
		return true
	}
	return false
}

func execNet(st *WindowsState, cwd string, args []string) CmdResult {
	if len(args) == 0 {
		return CmdResult{Stderr: "The syntax of this command is: NET [ USER | LOCALGROUP | SHARE | ACCOUNTS | START ]", ExitCode: 1, NewCWD: cwd}
	}
	switch strings.ToLower(args[0]) {
	case "user", "users":
		var b strings.Builder
		fmt.Fprintf(&b, "User accounts for \\\\%s\r\n-------------------------------------------------------------------------------\r\n", st.ComputerName)
		for _, u := range st.Users {
			fmt.Fprintf(&b, "%-20s\r\n", u.Username)
		}
		b.WriteString("The command completed successfully.")
		return CmdResult{Stdout: b.String(), NewCWD: cwd}

	case "localgroup":
		var b strings.Builder
		if len(args) > 1 {
			grp := args[1]
			fmt.Fprintf(&b, "Alias name     %s\r\nMembers\r\n-------------------------------------------------------------------------------\r\n", grp)
			for _, u := range st.Users {
				for _, g := range u.Groups {
					if strings.EqualFold(g, grp) {
						fmt.Fprintf(&b, "%s\r\n", u.Username)
					}
				}
			}
			b.WriteString("The command completed successfully.")
			return CmdResult{Stdout: b.String(), NewCWD: cwd}
		}
		b.WriteString("*Administrators\r\n*Guests\r\n*Remote Desktop Users\r\n*Remote Management Users\r\n*Users\r\nThe command completed successfully.")
		return CmdResult{Stdout: b.String(), NewCWD: cwd}

	case "share":
		var b strings.Builder
		b.WriteString("Share name   Resource                        Remark\r\n-------------------------------------------------------------------------------\r\n")
		b.WriteString("IPC$                                         Remote IPC\r\n")
		if st.SMB.AutoShareWks {
			b.WriteString("ADMIN$       C:\\Windows                      Remote Admin\r\n")
			b.WriteString("C$           C:\\                             Default share\r\n")
		}
		for _, sh := range st.SMB.Shares {
			fmt.Fprintf(&b, "%-12s %-31s %s\r\n", sh.Name, sh.Path, sh.Comment)
		}
		b.WriteString("The command completed successfully.")
		return CmdResult{Stdout: b.String(), NewCWD: cwd}

	case "accounts":
		pp := st.PasswordPolicy
		out := fmt.Sprintf("Minimum password age (days):           %d\r\nMaximum password age (days):           %d\r\nMinimum password length:               %d\r\nLength of password history maintained: %d\r\nLockout threshold:                     %d\r\nThe command completed successfully.",
			pp.MinAgeDays, pp.MaxAgeDays, pp.MinLength, pp.HistoryLength, pp.LockoutThreshold)
		return CmdResult{Stdout: out, NewCWD: cwd}

	case "start":
		var b strings.Builder
		b.WriteString("These Windows services are started:\r\n\r\n")
		for _, svc := range st.Services {
			if strings.EqualFold(svc.State, "running") {
				fmt.Fprintf(&b, "   %s\r\n", svc.DisplayName)
			}
		}
		b.WriteString("\r\nThe command completed successfully.")
		return CmdResult{Stdout: b.String(), NewCWD: cwd}

	default:
		return CmdResult{Stderr: "Unsupported net subcommand.", ExitCode: 1, NewCWD: cwd}
	}
}

func execWMIC(st *WindowsState, cwd string, args []string) CmdResult {
	if len(args) == 0 {
		return CmdResult{Stderr: "wmic: missing alias", ExitCode: 1, NewCWD: cwd}
	}
	var b strings.Builder
	switch strings.ToLower(args[0]) {
	case "os":
		fmt.Fprintf(&b, "BuildNumber  Caption                       OSArchitecture  Version\r\n%d        Microsoft %s  %s-bit          %d.%d.%d",
			st.OS.BuildNumber, st.OS.ProductName, st.OS.Architecture, st.OS.MajorVersion, st.OS.MinorVersion, st.OS.BuildNumber)
	case "qfe":
		b.WriteString("CSName  Description      HotFixID   InstalledBy          InstalledOn\r\n")
		for _, hf := range st.Hotfixes {
			fmt.Fprintf(&b, "%-7s %-16s %-10s %-20s %s\r\n", st.ComputerName, hf.Description, hf.KB, hf.InstalledBy, hf.InstalledOn)
		}
	case "product":
		b.WriteString("Name                           Vendor                 Version\r\n")
		for _, sw := range st.Software {
			fmt.Fprintf(&b, "%-30s %-22s %s\r\n", sw.Name, sw.Publisher, sw.Version)
		}
	case "service":
		b.WriteString("Name                 State    StartMode  PathName\r\n")
		for _, svc := range st.Services {
			fmt.Fprintf(&b, "%-20s %-8s %-10s %s\r\n", svc.Name, svc.State, svc.StartType, svc.ImagePath)
		}
	default:
		return CmdResult{Stderr: "Alias not found: " + args[0], ExitCode: 1, NewCWD: cwd}
	}
	return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}
}

func execDISM(st *WindowsState, cwd string, args []string) CmdResult {
	getPackages := false
	for _, a := range args {
		if strings.EqualFold(a, "/get-packages") {
			getPackages = true
		}
	}
	ver := st.OS.FullVersionString()
	arch := "amd64"
	if strings.EqualFold(st.OS.Architecture, "x86") {
		arch = "x86"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Deployment Image Servicing and Management tool\r\nVersion: %s\r\n\r\nImage Version: %s\r\n", ver, ver)
	if !getPackages {
		b.WriteString("\r\nThe operation completed successfully.")
		return CmdResult{Stdout: b.String(), NewCWD: cwd}
	}
	b.WriteString("\r\nPackages listing:\r\n\r\n")
	fmt.Fprintf(&b, "Package Identity : Package_for_RollupFix~31bf3856ad364e35~%s~~%d.%d.1.6\r\nState : Installed\r\nRelease Type : Security Update\r\nInstall Time : 10/10/2023 12:00 PM\r\n\r\n",
		arch, st.OS.BuildNumber, st.OS.UBR)
	for _, hf := range st.Hotfixes {
		installTime := hf.InstalledOn
		if installTime == "" {
			installTime = "10/10/2023 12:00 PM"
		} else if !strings.Contains(installTime, ":") {
			installTime += " 12:00 PM"
		}
		relType := hf.Description
		if relType == "" {
			relType = "Security Update"
		}
		fmt.Fprintf(&b, "Package Identity : Package_for_%s~31bf3856ad364e35~%s~~%d.%d.1.0\r\nState : Installed\r\nRelease Type : %s\r\nInstall Time : %s\r\n\r\n",
			hf.KB, arch, st.OS.BuildNumber, st.OS.UBR, relType, installTime)
	}
	b.WriteString("The operation completed successfully.")
	return CmdResult{Stdout: b.String(), NewCWD: cwd}
}

func execWevtutil(st *WindowsState, cwd string, args []string) CmdResult {
	channel := ""
	xmlFmt := false
	for i := 0; i < len(args); i++ {
		low := strings.ToLower(args[i])
		if (low == "qe" || low == "query-events") && i+1 < len(args) {
			channel = args[i+1]
			i++
		} else if low == "/f:xml" || low == "-f:xml" {
			xmlFmt = true
		}
	}

	var matched []EventLogEntry
	for _, ev := range st.EventLogs {
		if channel != "" && !strings.EqualFold(ev.Channel, channel) {
			continue
		}
		matched = append(matched, ev)
	}
	// Synthesize Setup servicing records if none were logged yet for that channel.
	if len(matched) == 0 && strings.EqualFold(channel, "Setup") {
		for i, hf := range st.Hotfixes {
			matched = append(matched, EventLogEntry{
				RecordID:  uint64(i + 1),
				Channel:   "Setup",
				EventID:   2,
				Provider:  "Microsoft-Windows-Servicing",
				Message:   fmt.Sprintf("Package Package_for_%s~31bf3856ad364e35~amd64~~%d.%d.1.0 was successfully changed to the Installed state.", hf.KB, st.OS.BuildNumber, st.OS.UBR),
				Timestamp: "2023-10-10T12:00:00.000Z",
			})
		}
	}

	var b strings.Builder
	for idx, ev := range matched {
		if xmlFmt {
			fmt.Fprintf(&b, "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='%s'/><EventID>%d</EventID><TimeCreated SystemTime='%s'/><Channel>%s</Channel><Computer>%s</Computer></System><EventData><Data>%s</Data></EventData></Event>\r\n",
				ev.Provider, ev.EventID, ev.Timestamp, ev.Channel, st.ComputerName, ev.Message)
		} else {
			fmt.Fprintf(&b, "Event[%d]:\r\n  Log Name: %s\r\n  Source: %s\r\n  Date: %s\r\n  Event ID: %d\r\n  Task: N/A\r\n  Level: Information\r\n  Opcode: Info\r\n  Keyword: Classic\r\n  User: S-1-5-18\r\n  User Name: NT AUTHORITY\\SYSTEM\r\n  Computer: %s\r\n  Description:\r\n%s\r\n\r\n",
				idx, ev.Channel, ev.Provider, ev.Timestamp, ev.EventID, st.ComputerName, ev.Message)
		}
	}
	return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}
}

// execPowerShellLocked evaluates common PowerShell cmdlets and simple pipelines used by admins and scanners.
func (t *Twin) execPowerShellLocked(st *WindowsState, user, cwd, script string) CmdResult {
	script = strings.TrimSpace(script)
	if script == "" {
		return CmdResult{NewCWD: cwd}
	}
	// Strip wrapping quotes if passed via -Command "..."
	if len(script) >= 2 && ((script[0] == '"' && script[len(script)-1] == '"') || (script[0] == '\'' && script[len(script)-1] == '\'')) {
		script = strings.TrimSpace(script[1 : len(script)-1])
	}

	// Unwrap PowerShell background job wrappers:
	// `& {$j = sajb {$ErrorActionPreference = 'SilentlyContinue';<BODY>};$r = wjb $j -Timeout N; rcjb $j;}`
	script = unwrapPSJobBroker(script)
	if script == "" {
		return CmdResult{NewCWD: cwd}
	}

	// Handle `$PSVersionTable` probes used by inventory scripts.
	lowScript := strings.ToLower(script)
	if strings.Contains(lowScript, "$psversiontable") {
		return execPSVersionTable(st, cwd, lowScript)
	}

	// Handle recursive regex-filtered PowerShell directory search scripts (`$fileInclude`/`$pathInclude`).
	if strings.Contains(lowScript, "function customseek") ||
		(strings.Contains(lowScript, "$fileinclude") && strings.Contains(lowScript, "$pathinclude")) {
		return execPSCustomSeek(st, cwd, script)
	}

	// Split pipeline stages on `|` outside quotes.
	stages := splitPipeline(script)
	if len(stages) == 0 {
		return CmdResult{NewCWD: cwd}
	}

	// Evaluate first stage.
	first := strings.TrimSpace(stages[0])
	res, objects := t.evalPowerShellStage(st, user, cwd, first)
	if res.ExitCode != 0 {
		return res
	}
	var selectedFields []string

	// Apply pipeline filter/formatter stages (`Select-String`, `Select-Object`, `ConvertTo-Json`, `Out-File`, etc.).
	for _, stage := range stages[1:] {
		stage = strings.TrimSpace(stage)
		args := tokenizeWinArgs(stage)
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToLower(args[0])
		switch cmd {
		case "select-string", "sls":
			pattern := extractPSArg(args[1:], "-pattern", 0)
			var hits []string
			if len(objects) > 0 {
				for _, obj := range objects {
					if pathStr, ok := obj["FullName"].(string); ok {
						if node, ok := st.GetNode(pathStr); ok && !node.IsDir {
							for _, m := range searchNodeContent(node, pattern, true) {
								hits = append(hits, fmt.Sprintf("%s:%s", node.Path, m))
							}
						}
					}
				}
			} else {
				for _, line := range strings.Split(res.Stdout, "\n") {
					if strings.Contains(strings.ToLower(line), strings.ToLower(pattern)) {
						hits = append(hits, strings.TrimRight(line, "\r"))
					}
				}
			}
			res.Stdout = strings.Join(hits, "\r\n")
			objects = nil

		case "convertto-json":
			if len(objects) == 1 {
				raw, _ := json.MarshalIndent(objects[0], "", "  ")
				res.Stdout = string(raw)
			} else if len(objects) > 1 {
				raw, _ := json.MarshalIndent(objects, "", "  ")
				res.Stdout = string(raw)
			} else {
				raw, _ := json.Marshal(res.Stdout)
				res.Stdout = string(raw)
			}

		case "select-object", "select":
			if len(objects) > 0 {
				fields := parsePSFieldList(args[1:])
				if len(fields) > 0 {
					selectedFields = fields
					projected := make([]map[string]any, 0, len(objects))
					var b strings.Builder
					for _, obj := range objects {
						proj := make(map[string]any, len(fields))
						parts := make([]string, 0, len(fields))
						for _, f := range fields {
							for k, v := range obj {
								if strings.EqualFold(k, f) {
									proj[k] = v
									parts = append(parts, fmt.Sprintf("%v", v))
									break
								}
							}
						}
						projected = append(projected, proj)
						b.WriteString(strings.Join(parts, "  ") + "\r\n")
					}
					objects = projected
					res.Stdout = strings.TrimRight(b.String(), "\r\n")
				}
			}

		case "out-file":
			outPath := extractPSArg(args[1:], "-filepath", 0)
			if outPath != "" {
				disp, _ := ResolveWinPath(cwd, outPath)
				st.PutFile(disp, []byte(res.Stdout))
				res.Stdout = ""
			}

		case "format-list", "fl":
			if len(objects) > 0 {
				res.Stdout = formatPSList(objects, selectedFields)
			}

		case "format-table", "ft", "out-string":
			// Keep formatted output
		}
	}

	return res
}

func unwrapPSJobBroker(script string) string {
	low := strings.ToLower(script)
	sajbIdx := strings.Index(low, "sajb")
	if sajbIdx < 0 || !strings.Contains(low, "wjb") || !strings.Contains(low, "rcjb") {
		return script
	}
	openIdx := strings.IndexByte(script[sajbIdx:], '{')
	if openIdx < 0 {
		return script
	}
	openIdx += sajbIdx
	depth := 0
	inSingle, inDouble := false, false
	closeIdx := -1
	for i := openIdx; i < len(script); i++ {
		ch := script[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble {
			if ch == '{' {
				depth++
			} else if ch == '}' {
				depth--
				if depth == 0 {
					closeIdx = i
					break
				}
			}
		}
	}
	if closeIdx < 0 {
		return script
	}
	body := strings.TrimSpace(script[openIdx+1 : closeIdx])
	// Strip leading `$ErrorActionPreference = 'SilentlyContinue';`
	reEAP := regexp.MustCompile(`(?i)^\$ErrorActionPreference\s*=\s*['"]?[a-z]+['"]?\s*;\s*`)
	body = strings.TrimSpace(reEAP.ReplaceAllString(body, ""))
	return strings.TrimRight(body, "; ")
}

func execPSVersionTable(st *WindowsState, cwd, lowScript string) CmdResult {
	hasMajor := strings.Contains(lowScript, ".major")
	hasMinor := strings.Contains(lowScript, ".minor")
	hasBuild := strings.Contains(lowScript, ".build")
	if hasMajor || hasMinor || hasBuild {
		var parts []string
		if hasMajor {
			parts = append(parts, "5")
		}
		if hasMinor {
			parts = append(parts, "1")
		}
		if hasBuild {
			parts = append(parts, fmt.Sprintf("%d", st.OS.BuildNumber))
		}
		return CmdResult{Stdout: strings.Join(parts, "\r\n"), NewCWD: cwd}
	}
	out := fmt.Sprintf("Major  Minor  Build  Revision\r\n-----  -----  -----  --------\r\n5      1      %d  %d", st.OS.BuildNumber, st.OS.UBR)
	return CmdResult{Stdout: out, NewCWD: cwd}
}

func execPSCustomSeek(st *WindowsState, cwd, script string) CmdResult {
	reInc := regexp.MustCompile(`(?i)\$fileInclude\s*=\s*'([^']*)'`)
	reExc := regexp.MustCompile(`(?i)\$pathExclude\s*=\s*'([^']*)'`)
	rePaths := regexp.MustCompile(`(?i)\$pathInclude\s*=\s*\(([^)]*)\)`)

	var includeRe, excludeRe *regexp.Regexp
	if m := reInc.FindStringSubmatch(script); len(m) == 2 && m[1] != "" {
		if re, err := regexp.Compile("(?i)" + m[1]); err == nil {
			includeRe = re
		}
	}
	if m := reExc.FindStringSubmatch(script); len(m) == 2 && m[1] != "" {
		if re, err := regexp.Compile("(?i)" + m[1]); err == nil {
			excludeRe = re
		}
	}
	var roots []string
	if m := rePaths.FindStringSubmatch(script); len(m) == 2 {
		reQuoted := regexp.MustCompile(`'([^']+)'`)
		for _, qm := range reQuoted.FindAllStringSubmatch(m[1], -1) {
			if len(qm) == 2 && strings.TrimSpace(qm[1]) != "" {
				roots = append(roots, strings.TrimSpace(qm[1]))
			}
		}
	}
	if len(roots) == 0 {
		roots = []string{`C:\`}
	}

	seen := make(map[string]bool)
	var hits []string
	for _, root := range roots {
		rootDisp, _ := ResolveWinPath(cwd, root)
		for _, n := range st.WalkFiles(rootDisp, "*", true, true) {
			if seen[n.Path] {
				continue
			}
			if excludeRe != nil && excludeRe.MatchString(n.Path) {
				continue
			}
			if includeRe != nil && !includeRe.MatchString(n.Path) {
				continue
			}
			seen[n.Path] = true
			hits = append(hits, n.Path)
		}
	}
	sort.Strings(hits)
	return CmdResult{Stdout: strings.Join(hits, "\r\n"), NewCWD: cwd}
}

func formatPSList(objects []map[string]any, fieldOrder []string) string {
	var b strings.Builder
	// Real PowerShell `Format-List | Out-String` starts with two empty lines before the first block.
	b.WriteString("\r\n\r\n")
	for idx, obj := range objects {
		if idx > 0 {
			b.WriteString("\r\n")
		}
		keys := make([]string, 0, len(obj))
		if len(fieldOrder) > 0 {
			for _, f := range fieldOrder {
				for k := range obj {
					if strings.EqualFold(k, f) {
						keys = append(keys, k)
						break
					}
				}
			}
		} else {
			for k := range obj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
		}
		maxW := 0
		for _, k := range keys {
			if len(k) > maxW {
				maxW = len(k)
			}
		}
		for _, k := range keys {
			fmt.Fprintf(&b, "%-*s : %v\r\n", maxW, k, obj[k])
		}
	}
	return b.String()
}

func (t *Twin) evalPowerShellStage(st *WindowsState, user, cwd, stage string) (CmdResult, []map[string]any) {
	// Support `(Get-ItemProperty -Path 'HKLM:\...').ValueName`
	if strings.HasPrefix(stage, "(") && strings.Contains(stage, ").") {
		idx := strings.LastIndex(stage, ").")
		inner := strings.TrimSpace(stage[1:idx])
		prop := strings.TrimSpace(stage[idx+2:])
		r, objs := t.evalPowerShellStage(st, user, cwd, inner)
		if r.ExitCode != 0 || len(objs) == 0 {
			return r, nil
		}
		for k, v := range objs[0] {
			if strings.EqualFold(k, prop) {
				return CmdResult{Stdout: fmt.Sprintf("%v", v), NewCWD: cwd}, nil
			}
		}
		return CmdResult{NewCWD: cwd}, nil
	}

	args := tokenizeWinArgs(stage)
	if len(args) == 0 {
		return CmdResult{NewCWD: cwd}, nil
	}
	cmd := strings.ToLower(args[0])
	rest := args[1:]

	switch cmd {
	case "get-childitem", "gci", "ls", "dir":
		pathArg := extractPSArg(rest, "-path", 0)
		if pathArg == "" {
			pathArg = cwd
		}
		if strings.HasSuffix(pathArg, `\*`) || strings.HasSuffix(pathArg, `/*`) {
			pathArg = pathArg[:len(pathArg)-1]
		}
		filter := extractPSArg(rest, "-filter", -1)
		includeRaw := extractPSArg(rest, "-include", -1)
		recursive := hasPSFlag(rest, "-recurse")
		filesOnly := hasPSFlag(rest, "-file")

		patterns := []string{"*"}
		if filter != "" {
			patterns = []string{filter}
		}
		if includeRaw != "" {
			patterns = strings.Split(includeRaw, ",")
			for i := range patterns {
				patterns[i] = strings.TrimSpace(patterns[i])
			}
		}

		rootDisp, _ := ResolveWinPath(cwd, pathArg)
		seen := make(map[string]bool)
		var matched []*VFSNode
		for _, pat := range patterns {
			for _, n := range st.WalkFiles(rootDisp, pat, recursive, filesOnly) {
				if !seen[n.Path] {
					seen[n.Path] = true
					matched = append(matched, n)
				}
			}
		}
		objs := make([]map[string]any, 0, len(matched))
		var b strings.Builder
		for _, n := range matched {
			sz := int64(len(n.NodeBytes()))
			objs = append(objs, map[string]any{
				"Name":     BaseWinName(n.Path),
				"FullName": n.Path,
				"Length":   sz,
				"IsDir":    n.IsDir,
			})
			fmt.Fprintf(&b, "%s\r\n", n.Path)
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}, objs

	case "get-content", "gc", "cat":
		p := extractPSArg(rest, "-path", 0)
		disp, _ := ResolveWinPath(cwd, p)
		node, ok := st.GetNode(disp)
		if !ok || node.IsDir {
			return CmdResult{Stderr: "Get-Content : Cannot find path '" + disp + "'", ExitCode: 1, NewCWD: cwd}, nil
		}
		return CmdResult{Stdout: string(node.NodeBytes()), NewCWD: cwd}, nil

	case "test-path":
		p := extractPSArg(rest, "-path", 0)
		if strings.Contains(strings.ToUpper(p), `HKLM:`) || strings.Contains(strings.ToUpper(p), `HKCU:`) {
			_, ok := st.RegListValues(p)
			return CmdResult{Stdout: psBool(ok), NewCWD: cwd}, nil
		}
		disp, _ := ResolveWinPath(cwd, p)
		_, ok := st.GetNode(disp)
		return CmdResult{Stdout: psBool(ok), NewCWD: cwd}, nil

	case "get-filehash":
		p := extractPSArg(rest, "-path", 0)
		algo := strings.ToUpper(extractPSArg(rest, "-algorithm", -1))
		if algo == "" {
			algo = "SHA256"
		}
		disp, _ := ResolveWinPath(cwd, p)
		node, ok := st.GetNode(disp)
		if !ok || node.IsDir {
			return CmdResult{Stderr: "Get-FileHash : File not found", ExitCode: 1, NewCWD: cwd}, nil
		}
		data := node.NodeBytes()
		var sum string
		switch algo {
		case "MD5":
			h := md5.Sum(data)
			sum = strings.ToUpper(hex.EncodeToString(h[:]))
		case "SHA1":
			h := sha1.Sum(data)
			sum = strings.ToUpper(hex.EncodeToString(h[:]))
		default:
			algo = "SHA256"
			h := sha256.Sum256(data)
			sum = strings.ToUpper(hex.EncodeToString(h[:]))
		}
		obj := map[string]any{"Algorithm": algo, "Hash": sum, "Path": node.Path}
		return CmdResult{Stdout: fmt.Sprintf("Algorithm : %s\r\nHash      : %s\r\nPath      : %s", algo, sum, node.Path), NewCWD: cwd}, []map[string]any{obj}

	case "get-authenticodesignature":
		p := extractPSArg(rest, "-filepath", 0)
		if p == "" {
			p = extractPSArg(rest, "-path", 0)
		}
		disp, _ := ResolveWinPath(cwd, p)
		node, ok := st.GetNode(disp)
		if !ok || node.IsDir {
			return CmdResult{Stderr: "Get-AuthenticodeSignature : Cannot find path '" + disp + "'", ExitCode: 1, NewCWD: cwd}, nil
		}
		auth := node.Authenticode
		if auth == nil && node.PE != nil {
			auth = node.PE.Authenticode
		}
		if auth == nil && strings.HasPrefix(strings.ToLower(node.Path), `c:\windows\`) {
			auth = &AuthenticodeInfo{
				Subject:      "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
				Issuer:       "CN=Microsoft Windows Production PCA 2011, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
				SerialNumber: "33000003A1B2C3D4E5F6000003A1",
				Thumbprint:   "A1B2C3D4E5F60708090A0B0C0D0E0F1011121314",
				Status:       "Valid",
			}
		}
		obj := map[string]any{
			"Path": node.Path,
		}
		if auth != nil {
			status := auth.Status
			if status == "" {
				status = "Valid"
			}
			obj["Status"] = status
			obj["StatusMessage"] = "Signature verified."
			obj["SignerCertificate"] = map[string]any{
				"Subject":      auth.Subject,
				"Issuer":       auth.Issuer,
				"SerialNumber": auth.SerialNumber,
				"Thumbprint":   auth.Thumbprint,
			}
			out := fmt.Sprintf("SignerCertificate                         Status             Path\r\n-----------------                         ------             ----\r\n%-41s %-18s %s",
				auth.Thumbprint, status, node.Path)
			return CmdResult{Stdout: out, NewCWD: cwd}, []map[string]any{obj}
		}
		obj["Status"] = "NotSigned"
		obj["StatusMessage"] = "The file is not digitally signed."
		obj["SignerCertificate"] = nil
		return CmdResult{Stdout: fmt.Sprintf("SignerCertificate                         Status             Path\r\n-----------------                         ------             ----\r\n                                          NotSigned          %s", node.Path), NewCWD: cwd}, []map[string]any{obj}

	case "get-itemproperty", "gp":
		p := extractPSArg(rest, "-path", 0)
		name := extractPSArg(rest, "-name", -1)
		vals, ok := st.RegListValues(p)
		if !ok {
			return CmdResult{Stderr: "Get-ItemProperty : Cannot find path '" + p + "'", ExitCode: 1, NewCWD: cwd}, nil
		}
		obj := make(map[string]any)
		var b strings.Builder
		for _, rv := range vals {
			if name != "" && !strings.EqualFold(rv.Name, name) {
				continue
			}
			obj[rv.Name] = rv.Value
			fmt.Fprintf(&b, "%-24s : %v\r\n", rv.Name, rv.Value)
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}, []map[string]any{obj}

	case "get-appxpackage":
		pkgs := st.AppxPackages
		if len(pkgs) == 0 {
			pkgs = defaultAppxPackages(st.OS.Architecture)
		}
		defaultArch := "X64"
		if strings.EqualFold(st.OS.Architecture, "x86") {
			defaultArch = "X86"
		}
		filter := extractPSArg(rest, "-name", 0)
		var matched []map[string]any
		for _, pkg := range pkgs {
			if filter != "" && !WinWildcardMatch(filter, pkg.Name) {
				continue
			}
			arch := pkg.Architecture
			if arch == "" {
				arch = defaultArch
			}
			pub := pkg.Publisher
			if pub == "" {
				pub = "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
			}
			loc := pkg.InstallLocation
			if loc == "" {
				loc = fmt.Sprintf(`C:\Program Files\WindowsApps\%s_%s_%s__8wekyb3d8bbwe`, pkg.Name, pkg.Version, strings.ToLower(arch))
			}
			matched = append(matched, map[string]any{
				"Name":            pkg.Name,
				"Version":         pkg.Version,
				"InstallLocation": loc,
				"Architecture":    arch,
				"Publisher":       pub,
			})
		}
		fields := []string{"Name", "Version", "InstallLocation", "Architecture", "Publisher"}
		return CmdResult{Stdout: formatPSList(matched, fields), NewCWD: cwd}, matched

	case "get-hotfix":
		objs := make([]map[string]any, 0, len(st.Hotfixes))
		var b strings.Builder
		b.WriteString("Source        Description      HotFixID      InstalledBy          InstalledOn\r\n")
		for _, hf := range st.Hotfixes {
			objs = append(objs, map[string]any{
				"Source":      st.ComputerName,
				"Description": hf.Description,
				"HotFixID":    hf.KB,
				"InstalledBy": hf.InstalledBy,
				"InstalledOn": hf.InstalledOn,
			})
			fmt.Fprintf(&b, "%-13s %-16s %-13s %-20s %s\r\n", st.ComputerName, hf.Description, hf.KB, hf.InstalledBy, hf.InstalledOn)
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}, objs

	case "get-service", "gsv":
		filter := extractPSArg(rest, "-name", 0)
		var objs []map[string]any
		var b strings.Builder
		b.WriteString("Status   Name               DisplayName\r\n------   ----               -----------\r\n")
		for _, svc := range st.Services {
			if filter != "" && !WinWildcardMatch(filter, svc.Name) {
				continue
			}
			status := "Stopped"
			if strings.EqualFold(svc.State, "running") {
				status = "Running"
			}
			objs = append(objs, map[string]any{"Status": status, "Name": svc.Name, "DisplayName": svc.DisplayName})
			fmt.Fprintf(&b, "%-8s %-18s %s\r\n", status, svc.Name, svc.DisplayName)
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}, objs

	case "start-service":
		name := extractPSArg(rest, "-name", 0)
		svc, ok := st.FindService(name)
		if !ok {
			return CmdResult{Stderr: "Start-Service : Cannot find any service with service name '" + name + "'.", ExitCode: 1, NewCWD: cwd}, nil
		}
		svc.State = "running"
		changed := applyServiceSideEffects(st, svc.Name, true)
		return CmdResult{NewCWD: cwd, ServiceChanged: changed}, nil

	case "stop-service":
		name := extractPSArg(rest, "-name", 0)
		svc, ok := st.FindService(name)
		if !ok {
			return CmdResult{Stderr: "Stop-Service : Cannot find any service with service name '" + name + "'.", ExitCode: 1, NewCWD: cwd}, nil
		}
		svc.State = "stopped"
		changed := applyServiceSideEffects(st, svc.Name, false)
		return CmdResult{NewCWD: cwd, ServiceChanged: changed}, nil

	case "get-windowscapability":
		stateVal := "NotPresent"
		if st.SSH.Installed {
			stateVal = "Installed"
		}
		obj := map[string]any{"Name": "OpenSSH.Server~~~~0.0.1.0", "State": stateVal}
		return CmdResult{Stdout: fmt.Sprintf("Name  : OpenSSH.Server~~~~0.0.1.0\r\nState : %s", stateVal), NewCWD: cwd}, []map[string]any{obj}

	case "add-windowscapability":
		name := extractPSArg(rest, "-name", 0)
		if strings.Contains(strings.ToLower(name), "openssh.server") {
			st.SSH.Installed = true
			st.syncServiceCoherence()
			st.SyncSSHFiles()
			return CmdResult{Stdout: "Online        : True\r\nRestartNeeded : False", NewCWD: cwd, ServiceChanged: true}, nil
		}
		return CmdResult{Stdout: "Online        : True\r\nRestartNeeded : False", NewCWD: cwd}, nil

	case "remove-windowscapability":
		name := extractPSArg(rest, "-name", 0)
		if strings.Contains(strings.ToLower(name), "openssh.server") {
			st.SSH.Installed = false
			st.SSH.Running = false
			st.syncServiceCoherence()
			st.SyncSSHFiles()
			return CmdResult{Stdout: "Online        : True\r\nRestartNeeded : False", NewCWD: cwd, ServiceChanged: true}, nil
		}
		return CmdResult{Stdout: "Online        : True\r\nRestartNeeded : False", NewCWD: cwd}, nil

	case "get-ciminstance", "get-wmiobject", "gwmi":
		className := extractPSArg(rest, "-classname", 0)
		if className == "" {
			className = extractPSArg(rest, "-class", 0)
		}
		switch strings.ToLower(className) {
		case "win32_quickfixengineering":
			return t.evalPowerShellStage(st, user, cwd, "Get-HotFix")
		case "win32_service":
			return t.evalPowerShellStage(st, user, cwd, "Get-Service")
		default:
			props, rows := t.wmiClassData(*st, "", className, "")
			if len(rows) == 0 {
				return CmdResult{Stdout: "", NewCWD: cwd}, nil
			}
			fields := make([]string, 0, len(props))
			for _, p := range props {
				fields = append(fields, p.Name)
			}
			return CmdResult{Stdout: formatPSList(rows, fields), NewCWD: cwd}, rows
		}

	case "get-localuser":
		var objs []map[string]any
		var b strings.Builder
		b.WriteString("Name             Enabled Description\r\n----             ------- -----------\r\n")
		for _, u := range st.Users {
			objs = append(objs, map[string]any{"Name": u.Username, "Enabled": u.Enabled, "Description": u.Comment})
			fmt.Fprintf(&b, "%-16s %-7v %s\r\n", u.Username, u.Enabled, u.Comment)
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}, objs

	case "get-localgroup":
		groupOrder := []struct {
			name string
			sid  string
			desc string
		}{
			{"Administrators", "S-1-5-32-544", "Administrators have complete and unrestricted access to the computer/domain"},
			{"Users", "S-1-5-32-545", "Users are prevented from making accidental or intentional system-wide changes"},
			{"Guests", "S-1-5-32-546", "Guests have the same access as members of the Users group by default"},
			{"Remote Management Users", "S-1-5-32-580", "Members of this group can access WMI resources over management protocols"},
		}
		seen := make(map[string]bool)
		var objs []map[string]any
		var b strings.Builder
		b.WriteString("Name                    Description\r\n----                    -----------\r\n")
		for _, g := range groupOrder {
			seen[strings.ToLower(g.name)] = true
			objs = append(objs, map[string]any{"Name": g.name, "Domain": st.ComputerName, "SID": g.sid, "Description": g.desc})
			fmt.Fprintf(&b, "%-23s %s\r\n", g.name, g.desc)
		}
		customRID := 1000
		for _, u := range st.Users {
			for _, g := range u.Groups {
				lg := strings.ToLower(g)
				if !seen[lg] {
					seen[lg] = true
					customRID++
					sid := fmt.Sprintf("%s-%d", st.MachineSID, customRID)
					objs = append(objs, map[string]any{"Name": g, "Domain": st.ComputerName, "SID": sid, "Description": ""})
					fmt.Fprintf(&b, "%-23s\r\n", g)
				}
			}
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}, objs

	case "get-localgroupmember":
		grp := extractPSArg(rest, "-group", 0)
		if grp == "" {
			grp = extractPSArg(rest, "-name", 0)
		}
		var objs []map[string]any
		var b strings.Builder
		b.WriteString("ObjectClass Name                      PrincipalSource\r\n----------- ----                      ---------------\r\n")
		for _, u := range st.Users {
			for _, g := range u.Groups {
				if grp == "" || strings.EqualFold(g, grp) {
					fullName := st.ComputerName + `\` + u.Username
					sid := fmt.Sprintf("%s-%d", st.MachineSID, u.RID)
					objs = append(objs, map[string]any{
						"ObjectClass":     "User",
						"Name":            fullName,
						"SID":             sid,
						"PrincipalSource": "Local",
					})
					fmt.Fprintf(&b, "%-11s %-25s Local\r\n", "User", fullName)
					break
				}
			}
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}, objs

	case "get-mpcomputerstatus":
		obj := map[string]any{
			"AMServiceEnabled":              true,
			"AntispywareEnabled":            true,
			"AntivirusEnabled":              true,
			"RealTimeProtectionEnabled":     true,
			"NISEnabled":                    true,
			"AMEngineVersion":               "1.1.23110.2",
			"AMProductVersion":              "4.18.23110.3",
			"AntivirusSignatureVersion":     "1.403.1120.0",
			"AntispywareSignatureVersion":   "1.403.1120.0",
			"AntivirusSignatureLastUpdated": "2024-01-15T12:00:00Z",
			"ComputerState":                 0,
		}
		fields := []string{
			"AMEngineVersion", "AMProductVersion", "AMServiceEnabled",
			"AntispywareEnabled", "AntivirusEnabled", "AntivirusSignatureLastUpdated",
			"AntivirusSignatureVersion", "NISEnabled", "RealTimeProtectionEnabled",
		}
		return CmdResult{Stdout: formatPSList([]map[string]any{obj}, fields), NewCWD: cwd}, []map[string]any{obj}

	case "get-process", "gps", "ps":
		filter := extractPSArg(rest, "-name", 0)
		var objs []map[string]any
		var b strings.Builder
		b.WriteString("Handles  NPM(K)    PM(K)      WS(K)     Id  ProcessName\r\n-------  ------    -----      -----     --  -----------\r\n")
		for _, p := range st.Processes {
			procName := strings.TrimSuffix(p.Name, ".exe")
			if filter != "" && !WinWildcardMatch(filter, procName) && !WinWildcardMatch(filter, p.Name) {
				continue
			}
			objs = append(objs, map[string]any{
				"Id":          p.PID,
				"ProcessName": procName,
				"Name":        procName,
				"WS":          p.MemKB * 1024,
				"Path":        `C:\Windows\System32\` + p.Name,
			})
			fmt.Fprintf(&b, "%7d  %6d  %7d  %9d  %5d  %s\r\n", 120, 12, p.MemKB, p.MemKB, p.PID, procName)
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}, objs

	case "get-scheduledtask":
		filter := extractPSArg(rest, "-taskname", 0)
		var objs []map[string]any
		var b strings.Builder
		b.WriteString("TaskPath                                       TaskName                          State\r\n--------                                       --------                          -----\r\n")
		for _, task := range st.ScheduledTasks {
			if filter != "" && !WinWildcardMatch(filter, task.TaskName) {
				continue
			}
			tp := task.TaskPath
			if tp == "" {
				tp = `\`
			}
			state := task.State
			if state == "" {
				state = "Ready"
			}
			objs = append(objs, map[string]any{
				"TaskPath": tp,
				"TaskName": task.TaskName,
				"State":    state,
				"Author":   task.Author,
				"Execute":  task.Execute,
			})
			fmt.Fprintf(&b, "%-46s %-33s %s\r\n", tp, task.TaskName, state)
		}
		return CmdResult{Stdout: strings.TrimRight(b.String(), "\r\n"), NewCWD: cwd}, objs

	case "get-smbserverconfiguration":
		obj := map[string]any{
			"EnableSMB1Protocol":       st.SMB.SMBv1Enabled,
			"EnableSMB2Protocol":       true,
			"RequireSecuritySignature": st.SMB.SigningRequired,
			"EnableSecuritySignature":  true,
			"AutoShareWorkstation":     st.SMB.AutoShareWks,
		}
		out := fmt.Sprintf("EnableSMB1Protocol       : %v\r\nEnableSMB2Protocol       : True\r\nRequireSecuritySignature : %v\r\nEnableSecuritySignature  : True",
			st.SMB.SMBv1Enabled, st.SMB.SigningRequired)
		return CmdResult{Stdout: out, NewCWD: cwd}, []map[string]any{obj}

	case "get-winevent":
		return execWevtutil(st, cwd, []string{"qe", extractPSArg(rest, "-logname", 0)}), nil

	case "write-output", "echo":
		return CmdResult{Stdout: strings.Join(rest, " "), NewCWD: cwd}, nil

	default:
		// Fallback to cmd.exe handler for hybrid commands (whoami, hostname, dir, etc.)
		return t.execSingleLocked(context.Background(), st, user, cwd, stage), nil
	}
}

// --- Parsing & Shell Utility Helpers ---

func expandWindowsEnv(st *WindowsState, user, s string) string {
	pairs := []string{
		"%SystemRoot%", `C:\Windows`,
		"%SYSTEMROOT%", `C:\Windows`,
		"%systemroot%", `C:\Windows`,
		"%WINDIR%", `C:\Windows`,
		"%windir%", `C:\Windows`,
		"%TEMP%", `C:\Windows\Temp`,
		"%TMP%", `C:\Windows\Temp`,
		"%SystemDrive%", "C:",
		"%COMPUTERNAME%", st.ComputerName,
		"%USERNAME%", user,
		"%USERPROFILE%", `C:\Users\` + user,
		"%ProgramFiles%", `C:\Program Files`,
		"%PROGRAMFILES%", `C:\Program Files`,
		"%ProgramFiles(x86)%", `C:\Program Files (x86)`,
		"%ProgramData%", `C:\ProgramData`,
	}
	for k, v := range st.EnvVars {
		pairs = append(pairs, "%"+k+"%", v, "%"+strings.ToUpper(k)+"%", v)
	}
	return strings.NewReplacer(pairs...).Replace(s)
}

func unwrapCmdWrapper(line string) string {
	trimmed := strings.TrimSpace(line)
	low := strings.ToLower(trimmed)
	for _, prefix := range []string{
		`cmd.exe `,
		`cmd `,
		`c:\windows\system32\cmd.exe `,
		`"c:\windows\system32\cmd.exe" `,
		`%comspec% `,
	} {
		if strings.HasPrefix(low, prefix) {
			rest := strings.TrimSpace(trimmed[len(prefix):])
			for _, flag := range []string{"/c ", "/C ", "/q /c ", "/Q /C ", "/k ", "/K "} {
				if strings.HasPrefix(rest, flag) {
					inner := strings.TrimSpace(rest[len(flag):])
					if len(inner) >= 2 && inner[0] == '"' && inner[len(inner)-1] == '"' {
						// Find the first unescaped quote after index 0.
						q2 := -1
						for i := 1; i < len(inner); i++ {
							if inner[i] == '"' && inner[i-1] != '\\' {
								q2 = i
								break
							}
						}
						// Do not unwrap `"C:\path\tool.exe" -arg "val"`.
						isQuotedExe := q2 > 1 && q2 < len(inner)-1 && inner[q2+1] == ' ' &&
							strings.HasSuffix(strings.ToLower(inner[1:q2]), ".exe")
						if !isQuotedExe {
							inner = inner[1 : len(inner)-1]
							if strings.Contains(inner, `\"`) {
								inner = strings.ReplaceAll(inner, `\"`, `"`)
							}
						}
					}
					return inner
				}
			}
		}
	}
	return trimmed
}

func looksLikePowerShellInvocation(line string) bool {
	args := tokenizeWinArgs(line)
	if len(args) == 0 {
		return false
	}
	cmd := strings.ToLower(args[0])
	if idx := strings.LastIndexAny(cmd, `\/`); idx >= 0 {
		cmd = cmd[idx+1:]
	}
	return cmd == "powershell" || cmd == "powershell.exe" || cmd == "pwsh" || cmd == "pwsh.exe"
}

func looksLikePowerShellCmdlet(line string) bool {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "(") && strings.Contains(strings.ToLower(trimmed), "get-") {
		return true
	}
	args := tokenizeWinArgs(trimmed)
	if len(args) == 0 {
		return false
	}
	low := strings.ToLower(args[0])
	for _, prefix := range []string{"get-", "set-", "start-", "stop-", "test-", "select-", "add-", "remove-", "write-", "out-"} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return low == "gci" || low == "gwmi" || low == "gsv"
}

func extractPowerShellScript(line string) (string, error) {
	args := tokenizeWinArgs(line)
	for i := 1; i < len(args); i++ {
		low := strings.ToLower(args[i])
		if (low == "-encodedcommand" || low == "-enc" || low == "-e") && i+1 < len(args) {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(args[i+1]))
			if err != nil {
				return "", fmt.Errorf("invalid -EncodedCommand base64: %w", err)
			}
			return decodeUTF16LEBytes(raw), nil
		}
		if (low == "-command" || low == "-c") && i+1 < len(args) {
			return strings.Join(args[i+1:], " "), nil
		}
	}
	// If no explicit -Command flag, skip known flags and join the rest.
	var remaining []string
	skipNext := false
	for i := 1; i < len(args); i++ {
		if skipNext {
			skipNext = false
			continue
		}
		low := strings.ToLower(args[i])
		if low == "-noprofile" || low == "-nop" || low == "-noninteractive" || low == "-noni" || low == "-nologo" {
			continue
		}
		if low == "-executionpolicy" || low == "-ep" || low == "-windowstyle" || low == "-w" {
			skipNext = true
			continue
		}
		remaining = append(remaining, args[i])
	}
	return strings.Join(remaining, " "), nil
}

func decodeUTF16LEBytes(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(u16))
}

func parseRedirection(line string) (cmdPart, file string, appendMode, mergeStderr bool) {
	inSingle, inDouble := false, false
	// First check for trailing 2>&1
	trimmed := strings.TrimSpace(line)
	if strings.HasSuffix(trimmed, "2>&1") {
		mergeStderr = true
		trimmed = strings.TrimSpace(strings.TrimSuffix(trimmed, "2>&1"))
	}
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if ch == '>' && !inSingle && !inDouble {
			// Skip `2>` stderr-only or `>&`
			if i > 0 && trimmed[i-1] == '2' {
				continue
			}
			start := i
			if i > 0 && trimmed[i-1] == '1' {
				start = i - 1
			}
			after := i + 1
			if after < len(trimmed) && trimmed[after] == '>' {
				appendMode = true
				after++
			}
			rest := strings.TrimSpace(trimmed[after:])
			if strings.HasSuffix(rest, "2>&1") {
				mergeStderr = true
				rest = strings.TrimSpace(strings.TrimSuffix(rest, "2>&1"))
			}
			file = strings.Trim(rest, `"'`)
			cmdPart = strings.TrimSpace(trimmed[:start])
			return cmdPart, file, appendMode, mergeStderr
		}
	}
	return trimmed, "", false, mergeStderr
}

type chainSegment struct {
	cmd string
	op  string
}

func splitCmdChain(line string) []chainSegment {
	var out []chainSegment
	inSingle, inDouble := false, false
	braceDepth := 0
	start := 0
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble {
			if ch == '{' {
				braceDepth++
			} else if ch == '}' && braceDepth > 0 {
				braceDepth--
			} else if ch == '&' && braceDepth == 0 {
				// Skip `2>&1` / `>&` redirections.
				if i > 0 && line[i-1] == '>' {
					continue
				}
				// Skip PowerShell call operator `& { ... }`.
				after := strings.TrimSpace(line[i+1:])
				if strings.HasPrefix(after, "{") {
					continue
				}
				op := "&"
				next := i + 1
				if next < len(line) && line[next] == '&' {
					op = "&&"
					next++
				}
				seg := strings.TrimSpace(line[start:i])
				if seg != "" {
					out = append(out, chainSegment{cmd: seg, op: op})
				}
				start = next
				i = next - 1
			}
		}
	}
	if tail := strings.TrimSpace(line[start:]); tail != "" {
		out = append(out, chainSegment{cmd: tail})
	}
	return out
}

func splitPipeline(script string) []string {
	var out []string
	inSingle, inDouble := false, false
	start := 0
	for i := 0; i < len(script); i++ {
		ch := script[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if ch == '|' && !inSingle && !inDouble {
			out = append(out, strings.TrimSpace(script[start:i]))
			start = i + 1
		}
	}
	out = append(out, strings.TrimSpace(script[start:]))
	return out
}

func tokenizeWinArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '"' && !inSingle:
			inDouble = !inDouble
		case ch == '\'' && !inDouble:
			inSingle = !inSingle
		case (ch == ' ' || ch == '\t') && !inSingle && !inDouble:
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

func extractPSArg(args []string, flagName string, positionalIdx int) string {
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], flagName) && i+1 < len(args) {
			return args[i+1]
		}
	}
	if positionalIdx < 0 {
		return ""
	}
	pos := 0
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") {
			low := strings.ToLower(args[i])
			if low != "-recurse" && low != "-file" && low != "-force" && low != "-online" && low != "-allusers" {
				i++ // skip value of other named parameter
			}
			continue
		}
		if pos == positionalIdx {
			return args[i]
		}
		pos++
	}
	return ""
}

func hasPSFlag(args []string, flagName string) bool {
	for _, a := range args {
		if strings.EqualFold(a, flagName) {
			return true
		}
	}
	return false
}

func parsePSFieldList(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		if strings.EqualFold(args[i], "-property") || strings.EqualFold(args[i], "-expandproperty") {
			continue
		}
		if strings.HasPrefix(args[i], "-") {
			continue
		}
		for _, part := range strings.Split(args[i], ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func psBool(b bool) string {
	if b {
		return "True"
	}
	return "False"
}

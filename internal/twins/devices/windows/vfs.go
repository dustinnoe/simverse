package windows

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// NormalizeWinPath normalizes a Windows path (e.g., "c:/windows/temp/" -> "C:\windows\temp")
// and returns (displayPath, lookupKey).
func NormalizeWinPath(p string) (string, string) {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, "/", `\`)
	for strings.Contains(p, `\\`) {
		p = strings.ReplaceAll(p, `\\`, `\`)
	}
	if p == "" || p == `\` {
		return `C:\`, `c:\`
	}
	// Resolve relative drive-less paths against C:\
	if len(p) >= 2 && p[1] == ':' {
		drive := strings.ToUpper(p[:1])
		rest := p[2:]
		if rest == "" || rest == `\` {
			return drive + `:\`, strings.ToLower(drive) + `:\`
		}
		if !strings.HasPrefix(rest, `\`) {
			rest = `\` + rest
		}
		p = drive + ":" + rest
	} else {
		p = `C:\` + strings.TrimPrefix(p, `\`)
	}

	// Resolve "." and ".." path segments.
	drivePrefix := p[:2] // "C:"
	rest := strings.TrimPrefix(p[2:], `\`)
	parts := strings.Split(rest, `\`)
	stack := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		stack = append(stack, part)
	}
	if len(stack) == 0 {
		disp := drivePrefix + `\`
		return disp, strings.ToLower(disp)
	}
	disp := drivePrefix + `\` + strings.Join(stack, `\`)
	return disp, strings.ToLower(disp)
}

// ResolveWinPath resolves a relative or absolute Windows path against cwd.
func ResolveWinPath(cwd, target string) (string, string) {
	t := strings.TrimSpace(target)
	t = strings.Trim(t, `"`)
	if t == "" {
		return NormalizeWinPath(cwd)
	}
	t = strings.ReplaceAll(t, "/", `\`)
	if len(t) >= 2 && t[1] == ':' {
		return NormalizeWinPath(t)
	}
	if strings.HasPrefix(t, `\`) {
		// Keep current drive letter.
		baseDisp, _ := NormalizeWinPath(cwd)
		return NormalizeWinPath(baseDisp[:2] + t)
	}
	baseDisp, _ := NormalizeWinPath(cwd)
	if !strings.HasSuffix(baseDisp, `\`) {
		baseDisp += `\`
	}
	return NormalizeWinPath(baseDisp + t)
}

// ParentWinPath returns the parent directory of a normalized Windows path.
func ParentWinPath(p string) (string, string) {
	disp, _ := NormalizeWinPath(p)
	if len(disp) <= 3 { // "C:\"
		return disp, strings.ToLower(disp)
	}
	idx := strings.LastIndex(disp, `\`)
	if idx <= 2 {
		root := disp[:3]
		return root, strings.ToLower(root)
	}
	parent := disp[:idx]
	return parent, strings.ToLower(parent)
}

// BaseWinName returns the final path element of a Windows path.
func BaseWinName(p string) string {
	disp, _ := NormalizeWinPath(p)
	if len(disp) <= 3 {
		return disp
	}
	idx := strings.LastIndex(disp, `\`)
	if idx < 0 {
		return disp
	}
	return disp[idx+1:]
}

// EnsureDir creates a directory and all parent directories in the state's VFS.
func (s *WindowsState) EnsureDir(path string) *VFSNode {
	if s.FS == nil {
		s.FS = make(map[string]*VFSNode)
	}
	disp, key := NormalizeWinPath(path)
	if node, ok := s.FS[key]; ok {
		return node
	}
	now := time.Now().UTC()
	if !s.BootTime.IsZero() {
		now = s.BootTime
	}
	if len(disp) > 3 {
		parentDisp, _ := ParentWinPath(disp)
		s.EnsureDir(parentDisp)
	}
	node := &VFSNode{
		Path:        disp,
		IsDir:       true,
		CreatedTime: now,
		ModTime:     now,
	}
	s.FS[key] = node
	return node
}

// PutFile writes or replaces a file in the state's VFS, creating parent directories automatically.
func (s *WindowsState) PutFile(path string, data []byte) *VFSNode {
	disp, key := NormalizeWinPath(path)
	parentDisp, _ := ParentWinPath(disp)
	s.EnsureDir(parentDisp)

	now := time.Now().UTC()
	created := now
	if existing, ok := s.FS[key]; ok && !existing.CreatedTime.IsZero() {
		created = existing.CreatedTime
	}
	node := &VFSNode{
		Path:        disp,
		IsDir:       false,
		Data:        append([]byte(nil), data...),
		CreatedTime: created,
		ModTime:     now,
	}
	s.FS[key] = node
	return node
}

// PutArtifactFile puts a lazily-synthesized PE or JAR node into the VFS.
func (s *WindowsState) PutArtifactFile(path string, pe *PEVersionInfo, jar *JARArtifact) *VFSNode {
	disp, key := NormalizeWinPath(path)
	parentDisp, _ := ParentWinPath(disp)
	s.EnsureDir(parentDisp)

	ts := s.BootTime
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	node := &VFSNode{
		Path:        disp,
		IsDir:       false,
		PE:          pe,
		JAR:         jar,
		CreatedTime: ts,
		ModTime:     ts,
	}
	s.FS[key] = node
	return node
}

// PutArchiveFile puts a lazily-synthesized generic ZIP/JAR/WAR/EAR archive node into the VFS.
func (s *WindowsState) PutArchiveFile(path string, arc *ArchiveArtifact) *VFSNode {
	disp, key := NormalizeWinPath(path)
	parentDisp, _ := ParentWinPath(disp)
	s.EnsureDir(parentDisp)

	ts := s.BootTime
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	node := &VFSNode{
		Path:        disp,
		IsDir:       false,
		Archive:     arc,
		CreatedTime: ts,
		ModTime:     ts,
	}
	s.FS[key] = node
	return node
}

// GetNode looks up a file or directory in the VFS (case-insensitive).
func (s *WindowsState) GetNode(path string) (*VFSNode, bool) {
	if s.FS == nil {
		return nil, false
	}
	_, key := NormalizeWinPath(path)
	n, ok := s.FS[key]
	return n, ok
}

// NodeBytes returns the materialized byte content of a VFS file node (generating PE/JAR stubs on demand).
func (n *VFSNode) NodeBytes() []byte {
	if n == nil || n.IsDir {
		return nil
	}
	if len(n.Data) > 0 {
		return n.Data
	}
	if n.PE != nil {
		return GeneratePEStub(*n.PE)
	}
	if n.JAR != nil {
		return GenerateJARStub(*n.JAR)
	}
	if n.Archive != nil {
		return GenerateArchiveStub(*n.Archive)
	}
	return n.Data
}

// DeleteNode removes a file or directory (and children if directory) from the VFS.
func (s *WindowsState) DeleteNode(path string) error {
	if s.FS == nil {
		return os.ErrNotExist
	}
	_, key := NormalizeWinPath(path)
	node, ok := s.FS[key]
	if !ok {
		return os.ErrNotExist
	}
	delete(s.FS, key)
	if node.IsDir {
		prefix := key
		if !strings.HasSuffix(prefix, `\`) {
			prefix += `\`
		}
		for k := range s.FS {
			if strings.HasPrefix(k, prefix) {
				delete(s.FS, k)
			}
		}
	}
	return nil
}

// RenameNode renames a file or directory in the VFS.
func (s *WindowsState) RenameNode(oldPath, newPath string, replaceIfExists bool) error {
	_, oldKey := NormalizeWinPath(oldPath)
	newDisp, newKey := NormalizeWinPath(newPath)
	node, ok := s.FS[oldKey]
	if !ok {
		return os.ErrNotExist
	}
	if _, exists := s.FS[newKey]; exists && !replaceIfExists {
		return os.ErrExist
	}
	parentDisp, _ := ParentWinPath(newDisp)
	s.EnsureDir(parentDisp)

	delete(s.FS, oldKey)
	node.Path = newDisp
	node.ModTime = time.Now().UTC()
	s.FS[newKey] = node
	return nil
}

// ListDir returns direct children of dirPath matching an optional Windows wildcard pattern.
func (s *WindowsState) ListDir(dirPath, pattern string) ([]*VFSNode, error) {
	_, dirKey := NormalizeWinPath(dirPath)
	dirNode, ok := s.FS[dirKey]
	if !ok {
		return nil, os.ErrNotExist
	}
	if !dirNode.IsDir {
		return nil, errors.New("not a directory")
	}
	prefix := dirKey
	if !strings.HasSuffix(prefix, `\`) {
		prefix += `\`
	}

	out := make([]*VFSNode, 0)
	for k, n := range s.FS {
		if k == dirKey || !strings.HasPrefix(k, prefix) {
			continue
		}
		rel := k[len(prefix):]
		if strings.Contains(rel, `\`) {
			continue // Only direct children
		}
		name := BaseWinName(n.Path)
		if pattern != "" && pattern != "*" && pattern != "*.*" {
			if !WinWildcardMatch(pattern, name) {
				continue
			}
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Path) < strings.ToLower(out[j].Path)
	})
	return out, nil
}

// WalkFiles returns all nodes under rootPath (optionally recursive and filtered by wildcard pattern).
func (s *WindowsState) WalkFiles(rootPath, pattern string, recursive, filesOnly bool) []*VFSNode {
	_, rootKey := NormalizeWinPath(rootPath)
	rootNode, ok := s.FS[rootKey]
	if !ok {
		return nil
	}
	if !rootNode.IsDir {
		if pattern == "" || WinWildcardMatch(pattern, BaseWinName(rootNode.Path)) {
			return []*VFSNode{rootNode}
		}
		return nil
	}

	prefix := rootKey
	if !strings.HasSuffix(prefix, `\`) {
		prefix += `\`
	}

	out := make([]*VFSNode, 0)
	for k, n := range s.FS {
		if k == rootKey || !strings.HasPrefix(k, prefix) {
			continue
		}
		rel := k[len(prefix):]
		if !recursive && strings.Contains(rel, `\`) {
			continue
		}
		if filesOnly && n.IsDir {
			continue
		}
		if pattern != "" && pattern != "*" && pattern != "*.*" {
			if !WinWildcardMatch(pattern, BaseWinName(n.Path)) {
				continue
			}
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Path) < strings.ToLower(out[j].Path)
	})
	return out
}

// WinWildcardMatch performs case-insensitive Windows wildcard matching (* and ?).
func WinWildcardMatch(pattern, name string) bool {
	p := strings.ToLower(pattern)
	s := strings.ToLower(name)
	if p == "" || p == "*" || p == "*.*" {
		return true
	}
	return wildcardMatch(p, s)
}

func wildcardMatch(p, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// PopulateBaselineFS initializes the standard Windows directory layout, core OS PE version stubs,
// optional OpenSSH binaries/config, software artifacts, and custom seeded files.
func (s *WindowsState) PopulateBaselineFS(seededFiles []FileSeed) error {
	// Standard Windows skeleton directories.
	for _, dir := range []string{
		`C:\`,
		`C:\Windows`,
		`C:\Windows\System32`,
		`C:\Windows\System32\drivers`,
		`C:\Windows\System32\drivers\etc`,
		`C:\Windows\System32\config`,
		`C:\Windows\System32\Tasks`,
		`C:\Windows\SysWOW64`,
		`C:\Windows\Temp`,
		`C:\Program Files`,
		`C:\Program Files (x86)`,
		`C:\ProgramData`,
		`C:\Users`,
		`C:\Users\Public`,
		`C:\Users\Public\Documents`,
		`C:\Users\Public\Downloads`,
	} {
		s.EnsureDir(dir)
	}

	// User profile directories + authorized_keys if present.
	for _, u := range s.Users {
		base := `C:\Users\` + u.Username
		s.EnsureDir(base)
		s.EnsureDir(base + `\Desktop`)
		s.EnsureDir(base + `\Documents`)
		s.EnsureDir(base + `\Downloads`)
		if len(u.AuthorizedKeys) > 0 {
			s.EnsureDir(base + `\.ssh`)
			s.PutFile(base+`\.ssh\authorized_keys`, []byte(strings.Join(u.AuthorizedKeys, "\n")+"\n"))
		}
	}

	// Core Windows OS PE binaries (checked by file-version patch scanners).
	osVer := s.OS.FullVersionString()
	coreBinaries := []struct {
		path  string
		desc  string
		isDLL bool
	}{
		{`C:\Windows\System32\ntoskrnl.exe`, "NT Kernel & System", false},
		{`C:\Windows\System32\kernel32.dll`, "Windows NT BASE API Client DLL", true},
		{`C:\Windows\System32\ntdll.dll`, "NT Layer DLL", true},
		{`C:\Windows\System32\advapi32.dll`, "Advanced Windows 32 Base API", true},
		{`C:\Windows\System32\cmd.exe`, "Windows Command Processor", false},
		{`C:\Windows\System32\smss.exe`, "Windows Session Manager", false},
		{`C:\Windows\System32\csrss.exe`, "Client Server Runtime Process", false},
		{`C:\Windows\System32\services.exe`, "Services and Controller app", false},
		{`C:\Windows\System32\lsass.exe`, "Local Security Authority Process", false},
		{`C:\Windows\System32\svchost.exe`, "Host Process for Windows Services", false},
		{`C:\Windows\System32\spoolsv.exe`, "Spooler SubSystem App", false},
		{`C:\Windows\explorer.exe`, "Windows Explorer", false},
		{`C:\Windows\System32\win32k.sys`, "Multi-User Win32 Driver", false},
		{`C:\Windows\System32\drivers\srv2.sys`, "Server SMB 2.xxx Driver", false},
		{`C:\Windows\System32\drivers\tcpip.sys`, "TCP/IP Driver", false},
		{`C:\Windows\System32\drivers\ntfs.sys`, "NT File System Driver", false},
		{`C:\Windows\System32\drivers\http.sys`, "HTTP Protocol Stack", false},
		{`C:\Windows\System32\dism.exe`, "Deployment Image Servicing and Management", false},
		{`C:\Windows\System32\wevtutil.exe`, "Eventing Command Line Utility", false},
		{`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "Windows PowerShell", false},
	}
	for _, b := range coreBinaries {
		fname := BaseWinName(b.path)
		s.PutArtifactFile(b.path, &PEVersionInfo{
			FileVersion:      osVer,
			ProductVersion:   osVer,
			CompanyName:      "Microsoft Corporation",
			FileDescription:  b.desc,
			InternalName:     fname,
			OriginalFilename: fname,
			ProductName:      "Microsoft Windows Operating System",
			IsDLL:            b.isDLL,
		}, nil)
	}

	// .NET Framework 4.8 baseline binaries (checked by microsoft_net_framework_installed.nasl & smb_check_dotnet_rollup.nasl)
	dotnetDir := `C:\Windows\Microsoft.NET\Framework64\v4.0.30319`
	if strings.EqualFold(s.OS.Architecture, "x86") {
		dotnetDir = `C:\Windows\Microsoft.NET\Framework\v4.0.30319`
	}
	dotnetVer := s.Security.DotNetVersion
	if dotnetVer == "" {
		dotnetVer = "4.8.4084.0"
	}
	for _, dll := range []string{"Wminet_utils.dll", "mscorlib.dll", "System.dll"} {
		s.PutArtifactFile(dotnetDir+`\`+dll, &PEVersionInfo{
			FileVersion:      dotnetVer,
			ProductVersion:   dotnetVer,
			CompanyName:      "Microsoft Corporation",
			FileDescription:  "Microsoft .NET Framework",
			InternalName:     dll,
			OriginalFilename: dll,
			ProductName:      "Microsoft .NET Framework",
			IsDLL:            true,
		}, nil)
	}

	// Windows Defender binaries (checked by microsoft_windows_defender_win_installed.nbin)
	def := s.effectiveDefender()
	s.PutArtifactFile(`C:\Program Files\Windows Defender\MpCmdRun.exe`, &PEVersionInfo{
		FileVersion:      def.ProductVersion,
		ProductVersion:   def.ProductVersion,
		CompanyName:      "Microsoft Corporation",
		FileDescription:  "Microsoft Malware Protection Command Line Utility",
		InternalName:     "MpCmdRun.exe",
		OriginalFilename: "MpCmdRun.exe",
		ProductName:      "Microsoft Windows Operating System",
	}, nil)
	s.PutArtifactFile(`C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe`, &PEVersionInfo{
		FileVersion:      def.ProductVersion,
		ProductVersion:   def.ProductVersion,
		CompanyName:      "Microsoft Corporation",
		FileDescription:  "Antimalware Service Executable",
		InternalName:     "MsMpEng.exe",
		OriginalFilename: "MsMpEng.exe",
		ProductName:      "Microsoft Windows Operating System",
	}, nil)
	s.PutArtifactFile(`C:\ProgramData\Microsoft\Windows Defender\Definition Updates\Default\mpengine.dll`, &PEVersionInfo{
		FileVersion:      def.EngineVersion,
		ProductVersion:   def.EngineVersion,
		CompanyName:      "Microsoft Corporation",
		FileDescription:  "Microsoft Malware Protection Engine",
		InternalName:     "mpengine.dll",
		OriginalFilename: "mpengine.dll",
		ProductName:      "Microsoft Malware Protection",
		IsDLL:            true,
	}, nil)

	// Standard Windows prodspec.ini and hosts file over C$/ADMIN$
	bitVer := 64
	if strings.EqualFold(s.OS.Architecture, "x86") {
		bitVer = 32
	}
	prodspec := fmt.Sprintf("[SMS Inventory Identification]\r\nVersion=1.0\r\n\r\n[Product Specification]\r\nProduct=%s\r\nVersion=%d.%d\r\nLocalization=English\r\nServicePackNumber=0\r\nBitVersion=%d\r\n",
		s.OS.ProductName, s.OS.MajorVersion, s.OS.MinorVersion, bitVer)
	s.PutFile(`C:\Windows\System32\prodspec.ini`, []byte(prodspec))
	hostsBody := "# Copyright (c) 1993-2009 Microsoft Corp.\r\n127.0.0.1       localhost\r\n::1             localhost\r\n"
	if s.IP != "" && s.ComputerName != "" {
		hostEntry := strings.ToLower(s.ComputerName)
		if s.DNSDomain != "" {
			hostEntry = hostEntry + "." + s.DNSDomain + " " + hostEntry
		}
		hostsBody += fmt.Sprintf("%s    %s\r\n", s.IP, hostEntry)
	}
	s.PutFile(`C:\Windows\System32\drivers\etc\hosts`, []byte(hostsBody))

	// Ensure root directories for any extra volumes in Storage.Volumes
	for _, v := range s.effectiveVolumes() {
		dl := strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(v.DriveLetter), `\`))
		if dl != "" && !strings.EqualFold(dl, "C:") {
			if !strings.HasSuffix(dl, ":") {
				dl += ":"
			}
			s.EnsureDir(dl + `\`)
		}
	}

	// Scheduled Task XML files under C:\Windows\System32\Tasks\
	for _, task := range s.ScheduledTasks {
		if strings.TrimSpace(task.TaskName) == "" {
			continue
		}
		author := task.Author
		if author == "" {
			author = `NT AUTHORITY\SYSTEM`
		}
		runAs := task.RunAs
		if runAs == "" {
			runAs = `NT AUTHORITY\SYSTEM`
		}
		execCmd := task.Execute
		if execCmd == "" {
			execCmd = `C:\Windows\System32\cmd.exe`
		}
		subPath := strings.Trim(strings.ReplaceAll(task.TaskPath, "/", `\`), `\`)
		taskFile := `C:\Windows\System32\Tasks\` + task.TaskName
		if subPath != "" {
			taskFile = `C:\Windows\System32\Tasks\` + subPath + `\` + task.TaskName
		}
		xmlBody := fmt.Sprintf("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n  <RegistrationInfo><Author>%s</Author></RegistrationInfo>\r\n  <Principals><Principal id=\"Author\"><UserId>%s</UserId></Principal></Principals>\r\n  <Actions Context=\"Author\"><Exec><Command>%s</Command><Arguments>%s</Arguments></Exec></Actions>\r\n</Task>\r\n",
			author, runAs, execCmd, task.Args)
		s.PutFile(taskFile, []byte(xmlBody))
	}

	// OpenSSH for Windows artifacts — only present when ssh.installed is true!
	s.SyncSSHFiles()

	// Synthesize software artifacts (PE binaries and/or JAR files).
	for _, sw := range s.Software {
		if sw.InstallDir != "" {
			s.EnsureDir(sw.InstallDir)
		}
		if sw.PEBinary != "" {
			pePath := sw.PEBinary
			if !strings.Contains(pePath, `:`) && sw.InstallDir != "" {
				pePath = strings.TrimRight(sw.InstallDir, `\`) + `\` + sw.PEBinary
			}
			fver := sw.FileVersion
			if fver == "" {
				fver = sw.Version
			}
			pub := sw.Publisher
			if pub == "" {
				pub = sw.Name
			}
			fname := BaseWinName(pePath)
			peInfo := &PEVersionInfo{
				FileVersion:      fver,
				ProductVersion:   sw.Version,
				CompanyName:      pub,
				FileDescription:  sw.Name,
				InternalName:     fname,
				OriginalFilename: fname,
				ProductName:      sw.Name,
				Arch:             sw.Arch,
				Authenticode:     sw.Authenticode,
				IsDLL:            strings.HasSuffix(strings.ToLower(fname), ".dll"),
			}
			node := s.PutArtifactFile(pePath, peInfo, nil)
			if sw.Authenticode != nil {
				node.Authenticode = sw.Authenticode
			}
			// For Java/JDK installs where pe_binary is java.exe and install_dir is the JDK root,
			// also populate <install_dir>\bin\java.exe and <install_dir>\release so Nessus Java detectors match.
			if strings.EqualFold(fname, "java.exe") && sw.InstallDir != "" && !strings.HasSuffix(strings.ToLower(strings.TrimRight(sw.InstallDir, `\`)), `\bin`) {
				jdkRoot := strings.TrimRight(sw.InstallDir, `\`)
				binCopy := *peInfo
				binNode := s.PutArtifactFile(jdkRoot+`\bin\java.exe`, &binCopy, nil)
				if sw.Authenticode != nil {
					binNode.Authenticode = sw.Authenticode
				}
				osArch := "x86_64"
				if strings.EqualFold(sw.Arch, "x86") {
					osArch = "x86"
				}
				relText := fmt.Sprintf("IMPLEMENTOR=%q\r\nIMPLEMENTOR_VERSION=%q\r\nJAVA_VERSION=%q\r\nOS_ARCH=%q\r\nOS_NAME=\"Windows\"\r\n",
					pub, sw.Version, sw.Version, osArch)
				s.PutFile(jdkRoot+`\release`, []byte(relText))
			}
		}
		if sw.JARPath != "" {
			s.PutArtifactFile(sw.JARPath, nil, &JARArtifact{
				Title:             sw.Name,
				Version:           sw.Version,
				Vendor:            sw.Publisher,
				GroupID:           sw.MavenGroupID,
				ArtifactID:        sw.MavenArtifactID,
				IncludeJndiLookup: sw.IncludeJndiLookup,
			})
		}
	}

	// Ensure custom SMB share directories exist.
	for _, sh := range s.SMB.Shares {
		if sh.Path != "" {
			s.EnsureDir(sh.Path)
		}
	}

	// Apply explicit scenario file seeds.
	for _, f := range seededFiles {
		if strings.TrimSpace(f.Path) == "" {
			continue
		}
		var node *VFSNode
		switch {
		case f.PE != nil:
			peCopy := *f.PE
			if peCopy.OriginalFilename == "" {
				peCopy.OriginalFilename = BaseWinName(f.Path)
			}
			node = s.PutArtifactFile(f.Path, &peCopy, nil)
			if f.Authenticode != nil {
				node.Authenticode = f.Authenticode
			} else if peCopy.Authenticode != nil {
				node.Authenticode = peCopy.Authenticode
			}
		case f.JAR != nil:
			jarCopy := *f.JAR
			node = s.PutArtifactFile(f.Path, nil, &jarCopy)
		case f.Archive != nil:
			arcCopy := *f.Archive
			node = s.PutArchiveFile(f.Path, &arcCopy)
		case f.ContentBase64 != "":
			raw, err := base64.StdEncoding.DecodeString(f.ContentBase64)
			if err != nil {
				return fmt.Errorf("decode base64 file %q: %w", f.Path, err)
			}
			node = s.PutFile(f.Path, raw)
		default:
			node = s.PutFile(f.Path, []byte(f.Content))
		}
		if f.Authenticode != nil && node.Authenticode == nil {
			node.Authenticode = f.Authenticode
		}
		node.Hidden = f.Hidden
		node.System = f.System
		node.ReadOnly = f.ReadOnly
	}
	return nil
}

// SyncSSHFiles ensures OpenSSH binaries and config exist on disk if and only if SSH.Installed is true.
func (s *WindowsState) SyncSSHFiles() {
	sshBinDir := `C:\Windows\System32\OpenSSH`
	sshCfgDir := `C:\ProgramData\ssh`
	if !s.SSH.Installed {
		_ = s.DeleteNode(sshBinDir)
		_ = s.DeleteNode(sshCfgDir)
		return
	}
	sshVer := extractSSHVersionFromBanner(s.SSH.Banner)
	s.EnsureDir(sshBinDir)
	s.EnsureDir(sshCfgDir)
	s.PutArtifactFile(sshBinDir+`\sshd.exe`, &PEVersionInfo{
		FileVersion:      sshVer,
		ProductVersion:   sshVer,
		CompanyName:      "Microsoft Corporation",
		FileDescription:  "OpenSSH SSH Server",
		InternalName:     "sshd.exe",
		OriginalFilename: "sshd.exe",
		ProductName:      "OpenSSH for Windows",
	}, nil)
	s.PutArtifactFile(sshBinDir+`\ssh.exe`, &PEVersionInfo{
		FileVersion:      sshVer,
		ProductVersion:   sshVer,
		CompanyName:      "Microsoft Corporation",
		FileDescription:  "OpenSSH SSH Client",
		InternalName:     "ssh.exe",
		OriginalFilename: "ssh.exe",
		ProductName:      "OpenSSH for Windows",
	}, nil)

	pwAuth := "yes"
	if !s.SSH.AllowPasswords {
		pwAuth = "no"
	}
	cfgText := fmt.Sprintf("# Simverse OpenSSH for Windows Configuration\nPort 22\nPasswordAuthentication %s\nPubkeyAuthentication yes\nSubsystem sftp sftp-server.exe\n", pwAuth)
	s.PutFile(sshCfgDir+`\sshd_config`, []byte(cfgText))
}

func extractSSHVersionFromBanner(banner string) string {
	// e.g. "SSH-2.0-OpenSSH_for_Windows_8.1" -> "8.1.0.1"
	b := strings.TrimSpace(banner)
	idx := strings.LastIndex(b, "_")
	if idx >= 0 && idx+1 < len(b) {
		v := strings.TrimRight(b[idx+1:], "pP0123456789")
		if v == "" {
			v = b[idx+1:]
		}
		if strings.Contains(b[idx+1:], ".") {
			raw := b[idx+1:]
			if pIdx := strings.IndexAny(raw, "pP "); pIdx >= 0 {
				raw = raw[:pIdx]
			}
			return raw + ".0.1"
		}
	}
	return "8.1.0.1"
}

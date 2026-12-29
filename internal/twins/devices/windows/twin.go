package windows

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"golang.org/x/crypto/ssh"
)

// Twin implements a stateful Windows workstation/server DeviceTwin supporting
// SMB2/3 + DCE/RPC (:445), toggleable OpenSSH for Windows (:22), and WinRM (:5985/:5986)
// strictly on its own dedicated virtual IP address.
type Twin struct {
	id         string
	ip         netip.Addr
	hostname   string
	store      *store.Store
	repo       *store.RecordRepository
	startedAt  time.Time
	hostSigner ssh.Signer

	mu              sync.Mutex
	onServiceChange func()
	winrmShells     map[string]*winrmShellState
	winrmChallenges map[string][8]byte
	dcomMgr         *dcomManager
	ephemeralEvents []EventLogEntry
	ephemeralSeq    uint64
}

// New creates a new Windows DeviceTwin with a realistic Windows 10 Pro baseline.
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	var signer ssh.Signer
	if _, priv, err := ed25519.GenerateKey(rand.Reader); err == nil {
		signer, _ = ssh.NewSignerFromKey(priv)
	}
	t := &Twin{
		id:              id,
		ip:              ip,
		hostname:        hostname,
		store:           st,
		repo:            st.NewRepository("device:" + id),
		startedAt:       time.Now().UTC(),
		hostSigner:      signer,
		winrmShells:     make(map[string]*winrmShellState),
		winrmChallenges: make(map[string][8]byte),
	}
	_ = t.ensureBaseline(context.Background())
	return t
}

func (t *Twin) ID() string       { return t.id }
func (t *Twin) Vendor() string   { return "windows" }
func (t *Twin) IP() netip.Addr   { return t.ip }
func (t *Twin) Hostname() string { return t.hostname }

// DedicatedIPOnly enforces that Windows machines never use alternate localhost fallback ports;
// they always listen on standard Windows ports on their own virtual IP address.
func (t *Twin) DedicatedIPOnly() bool { return true }

// SetServiceChangeHook registers a callback invoked whenever toggleable services change state.
func (t *Twin) SetServiceChangeHook(fn func()) {
	t.mu.Lock()
	t.onServiceChange = fn
	t.mu.Unlock()
}

// Close releases in-memory WinRM shells, DCOM object handles, and callbacks when the twin is unloaded.
func (t *Twin) Close(ctx context.Context) error {
	t.mu.Lock()
	t.onServiceChange = nil
	clear(t.winrmShells)
	clear(t.winrmChallenges)
	t.ephemeralEvents = nil
	dcom := t.dcomMgr
	t.dcomMgr = nil
	t.mu.Unlock()

	if dcom != nil {
		dcom.mu.Lock()
		clear(dcom.objects)
		dcom.mu.Unlock()
	}
	return nil
}

func (t *Twin) notifyServiceChange() {
	t.mu.Lock()
	fn := t.onServiceChange
	t.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// ServiceEnabled reports whether a protocol listener should be active on this Windows IP.
func (t *Twin) ServiceEnabled(proto string) bool {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	switch proto {
	case "ssh":
		return st.SSH.Installed && st.SSH.Running
	case "smb":
		return st.SMB.Enabled
	case "winrm_http":
		return st.WinRM.Enabled && st.WinRM.EnableHTTP
	case "winrm_https":
		return st.WinRM.Enabled && st.WinRM.EnableHTTPS
	case "dcom_epmap", "dcom_wmi":
		return st.WMI.Enabled
	default:
		return false
	}
}

func (t *Twin) baselineState() WindowsState {
	shortHost := strings.ToUpper(strings.SplitN(t.hostname, ".", 2)[0])
	if shortHost == "" {
		shortHost = strings.ToUpper(t.id)
	}
	dnsDomain := ""
	if parts := strings.SplitN(t.hostname, ".", 2); len(parts) == 2 {
		dnsDomain = parts[1]
	}

	st := WindowsState{
		SchemaVersion:   CurrentSchemaVersion,
		IP:              t.ip.String(),
		ComputerName:    shortHost,
		Domain:          "WORKGROUP",
		Workgroup:       "WORKGROUP",
		DNSDomain:       dnsDomain,
		MachineSID:      "S-1-5-21-3623811015-3361044348-30300820",
		RegisteredOwner: "Windows User",
		OS:              BuiltinOSProfile("windows_10_22h2"),
		Hardware:        BuiltinHardwareProfile("bare_metal", shortHost+"|"+t.id),
		SSH: SSHConfig{
			Installed:      false, // Windows clients do not ship with OpenSSH Server installed by default
			Running:        false,
			StartupType:    "automatic",
			Banner:         "SSH-2.0-OpenSSH_for_Windows_8.1",
			DefaultShell:   "cmd",
			AllowPasswords: true,
		},
		SMB: SMBConfig{
			Enabled:          true,
			SigningRequired:  false,
			SMBv1Enabled:     false,
			AllowNullSession: false,
			AutoShareWks:     true,
			UACRemoteFilter:  false, // LocalAccountTokenFilterPolicy=1 by default for scanner friendliness
		},
		WinRM: WinRMConfig{
			Enabled:     true,
			EnableHTTP:  true,
			EnableHTTPS: true,
			AllowBasic:  true,
		},
		WMI: WMIConfig{
			Enabled: true,
		},
		PasswordPolicy: PasswordPolicy{
			MinLength:          8,
			MaxAgeDays:         90,
			MinAgeDays:         1,
			LockoutThreshold:   5,
			HistoryLength:      5,
			ComplexityRequired: true,
		},
		Users: []UserAccount{
			{
				Username: "Administrator",
				Password: "Password123!",
				FullName: "Built-in Administrator",
				Comment:  "Built-in account for administering the computer/domain",
				RID:      500,
				Enabled:  true,
				Groups:   []string{"Administrators", "Remote Management Users"},
			},
			{
				Username: "Guest",
				Password: "",
				FullName: "Guest",
				Comment:  "Built-in account for guest access",
				RID:      501,
				Enabled:  false,
				Groups:   []string{"Guests"},
			},
		},
		Services: []ServiceEntry{
			{Name: "LanmanServer", DisplayName: "Server", ImagePath: `C:\Windows\system32\svchost.exe -k netsvcs -p`, StartType: "automatic", State: "running", Account: "LocalSystem", PID: 1024},
			{Name: "LanmanWorkstation", DisplayName: "Workstation", ImagePath: `C:\Windows\System32\svchost.exe -k NetworkService -p`, StartType: "automatic", State: "running", Account: `NT AUTHORITY\NetworkService`, PID: 1040},
			{Name: "RemoteRegistry", DisplayName: "Remote Registry", ImagePath: `C:\Windows\system32\svchost.exe -k localService -p`, StartType: "manual", State: "running", Account: `NT AUTHORITY\LocalService`, PID: 1120},
			{Name: "Winmgmt", DisplayName: "Windows Management Instrumentation", ImagePath: `C:\Windows\system32\svchost.exe -k netsvcs -p`, StartType: "automatic", State: "running", Account: "LocalSystem", PID: 1184},
			{Name: "WinRM", DisplayName: "Windows Remote Management (WS-Management)", ImagePath: `C:\Windows\System32\svchost.exe -k NetworkService -p`, StartType: "automatic", State: "running", Account: `NT AUTHORITY\NetworkService`, PID: 1208},
			{Name: "EventLog", DisplayName: "Windows Event Log", ImagePath: `C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -p`, StartType: "automatic", State: "running", Account: `NT AUTHORITY\LocalService`, PID: 864},
			{Name: "Spooler", DisplayName: "Print Spooler", ImagePath: `C:\Windows\System32\spoolsv.exe`, StartType: "automatic", State: "running", Account: "LocalSystem", PID: 1412},
			{Name: "WinDefend", DisplayName: "Microsoft Defender Antivirus Service", ImagePath: `"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"`, StartType: "automatic", State: "running", Account: "LocalSystem", PID: 1620},
		},
		Hotfixes: []HotfixEntry{
			{KB: "KB5031356", Description: "Security Update", InstalledBy: `NT AUTHORITY\SYSTEM`, InstalledOn: "10/10/2023"},
		},
		AppxPackages: defaultAppxPackages("x64"),
		Processes: []ProcessEntry{
			{PID: 4, Name: "System", Session: "Services", MemKB: 144, User: `NT AUTHORITY\SYSTEM`},
			{PID: 412, Name: "smss.exe", Session: "Services", MemKB: 1048, User: `NT AUTHORITY\SYSTEM`},
			{PID: 580, Name: "csrss.exe", Session: "Services", MemKB: 4820, User: `NT AUTHORITY\SYSTEM`},
			{PID: 644, Name: "services.exe", Session: "Services", MemKB: 9240, User: `NT AUTHORITY\SYSTEM`},
			{PID: 660, Name: "lsass.exe", Session: "Services", MemKB: 18420, User: `NT AUTHORITY\SYSTEM`},
			{PID: 1024, Name: "svchost.exe", Session: "Services", MemKB: 24512, User: `NT AUTHORITY\SYSTEM`, Service: "LanmanServer"},
			{PID: 1120, Name: "svchost.exe", Session: "Services", MemKB: 12800, User: `NT AUTHORITY\LocalService`, Service: "RemoteRegistry"},
			{PID: 1208, Name: "svchost.exe", Session: "Services", MemKB: 19340, User: `NT AUTHORITY\NetworkService`, Service: "WinRM"},
			{PID: 2480, Name: "explorer.exe", Session: "Console", MemKB: 64200, User: shortHost + `\Administrator`},
		},
		FS:                make(map[string]*VFSNode),
		RegistryOverrides: make(map[string]map[string]RegValue),
		BootTime:          t.startedAt,
	}

	st.syncServiceCoherence()
	for _, hf := range st.Hotfixes {
		st.AppendEvent("Setup", 2, "Microsoft-Windows-Servicing",
			fmt.Sprintf("Package Package_for_%s~31bf3856ad364e35~amd64~~%d.%d.1.0 was successfully changed to the Installed state.",
				hf.KB, st.OS.BuildNumber, st.OS.UBR))
	}
	_ = st.PopulateBaselineFS(nil)
	return st
}

func defaultAppxPackages(osArch string) []AppxPackageEntry {
	arch := "X64"
	if strings.EqualFold(osArch, "x86") {
		arch = "X86"
	}
	return []AppxPackageEntry{
		{
			Name:            "Microsoft.WindowsCalculator",
			Version:         "11.2307.4.0",
			InstallLocation: `C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_11.2307.4.0_x64__8wekyb3d8bbwe`,
			Architecture:    arch,
			Publisher:       "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
		},
		{
			Name:            "Microsoft.WindowsNotepad",
			Version:         "11.2307.27.0",
			InstallLocation: `C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2307.27.0_x64__8wekyb3d8bbwe`,
			Architecture:    arch,
			Publisher:       "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
		},
		{
			Name:            "Microsoft.DesktopAppInstaller",
			Version:         "1.21.3133.0",
			InstallLocation: `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.21.3133.0_x64__8wekyb3d8bbwe`,
			Architecture:    arch,
			Publisher:       "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
		},
	}
}

// syncServiceCoherence keeps Services, Processes, and OpenSSH/WinRM/SMB settings aligned.
func (s *WindowsState) syncServiceCoherence() {
	// Keep sshd and ssh-agent services aligned with SSH.Installed and SSH.Running.
	filtered := make([]ServiceEntry, 0, len(s.Services))
	for _, svc := range s.Services {
		if strings.EqualFold(svc.Name, "sshd") || strings.EqualFold(svc.Name, "ssh-agent") {
			continue
		}
		if strings.EqualFold(svc.Name, "WinRM") {
			if s.WinRM.Enabled {
				svc.State = "running"
			} else {
				svc.State = "stopped"
			}
		}
		if strings.EqualFold(svc.Name, "LanmanServer") {
			if s.SMB.Enabled {
				svc.State = "running"
			} else {
				svc.State = "stopped"
			}
		}
		if strings.EqualFold(svc.Name, "Winmgmt") {
			if s.WMI.Enabled {
				svc.State = "running"
			} else {
				svc.State = "stopped"
			}
		}
		filtered = append(filtered, svc)
	}
	if s.SSH.Installed {
		stateStr := "stopped"
		var pid uint32
		if s.SSH.Running {
			stateStr = "running"
			pid = 2122
		}
		startType := s.SSH.StartupType
		if startType == "" {
			startType = "automatic"
		}
		filtered = append(filtered,
			ServiceEntry{
				Name:        "sshd",
				DisplayName: "OpenSSH SSH Server",
				ImagePath:   `C:\Windows\System32\OpenSSH\sshd.exe`,
				StartType:   startType,
				State:       stateStr,
				Account:     "LocalSystem",
				Description: "SSH protocol based service to provide secure encrypted communications between two untrusted hosts over an insecure network.",
				PID:         pid,
			},
			ServiceEntry{
				Name:        "ssh-agent",
				DisplayName: "OpenSSH Authentication Agent",
				ImagePath:   `C:\Windows\System32\OpenSSH\ssh-agent.exe`,
				StartType:   "manual",
				State:       "stopped",
				Account:     "LocalSystem",
			},
		)
	}
	s.Services = filtered

	// Keep sshd.exe process aligned with SSH.Installed && SSH.Running.
	procs := make([]ProcessEntry, 0, len(s.Processes))
	for _, p := range s.Processes {
		if strings.EqualFold(p.Name, "sshd.exe") {
			continue
		}
		procs = append(procs, p)
	}
	if s.SSH.Installed && s.SSH.Running {
		procs = append(procs, ProcessEntry{
			PID:     2122,
			Name:    "sshd.exe",
			Session: "Services",
			MemKB:   9820,
			User:    `NT AUTHORITY\SYSTEM`,
			Service: "sshd",
		})
	}
	s.Processes = procs
}

func (t *Twin) ensureBaseline(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var st WindowsState
	if err := t.repo.Get(ctx, "state", "current", &st); errors.Is(err, store.ErrNotFound) {
		return t.repo.Put(ctx, "state", "current", t.baselineState())
	}
	return nil
}

func (t *Twin) loadStateLocked(ctx context.Context) WindowsState {
	var st WindowsState
	if err := t.repo.Get(ctx, "state", "current", &st); err != nil {
		st = t.baselineState()
		_ = t.repo.Put(ctx, "state", "current", st)
	}
	if st.FS == nil {
		st.FS = make(map[string]*VFSNode)
	}
	if st.RegistryOverrides == nil {
		st.RegistryOverrides = make(map[string]map[string]RegValue)
	}
	if st.IP == "" {
		st.IP = t.ip.String()
	}
	return st
}

func (t *Twin) saveStateLocked(ctx context.Context, st WindowsState) error {
	return t.repo.Put(ctx, "state", "current", st)
}

func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	if err := t.repo.ClearTwin(ctx); err != nil {
		t.mu.Unlock()
		return err
	}
	t.winrmShells = make(map[string]*winrmShellState)
	t.winrmChallenges = make(map[string][8]byte)
	t.dcomMgr = nil
	t.ephemeralEvents = nil
	t.ephemeralSeq = 0
	err := t.repo.Put(ctx, "state", "current", t.baselineState())
	t.mu.Unlock()
	t.notifyServiceChange()
	return err
}

// Seed applies a declarative YAML/JSON Windows host configuration.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	var seed struct {
		SchemaVersion    string           `json:"schema_version"`
		OSProfile        string           `json:"os_profile"`
		ProductName      string           `json:"product_name"`
		EditionID        string           `json:"edition_id"`
		InstallationType string           `json:"installation_type"`
		BuildNumber      *uint16          `json:"build_number"`
		UBR              *uint32          `json:"ubr"`
		DisplayVersion   string           `json:"display_version"`
		Architecture     string           `json:"architecture"`
		CSDVersion       string           `json:"csd_version"`
		ProductType      string           `json:"product_type"`
		BuildLabEx       string           `json:"build_lab_ex"`
		ComputerName     string           `json:"computer_name"`
		Domain           string           `json:"domain"`
		Workgroup        string           `json:"workgroup"`
		DNSDomain        string           `json:"dns_domain"`
		MachineSID       string           `json:"machine_sid"`
		RegisteredOwner  string           `json:"registered_owner"`
		Hardware         *HardwareProfile `json:"hardware"`
		Clock            *ClockConfig     `json:"clock"`
		Network          *NetworkConfig   `json:"network"`
		Storage          *StorageConfig   `json:"storage"`
		Security         *SecurityConfig  `json:"security"`
		SSH              *struct {
			Installed      *bool  `json:"installed"`
			Running        *bool  `json:"running"`
			Enabled        *bool  `json:"enabled"` // Alias for running (and sets installed if omitted)
			StartupType    string `json:"startup_type"`
			Banner         string `json:"banner"`
			DefaultShell   string `json:"default_shell"`
			AllowPasswords *bool  `json:"allow_passwords"`
		} `json:"ssh"`
		SMB *struct {
			Enabled          *bool         `json:"enabled"`
			SigningRequired  *bool         `json:"signing_required"`
			SMBv1Enabled     *bool         `json:"smbv1_enabled"`
			AllowNullSession *bool         `json:"allow_null_session"`
			AutoShareWks     *bool         `json:"auto_share_wks"`
			UACRemoteFilter  *bool         `json:"uac_remote_filter"`
			Shares           []ShareConfig `json:"shares"`
		} `json:"smb"`
		WinRM *struct {
			Enabled     *bool `json:"enabled"`
			EnableHTTP  *bool `json:"enable_http"`
			EnableHTTPS *bool `json:"enable_https"`
			AllowBasic  *bool `json:"allow_basic"`
		} `json:"winrm"`
		WMI *struct {
			Enabled *bool `json:"enabled"`
		} `json:"wmi"`
		PasswordPolicy *PasswordPolicy      `json:"password_policy"`
		Users          []UserAccount        `json:"users"`
		Services       []ServiceEntry       `json:"services"`
		Hotfixes       []HotfixEntry        `json:"hotfixes"`
		Software       []SoftwareEntry      `json:"software"`
		AppxPackages   []AppxPackageEntry   `json:"appx_packages"`
		ScheduledTasks []ScheduledTaskEntry `json:"scheduled_tasks"`
		Processes      []ProcessEntry       `json:"processes"`
		ListeningPorts []PortEntry          `json:"listening_ports"`
		EnvVars        map[string]string    `json:"env_vars"`
		CLIResponses   map[string]string    `json:"cli_responses"`
		Files          []FileSeed           `json:"files"`
		Registry       []RegistrySeed       `json:"registry"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode windows seed: %w", err)
	}
	schemaVer, err := ValidateSchemaVersion(seed.SchemaVersion)
	if err != nil {
		return err
	}

	t.mu.Lock()
	st := t.baselineState()
	st.SchemaVersion = schemaVer

	if seed.OSProfile != "" {
		st.OS = BuiltinOSProfile(seed.OSProfile)
	}
	if seed.ProductName != "" {
		st.OS.ProductName = seed.ProductName
	}
	if seed.EditionID != "" {
		st.OS.EditionID = seed.EditionID
	}
	if seed.InstallationType != "" {
		st.OS.InstallationType = seed.InstallationType
	}
	if seed.BuildNumber != nil {
		st.OS.BuildNumber = *seed.BuildNumber
	}
	if seed.UBR != nil {
		st.OS.UBR = *seed.UBR
	}
	if seed.DisplayVersion != "" {
		st.OS.DisplayVersion = seed.DisplayVersion
	}
	if seed.Architecture != "" {
		st.OS.Architecture = seed.Architecture
	}
	if seed.CSDVersion != "" {
		st.OS.CSDVersion = seed.CSDVersion
	}
	if seed.ProductType != "" {
		st.OS.ProductType = seed.ProductType
	}
	if seed.BuildLabEx != "" {
		st.OS.BuildLabEx = seed.BuildLabEx
	}
	if seed.ComputerName != "" {
		st.ComputerName = strings.ToUpper(strings.TrimSpace(seed.ComputerName))
	}
	if seed.Domain != "" {
		st.Domain = strings.ToUpper(strings.TrimSpace(seed.Domain))
		if seed.Workgroup == "" {
			st.Workgroup = st.Domain
		}
	}
	if seed.Workgroup != "" {
		st.Workgroup = strings.ToUpper(strings.TrimSpace(seed.Workgroup))
	}
	if seed.DNSDomain != "" {
		st.DNSDomain = strings.TrimSpace(seed.DNSDomain)
	}
	if seed.MachineSID != "" {
		st.MachineSID = strings.TrimSpace(seed.MachineSID)
	}
	if seed.RegisteredOwner != "" {
		st.RegisteredOwner = seed.RegisteredOwner
	}

	// Re-derive baseline hardware if ComputerName changed, then layer hardware overrides.
	hwPreset := "bare_metal"
	if seed.Hardware != nil && seed.Hardware.Preset != "" {
		hwPreset = seed.Hardware.Preset
	}
	st.Hardware = BuiltinHardwareProfile(hwPreset, st.ComputerName+"|"+t.id)
	if seed.Hardware != nil {
		mergeHardwareProfile(&st.Hardware, *seed.Hardware)
	}

	if seed.Clock != nil {
		st.Clock = *seed.Clock
		st.BootTime = st.effectiveBootTime()
	}
	if seed.Network != nil {
		st.Network = *seed.Network
	}
	if seed.Storage != nil {
		st.Storage = *seed.Storage
	}
	if seed.Security != nil {
		st.Security = *seed.Security
	}

	if seed.SSH != nil {
		if seed.SSH.Installed != nil {
			st.SSH.Installed = *seed.SSH.Installed
		}
		if seed.SSH.Running != nil {
			st.SSH.Running = *seed.SSH.Running
			if *seed.SSH.Running && seed.SSH.Installed == nil {
				st.SSH.Installed = true
			}
		}
		if seed.SSH.Enabled != nil {
			st.SSH.Running = *seed.SSH.Enabled
			if *seed.SSH.Enabled && seed.SSH.Installed == nil {
				st.SSH.Installed = true
			}
		}
		if !st.SSH.Installed {
			st.SSH.Running = false
		}
		if seed.SSH.StartupType != "" {
			st.SSH.StartupType = seed.SSH.StartupType
		}
		if seed.SSH.Banner != "" {
			st.SSH.Banner = seed.SSH.Banner
		}
		if seed.SSH.DefaultShell != "" {
			st.SSH.DefaultShell = strings.ToLower(strings.TrimSpace(seed.SSH.DefaultShell))
		}
		if seed.SSH.AllowPasswords != nil {
			st.SSH.AllowPasswords = *seed.SSH.AllowPasswords
		}
	}

	if seed.SMB != nil {
		if seed.SMB.Enabled != nil {
			st.SMB.Enabled = *seed.SMB.Enabled
		}
		if seed.SMB.SigningRequired != nil {
			st.SMB.SigningRequired = *seed.SMB.SigningRequired
		}
		if seed.SMB.SMBv1Enabled != nil {
			st.SMB.SMBv1Enabled = *seed.SMB.SMBv1Enabled
		}
		if seed.SMB.AllowNullSession != nil {
			st.SMB.AllowNullSession = *seed.SMB.AllowNullSession
		}
		if seed.SMB.AutoShareWks != nil {
			st.SMB.AutoShareWks = *seed.SMB.AutoShareWks
		}
		if seed.SMB.UACRemoteFilter != nil {
			st.SMB.UACRemoteFilter = *seed.SMB.UACRemoteFilter
		}
		if len(seed.SMB.Shares) > 0 {
			st.SMB.Shares = seed.SMB.Shares
		}
	}

	if seed.WinRM != nil {
		if seed.WinRM.Enabled != nil {
			st.WinRM.Enabled = *seed.WinRM.Enabled
		}
		if seed.WinRM.EnableHTTP != nil {
			st.WinRM.EnableHTTP = *seed.WinRM.EnableHTTP
		}
		if seed.WinRM.EnableHTTPS != nil {
			st.WinRM.EnableHTTPS = *seed.WinRM.EnableHTTPS
		}
		if seed.WinRM.AllowBasic != nil {
			st.WinRM.AllowBasic = *seed.WinRM.AllowBasic
		}
	}

	if seed.WMI != nil && seed.WMI.Enabled != nil {
		st.WMI.Enabled = *seed.WMI.Enabled
	}

	if seed.PasswordPolicy != nil {
		st.PasswordPolicy = *seed.PasswordPolicy
	}

	if len(seed.Users) > 0 {
		nextRID := uint32(1001)
		users := make([]UserAccount, 0, len(seed.Users))
		for _, u := range seed.Users {
			if u.RID == 0 {
				if strings.EqualFold(u.Username, "Administrator") {
					u.RID = 500
				} else if strings.EqualFold(u.Username, "Guest") {
					u.RID = 501
				} else {
					u.RID = nextRID
					nextRID++
				}
			}
			// Default seeded users to enabled unless explicitly named Guest with no password.
			if !u.Enabled && !strings.EqualFold(u.Username, "Guest") {
				u.Enabled = true
			}
			if len(u.Groups) == 0 {
				if u.RID == 500 {
					u.Groups = []string{"Administrators", "Remote Management Users"}
				} else {
					u.Groups = []string{"Users"}
				}
			}
			users = append(users, u)
		}
		st.Users = users
	}

	if len(seed.Services) > 0 {
		for _, customSvc := range seed.Services {
			if existing, ok := st.FindService(customSvc.Name); ok {
				if customSvc.DisplayName != "" {
					existing.DisplayName = customSvc.DisplayName
				}
				if customSvc.ImagePath != "" {
					existing.ImagePath = customSvc.ImagePath
				}
				if customSvc.StartType != "" {
					existing.StartType = customSvc.StartType
				}
				if customSvc.State != "" {
					existing.State = customSvc.State
				}
				if customSvc.Account != "" {
					existing.Account = customSvc.Account
				}
			} else {
				if customSvc.StartType == "" {
					customSvc.StartType = "manual"
				}
				if customSvc.State == "" {
					customSvc.State = "stopped"
				}
				if customSvc.Account == "" {
					customSvc.Account = "LocalSystem"
				}
				st.Services = append(st.Services, customSvc)
			}
		}
	}

	if seed.Hotfixes != nil {
		st.Hotfixes = seed.Hotfixes
		for _, hf := range st.Hotfixes {
			st.AppendEvent("Setup", 2, "Microsoft-Windows-Servicing",
				fmt.Sprintf("Package Package_for_%s~31bf3856ad364e35~amd64~~%d.%d.1.0 was successfully changed to the Installed state.",
					hf.KB, st.OS.BuildNumber, st.OS.UBR))
		}
	}
	if seed.Software != nil {
		st.Software = seed.Software
	}
	if seed.AppxPackages != nil {
		st.AppxPackages = seed.AppxPackages
	}
	if seed.ScheduledTasks != nil {
		st.ScheduledTasks = seed.ScheduledTasks
	}
	if len(seed.Processes) > 0 {
		nextPID := uint32(3100)
		for _, p := range seed.Processes {
			if p.PID == 0 {
				p.PID = nextPID
				nextPID += 12
			}
			if p.Session == "" {
				p.Session = "Services"
			}
			if p.MemKB == 0 {
				p.MemKB = 16384
			}
			if p.User == "" {
				p.User = `NT AUTHORITY\SYSTEM`
			}
			st.Processes = append(st.Processes, p)
		}
	}
	if len(seed.ListeningPorts) > 0 {
		st.ListeningPorts = seed.ListeningPorts
	}
	if len(seed.EnvVars) > 0 {
		if st.EnvVars == nil {
			st.EnvVars = make(map[string]string, len(seed.EnvVars))
		}
		for k, v := range seed.EnvVars {
			st.EnvVars[k] = v
		}
	}
	if len(seed.CLIResponses) > 0 {
		if st.CLIResponses == nil {
			st.CLIResponses = make(map[string]string, len(seed.CLIResponses))
		}
		for k, v := range seed.CLIResponses {
			st.CLIResponses[k] = v
		}
	}

	for _, r := range seed.Registry {
		if strings.TrimSpace(r.Key) == "" {
			continue
		}
		st.RegSetOverride(r.Key, r.Name, ParseRegTypeName(r.Type), r.Value)
	}

	st.syncServiceCoherence()
	st.FS = make(map[string]*VFSNode)
	if err := st.PopulateBaselineFS(seed.Files); err != nil {
		t.mu.Unlock()
		return err
	}

	saveErr := t.saveStateLocked(ctx, st)
	t.mu.Unlock()
	if saveErr != nil {
		return saveErr
	}
	t.notifyServiceChange()
	return nil
}

// HandleSNMP is unused on Windows client endpoints (returns nil).
func (t *Twin) HandleSNMP(_ context.Context, _ []byte) ([]byte, error) {
	return nil, nil
}

// HandleHTTP serves a diagnostic summary of the Windows twin (when queried via HTTP router).
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"schema_version":  st.SchemaVersion,
		"id":              t.id,
		"vendor":          "windows",
		"ip":              t.ip.String(),
		"hostname":        t.hostname,
		"computer_name":   st.ComputerName,
		"domain":          st.Domain,
		"os":              st.OS,
		"hardware":        st.effectiveHardware(),
		"network":         st.Network,
		"security":        st.Security,
		"ssh":             st.SSH,
		"smb": map[string]any{
			"enabled":          st.SMB.Enabled,
			"signing_required": st.SMB.SigningRequired,
			"smbv1_enabled":    st.SMB.SMBv1Enabled,
			"auto_share_wks":   st.SMB.AutoShareWks,
			"shares":           st.SMB.Shares,
		},
		"winrm":           st.WinRM,
		"wmi":             st.WMI,
		"hotfixes":        st.Hotfixes,
		"software":        st.Software,
		"services":        st.Services,
		"listening_ports": st.ListeningPorts,
	})
}

func mergeHardwareProfile(dst *HardwareProfile, src HardwareProfile) {
	if src.Preset != "" {
		dst.Preset = src.Preset
	}
	if src.CPUs != 0 {
		dst.CPUs = src.CPUs
	}
	if src.Cores != 0 {
		dst.Cores = src.Cores
	}
	if src.Sockets != 0 {
		dst.Sockets = src.Sockets
	}
	if src.CPUModel != "" {
		dst.CPUModel = src.CPUModel
	}
	if src.MemoryMB != 0 {
		dst.MemoryMB = src.MemoryMB
	}
	if src.Manufacturer != "" {
		dst.Manufacturer = src.Manufacturer
	}
	if src.Model != "" {
		dst.Model = src.Model
	}
	if src.SerialNumber != "" {
		dst.SerialNumber = src.SerialNumber
	}
	if src.UUID != "" {
		dst.UUID = src.UUID
	}
	if src.BIOSVendor != "" {
		dst.BIOSVendor = src.BIOSVendor
	}
	if src.BIOSVersion != "" {
		dst.BIOSVersion = src.BIOSVersion
	}
	if src.BIOSDate != "" {
		dst.BIOSDate = src.BIOSDate
	}
	if src.BoardVendor != "" {
		dst.BoardVendor = src.BoardVendor
	}
	if src.BoardProduct != "" {
		dst.BoardProduct = src.BoardProduct
	}
	if src.ChassisCode != 0 {
		dst.ChassisCode = src.ChassisCode
	}
	if src.AssetTag != "" {
		dst.AssetTag = src.AssetTag
	}
	if src.Virtualized != nil {
		dst.Virtualized = src.Virtualized
	}
	if src.UEFI != nil {
		dst.UEFI = src.UEFI
	}
	if src.SecureBoot != nil {
		dst.SecureBoot = src.SecureBoot
	}
}

func (t *Twin) recordActivity(ctx context.Context, proto, method, path, remoteAddr string, status int, detail string) {
	if t.store == nil {
		return
	}
	_ = t.store.RecordAudit(ctx, store.AuditEntry{
		Protocol:    proto,
		Twin:        t.id,
		Method:      method,
		Host:        t.ip.String(),
		Path:        path,
		RemoteAddr:  remoteAddr,
		RequestBody: detail,
		StatusCode:  status,
	})
}

const maxEphemeralEvents = 500

// appendEphemeralEvent records high-frequency runtime security events (such as SMB logons and
// share connections) in an in-memory ring buffer so port 445 traffic never stalls on full-state
// SQLite JSON rewrites while still remaining visible via wevtutil / Get-WinEvent.
func (t *Twin) appendEphemeralEvent(channel string, eventID uint32, provider, message string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ephemeralSeq++
	t.ephemeralEvents = append(t.ephemeralEvents, EventLogEntry{
		RecordID:  100000 + t.ephemeralSeq,
		Channel:   channel,
		EventID:   eventID,
		Provider:  provider,
		Message:   message,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	})
	if len(t.ephemeralEvents) > maxEphemeralEvents {
		t.ephemeralEvents = append([]EventLogEntry(nil), t.ephemeralEvents[len(t.ephemeralEvents)-maxEphemeralEvents:]...)
	}
}

// ephemeralEventsLocked returns a copy of in-memory events matching channel (or all if empty).
// Caller must hold t.mu.
func (t *Twin) ephemeralEventsLocked(channel string) []EventLogEntry {
	if len(t.ephemeralEvents) == 0 {
		return nil
	}
	out := make([]EventLogEntry, 0, len(t.ephemeralEvents))
	for _, ev := range t.ephemeralEvents {
		if channel != "" && !strings.EqualFold(ev.Channel, channel) {
			continue
		}
		out = append(out, ev)
	}
	return out
}

// HandleSSH is implemented in ssh.go; HandleWinRM in winrm.go; HandleSMB in smb.go.
var _ net.Conn

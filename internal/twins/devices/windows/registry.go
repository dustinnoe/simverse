package windows

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Windows Registry value type constants (MS-RRP).
const (
	RegNone      uint32 = 0
	RegSZ        uint32 = 1
	RegExpandSZ  uint32 = 2
	RegBinary    uint32 = 3
	RegDWORD     uint32 = 4
	RegMultiSZ   uint32 = 7
	RegQWORD     uint32 = 11
)

// ParseRegTypeName converts "REG_SZ", "REG_DWORD", etc. to the Win32 registry type constant.
func ParseRegTypeName(name string) uint32 {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "REG_SZ", "SZ", "STRING", "":
		return RegSZ
	case "REG_EXPAND_SZ", "EXPAND_SZ":
		return RegExpandSZ
	case "REG_BINARY", "BINARY":
		return RegBinary
	case "REG_DWORD", "DWORD":
		return RegDWORD
	case "REG_MULTI_SZ", "MULTI_SZ":
		return RegMultiSZ
	case "REG_QWORD", "QWORD":
		return RegQWORD
	default:
		return RegSZ
	}
}

// RegTypeName returns the canonical Win32 string name for a registry value type.
func RegTypeName(t uint32) string {
	switch t {
	case RegSZ:
		return "REG_SZ"
	case RegExpandSZ:
		return "REG_EXPAND_SZ"
	case RegBinary:
		return "REG_BINARY"
	case RegDWORD:
		return "REG_DWORD"
	case RegMultiSZ:
		return "REG_MULTI_SZ"
	case RegQWORD:
		return "REG_QWORD"
	default:
		return "REG_NONE"
	}
}

// NormalizeRegPath normalizes a registry key path to canonical uppercase hive + subpath
// (e.g., "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -> "HKLM\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION").
func NormalizeRegPath(p string) (display string, lookup string) {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, "/", `\`)
	p = strings.TrimSuffix(p, `\`)
	// Handle PowerShell provider syntax like "HKLM:\SOFTWARE\..."
	p = strings.Replace(p, `:\`, `\`, 1)

	parts := strings.SplitN(p, `\`, 2)
	hive := strings.ToUpper(parts[0])
	switch hive {
	case "HKEY_LOCAL_MACHINE", "HKLM":
		hive = "HKLM"
	case "HKEY_CURRENT_USER", "HKCU":
		hive = "HKCU"
	case "HKEY_USERS", "HKU":
		hive = "HKU"
	case "HKEY_CLASSES_ROOT", "HKCR":
		hive = "HKCR"
	case "HKEY_CURRENT_CONFIG", "HKCC":
		hive = "HKCC"
	}
	if len(parts) == 1 || parts[1] == "" {
		return hive, hive
	}
	sub := strings.Trim(parts[1], `\`)
	disp := hive + `\` + sub
	return disp, strings.ToUpper(disp)
}

// RegKeyNode is a computed registry key with its display path and values.
type RegKeyNode struct {
	Path   string
	Values map[string]RegValue // lowercase name -> RegValue
}

// BuildRegistryTree synthesizes the live Windows Registry from WindowsState
// (OS version, services, hotfixes, installed software, SMB/UAC policies, OpenSSH, and overrides).
func (s *WindowsState) BuildRegistryTree() map[string]*RegKeyNode {
	tree := make(map[string]*RegKeyNode)

	ensureKey := func(path string) *RegKeyNode {
		disp, key := NormalizeRegPath(path)
		if existing, ok := tree[key]; ok {
			return existing
		}
		// Ensure all ancestor keys exist so BaseRegEnumKey walks cleanly!
		parts := strings.Split(disp, `\`)
		cur := parts[0]
		for i := 0; i < len(parts); i++ {
			if i > 0 {
				cur += `\` + parts[i]
			}
			uk := strings.ToUpper(cur)
			if _, ok := tree[uk]; !ok {
				tree[uk] = &RegKeyNode{
					Path:   cur,
					Values: make(map[string]RegValue),
				}
			}
		}
		return tree[key]
	}

	setVal := func(path, name string, typ uint32, val any) {
		node := ensureKey(path)
		node.Values[strings.ToLower(name)] = RegValue{
			Name:  name,
			Type:  typ,
			Value: val,
		}
	}

	// Ensure root hives exist.
	for _, h := range []string{"HKLM", "HKCU", "HKU", "HKCR"} {
		ensureKey(h)
	}

	// 1. OS Identification (primary Windows version / service pack registry location)
	cv := `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	setVal(cv, "ProductName", RegSZ, s.OS.ProductName)
	setVal(cv, "EditionID", RegSZ, s.OS.EditionID)
	setVal(cv, "DisplayVersion", RegSZ, s.OS.DisplayVersion)
	setVal(cv, "ReleaseId", RegSZ, s.OS.DisplayVersion)
	setVal(cv, "CurrentVersion", RegSZ, "6.3") // Windows 10/11/2022 keep CurrentVersion="6.3" for compat
	setVal(cv, "CurrentMajorVersionNumber", RegDWORD, uint32(s.OS.MajorVersion))
	setVal(cv, "CurrentMinorVersionNumber", RegDWORD, uint32(s.OS.MinorVersion))
	setVal(cv, "CurrentBuild", RegSZ, strconv.Itoa(int(s.OS.BuildNumber)))
	setVal(cv, "CurrentBuildNumber", RegSZ, strconv.Itoa(int(s.OS.BuildNumber)))
	setVal(cv, "UBR", RegDWORD, s.OS.UBR)
	instType := s.OS.InstallationType
	if instType == "" {
		instType = installationType(s.OS.ProductType)
	}
	buildLab := s.OS.BuildLabEx
	if buildLab == "" {
		buildLab = fmt.Sprintf("%d.1.amd64fre.vb_release.191206-1406", s.OS.BuildNumber)
	}
	setVal(cv, "CurrentType", RegSZ, "Multiprocessor Free")
	setVal(cv, "InstallationType", RegSZ, instType)
	setVal(cv, "SystemRoot", RegSZ, `C:\Windows`)
	setVal(cv, "PathName", RegSZ, `C:\Windows`)
	setVal(cv, "RegisteredOwner", RegSZ, s.RegisteredOwner)
	setVal(cv, "RegisteredOrganization", RegSZ, s.Domain)
	setVal(cv, "CSDVersion", RegSZ, s.OS.CSDVersion)
	setVal(cv, "BuildLabEx", RegSZ, buildLab)

	// 1b. Standard Windows directories, Hardware/BIOS/CPU, SecureBoot, .NET, and Defender keys
	hw := s.effectiveHardware()
	winCV := `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion`
	setVal(winCV, "ProgramFilesDir", RegSZ, `C:\Program Files`)
	setVal(winCV, "ProgramFilesDir (x86)", RegSZ, `C:\Program Files (x86)`)
	setVal(winCV, "CommonFilesDir", RegSZ, `C:\Program Files\Common Files`)
	setVal(winCV, "CommonFilesDir (x86)", RegSZ, `C:\Program Files (x86)\Common Files`)
	profileList := `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	setVal(profileList, "ProgramData", RegSZ, `C:\ProgramData`)
	setVal(profileList, "ProfilesDirectory", RegExpandSZ, `C:\Users`)

	hwSys := `HKLM\HARDWARE\DESCRIPTION\System`
	setVal(hwSys, "Systembios_version", RegSZ, hw.BIOSVendor+" - "+hw.BIOSVersion)
	setVal(hwSys, "SystemBiosVersion", RegMultiSZ, []string{hw.BIOSVendor + " - " + hw.BIOSVersion})
	setVal(hwSys, "Systembios_date", RegSZ, hw.BIOSDate)
	setVal(hwSys, "SystemBiosDate", RegSZ, hw.BIOSDate)
	hwBIOS := `HKLM\HARDWARE\DESCRIPTION\System\BIOS`
	setVal(hwBIOS, "BIOSVendor", RegSZ, hw.BIOSVendor)
	setVal(hwBIOS, "BIOSVersion", RegSZ, hw.BIOSVersion)
	setVal(hwBIOS, "BIOSReleaseDate", RegSZ, hw.BIOSDate)
	setVal(hwBIOS, "SystemManufacturer", RegSZ, hw.Manufacturer)
	setVal(hwBIOS, "SystemProductName", RegSZ, hw.Model)
	setVal(hwBIOS, "BaseBoardManufacturer", RegSZ, hw.BoardVendor)
	setVal(hwBIOS, "BaseBoardProduct", RegSZ, hw.BoardProduct)

	cpuVendor := "GenuineIntel"
	if strings.Contains(strings.ToLower(hw.CPUModel), "amd") {
		cpuVendor = "AuthenticAMD"
	}
	setVal(`HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "ProcessorNameString", RegSZ, hw.CPUModel)
	setVal(`HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "VendorIdentifier", RegSZ, cpuVendor)
	setVal(`HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State`, "UEFISecureBootEnabled", RegDWORD, boolDWORD(s.effectiveSecureBoot()))
	ensureKey(`HKLM\SOFTWARE\Microsoft\Updates`)

	// .NET Framework 4.8 baseline keys & Windows Defender signature metadata
	dotnetRoot := `C:\Windows\Microsoft.NET\Framework64\`
	if strings.EqualFold(s.OS.Architecture, "x86") {
		dotnetRoot = `C:\Windows\Microsoft.NET\Framework\`
	}
	setVal(`HKLM\SOFTWARE\Microsoft\.NETFramework`, "InstallRoot", RegSZ, dotnetRoot)
	dotnetFull := `HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`
	dotnetClient := `HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Client`
	dotnetRel := s.Security.DotNetRelease
	if dotnetRel == 0 {
		dotnetRel = 528040
	}
	dotnetVer := s.Security.DotNetVersion
	if dotnetVer == "" {
		dotnetVer = "4.8.04084"
	}
	dotnetPath := dotnetRoot + `v4.0.30319\`
	for _, k := range []string{dotnetFull, dotnetClient} {
		setVal(k, "Install", RegDWORD, uint32(1))
		setVal(k, "Release", RegDWORD, dotnetRel)
		setVal(k, "Version", RegSZ, dotnetVer)
		setVal(k, "InstallPath", RegSZ, dotnetPath)
	}

	def := s.effectiveDefender()
	defEnabled := def.Enabled != nil && *def.Enabled
	defRTP := def.RealTimeProtection != nil && *def.RealTimeProtection
	defRoot := `HKLM\SOFTWARE\Microsoft\Windows Defender`
	setVal(defRoot, "InstallLocation", RegSZ, `C:\Program Files\Windows Defender\`)
	setVal(defRoot, "DisableAntiSpyware", RegDWORD, boolDWORD(!defEnabled))
	setVal(defRoot, "DisableAntiVirus", RegDWORD, boolDWORD(!defEnabled))
	setVal(defRoot, "ProductStatus", RegDWORD, uint32(524288))
	setVal(defRoot+`\Real-Time Protection`, "DisableRealtimeMonitoring", RegDWORD, boolDWORD(!defRTP))
	defSig := `HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates`
	setVal(defSig, "AVSignatureVersion", RegSZ, def.AVSignatureVersion)
	setVal(defSig, "AVSignatureApplied", RegSZ, def.AVSignatureVersion)
	setVal(defSig, "EngineVersion", RegSZ, def.EngineVersion)
	setVal(defSig, "SignatureLocation", RegSZ, `C:\ProgramData\Microsoft\Windows Defender\Definition Updates\Default`)
	var ftBuf [8]byte
	sigTime := time.Date(2024, 1, 15, 12, 0, 0, 0, time.UTC)
	if def.LastUpdated != "" {
		if parsed, err := time.Parse(time.RFC3339, def.LastUpdated); err == nil {
			sigTime = parsed
		}
	}
	binary.LittleEndian.PutUint64(ftBuf[:], uint64((sigTime.Unix()+11644473600)*10000000))
	setVal(defSig, "SignaturesLastUpdated", RegBinary, ftBuf[:])

	// Windows PowerShell engine version keys
	setVal(`HKLM\SOFTWARE\Microsoft\PowerShell\1`, "Install", RegDWORD, uint32(1))
	setVal(`HKLM\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine`, "PowerShellVersion", RegSZ, "2.0")
	setVal(`HKLM\SOFTWARE\Microsoft\PowerShell\3`, "Install", RegDWORD, uint32(1))
	setVal(`HKLM\SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine`, "PowerShellVersion", RegSZ, fmt.Sprintf("5.1.%d.1", s.OS.BuildNumber))

	// 1c. HKEY_USERS baseline keys (NetworkService environment/console + per-user Uninstall hive + logged-on Volatile Environment)
	setVal(`HKU\S-1-5-20\Environment`, "TEMP", RegExpandSZ, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp`)
	setVal(`HKU\S-1-5-20\Console`, "WindowSize", RegDWORD, uint32(0x00190050))
	setVal(`HKU\S-1-5-20\Software\Microsoft\Command Processor`, "Identity Login", RegSZ, "NetworkService")
	if s.MachineSID != "" {
		adminSID := s.MachineSID + "-500"
		setVal(`HKU\`+adminSID+`\Console`, "WindowSize", RegDWORD, uint32(0x00190050))
		setVal(`HKU\`+adminSID+`\Volatile Environment`, "USERDOMAIN", RegSZ, s.Domain)
		setVal(`HKU\`+adminSID+`\Volatile Environment`, "USERNAME", RegSZ, "Administrator")
		ensureKey(`HKU\` + adminSID + `\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`)
	}
	for _, u := range s.Users {
		if u.RID != 0 && s.MachineSID != "" {
			userSID := fmt.Sprintf("%s-%d", s.MachineSID, u.RID)
			setVal(profileList+`\`+userSID, "ProfileImagePath", RegExpandSZ, `C:\Users\`+u.Username)
			if sidBytes, _ := encodeBinarySID(userSID); len(sidBytes) > 0 {
				setVal(profileList+`\`+userSID, "Sid", RegBinary, sidBytes)
			}
			ensureKey(`HKU\` + userSID + `\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`)
		}
	}

	// 2. Computer Name, ProductOptions, Environment, Tcpip
	setVal(`HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`, "ComputerName", RegSZ, s.ComputerName)
	setVal(`HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName`, "ComputerName", RegSZ, s.ComputerName)
	setVal(`HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions`, "ProductType", RegSZ, s.OS.ProductType)
	envKey := `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
	setVal(envKey, "PROCESSOR_ARCHITECTURE", RegSZ, archEnv(s.OS.Architecture))
	setVal(envKey, "OS", RegSZ, "Windows_NT")
	setVal(envKey, "ComSpec", RegExpandSZ, `C:\Windows\system32\cmd.exe`)
	setVal(envKey, "Path", RegExpandSZ, `C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\`)
	setVal(envKey, "TEMP", RegExpandSZ, `C:\Windows\TEMP`)
	setVal(envKey, "TMP", RegExpandSZ, `C:\Windows\TEMP`)
	for k, v := range s.EnvVars {
		setVal(envKey, k, RegSZ, v)
	}
	tcpParams := `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`
	setVal(tcpParams, "Hostname", RegSZ, s.ComputerName)
	setVal(tcpParams, "NV Hostname", RegSZ, s.ComputerName)
	setVal(tcpParams, "Domain", RegSZ, s.DNSDomain)
	dnsCfg := s.effectiveDNS()
	if len(dnsCfg.Nameservers) > 0 {
		setVal(tcpParams, "NameServer", RegSZ, strings.Join(dnsCfg.Nameservers, " "))
	}
	if len(dnsCfg.Search) > 0 {
		setVal(tcpParams, "SearchList", RegSZ, strings.Join(dnsCfg.Search, ","))
	}

	// 2b. Network Adapters, per-NIC Tcpip Interfaces, and MountedDevices (Nessus 103871, 58181, 63080)
	ifaces := s.effectiveInterfaces(s.IP)
	const netClassGUID = `{4D36E972-E325-11CE-BFC1-08002BE10318}`
	for i, nic := range ifaces {
		nicGUID := nic.GUID
		if nicGUID == "" {
			nicGUID = deterministicWinGUID(fmt.Sprintf("%s:nic-%d", s.ComputerName, i))
		}
		drvVer := nic.DriverVersion
		if drvVer == "" {
			drvVer = "12.19.1.37"
		}
		clsKey := fmt.Sprintf(`HKLM\SYSTEM\CurrentControlSet\Control\Class\%s\%04d`, netClassGUID, i)
		setVal(clsKey, "Characteristics", RegDWORD, uint32(132)) // NCF_PHYSICAL | NCF_HAS_UI
		setVal(clsKey, "DriverDesc", RegSZ, nic.Description)
		setVal(clsKey, "DriverVersion", RegSZ, drvVer)
		setVal(clsKey, "NetCfgInstanceId", RegSZ, nicGUID)
		setVal(clsKey, "DeviceInstanceID", RegSZ, fmt.Sprintf(`PCI\VEN_8086&DEV_100E&SUBSYS_001E8086&REV_02\3&11583659&0&%02X`, 18+i))

		var v4IPs, v4Masks []string
		for _, rawAddr := range nic.Addresses {
			if ipAddr, mask, isV6, ok := parseWinCIDR(rawAddr); ok && !isV6 {
				v4IPs = append(v4IPs, ipAddr)
				v4Masks = append(v4Masks, mask)
			}
		}
		ifKey := tcpParams + `\Interfaces\` + nicGUID
		if len(v4IPs) > 0 {
			setVal(ifKey, "IPAddress", RegMultiSZ, v4IPs)
			setVal(ifKey, "SubnetMask", RegMultiSZ, v4Masks)
		}
		if len(dnsCfg.Nameservers) > 0 {
			setVal(ifKey, "NameServer", RegSZ, strings.Join(dnsCfg.Nameservers, ","))
		}
		setVal(ifKey, "EnableDHCP", RegDWORD, uint32(0))

		connKey := fmt.Sprintf(`HKLM\SYSTEM\CurrentControlSet\Control\Network\%s\%s\Connection`, netClassGUID, nicGUID)
		setVal(connKey, "Name", RegSZ, nic.Name)
	}

	vols := s.effectiveVolumes()
	for i, v := range vols {
		dl := strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(v.DriveLetter), `\`))
		if !strings.HasSuffix(dl, ":") {
			dl += ":"
		}
		var sig [12]byte
		binary.LittleEndian.PutUint32(sig[0:4], 0x53494D00+uint32(i+1))
		binary.LittleEndian.PutUint64(sig[4:12], 0x0000000000100000*uint64(i+1))
		setVal(`HKLM\SYSTEM\MountedDevices`, `\DosDevices\`+dl, RegBinary, sig[:])
	}

	// 3. SMB & UAC Security Policies
	lanman := `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
	setVal(lanman, "EnableSecuritySignature", RegDWORD, uint32(1))
	setVal(lanman, "RequireSecuritySignature", RegDWORD, boolDWORD(s.SMB.SigningRequired))
	setVal(lanman, "SMB1", RegDWORD, boolDWORD(s.SMB.SMBv1Enabled))
	setVal(lanman, "SMB2", RegDWORD, uint32(1))
	setVal(lanman, "SMB3", RegDWORD, uint32(1))
	setVal(lanman, "AutoShareWks", RegDWORD, boolDWORD(s.SMB.AutoShareWks))
	setVal(lanman, "AutoShareServer", RegDWORD, boolDWORD(s.SMB.AutoShareWks))
	if s.SMB.SMBv1Enabled {
		setVal(`HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10`, "Start", RegDWORD, uint32(2))
		setVal(`HKLM\SYSTEM\CurrentControlSet\Services\srv`, "Start", RegDWORD, uint32(2))
	} else {
		setVal(`HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10`, "Start", RegDWORD, uint32(4))
	}

	uacEnabled := true
	if s.Security.UAC != nil {
		uacEnabled = *s.Security.UAC
	}
	polSys := `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	setVal(polSys, "EnableLUA", RegDWORD, boolDWORD(uacEnabled))
	setVal(polSys, "LocalAccountTokenFilterPolicy", RegDWORD, boolDWORD(!s.SMB.UACRemoteFilter))

	lmCompat := uint32(5)
	if s.Security.LMCompatibility != nil {
		lmCompat = *s.Security.LMCompatibility
	}
	lsa := `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`
	setVal(lsa, "RestrictAnonymous", RegDWORD, boolDWORD(!s.SMB.AllowNullSession))
	setVal(lsa, "LmCompatibilityLevel", RegDWORD, lmCompat)
	setVal(lsa, "RunAsPPL", RegDWORD, uint32(0))
	setVal(lsa, "LsaCfgFlags", RegDWORD, uint32(0))

	// 3b. Pending Reboot & File Rename Operations (Nessus smb_reboot_required.nasl 35453)
	if s.Security.RebootRequired {
		setVal(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`,
			deterministicWinGUID(s.ComputerName+":reboot"), RegDWORD, uint32(1))
	}
	if len(s.Security.PendingFileRenames) > 0 {
		setVal(`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`,
			"PendingFileRenameOperations", RegMultiSZ, s.Security.PendingFileRenames)
	}

	// 4. Services under HKLM\SYSTEM\CurrentControlSet\Services\*
	for _, svc := range s.Services {
		svcKey := `HKLM\SYSTEM\CurrentControlSet\Services\` + svc.Name
		setVal(svcKey, "DisplayName", RegSZ, svc.DisplayName)
		setVal(svcKey, "ImagePath", RegExpandSZ, svc.ImagePath)
		setVal(svcKey, "Start", RegDWORD, serviceStartToDWORD(svc.StartType))
		setVal(svcKey, "Type", RegDWORD, uint32(0x10)) // SERVICE_WIN32_OWN_PROCESS
		setVal(svcKey, "DelayedAutostart", RegDWORD, uint32(0))
		if svc.Account != "" {
			setVal(svcKey, "ObjectName", RegSZ, svc.Account)
		}
		desc := svc.Description
		if desc == "" {
			desc = svc.DisplayName
		}
		if desc != "" {
			setVal(svcKey, "Description", RegSZ, desc)
		}
	}

	// 5. OpenSSH keys (present only if SSH is installed)
	if s.SSH.Installed {
		shellPath := `C:\Windows\System32\cmd.exe`
		if strings.EqualFold(s.SSH.DefaultShell, "powershell") {
			shellPath = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		}
		setVal(`HKLM\SOFTWARE\OpenSSH`, "DefaultShell", RegSZ, shellPath)
	}

	// 6. Installed Software (Uninstall keys checked by software inventory clients)
	ensureKey(`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`)
	for _, sw := range s.Software {
		baseUninstall := `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`
		if sw.PerUser != "" {
			if u, ok := s.FindUser(sw.PerUser); ok && u.RID != 0 && s.MachineSID != "" {
				baseUninstall = fmt.Sprintf(`HKU\%s-%d\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`, s.MachineSID, u.RID)
			}
		} else if strings.EqualFold(strings.TrimSpace(sw.Arch), "x86") || strings.EqualFold(strings.TrimSpace(sw.Arch), "i386") {
			baseUninstall = `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\`
		}
		appKey := baseUninstall + sanitizeKeyPart(sw.Name)
		setVal(appKey, "DisplayName", RegSZ, sw.Name)
		setVal(appKey, "DisplayVersion", RegSZ, sw.Version)
		setVal(appKey, "InstallDate", RegSZ, "20240115")
		vMaj, vMin, _, _ := parseFourPartVersion(sw.Version)
		setVal(appKey, "VersionMajor", RegDWORD, uint32(vMaj))
		setVal(appKey, "VersionMinor", RegDWORD, uint32(vMin))
		if sw.Publisher != "" {
			setVal(appKey, "Publisher", RegSZ, sw.Publisher)
		}
		if sw.InstallDir != "" {
			setVal(appKey, "InstallLocation", RegSZ, sw.InstallDir)
		}
		if sw.PEBinary != "" {
			pePath := sw.PEBinary
			if !strings.Contains(pePath, `:`) && sw.InstallDir != "" {
				pePath = strings.TrimRight(sw.InstallDir, `\`) + `\` + sw.PEBinary
			}
			setVal(appKey, "DisplayIcon", RegSZ, pePath+",0")
		}
		setVal(appKey, "UninstallString", RegSZ, fmt.Sprintf(`MsiExec.exe /X{%s}`, sanitizeKeyPart(sw.Name)))

		// Synthesize vendor-specific Java / OpenJDK / Eclipse Adoptium registry keys
		// queried by Nessus java_jre_installed_win.nbin / temurin_java_win_installed.nbin / openjdk_win_installed.nbin.
		lowName := strings.ToLower(sw.Name)
		lowPub := strings.ToLower(sw.Publisher)
		if sw.InstallDir != "" && (strings.Contains(lowName, "openjdk") || strings.Contains(lowName, "jdk") || strings.Contains(lowName, "jre") || strings.Contains(lowName, "java") || strings.Contains(lowPub, "adoptium") || strings.Contains(lowPub, "adoptopenjdk")) {
			jdkDir := strings.TrimRight(sw.InstallDir, `\`)
			if strings.Contains(lowPub, "adoptium") || strings.Contains(lowName, "temurin") {
				setVal(`HKLM\SOFTWARE\Eclipse Adoptium\JDK\`+sw.Version+`\hotspot\MSI`, "Path", RegSZ, jdkDir+`\`)
			}
			if strings.Contains(lowPub, "adoptopenjdk") || strings.Contains(lowName, "adoptopenjdk") {
				setVal(`HKLM\SOFTWARE\AdoptOpenJDK\JDK\`+sw.Version+`\hotspot\MSI`, "Path", RegSZ, jdkDir+`\`)
			}
			if strings.Contains(lowName, "jre") && !strings.Contains(lowName, "jdk") {
				setVal(`HKLM\SOFTWARE\JavaSoft\JRE`, "CurrentVersion", RegSZ, sw.Version)
				setVal(`HKLM\SOFTWARE\JavaSoft\JRE\`+sw.Version, "JavaHome", RegSZ, jdkDir)
				setVal(`HKLM\SOFTWARE\JavaSoft\Java Runtime Environment`, "CurrentVersion", RegSZ, sw.Version)
				setVal(`HKLM\SOFTWARE\JavaSoft\Java Runtime Environment\`+sw.Version, "JavaHome", RegSZ, jdkDir)
			} else {
				setVal(`HKLM\SOFTWARE\JavaSoft\JDK`, "CurrentVersion", RegSZ, sw.Version)
				setVal(`HKLM\SOFTWARE\JavaSoft\JDK\`+sw.Version, "JavaHome", RegSZ, jdkDir)
				setVal(`HKLM\SOFTWARE\JavaSoft\Java Development Kit`, "CurrentVersion", RegSZ, sw.Version)
				setVal(`HKLM\SOFTWARE\JavaSoft\Java Development Kit\`+sw.Version, "JavaHome", RegSZ, jdkDir)
			}
		}
	}

	// 7. Hotfixes / CBS Packages (checked by patch inventory clients)
	for _, hf := range s.Hotfixes {
		kb := strings.ToUpper(strings.TrimSpace(hf.KB))
		if kb == "" {
			continue
		}
		if !strings.HasPrefix(kb, "KB") {
			kb = "KB" + kb
		}
		hfKey := `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\HotFix\` + kb
		setVal(hfKey, "Installed", RegDWORD, uint32(1))
		setVal(hfKey, "Fix Description", RegSZ, hf.Description)
		setVal(hfKey, "Installed On", RegSZ, hf.InstalledOn)

		cbsPkg := fmt.Sprintf(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages\Package_for_%s~31bf3856ad364e35~amd64~~10.0.1.0`, kb)
		setVal(cbsPkg, "CurrentState", RegDWORD, uint32(112)) // 0x70 = Installed
		setVal(cbsPkg, "InstallName", RegSZ, fmt.Sprintf("Package_for_%s.mum", kb))
		ftHigh, ftLow := parseInstallDateToFiletime(hf.InstalledOn)
		setVal(cbsPkg, "InstallTimeHigh", RegDWORD, ftHigh)
		setVal(cbsPkg, "InstallTimeLow", RegDWORD, ftLow)
	}

	// 8. Standard Run keys + scenario startup items (Nessus smb_enum_startup_registry.nasl 58452)
	ensureKey(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`)
	ensureKey(`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`)
	ensureKey(`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`)
	for _, item := range s.Security.StartupItems {
		if item.Name == "" || item.Command == "" {
			continue
		}
		targetKey := `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
		if item.Wow64 {
			targetKey = `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`
		}
		setVal(targetKey, item.Name, RegSZ, item.Command)
	}

	// 9. Apply mutable / scenario registry overrides last
	for rawKey, vals := range s.RegistryOverrides {
		for _, rv := range vals {
			setVal(rawKey, rv.Name, rv.Type, rv.Value)
		}
	}

	return tree
}

// RegGetValue looks up a single value in the live registry tree.
func (s *WindowsState) RegGetValue(keyPath, valueName string) (RegValue, bool) {
	return regTreeGetValue(s.BuildRegistryTree(), keyPath, valueName)
}

func regTreeGetValue(tree map[string]*RegKeyNode, keyPath, valueName string) (RegValue, bool) {
	_, normKey := NormalizeRegPath(keyPath)
	node, ok := tree[normKey]
	if !ok {
		return RegValue{}, false
	}
	rv, ok := node.Values[strings.ToLower(valueName)]
	return rv, ok
}

// RegListSubkeys returns direct subkey names under keyPath in deterministic order.
func (s *WindowsState) RegListSubkeys(keyPath string) ([]string, bool) {
	return regTreeListSubkeys(s.BuildRegistryTree(), keyPath)
}

func regTreeListSubkeys(tree map[string]*RegKeyNode, keyPath string) ([]string, bool) {
	_, normKey := NormalizeRegPath(keyPath)
	if _, ok := tree[normKey]; !ok {
		return nil, false
	}
	prefix := normKey + `\`
	subkeys := make([]string, 0)
	for k, node := range tree {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		rel := k[len(prefix):]
		if strings.Contains(rel, `\`) {
			continue
		}
		// Extract original-case child segment from node.Path.
		idx := strings.LastIndex(node.Path, `\`)
		if idx >= 0 {
			subkeys = append(subkeys, node.Path[idx+1:])
		} else {
			subkeys = append(subkeys, node.Path)
		}
	}
	sort.Strings(subkeys)
	return subkeys, true
}

// RegListValues returns all values directly under keyPath in deterministic order.
func (s *WindowsState) RegListValues(keyPath string) ([]RegValue, bool) {
	return regTreeListValues(s.BuildRegistryTree(), keyPath)
}

func regTreeListValues(tree map[string]*RegKeyNode, keyPath string) ([]RegValue, bool) {
	_, normKey := NormalizeRegPath(keyPath)
	node, ok := tree[normKey]
	if !ok {
		return nil, false
	}
	out := make([]RegValue, 0, len(node.Values))
	for _, rv := range node.Values {
		out = append(out, rv)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, true
}

// RegSetOverride persists a custom registry value in WindowsState.RegistryOverrides.
func (s *WindowsState) RegSetOverride(keyPath, name string, typ uint32, val any) {
	if s.RegistryOverrides == nil {
		s.RegistryOverrides = make(map[string]map[string]RegValue)
	}
	disp, normKey := NormalizeRegPath(keyPath)
	_ = disp
	if s.RegistryOverrides[normKey] == nil {
		s.RegistryOverrides[normKey] = make(map[string]RegValue)
	}
	s.RegistryOverrides[normKey][strings.ToLower(name)] = RegValue{
		Name:  name,
		Type:  typ,
		Value: val,
	}
}

// EncodeRegValueWire encodes a RegValue into raw MS-RRP wire bytes matching its Win32 registry type.
func EncodeRegValueWire(rv RegValue) []byte {
	switch rv.Type {
	case RegDWORD:
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], toUint32(rv.Value))
		return b[:]
	case RegQWORD:
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], toUint64(rv.Value))
		return b[:]
	case RegBinary:
		switch v := rv.Value.(type) {
		case []byte:
			return v
		case string:
			if decoded, err := hex.DecodeString(strings.TrimPrefix(v, "0x")); err == nil {
				return decoded
			}
			return []byte(v)
		default:
			return nil
		}
	case RegMultiSZ:
		var strs []string
		switch v := rv.Value.(type) {
		case []string:
			strs = v
		case []any:
			for _, item := range v {
				strs = append(strs, fmt.Sprint(item))
			}
		default:
			strs = []string{fmt.Sprint(v)}
		}
		var out []byte
		for _, item := range strs {
			out = append(out, encodeUTF16LENull(item)...)
		}
		out = append(out, 0, 0) // final double null
		return out
	default: // REG_SZ, REG_EXPAND_SZ
		return encodeUTF16LENull(fmt.Sprint(rv.Value))
	}
}

// FormatRegValueText formats a RegValue for `reg query` output.
func FormatRegValueText(rv RegValue) string {
	switch rv.Type {
	case RegDWORD:
		return fmt.Sprintf("0x%x", toUint32(rv.Value))
	case RegQWORD:
		return fmt.Sprintf("0x%x", toUint64(rv.Value))
	case RegBinary:
		return strings.ToUpper(hex.EncodeToString(EncodeRegValueWire(rv)))
	default:
		return fmt.Sprint(rv.Value)
	}
}

func toUint32(v any) uint32 {
	switch n := v.(type) {
	case uint32:
		return n
	case int:
		return uint32(n)
	case int64:
		return uint32(n)
	case uint64:
		return uint32(n)
	case float64:
		return uint32(n)
	case string:
		parsed, _ := strconv.ParseUint(strings.TrimSpace(n), 0, 32)
		return uint32(parsed)
	case bool:
		if n {
			return 1
		}
		return 0
	default:
		return 0
	}
}

func toUint64(v any) uint64 {
	switch n := v.(type) {
	case uint64:
		return n
	case uint32:
		return uint64(n)
	case int:
		return uint64(n)
	case int64:
		return uint64(n)
	case float64:
		return uint64(n)
	case string:
		parsed, _ := strconv.ParseUint(strings.TrimSpace(n), 0, 64)
		return parsed
	default:
		return 0
	}
}

func boolDWORD(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

func installationType(productType string) string {
	if strings.EqualFold(productType, "ServerNT") {
		return "Server"
	}
	return "Client"
}

func archEnv(arch string) string {
	if strings.EqualFold(arch, "x86") {
		return "x86"
	}
	return "AMD64"
}

func serviceStartToDWORD(start string) uint32 {
	switch strings.ToLower(strings.TrimSpace(start)) {
	case "automatic", "auto":
		return 2 // SERVICE_AUTO_START
	case "disabled":
		return 4 // SERVICE_DISABLED
	default:
		return 3 // SERVICE_DEMAND_START (manual)
	}
}

func sanitizeKeyPart(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, `\`, "_")
	s = strings.ReplaceAll(s, "/", "_")
	if s == "" {
		return "App"
	}
	return s
}

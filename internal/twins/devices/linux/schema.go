package linux

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// CurrentSchemaVersion is the active Linux twin scenario configuration schema version.
const CurrentSchemaVersion = "v1"

// ValidateSchemaVersion ensures a scenario config declares a supported schema version.
// An empty version defaults to CurrentSchemaVersion for backward compatibility.
func ValidateSchemaVersion(v string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(v))
	if norm == "" || norm == "1" || norm == "v1" {
		return CurrentSchemaVersion, nil
	}
	return "", fmt.Errorf("unsupported linux twin schema_version %q (supported: %q)", v, CurrentSchemaVersion)
}

// BuiltinHardwareProfile returns a coherent SMBIOS/DMI, firmware, and virtualization
// preset by identifier ("bare_metal", "vmware", "qemu", "aws_ec2", "azure").
func BuiltinHardwareProfile(name, seedKey string) HardwareProfile {
	sum := sha256.Sum256([]byte("simverse-linux-dmi:" + seedKey))
	uuid := strings.ToUpper(fmt.Sprintf("%08x-%04x-4%03x-%04x-%012x",
		sum[0:4],
		sum[4:6],
		uint16(sum[6]&0x0f)<<8|uint16(sum[7]),
		(uint16(sum[8]&0x3f)|0x80)<<8|uint16(sum[9]),
		sum[10:16],
	))
	serial := fmt.Sprintf("SV%02X%02X%02X%02X", sum[16], sum[17], sum[18], sum[19])

	switch strings.ToLower(strings.TrimSpace(name)) {
	case "vmware", "esxi", "vsphere":
		return HardwareProfile{
			Preset:         "vmware",
			CPUs:           2,
			CPUModel:       "Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz",
			MemoryKB:       4024320,
			SwapKB:         2097148,
			SysVendor:      "VMware, Inc.",
			ProductName:    "VMware Virtual Platform",
			ProductVersion: "None",
			ProductSerial:  "VMware-" + serial,
			ProductUUID:    uuid,
			BIOSVendor:     "Phoenix Technologies LTD",
			BIOSVersion:    "6.00",
			BIOSDate:       "11/12/2020",
			BoardVendor:    "Intel Corporation",
			BoardName:      "440BX Desktop Reference Platform",
			ChassisType:    "Other",
			ChassisCode:    "1",
			AssetTag:       "No Asset Tag",
			Virtualized:    boolPtr(true),
			UEFI:           boolPtr(false),
			SecureBoot:     boolPtr(false),
		}
	case "qemu", "kvm", "libvirt":
		return HardwareProfile{
			Preset:         "qemu",
			CPUs:           2,
			CPUModel:       "QEMU Virtual CPU version 2.5+",
			MemoryKB:       4024320,
			SwapKB:         2097148,
			SysVendor:      "QEMU",
			ProductName:    "Standard PC (Q35 + ICH9, 2009)",
			ProductVersion: "pc-q35-8.2",
			ProductSerial:  "Not Specified",
			ProductUUID:    uuid,
			BIOSVendor:     "SeaBIOS",
			BIOSVersion:    "1.16.3-debian-1.16.3-2",
			BIOSDate:       "04/01/2014",
			BoardVendor:    "QEMU",
			BoardName:      "Standard PC (Q35 + ICH9, 2009)",
			ChassisType:    "Other",
			ChassisCode:    "1",
			AssetTag:       "Not Specified",
			Virtualized:    boolPtr(true),
			UEFI:           boolPtr(false),
			SecureBoot:     boolPtr(false),
		}
	case "aws_ec2", "ec2", "aws":
		ec2UUID := "EC2" + uuid[3:]
		return HardwareProfile{
			Preset:         "aws_ec2",
			CPUs:           2,
			CPUModel:       "Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz",
			MemoryKB:       4024320,
			SwapKB:         0,
			SysVendor:      "Amazon EC2",
			ProductName:    "t3.medium",
			ProductVersion: "Not Specified",
			ProductSerial:  "ec2-" + strings.ToLower(serial),
			ProductUUID:    ec2UUID,
			BIOSVendor:     "Amazon EC2",
			BIOSVersion:    "1.0",
			BIOSDate:       "10/16/2017",
			BoardVendor:    "Amazon EC2",
			BoardName:      "t3.medium",
			ChassisType:    "Other",
			ChassisCode:    "1",
			AssetTag:       "i-0" + strings.ToLower(fmt.Sprintf("%016x", sum[0:8])),
			Virtualized:    boolPtr(true),
			HypervisorUUID: strings.ToLower(ec2UUID),
			UEFI:           boolPtr(false),
			SecureBoot:     boolPtr(false),
		}
	case "azure", "hyperv", "hyper-v":
		return HardwareProfile{
			Preset:         "azure",
			CPUs:           2,
			CPUModel:       "Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz",
			MemoryKB:       8147968,
			SwapKB:         0,
			SysVendor:      "Microsoft Corporation",
			ProductName:    "Virtual Machine",
			ProductVersion: "Hyper-V UEFI Release v4.1",
			ProductSerial:  serial,
			ProductUUID:    uuid,
			BIOSVendor:     "Microsoft Corporation",
			BIOSVersion:    "Hyper-V UEFI Release v4.1",
			BIOSDate:       "04/06/2022",
			BoardVendor:    "Microsoft Corporation",
			BoardName:      "Virtual Machine",
			ChassisType:    "Desktop",
			ChassisCode:    "3",
			AssetTag:       "7783-7084-3265-9085-8269-3286-77",
			Virtualized:    boolPtr(true),
			UEFI:           boolPtr(true),
			SecureBoot:     boolPtr(true),
		}
	default: // bare_metal
		return HardwareProfile{
			Preset:         "bare_metal",
			CPUs:           2,
			CPUModel:       "Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz",
			MemoryKB:       4024320,
			SwapKB:         2097148,
			SysVendor:      "Dell Inc.",
			ProductName:    "PowerEdge R650",
			ProductVersion: "1.0",
			ProductSerial:  serial,
			ProductUUID:    uuid,
			BIOSVendor:     "Dell Inc.",
			BIOSVersion:    "1.12.2",
			BIOSDate:       "09/14/2024",
			BoardVendor:    "Dell Inc.",
			BoardName:      "0PYXHT",
			ChassisType:    "Rack Mount Chassis",
			ChassisCode:    "23",
			AssetTag:       "Not Specified",
			Virtualized:    boolPtr(false),
			UEFI:           boolPtr(false),
			SecureBoot:     boolPtr(false),
		}
	}
}

func boolPtr(v bool) *bool { return &v }

// parseFlexibleDuration parses Go durations plus day suffixes such as "14d6h" or "3d".
func parseFlexibleDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	} else if strings.HasPrefix(s, "+") {
		s = s[1:]
	}
	var total time.Duration
	if idx := strings.IndexByte(s, 'd'); idx > 0 {
		days, err := strconv.Atoi(s[:idx])
		if err != nil {
			return 0, fmt.Errorf("invalid days in duration %q: %w", s, err)
		}
		total += time.Duration(days) * 24 * time.Hour
		s = s[idx+1:]
	}
	if s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			return 0, err
		}
		total += d
	}
	if neg {
		total = -total
	}
	return total, nil
}

func deterministicMAC(seedKey string) string {
	sum := sha256.Sum256([]byte("simverse-linux-mac:" + seedKey))
	return fmt.Sprintf("52:54:00:%02x:%02x:%02x", sum[0], sum[1], sum[2])
}

func ipv4PrefixDetails(cidr string) (ip string, prefixLen int, netmask string, broadcast string, networkCIDR string, gateway string, ok bool) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		addr, err2 := netip.ParseAddr(cidr)
		if err2 != nil || !addr.Is4() {
			return "", 0, "", "", "", "", false
		}
		p = netip.PrefixFrom(addr, 24)
	}
	if !p.Addr().Is4() {
		return "", 0, "", "", "", "", false
	}
	bits := p.Bits()
	a4 := p.Addr().As4()
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	ipU := uint32(a4[0])<<24 | uint32(a4[1])<<16 | uint32(a4[2])<<8 | uint32(a4[3])
	netU := ipU & mask
	bcastU := netU | ^mask
	gwU := netU + 1

	fmtIP := func(v uint32) string {
		return fmt.Sprintf("%d.%d.%d.%d", byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
	return p.Addr().String(), bits, fmtIP(mask), fmtIP(bcastU), fmt.Sprintf("%s/%d", fmtIP(netU), bits), fmtIP(gwU), true
}

func defaultPackageFiles(pkgName string) []string {
	switch pkgName {
	case "openssh-server":
		return []string{"/usr/sbin/sshd", "/etc/ssh/sshd_config"}
	case "openssh-client", "openssh-clients":
		return []string{"/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/sftp"}
	case "bash":
		return []string{"/bin/bash", "/usr/bin/bash"}
	case "sudo":
		return []string{"/usr/bin/sudo"}
	case "nginx":
		return []string{"/usr/sbin/nginx", "/etc/nginx/nginx.conf"}
	case "openssl":
		return []string{"/usr/bin/openssl"}
	case "curl":
		return []string{"/usr/bin/curl"}
	case "systemd":
		return []string{"/usr/bin/systemctl", "/sbin/init"}
	case "postgresql-server", "postgresql":
		return []string{"/usr/bin/postgres", "/usr/bin/psql"}
	case "python3":
		return []string{"/usr/bin/python3"}
	default:
		return nil
	}
}

func upstreamVersion(pkgVer string) string {
	v := pkgVer
	if idx := strings.IndexByte(v, ':'); idx >= 0 {
		v = v[idx+1:]
	}
	if idx := strings.IndexByte(v, '-'); idx >= 0 {
		v = v[:idx]
	}
	return v
}

func defaultPackageBinaryStub(pkg PackageEntry) string {
	v := upstreamVersion(pkg.Version)
	switch pkg.Name {
	case "nginx":
		return fmt.Sprintf("ELF\x00nginx version: nginx/%s\n", v)
	case "openssl":
		return fmt.Sprintf("ELF\x00OpenSSL %s\n", v)
	case "curl":
		return fmt.Sprintf("ELF\x00curl %s (x86_64-pc-linux-gnu)\n", v)
	case "openssh-server":
		return fmt.Sprintf("ELF\x00OpenSSH_%s\n", v)
	case "python3":
		return fmt.Sprintf("ELF\x00Python %s\n", v)
	default:
		return fmt.Sprintf("ELF\x00%s %s\n", pkg.Name, v)
	}
}

func defaultPackageCLIResponse(pkg PackageEntry, args []string) (string, string, bool) {
	v := upstreamVersion(pkg.Version)
	argStr := strings.Join(args, " ")
	if len(pkg.CLIResponses) > 0 {
		if resp, ok := pkg.CLIResponses[argStr]; ok {
			return resp, "", true
		}
		if resp, ok := pkg.CLIResponses["*"]; ok {
			return resp, "", true
		}
	}
	switch pkg.Name {
	case "nginx":
		if len(args) > 0 && (args[0] == "-v" || args[0] == "-V") {
			return "", fmt.Sprintf("nginx version: nginx/%s\n", v), true
		}
	case "openssl":
		if len(args) > 0 && args[0] == "version" {
			return fmt.Sprintf("OpenSSL %s\n", v), "", true
		}
	case "curl":
		if len(args) > 0 && (args[0] == "--version" || args[0] == "-V") {
			return fmt.Sprintf("curl %s (x86_64-pc-linux-gnu) libcurl/%s OpenSSL/3.0.13\n", v, v), "", true
		}
	case "python3":
		if len(args) > 0 && (args[0] == "--version" || args[0] == "-V") {
			return fmt.Sprintf("Python %s\n", v), "", true
		}
	}
	return "", "", false
}

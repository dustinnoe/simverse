package storage

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
)

// Profile defines vendor hardware, software, SNMP, and default protocol listener
// characteristics for an enterprise storage, NAS, object store, or backup appliance.
type Profile struct {
	ID              string
	Aliases         []string
	DisplayName     string
	Manufacturer    string
	Model           string
	DeviceType      string
	SoftwareVersion string
	SysDescr        string
	SysObjectID     string
	DefaultLocation string
	SSHServerBanner string
	EnableHTTPS     bool
	EnableSSH       bool
	EnableSNMP      bool
	EnableFTP       bool
	EnableDSMHTTP   bool // :5000/http
	EnableDSMHTTPS  bool // :5001/https
	EnableS3HTTP    bool // :9000/http
	EnableVeeamAPI  bool // :9419/https
	DefaultAuth     bool
}

// DefaultProfileID is used when no profile is configured.
const DefaultProfileID = "netapp_ontap"

var builtinProfiles = []Profile{
	{
		ID:              "netapp_ontap",
		Aliases:         []string{"netapp", "ontap", "aff-a400", "aff_a400", "san"},
		DisplayName:     "NetApp AFF A400 ONTAP 9.15",
		Manufacturer:    "NetApp",
		Model:           "AFF-A400",
		DeviceType:      "Enterprise SAN/NAS Storage",
		SoftwareVersion: "9.15.1P4",
		SysDescr:        "NetApp Release 9.15.1P4: AFF-A400 ONTAP Storage System",
		SysObjectID:     ".1.3.6.1.4.1.789.2.5",
		DefaultLocation: "Datacenter 1 - Storage Row B",
		SSHServerBanner: "SSH-2.0-OpenSSH_8.4 NetApp-ONTAP-9.15",
		EnableHTTPS:     true,
		EnableSSH:       true,
		EnableSNMP:      true,
		EnableFTP:       false,
		DefaultAuth:     true,
	},
	{
		ID:              "synology_nas",
		Aliases:         []string{"synology", "dsm", "ds1821+", "ds1821", "nas"},
		DisplayName:     "Synology DiskStation DS1821+ DSM 7.2",
		Manufacturer:    "Synology",
		Model:           "DS1821+",
		DeviceType:      "Network Attached Storage",
		SoftwareVersion: "7.2.2-72806",
		SysDescr:        "Linux DiskStation 4.4.302+ #72806 SMP x86_64 Synology DS1821+ DSM 7.2.2-72806",
		SysObjectID:     ".1.3.6.1.4.1.6574.1",
		DefaultLocation: "Branch Office - Rack 02",
		SSHServerBanner: "SSH-2.0-OpenSSH_8.2p1 Synology-DSM",
		EnableHTTPS:     true,
		EnableSSH:       true,
		EnableSNMP:      true,
		EnableFTP:       true,
		EnableDSMHTTP:   true,
		EnableDSMHTTPS:  true,
		DefaultAuth:     true,
	},
	{
		ID:              "minio_s3",
		Aliases:         []string{"minio", "s3", "object_store", "object_storage"},
		DisplayName:     "MinIO S3-Compatible Object Store",
		Manufacturer:    "MinIO",
		Model:           "MinIO Object Storage",
		DeviceType:      "S3 Object Store",
		SoftwareVersion: "RELEASE.2025-02-18T16-25-55Z",
		SysDescr:        "MinIO S3-Compatible Object Storage Server RELEASE.2025-02-18T16-25-55Z",
		SysObjectID:     ".1.3.6.1.4.1.54771.1.1",
		DefaultLocation: "Datacenter 1 - Object Tier",
		SSHServerBanner: "SSH-2.0-OpenSSH_8.9p1 MinIO-Appliance",
		EnableHTTPS:     true,
		EnableSSH:       false,
		EnableSNMP:      false,
		EnableFTP:       false,
		EnableS3HTTP:    true,
		DefaultAuth:     false,
	},
	{
		ID:              "veeam_backup",
		Aliases:         []string{"veeam", "vbr", "veeam_vbr", "backup", "dr"},
		DisplayName:     "Veeam Backup & Replication 12.2",
		Manufacturer:    "Veeam Software",
		Model:           "Backup & Replication 12.2",
		DeviceType:      "Backup & DR Appliance",
		SoftwareVersion: "12.2.0.334",
		SysDescr:        "Veeam Backup & Replication 12.2.0.334 Enterprise Server",
		SysObjectID:     ".1.3.6.1.4.1.31023.1.1",
		DefaultLocation: "Datacenter 1 - Backup Vault",
		SSHServerBanner: "SSH-2.0-OpenSSH_for_Windows_8.9 Veeam-VBR",
		EnableHTTPS:     true,
		EnableSSH:       false,
		EnableSNMP:      false,
		EnableFTP:       false,
		EnableVeeamAPI:  true,
		DefaultAuth:     true,
	},
}

// ResolveProfile returns the Profile matching name or alias, falling back to netapp_ontap.
func ResolveProfile(name string) Profile {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		return builtinProfiles[0]
	}
	for _, p := range builtinProfiles {
		if p.ID == norm {
			return p
		}
		for _, alias := range p.Aliases {
			if alias == norm {
				return p
			}
		}
	}
	return builtinProfiles[0]
}

// Profiles returns a copy of all built-in storage device profiles.
func Profiles() []Profile {
	out := make([]Profile, len(builtinProfiles))
	copy(out, builtinProfiles)
	return out
}

func deterministicMAC(id, profile string) string {
	sum := sha256.Sum256([]byte("simverse:storage:mac:" + id + ":" + profile))
	var prefix [3]byte
	switch profile {
	case "netapp_ontap":
		prefix = [3]byte{0x00, 0xA0, 0x98} // NetApp OUI
	case "synology_nas":
		prefix = [3]byte{0x00, 0x11, 0x32} // Synology OUI
	default:
		prefix = [3]byte{0x02, 0x53, 0x54} // Locally administered storage OUI
	}
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
		prefix[0], prefix[1], prefix[2], sum[0], sum[1], sum[2])
}

func deterministicSerial(id, profile string) string {
	sum := sha256.Sum256([]byte("simverse:storage:serial:" + id + ":" + profile))
	n := binary.BigEndian.Uint32(sum[:4]) % 90000000
	switch profile {
	case "netapp_ontap":
		return fmt.Sprintf("7224%08d", n+10000000)
	case "synology_nas":
		return fmt.Sprintf("2130SJR%06d", n%900000+100000)
	case "minio_s3":
		return fmt.Sprintf("MINIO-%08X", binary.BigEndian.Uint32(sum[:4]))
	case "veeam_backup":
		return fmt.Sprintf("VBR12-%08X", binary.BigEndian.Uint32(sum[:4]))
	default:
		return fmt.Sprintf("STRG-%08d", n+10000000)
	}
}

func deterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte("simverse:storage:uuid:" + seed))
	// Format as RFC 4122 v4-like deterministic UUID.
	sum[6] = (sum[6] & 0x0f) | 0x40
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

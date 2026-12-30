package compute

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// DefaultProfileID is the default compute twin profile when none is specified.
const DefaultProfileID = "vmware_vcenter"

// DefaultK8sToken is the default Bearer token accepted by the Kubernetes profile.
const DefaultK8sToken = "simverse-k8s-token"

// Profile describes the static defaults for a virtualization, hypervisor, or
// container orchestration platform emulated by the compute twin.
type Profile struct {
	ID              string
	DisplayName     string
	VendorName      string
	ProductVersion  string
	Build           string
	DefaultUser     string
	DefaultPassword string
	SSHVersion      string
	SSHBanner       string
	SSHPrompt       string
	SNMPSysDescr    string
	SNMPSysObjectID string
	TLSOrg          string

	// Default listener enablement for this profile.
	DefaultHTTPS       bool
	DefaultHTTP        bool
	DefaultSSH         bool
	DefaultSNMP        bool
	DefaultPVEHTTPS    bool
	DefaultK8sAPI      bool
	DefaultKubelet     bool
	DefaultDockerHTTP  bool
	DefaultDockerHTTPS bool
}

var builtinProfiles = map[string]Profile{
	"vmware_vcenter": {
		ID:              "vmware_vcenter",
		DisplayName:     "VMware vCenter Server 8.0 / ESXi 8.0",
		VendorName:      "VMware, Inc.",
		ProductVersion:  "8.0.3",
		Build:           "24022510",
		DefaultUser:     "administrator@vsphere.local",
		DefaultPassword: "simverse",
		SSHVersion:      "SSH-2.0-OpenSSH_8.9 VMware-ESXi",
		SSHBanner:       "VMware ESXi 8.0.3 (VMKernel Release Build 24022510)",
		SSHPrompt:       "[root@esxi:~] ",
		SNMPSysDescr:    "VMware ESXi 8.0.3 build-24022510 VMware, Inc. x86_64",
		SNMPSysObjectID: ".1.3.6.1.4.1.6876.4.1",
		TLSOrg:          "VMware, Inc.",
		DefaultHTTPS:    true,
		DefaultHTTP:     true,
		DefaultSSH:      true,
		DefaultSNMP:     true,
	},
	"proxmox_ve": {
		ID:              "proxmox_ve",
		DisplayName:     "Proxmox VE 8.2",
		VendorName:      "Proxmox Server Solutions GmbH",
		ProductVersion:  "8.2.4",
		Build:           "f9a5b6c7",
		DefaultUser:     "root@pam",
		DefaultPassword: "simverse",
		SSHVersion:      "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
		SSHBanner:       "Linux Proxmox VE 8.2 (6.8.12-2-pve)",
		SSHPrompt:       "root@pve:~# ",
		SNMPSysDescr:    "Linux pve 6.8.12-2-pve #1 SMP PREEMPT_DYNAMIC PMX 6.8.12-2 x86_64",
		SNMPSysObjectID: ".1.3.6.1.4.1.8072.3.2.10",
		TLSOrg:          "Proxmox Virtual Environment",
		DefaultHTTPS:    true,
		DefaultSSH:      true,
		DefaultSNMP:     true,
		DefaultPVEHTTPS: true,
	},
	"kubernetes": {
		ID:              "kubernetes",
		DisplayName:     "Kubernetes Control Plane v1.31",
		VendorName:      "Kubernetes",
		ProductVersion:  "v1.31.2",
		Build:           "a9f3e7b1c2d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8",
		DefaultUser:     "admin",
		DefaultPassword: "simverse",
		SSHVersion:      "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
		SSHBanner:       "Kubernetes Control Plane Node v1.31.2",
		SSHPrompt:       "root@k8s-cp:~# ",
		SNMPSysDescr:    "Linux k8s-cp 6.8.0-45-generic #45-Ubuntu SMP x86_64",
		SNMPSysObjectID: ".1.3.6.1.4.1.8072.3.2.10",
		TLSOrg:          "kubernetes",
		DefaultHTTPS:    true,
		DefaultK8sAPI:   true,
		DefaultKubelet:  true,
	},
	"docker_host": {
		ID:                 "docker_host",
		DisplayName:        "Docker Engine 27.3",
		VendorName:         "Docker, Inc.",
		ProductVersion:     "27.3.1",
		Build:              "ce12230",
		DefaultUser:        "root",
		DefaultPassword:    "simverse",
		SSHVersion:         "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
		SSHBanner:          "Ubuntu 24.04.1 LTS (Docker Engine 27.3.1)",
		SSHPrompt:          "root@docker:~# ",
		SNMPSysDescr:       "Linux docker 6.8.0-45-generic #45-Ubuntu SMP x86_64",
		SNMPSysObjectID:    ".1.3.6.1.4.1.8072.3.2.10",
		TLSOrg:             "Docker Engine",
		DefaultSSH:         true,
		DefaultDockerHTTP:  true,
		DefaultDockerHTTPS: true,
	},
}

// ResolveProfile maps a profile name or common alias to a built-in Profile,
// falling back to DefaultProfileID ("vmware_vcenter").
func ResolveProfile(name string) Profile {
	key := strings.ToLower(strings.TrimSpace(name))
	key = strings.ReplaceAll(key, "-", "_")
	switch key {
	case "", "vmware_vcenter", "vmware", "vcenter", "vsphere", "esxi", "vmware_esxi":
		return builtinProfiles["vmware_vcenter"]
	case "proxmox_ve", "proxmox", "pve":
		return builtinProfiles["proxmox_ve"]
	case "kubernetes", "k8s", "kube", "kube_apiserver":
		return builtinProfiles["kubernetes"]
	case "docker_host", "docker", "dockerd", "docker_engine":
		return builtinProfiles["docker_host"]
	default:
		if p, ok := builtinProfiles[key]; ok {
			return p
		}
		return builtinProfiles[DefaultProfileID]
	}
}

func deterministicHex(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, ":")))
	return hex.EncodeToString(h[:])
}

func deterministicUUID(id, salt string) string {
	raw := deterministicHex("uuid", id, salt)
	return fmt.Sprintf("%s-%s-4%s-a%s-%s",
		raw[0:8], raw[8:12], raw[13:16], raw[17:20], raw[20:32])
}

func deterministicDockerID(parts ...string) string {
	return deterministicHex(append([]string{"docker"}, parts...)...)
}

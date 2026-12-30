package storage

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ServicesConfig allows per-instance overrides of protocol listeners.
type ServicesConfig struct {
	HTTPS    *bool `json:"https,omitempty"`
	SSH      *bool `json:"ssh,omitempty"`
	SNMP     *bool `json:"snmp,omitempty"`
	FTP      *bool `json:"ftp,omitempty"`
	DSMHTTP  *bool `json:"dsm_http,omitempty"`
	DSMHTTPS *bool `json:"dsm_https,omitempty"`
	S3HTTP   *bool `json:"s3_http,omitempty"`
	VeeamAPI *bool `json:"veeam_api,omitempty"`
}

// SNMPConfig holds SNMPv1/v2c responder metadata.
type SNMPConfig struct {
	Enabled     *bool  `json:"enabled,omitempty"`
	Community   string `json:"community,omitempty"`
	SysDescr    string `json:"sys_descr,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty"`
	SysContact  string `json:"sys_contact,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`
}

// FTPConfig holds FTP server behavioral flags.
type FTPConfig struct {
	AllowAnonymous bool   `json:"allow_anonymous,omitempty"`
	Banner         string `json:"banner,omitempty"`
}

// TLSConfig configures optional self-signed appliance TLS certificates.
type TLSConfig struct {
	ApplianceCert bool `json:"appliance_cert,omitempty"`
}

// S3Object represents a stored object inside an S3 bucket.
type S3Object struct {
	Key          string            `json:"key"`
	Data         []byte            `json:"data"`
	ContentType  string            `json:"content_type"`
	ETag         string            `json:"etag"`
	Size         int64             `json:"size"`
	LastModified string            `json:"last_modified"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

// S3Bucket represents an S3 bucket and its stored objects.
type S3Bucket struct {
	Name         string               `json:"name"`
	CreationDate string               `json:"creation_date"`
	Objects      map[string]*S3Object `json:"objects"`
}

// S3State holds MinIO/S3 credentials and buckets.
type S3State struct {
	Region      string               `json:"region"`
	AccessKey   string               `json:"access_key"`
	SecretKey   string               `json:"secret_key"`
	BearerToken string               `json:"bearer_token,omitempty"`
	Buckets     map[string]*S3Bucket `json:"buckets"`
}

// ONTAPSVM represents a NetApp ONTAP Storage Virtual Machine (Vserver).
type ONTAPSVM struct {
	UUID        string   `json:"uuid"`
	Name        string   `json:"name"`
	State       string   `json:"state"`
	Subtype     string   `json:"subtype"`
	RootVolume  string   `json:"root_volume"`
	Aggregates  []string `json:"aggregates"`
	CIFSEnabled bool     `json:"cifs_enabled"`
	NFSEnabled  bool     `json:"nfs_enabled"`
	IPAddress   string   `json:"ip_address,omitempty"`
}

// ONTAPSnapshot represents a volume snapshot in NetApp ONTAP.
type ONTAPSnapshot struct {
	UUID              string `json:"uuid"`
	Name              string `json:"name"`
	CreateTime        string `json:"create_time"`
	SizeBytes         int64  `json:"size_bytes"`
	Comment           string `json:"comment,omitempty"`
	Immutable         bool   `json:"immutable,omitempty"`
	SnapLockExpiry    string `json:"snaplock_expiry_time,omitempty"`
}

// ONTAPVolume represents a FlexVol volume on a NetApp ONTAP cluster.
type ONTAPVolume struct {
	UUID           string          `json:"uuid"`
	Name           string          `json:"name"`
	SVMUUID        string          `json:"svm_uuid"`
	SVMName        string          `json:"svm_name"`
	Aggregate      string          `json:"aggregate"`
	State          string          `json:"state"`
	Style          string          `json:"style"`
	SizeBytes      int64           `json:"size_bytes"`
	UsedBytes      int64           `json:"used_bytes"`
	NASPath        string          `json:"nas_path"`
	ExportPolicy   string          `json:"export_policy"`
	SnapshotPolicy string          `json:"snapshot_policy"`
	CreateTime     string          `json:"create_time"`
	Snapshots      []ONTAPSnapshot `json:"snapshots"`
}

// ONTAPCIFSShare represents a CIFS/SMB share served by an ONTAP SVM.
type ONTAPCIFSShare struct {
	Name       string   `json:"name"`
	Path       string   `json:"path"`
	SVMUUID    string   `json:"svm_uuid"`
	SVMName    string   `json:"svm_name"`
	Comment    string   `json:"comment,omitempty"`
	Properties []string `json:"properties,omitempty"`
}

// ONTAPExportRule represents a rule inside an ONTAP NFS export policy.
type ONTAPExportRule struct {
	Index     int      `json:"index"`
	Clients   []string `json:"clients"`
	Protocols []string `json:"protocols"`
	RoRule    []string `json:"ro_rule"`
	RwRule    []string `json:"rw_rule"`
	Superuser []string `json:"superuser"`
}

// ONTAPExportPolicy represents an NFS export policy in ONTAP.
type ONTAPExportPolicy struct {
	ID      int               `json:"id"`
	Name    string            `json:"name"`
	SVMUUID string            `json:"svm_uuid"`
	SVMName string            `json:"svm_name"`
	Rules   []ONTAPExportRule `json:"rules"`
}

// ONTAPState holds NetApp ONTAP cluster, SVM, volume, snapshot, CIFS, and NFS state.
type ONTAPState struct {
	ClusterUUID    string              `json:"cluster_uuid"`
	ClusterName    string              `json:"cluster_name"`
	NodeName       string              `json:"node_name"`
	VersionFull    string              `json:"version_full"`
	Timezone       string              `json:"timezone"`
	SVMs           []ONTAPSVM          `json:"svms"`
	Volumes        []ONTAPVolume       `json:"volumes"`
	CIFSShares     []ONTAPCIFSShare    `json:"cifs_shares"`
	ExportPolicies []ONTAPExportPolicy `json:"export_policies"`
}

// SynologyFile represents a file or directory entry inside a Synology shared folder.
type SynologyFile struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	IsDir bool   `json:"isdir"`
	Size  int64  `json:"size"`
	Owner string `json:"owner"`
	MTime int64  `json:"mtime"`
}

// SynologyShare represents a Synology DiskStation shared folder.
type SynologyShare struct {
	Name        string         `json:"name"`
	Path        string         `json:"path"`
	Description string         `json:"description,omitempty"`
	Volume      string         `json:"volume"`
	Files       []SynologyFile `json:"files,omitempty"`
}

// SynologyState holds DSM metadata and FileStation shares.
type SynologyState struct {
	RAMMB       int               `json:"ram_mb"`
	Temperature int               `json:"temperature"`
	BuildNumber string            `json:"build_number"`
	CPUFamily   string            `json:"cpu_family"`
	CPUCores    int               `json:"cpu_cores"`
	Shares      []SynologyShare   `json:"shares"`
	Sessions    map[string]string `json:"sessions,omitempty"` // sid -> username
}

// VeeamJob represents a Veeam Backup & Replication job.
type VeeamJob struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Type           string `json:"type"`
	Description    string `json:"description,omitempty"`
	IsDisabled     bool   `json:"isDisabled"`
	IsHighPriority bool   `json:"isHighPriority"`
	Status         string `json:"status"` // Inactive | Working | Stopped
	LastResult     string `json:"lastResult"`
	LastRun        string `json:"lastRun"`
	NextRun        string `json:"nextRun,omitempty"`
	RepositoryName string `json:"repositoryName"`
}

// VeeamBackup represents a backup chain stored in Veeam.
type VeeamBackup struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	PlatformName       string `json:"platformName"`
	JobID              string `json:"jobId"`
	CreationTime       string `json:"creationTime"`
	RepositoryName     string `json:"repositoryName"`
	RestorePointsCount int    `json:"restorePointsCount"`
}

// VeeamRestorePoint represents a point-in-time restore point in Veeam.
type VeeamRestorePoint struct {
	ID            string `json:"id"`
	BackupID      string `json:"backupId"`
	Name          string `json:"name"`
	CreationTime  string `json:"creationTime"`
	Type          string `json:"type"` // Full | Increment
	PlatformName  string `json:"platformName"`
	Immutable     bool   `json:"immutable"`
	ImmutableTill string `json:"immutableTill,omitempty"`
	SizeBytes     int64  `json:"sizeBytes"`
	MalwareStatus string `json:"malwareStatus"`
}

// VeeamToken represents an issued OAuth2 Bearer token.
type VeeamToken struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	Username     string `json:"username"`
	IssuedAt     string `json:"issued_at"`
	ExpiresAt    string `json:"expires_at"`
}

// VeeamState holds Veeam Backup & Replication 12.2 server state.
type VeeamState struct {
	VBRID         string                 `json:"vbr_id"`
	BuildVersion  string                 `json:"build_version"`
	DatabaseType  string                 `json:"database_type"`
	Jobs          []VeeamJob             `json:"jobs"`
	Backups       []VeeamBackup          `json:"backups"`
	RestorePoints []VeeamRestorePoint    `json:"restore_points"`
	Tokens        map[string]*VeeamToken `json:"tokens,omitempty"` // access_token -> token
}

// DeviceState is the full persisted state of a storage device twin.
type DeviceState struct {
	Profile         string         `json:"profile"`
	Hostname        string         `json:"hostname"`
	Manufacturer    string         `json:"manufacturer"`
	Model           string         `json:"model"`
	DeviceType      string         `json:"device_type"`
	SoftwareVersion string         `json:"software_version"`
	Serial          string         `json:"serial"`
	MACAddress      string         `json:"mac_address"`
	Location        string         `json:"location"`
	Username        string         `json:"username"`
	Password        string         `json:"password"`
	RequireAuth     *bool          `json:"require_auth,omitempty"`
	SNMP            SNMPConfig     `json:"snmp"`
	FTP             FTPConfig      `json:"ftp"`
	Services        ServicesConfig `json:"services"`
	TLS             TLSConfig      `json:"tls"`
	S3              S3State        `json:"s3"`
	ONTAP           ONTAPState     `json:"ontap"`
	Synology        SynologyState  `json:"synology"`
	Veeam           VeeamState     `json:"veeam"`
}

func boolPtr(v bool) *bool { return &v }

func (st *DeviceState) effectiveProfile() Profile {
	return ResolveProfile(st.Profile)
}

func (st *DeviceState) effectiveCommunity() string {
	if strings.TrimSpace(st.SNMP.Community) != "" {
		return st.SNMP.Community
	}
	return "public"
}

func (st *DeviceState) isAuthRequired() bool {
	if st.RequireAuth != nil {
		return *st.RequireAuth
	}
	return st.effectiveProfile().DefaultAuth
}

func (st *DeviceState) serviceEnabled(proto string) bool {
	p := st.effectiveProfile()
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "https":
		if st.Services.HTTPS != nil {
			return *st.Services.HTTPS
		}
		return p.EnableHTTPS
	case "ssh":
		if st.Services.SSH != nil {
			return *st.Services.SSH
		}
		return p.EnableSSH
	case "snmp":
		if st.SNMP.Enabled != nil {
			return *st.SNMP.Enabled
		}
		if st.Services.SNMP != nil {
			return *st.Services.SNMP
		}
		return p.EnableSNMP
	case "ftp":
		if st.Services.FTP != nil {
			return *st.Services.FTP
		}
		return p.EnableFTP
	case "dsm_http":
		if st.Services.DSMHTTP != nil {
			return *st.Services.DSMHTTP
		}
		return p.EnableDSMHTTP
	case "dsm_https":
		if st.Services.DSMHTTPS != nil {
			return *st.Services.DSMHTTPS
		}
		return p.EnableDSMHTTPS
	case "s3_http":
		if st.Services.S3HTTP != nil {
			return *st.Services.S3HTTP
		}
		return p.EnableS3HTTP
	case "veeam_api":
		if st.Services.VeeamAPI != nil {
			return *st.Services.VeeamAPI
		}
		return p.EnableVeeamAPI
	default:
		return false
	}
}

func md5Hex(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

func baselineStateForProfile(id, hostname, ipStr string, p Profile) DeviceState {
	shortHost := strings.SplitN(hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = id
	}
	baseTime := time.Date(2025, 1, 15, 8, 0, 0, 0, time.UTC)
	nowStr := baseTime.Format(time.RFC3339)

	svmCorpUUID := deterministicUUID(id + ":svm-corp")
	svmBackupUUID := deterministicUUID(id + ":svm-backup")
	volFinUUID := deterministicUUID(id + ":vol_finance")
	volEngUUID := deterministicUUID(id + ":vol_engineering")
	volBkpUUID := deterministicUUID(id + ":vol_backups")

	sqlBackupBytes := []byte("-- Simverse PostgreSQL snapshot backup 2025-01-15\nCREATE TABLE healthcheck(id INT);\n")
	manifestBytes := []byte(`{"cluster":"` + shortHost + `","latest":"db/postgres-2025-01-15.sql","status":"verified"}`)
	appCfgBytes := []byte(`{"env":"production","storage_endpoint":"` + ipStr + `"}`)

	st := DeviceState{
		Profile:         p.ID,
		Hostname:        shortHost,
		Manufacturer:    p.Manufacturer,
		Model:           p.Model,
		DeviceType:      p.DeviceType,
		SoftwareVersion: p.SoftwareVersion,
		Serial:          deterministicSerial(id, p.ID),
		MACAddress:      deterministicMAC(id, p.ID),
		Location:        p.DefaultLocation,
		Username:        "admin",
		Password:        "simverse",
		SNMP: SNMPConfig{
			Community:   "public",
			SysDescr:    p.SysDescr,
			SysObjectID: p.SysObjectID,
			SysContact:  "storage-ops@simverse.local",
			SysLocation: p.DefaultLocation,
		},
		FTP: FTPConfig{
			AllowAnonymous: false,
		},
		S3: S3State{
			Region:    "us-east-1",
			AccessKey: "minioadmin",
			SecretKey: "simverse",
			Buckets: map[string]*S3Bucket{
				"backups": {
					Name:         "backups",
					CreationDate: nowStr,
					Objects: map[string]*S3Object{
						"db/postgres-2025-01-15.sql": {
							Key:          "db/postgres-2025-01-15.sql",
							Data:         sqlBackupBytes,
							ContentType:  "application/sql",
							ETag:         md5Hex(sqlBackupBytes),
							Size:         int64(len(sqlBackupBytes)),
							LastModified: nowStr,
						},
						"manifests/latest.json": {
							Key:          "manifests/latest.json",
							Data:         manifestBytes,
							ContentType:  "application/json",
							ETag:         md5Hex(manifestBytes),
							Size:         int64(len(manifestBytes)),
							LastModified: nowStr,
						},
					},
				},
				"app-assets": {
					Name:         "app-assets",
					CreationDate: nowStr,
					Objects: map[string]*S3Object{
						"config/prod.json": {
							Key:          "config/prod.json",
							Data:         appCfgBytes,
							ContentType:  "application/json",
							ETag:         md5Hex(appCfgBytes),
							Size:         int64(len(appCfgBytes)),
							LastModified: nowStr,
						},
					},
				},
			},
		},
		ONTAP: ONTAPState{
			ClusterUUID: deterministicUUID(id + ":ontap-cluster"),
			ClusterName: shortHost + "-cluster",
			NodeName:    shortHost + "-01",
			VersionFull: "NetApp Release " + p.SoftwareVersion + ": Thu Jan 09 14:22:10 UTC 2025",
			Timezone:    "Etc/UTC",
			SVMs: []ONTAPSVM{
				{
					UUID:        svmCorpUUID,
					Name:        "svm-corp",
					State:       "running",
					Subtype:     "default",
					RootVolume:  "svm_corp_root",
					Aggregates:  []string{"aggr1_nvme"},
					CIFSEnabled: true,
					NFSEnabled:  true,
					IPAddress:   ipStr,
				},
				{
					UUID:        svmBackupUUID,
					Name:        "svm-backup",
					State:       "running",
					Subtype:     "default",
					RootVolume:  "svm_backup_root",
					Aggregates:  []string{"aggr2_cap"},
					CIFSEnabled: false,
					NFSEnabled:  true,
					IPAddress:   ipStr,
				},
			},
			Volumes: []ONTAPVolume{
				{
					UUID:           volFinUUID,
					Name:           "vol_finance",
					SVMUUID:        svmCorpUUID,
					SVMName:        "svm-corp",
					Aggregate:      "aggr1_nvme",
					State:          "online",
					Style:          "flexvol",
					SizeBytes:      2 * 1024 * 1024 * 1024 * 1024, // 2 TiB
					UsedBytes:      920 * 1024 * 1024 * 1024,      // 920 GiB
					NASPath:        "/finance",
					ExportPolicy:   "corp-nfs-rw",
					SnapshotPolicy: "default",
					CreateTime:     nowStr,
					Snapshots: []ONTAPSnapshot{
						{
							UUID:       deterministicUUID(id + ":snap:vol_finance:daily"),
							Name:       "daily.2025-01-14_0010",
							CreateTime: "2025-01-14T00:10:00Z",
							SizeBytes:  18 * 1024 * 1024 * 1024,
							Comment:    "Scheduled daily snapshot",
						},
						{
							UUID:       deterministicUUID(id + ":snap:vol_finance:hourly"),
							Name:       "hourly.2025-01-15_0605",
							CreateTime: "2025-01-15T06:05:00Z",
							SizeBytes:  4 * 1024 * 1024 * 1024,
							Comment:    "Scheduled hourly snapshot",
						},
					},
				},
				{
					UUID:           volEngUUID,
					Name:           "vol_engineering",
					SVMUUID:        svmCorpUUID,
					SVMName:        "svm-corp",
					Aggregate:      "aggr1_nvme",
					State:          "online",
					Style:          "flexvol",
					SizeBytes:      4 * 1024 * 1024 * 1024 * 1024, // 4 TiB
					UsedBytes:      2100 * 1024 * 1024 * 1024,
					NASPath:        "/engineering",
					ExportPolicy:   "corp-nfs-rw",
					SnapshotPolicy: "default",
					CreateTime:     nowStr,
					Snapshots: []ONTAPSnapshot{
						{
							UUID:       deterministicUUID(id + ":snap:vol_engineering:daily"),
							Name:       "daily.2025-01-14_0010",
							CreateTime: "2025-01-14T00:10:00Z",
							SizeBytes:  32 * 1024 * 1024 * 1024,
							Comment:    "Scheduled daily snapshot",
						},
					},
				},
				{
					UUID:           volBkpUUID,
					Name:           "vol_backups",
					SVMUUID:        svmBackupUUID,
					SVMName:        "svm-backup",
					Aggregate:      "aggr2_cap",
					State:          "online",
					Style:          "flexvol",
					SizeBytes:      8 * 1024 * 1024 * 1024 * 1024, // 8 TiB
					UsedBytes:      5400 * 1024 * 1024 * 1024,
					NASPath:        "/backups",
					ExportPolicy:   "default",
					SnapshotPolicy: "default-1weekly",
					CreateTime:     nowStr,
					Snapshots: []ONTAPSnapshot{
						{
							UUID:           deterministicUUID(id + ":snap:vol_backups:weekly"),
							Name:           "weekly.2025-01-12_0015",
							CreateTime:     "2025-01-12T00:15:00Z",
							SizeBytes:      145 * 1024 * 1024 * 1024,
							Comment:        "Immutable SnapLock weekly baseline",
							Immutable:      true,
							SnapLockExpiry: "2027-01-12T00:15:00Z",
						},
					},
				},
			},
			CIFSShares: []ONTAPCIFSShare{
				{
					Name:       "finance$",
					Path:       "/finance",
					SVMUUID:    svmCorpUUID,
					SVMName:    "svm-corp",
					Comment:    "Finance Department Restricted Share",
					Properties: []string{"oplocks", "browsable", "changenotify", "show-previous-versions"},
				},
				{
					Name:       "engineering",
					Path:       "/engineering",
					SVMUUID:    svmCorpUUID,
					SVMName:    "svm-corp",
					Comment:    "Engineering Build Artifacts and Shared Storage",
					Properties: []string{"oplocks", "browsable", "changenotify"},
				},
			},
			ExportPolicies: []ONTAPExportPolicy{
				{
					ID:      1,
					Name:    "default",
					SVMUUID: svmBackupUUID,
					SVMName: "svm-backup",
					Rules: []ONTAPExportRule{
						{
							Index:     1,
							Clients:   []string{"10.10.0.0/16"},
							Protocols: []string{"nfs3", "nfs4"},
							RoRule:    []string{"sys"},
							RwRule:    []string{"sys"},
							Superuser: []string{"none"},
						},
					},
				},
				{
					ID:      2,
					Name:    "corp-nfs-rw",
					SVMUUID: svmCorpUUID,
					SVMName: "svm-corp",
					Rules: []ONTAPExportRule{
						{
							Index:     1,
							Clients:   []string{"10.10.1.0/24", "10.10.2.0/24"},
							Protocols: []string{"nfs4"},
							RoRule:    []string{"krb5", "sys"},
							RwRule:    []string{"krb5", "sys"},
							Superuser: []string{"sys"},
						},
					},
				},
			},
		},
		Synology: SynologyState{
			RAMMB:       16384,
			Temperature: 38,
			BuildNumber: "72806",
			CPUFamily:   "AMD Ryzen V1500B",
			CPUCores:    4,
			Sessions:    make(map[string]string),
			Shares: []SynologyShare{
				{
					Name:        "homes",
					Path:        "/homes",
					Description: "User Home Directories",
					Volume:      "/volume1",
					Files: []SynologyFile{
						{Name: "admin", Path: "/homes/admin", IsDir: true, Size: 4096, Owner: "admin", MTime: baseTime.Unix()},
					},
				},
				{
					Name:        "finance",
					Path:        "/finance",
					Description: "Finance Shared Documents",
					Volume:      "/volume1",
					Files: []SynologyFile{
						{Name: "Q4-ledger.xlsx", Path: "/finance/Q4-ledger.xlsx", IsDir: false, Size: 245760, Owner: "admin", MTime: baseTime.Unix()},
						{Name: "payroll-archive.csv", Path: "/finance/payroll-archive.csv", IsDir: false, Size: 84210, Owner: "admin", MTime: baseTime.Unix()},
					},
				},
				{
					Name:        "backups",
					Path:        "/backups",
					Description: "Hyper Backup Target",
					Volume:      "/volume2",
					Files: []SynologyFile{
						{Name: "workstations.hbk", Path: "/backups/workstations.hbk", IsDir: true, Size: 1073741824, Owner: "admin", MTime: baseTime.Unix()},
					},
				},
			},
		},
		Veeam: VeeamState{
			VBRID:        deterministicUUID(id + ":vbr-server"),
			BuildVersion: "12.2.0.334",
			DatabaseType: "PostgreSQL",
			Tokens:       make(map[string]*VeeamToken),
			Jobs: []VeeamJob{
				{
					ID:             "job-dc-prod",
					Name:           "Domain Controllers Daily Backup",
					Type:           "VSphereBackup",
					Description:    "Tier-0 Active Directory domain controllers to immutable hardened repository",
					IsDisabled:     false,
					IsHighPriority: true,
					Status:         "Inactive",
					LastResult:     "Success",
					LastRun:        "2025-01-15T02:00:00Z",
					NextRun:        "2025-01-16T02:00:00Z",
					RepositoryName: "Hardened-Linux-Repo-01",
				},
				{
					ID:             "job-sql-prod",
					Name:           "SQL Server Production Backup",
					Type:           "VSphereBackup",
					Description:    "Production ERP SQL databases with transaction log shipping",
					IsDisabled:     false,
					IsHighPriority: true,
					Status:         "Inactive",
					LastResult:     "Success",
					LastRun:        "2025-01-15T03:00:00Z",
					NextRun:        "2025-01-16T03:00:00Z",
					RepositoryName: "Hardened-Linux-Repo-01",
				},
				{
					ID:             "job-fileserver",
					Name:           "File Servers Offsite Copy",
					Type:           "BackupCopy",
					Description:    "Offsite copy job to S3 object repository",
					IsDisabled:     false,
					IsHighPriority: false,
					Status:         "Inactive",
					LastResult:     "Success",
					LastRun:        "2025-01-15T04:30:00Z",
					NextRun:        "2025-01-16T04:30:00Z",
					RepositoryName: "S3-Object-Archive",
				},
			},
			Backups: []VeeamBackup{
				{
					ID:                 "bkp-dc-prod",
					Name:               "Domain Controllers Daily Backup",
					PlatformName:       "VMware",
					JobID:              "job-dc-prod",
					CreationTime:       "2025-01-01T02:00:00Z",
					RepositoryName:     "Hardened-Linux-Repo-01",
					RestorePointsCount: 1,
				},
				{
					ID:                 "bkp-sql-prod",
					Name:               "SQL Server Production Backup",
					PlatformName:       "VMware",
					JobID:              "job-sql-prod",
					CreationTime:       "2025-01-01T03:00:00Z",
					RepositoryName:     "Hardened-Linux-Repo-01",
					RestorePointsCount: 2,
				},
			},
			RestorePoints: []VeeamRestorePoint{
				{
					ID:            "rp-dc-full-01",
					BackupID:      "bkp-dc-prod",
					Name:          "dc01.corp.simverse",
					CreationTime:  "2025-01-15T02:14:22Z",
					Type:          "Full",
					PlatformName:  "VMware",
					Immutable:     true,
					ImmutableTill: "2027-02-01T00:00:00Z",
					SizeBytes:     48 * 1024 * 1024 * 1024,
					MalwareStatus: "Clean",
				},
				{
					ID:            "rp-sql-full-01",
					BackupID:      "bkp-sql-prod",
					Name:          "sql01.corp.simverse",
					CreationTime:  "2025-01-14T03:18:05Z",
					Type:          "Full",
					PlatformName:  "VMware",
					Immutable:     true,
					ImmutableTill: "2027-02-01T00:00:00Z",
					SizeBytes:     210 * 1024 * 1024 * 1024,
					MalwareStatus: "Clean",
				},
				{
					ID:            "rp-sql-inc-02",
					BackupID:      "bkp-sql-prod",
					Name:          "sql01.corp.simverse",
					CreationTime:  "2025-01-15T03:12:44Z",
					Type:          "Increment",
					PlatformName:  "VMware",
					Immutable:     false,
					SizeBytes:     14 * 1024 * 1024 * 1024,
					MalwareStatus: "Clean",
				},
			},
		},
	}

	return st
}

// seedConfig defines scenario YAML options accepted by Twin.Seed.
type seedConfig struct {
	Profile         string                        `json:"profile"`
	Hostname        string                        `json:"hostname"`
	Manufacturer    string                        `json:"manufacturer"`
	Model           string                        `json:"model"`
	SoftwareVersion string                        `json:"software_version"`
	Serial          string                        `json:"serial"`
	MACAddress      string                        `json:"mac_address"`
	Location        string                        `json:"location"`
	Username        *string                       `json:"username"`
	Password        *string                       `json:"password"`
	RequireAuth     *bool                         `json:"require_auth"`
	AuthRequired    *bool                         `json:"auth_required"`
	Community       string                        `json:"community"`
	SNMP            *SNMPConfig                   `json:"snmp"`
	FTP             *FTPConfig                    `json:"ftp"`
	Services        *ServicesConfig               `json:"services"`
	TLS             *TLSConfig                    `json:"tls"`
	AccessKey       string                        `json:"access_key"`
	SecretKey       string                        `json:"secret_key"`
	BearerToken     string                        `json:"bearer_token"`
	Region          string                        `json:"region"`
	Buckets         map[string]map[string]string  `json:"buckets"`
	ClusterName     string                        `json:"cluster_name"`
	Volumes         []ONTAPVolume                 `json:"volumes"`
	Shares          []SynologyShare               `json:"shares"`
	Jobs            []VeeamJob                    `json:"jobs"`
	RestorePoints   []VeeamRestorePoint           `json:"restore_points"`
}

func decodeSeed(data map[string]any) (seedConfig, error) {
	var cfg seedConfig
	if len(data) == 0 {
		return cfg, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return cfg, fmt.Errorf("marshal storage seed: %w", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("decode storage seed: %w", err)
	}
	return cfg, nil
}

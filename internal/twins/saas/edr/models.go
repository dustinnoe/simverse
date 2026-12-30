package edr

import (
	"net/http"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	// DefaultClientID is the built-in OAuth 2.0 client_id accepted by POST /oauth2/token.
	DefaultClientID = "simverse-edr-client"
	// DefaultClientSecret is the built-in OAuth 2.0 client_secret accepted by POST /oauth2/token.
	DefaultClientSecret = "simverse-edr-secret"
	// DefaultBearerToken is the built-in pre-authorized Bearer token accepted by all EDR API routes.
	DefaultBearerToken = "simverse-edr-token"
	// DefaultCID is the default CrowdStrike Customer ID (CID) assigned to hosts and detections.
	DefaultCID = "a1b2c3d4e5f64a7b8c9d0e1f2a3b4c5d"
)

const (
	kindMeta        = "meta"
	kindAuthCred    = "auth_cred"
	kindDevice      = "device"
	kindHostRuntime = "host_runtime"
	kindDetection   = "detection"
	kindIndicator   = "indicator"
	kindRTRSession  = "rtr_session"
	kindRTRCommand  = "rtr_command"
)

type twinMeta struct {
	Bootstrapped bool `json:"bootstrapped"`
}

// FalconPagination carries offset/limit/total metadata on Falcon query responses.
type FalconPagination struct {
	Offset int `json:"offset"`
	Limit  int `json:"limit"`
	Total  int `json:"total"`
}

// FalconMeta is the standard metadata block included in every Falcon API response.
type FalconMeta struct {
	QueryTime  float64           `json:"query_time"`
	Pagination *FalconPagination `json:"pagination,omitempty"`
	PoweredBy  string            `json:"powered_by"`
	TraceID    string            `json:"trace_id"`
}

// FalconError represents a single CrowdStrike Falcon API error entry.
type FalconError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	ID      string `json:"id,omitempty"`
}

// FalconResponse is the standard CrowdStrike Falcon API response envelope.
type FalconResponse struct {
	Meta      FalconMeta    `json:"meta"`
	Resources any           `json:"resources,omitempty"`
	Errors    []FalconError `json:"errors"`
}

// Device represents an endpoint sensor (host) managed by the EDR control plane.
type Device struct {
	DeviceID              string           `json:"device_id"`
	CID                   string           `json:"cid"`
	Hostname              string           `json:"hostname"`
	PlatformName          string           `json:"platform_name"`
	OSVersion             string           `json:"os_version"`
	OSBuild               string           `json:"os_build,omitempty"`
	KernelVersion         string           `json:"kernel_version,omitempty"`
	ProductTypeDesc       string           `json:"product_type_desc,omitempty"`
	LocalIP               string           `json:"local_ip"`
	ExternalIP            string           `json:"external_ip,omitempty"`
	MACAddress            string           `json:"mac_address,omitempty"`
	MachineDomain         string           `json:"machine_domain,omitempty"`
	SiteName              string           `json:"site_name,omitempty"`
	OU                    []string         `json:"ou,omitempty"`
	AgentVersion          string           `json:"agent_version"`
	Status                string           `json:"status"` // "normal" | "contained"
	Hidden                bool             `json:"hidden,omitempty"`
	FirstSeen             string           `json:"first_seen"`
	LastSeen              string           `json:"last_seen"`
	ModifiedTimestamp     string           `json:"modified_timestamp"`
	Tags                  []string         `json:"tags,omitempty"`
	Groups                []string         `json:"groups,omitempty"`
	SystemManufacturer string `json:"system_manufacturer,omitempty"`
	SystemProductName  string `json:"system_product_name,omitempty"`
}

// hostRuntime persists simulated processes and files per endpoint for RTR commands.
type hostRuntime struct {
	DeviceID  string        `json:"device_id"`
	Processes []HostProcess `json:"processes"`
	Files     []HostFile    `json:"files"`
}

// HostProcess models a simulated process running on a managed endpoint for RTR ps/kill.
type HostProcess struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	Name    string `json:"name"`
	User    string `json:"user"`
	Cmdline string `json:"cmdline"`
}

// HostFile models a simulated file on a managed endpoint for RTR ls/rm.
type HostFile struct {
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	Modified string `json:"modified"`
	IsDir    bool   `json:"is_dir,omitempty"`
}

// DeviceActionResource represents an affected host in a devices-actions/v2 response.
type DeviceActionResource struct {
	ID   string `json:"id"`
	Path string `json:"path"`
}

// DetectionBehavior represents a single MITRE ATT&CK behavior within a Falcon detection.
type DetectionBehavior struct {
	BehaviorID       string `json:"behavior_id"`
	Filename         string `json:"filename,omitempty"`
	Filepath         string `json:"filepath,omitempty"`
	Cmdline          string `json:"cmdline,omitempty"`
	UserName         string `json:"user_name,omitempty"`
	Tactic           string `json:"tactic,omitempty"`
	TacticID         string `json:"tactic_id,omitempty"`
	Technique        string `json:"technique,omitempty"`
	TechniqueID      string `json:"technique_id,omitempty"`
	Scenario         string `json:"scenario,omitempty"`
	Severity         int    `json:"severity"`
	Confidence       int    `json:"confidence"`
	Description      string `json:"description,omitempty"`
	Timestamp        string `json:"timestamp"`
	ProcessID        string `json:"process_id,omitempty"`
	ParentProcessID  string `json:"parent_process_id,omitempty"`
	SHA256           string `json:"sha256,omitempty"`
	PatternDispositionDescription string `json:"pattern_disposition_description,omitempty"`
}

// DetectionDeviceSummary is the embedded host metadata attached to a Detection summary.
type DetectionDeviceSummary struct {
	DeviceID     string `json:"device_id"`
	CID          string `json:"cid"`
	Hostname     string `json:"hostname"`
	PlatformName string `json:"platform_name"`
	OSVersion    string `json:"os_version,omitempty"`
	LocalIP      string `json:"local_ip,omitempty"`
	ExternalIP   string `json:"external_ip,omitempty"`
	Status       string `json:"status,omitempty"`
	AgentVersion string `json:"agent_version,omitempty"`
}

// Detection represents a CrowdStrike Falcon endpoint security detection/alert.
type Detection struct {
	DetectionID            string                 `json:"detection_id"`
	CID                    string                 `json:"cid"`
	CreatedTimestamp       string                 `json:"created_timestamp"`
	UpdatedTimestamp       string                 `json:"updated_timestamp,omitempty"`
	FirstBehavior          string                 `json:"first_behavior,omitempty"`
	LastBehavior           string                 `json:"last_behavior,omitempty"`
	Status                 string                 `json:"status"` // new, in_progress, true_positive, false_positive, ignored, closed, reopened
	AssignedToUUID         string                 `json:"assigned_to_uuid,omitempty"`
	AssignedToName         string                 `json:"assigned_to_name,omitempty"`
	Comment                string                 `json:"comment,omitempty"`
	ShowInUI               bool                   `json:"show_in_ui"`
	MaxConfidence          int                    `json:"max_confidence"`
	MaxSeverity            int                    `json:"max_severity"`
	MaxSeverityDisplayName string                 `json:"max_severity_displayname"`
	Device                 DetectionDeviceSummary `json:"device"`
	Behaviors              []DetectionBehavior    `json:"behaviors"`
}

// Indicator represents a custom IOC managed via /iocs/entities/indicators/v1.
type Indicator struct {
	ID              string   `json:"id"`
	Type            string   `json:"type"`   // sha256, ipv4, domain, md5, ipv6
	Value           string   `json:"value"`
	Action          string   `json:"action"` // prevent, detect, no_action, allow, prevent_no_ui
	Severity        string   `json:"severity,omitempty"`
	Platforms       []string `json:"platforms,omitempty"`
	AppliedGlobally bool     `json:"applied_globally"`
	Description     string   `json:"description,omitempty"`
	Source          string   `json:"source,omitempty"`
	Expiration      string   `json:"expiration,omitempty"`
	Tags            []string `json:"tags,omitempty"`
	CreatedBy       string   `json:"created_by,omitempty"`
	CreatedOn       string   `json:"created_on"`
	ModifiedOn      string   `json:"modified_on"`
}

// RTRCommandRecord represents a single executed Real-Time Response command and its output.
type RTRCommandRecord struct {
	CloudRequestID string `json:"cloud_request_id"`
	SessionID      string `json:"session_id"`
	DeviceID       string `json:"device_id"`
	BaseCommand    string `json:"base_command"`
	CommandString  string `json:"command_string"`
	Complete       bool   `json:"complete"`
	Stdout         string `json:"stdout"`
	Stderr         string `json:"stderr"`
	SequenceID     int    `json:"sequence_id"`
	CreatedAt      string `json:"created_at"`
}

// RTRSession represents an active or historical Real-Time Response session against a host.
type RTRSession struct {
	SessionID     string             `json:"session_id"`
	DeviceID      string             `json:"device_id"`
	Hostname      string             `json:"hostname"`
	PlatformName  string             `json:"platform_name"`
	PWD           string             `json:"pwd"`
	OfflineQueued bool               `json:"offline_queued"`
	Complete      bool               `json:"complete"`
	Scripts       []string           `json:"scripts"`
	Commands      []RTRCommandRecord `json:"commands,omitempty"`
	CreatedAt     string             `json:"created_at"`
	UpdatedAt     string             `json:"updated_at"`
}

func newMeta(start time.Time, pag *FalconPagination) FalconMeta {
	elapsed := time.Since(start).Seconds()
	if elapsed < 0.00001 {
		elapsed = 0.00001
	}
	return FalconMeta{
		QueryTime:  elapsed,
		Pagination: pag,
		PoweredBy:  "simverse-falcon",
		TraceID:    store.NewUUIDv7(),
	}
}

func writeFalconOK(w http.ResponseWriter, start time.Time, status int, resources any, pag *FalconPagination, errs ...FalconError) {
	if errs == nil {
		errs = []FalconError{}
	}
	saasutil.WriteJSON(w, status, FalconResponse{
		Meta:      newMeta(start, pag),
		Resources: resources,
		Errors:    errs,
	})
}

func writeFalconError(w http.ResponseWriter, start time.Time, status int, code int, msg string) {
	if code == 0 {
		code = status
	}
	saasutil.WriteJSON(w, status, FalconResponse{
		Meta: newMeta(start, nil),
		Errors: []FalconError{
			{
				Code:    code,
				Message: msg,
			},
		},
	})
}

func writeUnauthorized(w http.ResponseWriter, start time.Time) {
	writeFalconError(w, start, http.StatusUnauthorized, http.StatusUnauthorized, "access denied, authorization failed")
}

func parseIDsQuery(r *http.Request) []string {
	rawVals := r.URL.Query()["ids"]
	var out []string
	seen := make(map[string]bool)
	for _, raw := range rawVals {
		for _, part := range strings.Split(raw, ",") {
			id := strings.TrimSpace(part)
			if id != "" && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

func severityDisplayName(sev int) string {
	switch {
	case sev >= 80:
		return "Critical"
	case sev >= 60:
		return "High"
	case sev >= 40:
		return "Medium"
	case sev >= 20:
		return "Low"
	default:
		return "Informational"
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

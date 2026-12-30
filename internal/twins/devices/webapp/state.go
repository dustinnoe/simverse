package webapp

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// UserConfig represents a web application user account supporting session login,
// HTTP Basic Auth, and API key / Bearer token authentication.
type UserConfig struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	Role        string `json:"role"`
	APIKey      string `json:"api_key,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Email       string `json:"email,omitempty"`
}

// SessionRecord stores an active cookie/bearer session issued by POST /login or /wp-login.php.
type SessionRecord struct {
	Token     string `json:"token"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	CreatedAt string `json:"created_at"`
}

// RouteConfig defines a declarative or dynamically registered custom HTTP route.
type RouteConfig struct {
	Method      string            `json:"method,omitempty"`
	Path        string            `json:"path"`
	Status      int               `json:"status,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Body        string            `json:"body,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	RequireAuth bool              `json:"require_auth,omitempty"`
}

// TLSConfig configures optional self-signed appliance certificates and minimum TLS protocol version.
type TLSConfig struct {
	ApplianceCert *bool  `json:"appliance_cert,omitempty"`
	SubjectCN     string `json:"subject_cn,omitempty"`
	MinVersion    string `json:"min_version,omitempty"` // "1.0", "1.1", "1.2", "1.3"
}

// GrafanaDashboard represents a persisted dashboard in the grafana_dash profile.
type GrafanaDashboard struct {
	ID          int              `json:"id"`
	UID         string           `json:"uid"`
	Title       string           `json:"title"`
	FolderTitle string           `json:"folder_title,omitempty"`
	Tags        []string         `json:"tags,omitempty"`
	Panels      []map[string]any `json:"panels,omitempty"`
	Version     int              `json:"version"`
	UpdatedAt   string           `json:"updated_at"`
}

// GrafanaDatasource represents a persisted datasource in the grafana_dash profile.
type GrafanaDatasource struct {
	ID        int    `json:"id"`
	UID       string `json:"uid"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	URL       string `json:"url"`
	Access    string `json:"access"`
	Database  string `json:"database,omitempty"`
	IsDefault bool   `json:"is_default"`
	BasicAuth bool   `json:"basic_auth,omitempty"`
}

// JenkinsBuild represents a single persisted CI build execution record.
type JenkinsBuild struct {
	Number        int               `json:"number"`
	Result        string            `json:"result"` // "SUCCESS" | "FAILURE" | "ABORTED"
	Building      bool              `json:"building"`
	Timestamp     int64             `json:"timestamp"`
	Duration      int64             `json:"duration"`
	TriggeredBy   string            `json:"triggered_by"`
	Parameters    map[string]string `json:"parameters,omitempty"`
	ConsoleOutput string            `json:"console_output"`
}

// JenkinsJob represents a persisted Jenkins project/pipeline job and its build history.
type JenkinsJob struct {
	Name            string         `json:"name"`
	Description     string         `json:"description,omitempty"`
	Color           string         `json:"color"` // "blue" | "red" | "notbuilt"
	Buildable       bool           `json:"buildable"`
	NextBuildNumber int            `json:"next_build_number"`
	Builds          []JenkinsBuild `json:"builds"`
}

// TomcatApp represents a deployed web application managed via Tomcat Manager.
type TomcatApp struct {
	Path        string `json:"path"`
	DisplayName string `json:"display_name"`
	Status      string `json:"status"` // "running" | "stopped"
	Sessions    int    `json:"sessions"`
	Version     string `json:"version,omitempty"`
}

// WPPost represents a persisted WordPress post in the apache_php profile.
type WPPost struct {
	ID      int    `json:"id"`
	Title   string `json:"title"`
	Content string `json:"content"`
	Status  string `json:"status"`
	Author  int    `json:"author"`
	Slug    string `json:"slug"`
	Date    string `json:"date"`
}

// DeviceState is the full persisted state of a webapp device twin stored under device:<id>.
type DeviceState struct {
	Profile        string                   `json:"profile"`
	Hostname       string                   `json:"hostname"`
	ServerHeader   *string                  `json:"server_header,omitempty"`
	PoweredBy      *string                  `json:"powered_by,omitempty"`
	ExtraHeaders   map[string]string        `json:"extra_headers,omitempty"`
	HTTPPort       uint16                   `json:"http_port,omitempty"`
	HTTPSPort      uint16                   `json:"https_port,omitempty"`
	ExtraHTTPPorts []uint16                 `json:"extra_http_ports,omitempty"`
	EnableHTTP     *bool                    `json:"enable_http,omitempty"`
	EnableHTTPS    *bool                    `json:"enable_https,omitempty"`
	AuthRequired   *bool                    `json:"auth_required,omitempty"`
	TLS            TLSConfig                `json:"tls"`
	Users          []UserConfig             `json:"users"`
	Sessions       map[string]SessionRecord `json:"sessions,omitempty"`
	Routes         []RouteConfig            `json:"routes,omitempty"`

	// Profile-specific mutable collections.
	Dashboards  []GrafanaDashboard  `json:"dashboards,omitempty"`
	Datasources []GrafanaDatasource `json:"datasources,omitempty"`
	Jobs        []JenkinsJob        `json:"jobs,omitempty"`
	TomcatApps  []TomcatApp         `json:"tomcat_apps,omitempty"`
	WPPosts     []WPPost            `json:"wp_posts,omitempty"`
}

func boolPtr(v bool) *bool    { return &v }
func strPtr(v string) *string { return &v }

func (st *DeviceState) effectiveProfile() Profile {
	return ResolveProfile(st.Profile)
}

func (st *DeviceState) effectiveHTTPPort() uint16 {
	if st.HTTPPort > 0 {
		return st.HTTPPort
	}
	return st.effectiveProfile().DefaultHTTP
}

func (st *DeviceState) effectiveHTTPSPort() uint16 {
	if st.HTTPSPort > 0 {
		return st.HTTPSPort
	}
	return st.effectiveProfile().DefaultHTTPS
}

func (st *DeviceState) isHTTPEnabled() bool {
	if st.EnableHTTP != nil {
		return *st.EnableHTTP
	}
	return true
}

func (st *DeviceState) isHTTPSEnabled() bool {
	if st.EnableHTTPS != nil {
		return *st.EnableHTTPS
	}
	return true
}

func (st *DeviceState) isAuthRequired() bool {
	if st.AuthRequired != nil {
		return *st.AuthRequired
	}
	return true
}

func (st *DeviceState) effectiveServerHeader() string {
	if st.ServerHeader != nil {
		return *st.ServerHeader
	}
	return st.effectiveProfile().ServerHeader
}

func (st *DeviceState) effectivePoweredBy() string {
	if st.PoweredBy != nil {
		return *st.PoweredBy
	}
	return st.effectiveProfile().PoweredBy
}

func (st *DeviceState) useApplianceCert() bool {
	if st.TLS.ApplianceCert != nil {
		return *st.TLS.ApplianceCert
	}
	return strings.TrimSpace(st.TLS.SubjectCN) != ""
}

func parseTLSMinVersion(raw string) uint16 {
	norm := strings.ToLower(strings.TrimSpace(raw))
	norm = strings.TrimPrefix(norm, "tlsv")
	norm = strings.TrimPrefix(norm, "tls")
	norm = strings.TrimSpace(norm)
	switch norm {
	case "1.0", "10":
		return tls.VersionTLS10
	case "1.1", "11":
		return tls.VersionTLS11
	case "1.2", "12", "":
		return tls.VersionTLS12
	case "1.3", "13":
		return tls.VersionTLS13
	default:
		return tls.VersionTLS12
	}
}

func baselineStateForProfile(id, hostname string, p Profile) DeviceState {
	shortHost := strings.SplitN(hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = id
	}
	baseTime := time.Date(2025, 1, 15, 9, 0, 0, 0, time.UTC)
	nowStr := baseTime.Format(time.RFC3339)

	extra := make(map[string]string, len(p.ExtraHeaders))
	for k, v := range p.ExtraHeaders {
		extra[k] = v
	}

	st := DeviceState{
		Profile:      p.ID,
		Hostname:     shortHost,
		ExtraHeaders: extra,
		HTTPPort:     p.DefaultHTTP,
		HTTPSPort:    p.DefaultHTTPS,
		EnableHTTP:   boolPtr(true),
		EnableHTTPS:  boolPtr(true),
		AuthRequired: boolPtr(true),
		Users: []UserConfig{
			{
				Username:    "admin",
				Password:    "simverse",
				Role:        "admin",
				APIKey:      "sv-admin-key-" + id,
				DisplayName: "Administrator",
				Email:       "admin@simverse.local",
			},
			{
				Username:    "operator",
				Password:    "operator123",
				Role:        "editor",
				APIKey:      "sv-operator-key-" + id,
				DisplayName: "Site Operator",
				Email:       "operator@simverse.local",
			},
		},
		Sessions: make(map[string]SessionRecord),
		Routes:   make([]RouteConfig, 0),
	}

	switch p.ID {
	case "apache_php":
		st.WPPosts = []WPPost{
			{
				ID:      1,
				Title:   "Welcome to Corporate Intranet",
				Content: "<p>Internal engineering portal running on Apache/2.4.62 and PHP 8.3.</p>",
				Status:  "publish",
				Author:  1,
				Slug:    "welcome-to-corporate-intranet",
				Date:    nowStr,
			},
			{
				ID:      2,
				Title:   "Q1 Infrastructure Maintenance Schedule",
				Content: "<p>Scheduled network maintenance window every Sunday 02:00 UTC.</p>",
				Status:  "publish",
				Author:  2,
				Slug:    "q1-infrastructure-maintenance-schedule",
				Date:    nowStr,
			},
		}

	case "tomcat_java":
		st.TomcatApps = []TomcatApp{
			{Path: "/", DisplayName: "Welcome to Tomcat", Status: "running", Sessions: 0, Version: "10.1.31"},
			{Path: "/docs", DisplayName: "Tomcat Documentation", Status: "running", Sessions: 0, Version: "10.1.31"},
			{Path: "/manager", DisplayName: "Tomcat Manager Application", Status: "running", Sessions: 1, Version: "10.1.31"},
			{Path: "/api", DisplayName: "Enterprise Backend Service", Status: "running", Sessions: 4, Version: "2.4.0"},
		}

	case "grafana_dash":
		st.Dashboards = []GrafanaDashboard{
			{
				ID:          1,
				UID:         "infra-overview",
				Title:       "Infrastructure Overview",
				FolderTitle: "General",
				Tags:        []string{"infrastructure", "prod"},
				Panels: []map[string]any{
					{"id": 1, "type": "timeseries", "title": "CPU Utilization (%)"},
					{"id": 2, "type": "stat", "title": "Active Nodes"},
				},
				Version:   3,
				UpdatedAt: nowStr,
			},
			{
				ID:          2,
				UID:         "http-latency",
				Title:       "HTTP Ingress Latency",
				FolderTitle: "Web Services",
				Tags:        []string{"http", "slo"},
				Panels: []map[string]any{
					{"id": 1, "type": "timeseries", "title": "p99 Request Duration (ms)"},
					{"id": 2, "type": "timeseries", "title": "5xx Error Rate"},
				},
				Version:   2,
				UpdatedAt: nowStr,
			},
		}
		st.Datasources = []GrafanaDatasource{
			{
				ID:        1,
				UID:       "prom-main",
				Name:      "Prometheus",
				Type:      "prometheus",
				URL:       "http://prometheus.net.simverse:9090",
				Access:    "proxy",
				IsDefault: true,
			},
			{
				ID:        2,
				UID:       "loki-logs",
				Name:      "Loki",
				Type:      "loki",
				URL:       "http://loki.net.simverse:3100",
				Access:    "proxy",
				IsDefault: false,
			},
		}

	case "jenkins_ci":
		st.Jobs = []JenkinsJob{
			{
				Name:            "backend-build",
				Description:     "Build and unit-test core Go services",
				Color:           "blue",
				Buildable:       true,
				NextBuildNumber: 2,
				Builds: []JenkinsBuild{
					{
						Number:        1,
						Result:        "SUCCESS",
						Building:      false,
						Timestamp:     baseTime.UnixMilli(),
						Duration:      18420,
						TriggeredBy:   "admin",
						ConsoleOutput: "Started by user admin\n[Pipeline] stage (Build)\n+ go test ./...\nFinished: SUCCESS\n",
					},
				},
			},
			{
				Name:            "deploy-prod",
				Description:     "Deploy verified release artifacts to production cluster",
				Color:           "blue",
				Buildable:       true,
				NextBuildNumber: 2,
				Builds: []JenkinsBuild{
					{
						Number:        1,
						Result:        "SUCCESS",
						Building:      false,
						Timestamp:     baseTime.Add(30 * time.Minute).UnixMilli(),
						Duration:      42150,
						TriggeredBy:   "admin",
						ConsoleOutput: "Started by user admin\n[Pipeline] stage (Deploy)\n+ rollout complete\nFinished: SUCCESS\n",
					},
				},
			},
		}
	}

	return st
}

// seedConfig captures declarative YAML/JSON configuration passed to Twin.Seed.
type seedConfig struct {
	Profile        string              `json:"profile"`
	Hostname       string              `json:"hostname"`
	ServerHeader   *string             `json:"server_header"`
	PoweredBy      *string             `json:"powered_by"`
	ExtraHeaders   map[string]string   `json:"extra_headers"`
	HTTPPort       *uint16             `json:"http_port"`
	HTTPSPort      *uint16             `json:"https_port"`
	AltHTTPPort    *uint16             `json:"alt_http_port"`
	ExtraHTTPPorts []uint16            `json:"extra_http_ports"`
	EnableHTTP     *bool               `json:"enable_http"`
	EnableHTTPS    *bool               `json:"enable_https"`
	AuthRequired   *bool               `json:"auth_required"`
	TLS            *TLSConfig          `json:"tls"`
	Users          []UserConfig        `json:"users"`
	Routes         []RouteConfig       `json:"routes"`
	Dashboards     []GrafanaDashboard  `json:"dashboards"`
	Datasources    []GrafanaDatasource `json:"datasources"`
	Jobs           []JenkinsJob        `json:"jobs"`
	TomcatApps     []TomcatApp         `json:"tomcat_apps"`
	WPPosts        []WPPost            `json:"wp_posts"`
}

func decodeSeed(data map[string]any) (seedConfig, error) {
	var cfg seedConfig
	if len(data) == 0 {
		return cfg, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return cfg, fmt.Errorf("marshal webapp seed: %w", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("decode webapp seed: %w", err)
	}
	return cfg, nil
}

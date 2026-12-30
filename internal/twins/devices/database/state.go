package database

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// SQLTable represents a relational table stored in the twin's persisted state.
type SQLTable struct {
	Name    string              `json:"name"`
	Schema  string              `json:"schema,omitempty"`
	Columns []string            `json:"columns"`
	Rows    []map[string]string `json:"rows"`
}

// RedisData holds persisted Redis data structures across strings, hashes, and lists.
type RedisData struct {
	Strings map[string]string            `json:"strings"`
	Hashes  map[string]map[string]string `json:"hashes"`
	Lists   map[string][]string          `json:"lists"`
}

// ESDocument represents a single JSON document stored in an Elasticsearch index.
type ESDocument struct {
	ID      string         `json:"id"`
	Version int            `json:"version"`
	Source  map[string]any `json:"source"`
}

// ESIndex represents an Elasticsearch index and its stored documents.
type ESIndex struct {
	Name      string                `json:"name"`
	UUID      string                `json:"uuid"`
	CreatedAt string                `json:"created_at"`
	Docs      map[string]ESDocument `json:"docs"`
}

// ServicesConfig allows per-instance overrides of active protocol listeners.
type ServicesConfig struct {
	Postgres      *bool `json:"postgres,omitempty"`
	MySQL         *bool `json:"mysql,omitempty"`
	Redis         *bool `json:"redis,omitempty"`
	Elasticsearch *bool `json:"elasticsearch,omitempty"`
	MSSQL         *bool `json:"mssql,omitempty"`
	HTTPS         *bool `json:"https,omitempty"`
	SNMP          *bool `json:"snmp,omitempty"`
}

// SNMPConfig holds optional SNMPv1/v2c responder metadata.
type SNMPConfig struct {
	Enabled     *bool  `json:"enabled,omitempty"`
	Community   string `json:"community,omitempty"`
	SysDescr    string `json:"sys_descr,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty"`
	SysContact  string `json:"sys_contact,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`
}

// TLSConfig configures optional self-signed appliance certificates on :443.
type TLSConfig struct {
	ApplianceCert bool `json:"appliance_cert,omitempty"`
}

// DeviceState is the full persisted state of a database device twin.
type DeviceState struct {
	Profile       string               `json:"profile"`
	Hostname      string               `json:"hostname"`
	Engine        string               `json:"engine"`
	Version       string               `json:"version"`
	VersionBanner string               `json:"version_banner"`
	Database      string               `json:"database"`
	ClusterName   string               `json:"cluster_name,omitempty"`
	ClusterUUID   string               `json:"cluster_uuid,omitempty"`
	Username      string               `json:"username"`
	Password      string               `json:"password"`
	AuthRequired  *bool                `json:"auth_required,omitempty"`
	Databases     []string             `json:"databases,omitempty"`
	Tables        map[string]*SQLTable `json:"tables"`
	Redis         RedisData            `json:"redis"`
	Indices       map[string]*ESIndex  `json:"indices"`
	Services      ServicesConfig       `json:"services"`
	SNMP          SNMPConfig           `json:"snmp"`
	TLS           TLSConfig            `json:"tls"`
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
	if st.AuthRequired != nil {
		return *st.AuthRequired
	}
	p := st.effectiveProfile()
	if p.DefaultAuthReq {
		return true
	}
	return st.Password != ""
}

func (st *DeviceState) serviceEnabled(proto string) bool {
	p := st.effectiveProfile()
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "postgres":
		if st.Services.Postgres != nil {
			return *st.Services.Postgres
		}
		return p.EnablePostgres
	case "mysql":
		if st.Services.MySQL != nil {
			return *st.Services.MySQL
		}
		return p.EnableMySQL
	case "redis":
		if st.Services.Redis != nil {
			return *st.Services.Redis
		}
		return p.EnableRedis
	case "elasticsearch":
		if st.Services.Elasticsearch != nil {
			return *st.Services.Elasticsearch
		}
		return p.EnableElasticsearch
	case "mssql":
		if st.Services.MSSQL != nil {
			return *st.Services.MSSQL
		}
		return p.EnableMSSQL
	case "https":
		if st.Services.HTTPS != nil {
			return *st.Services.HTTPS
		}
		return p.EnableHTTPS
	case "snmp":
		if st.SNMP.Enabled != nil {
			return *st.SNMP.Enabled
		}
		if st.Services.SNMP != nil {
			return *st.Services.SNMP
		}
		return p.EnableSNMP
	default:
		return false
	}
}

func deterministicUUID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(h[:11]) // 22-char compact ES-style UUID
}

func baselineStateForProfile(id, hostname string, p Profile) DeviceState {
	shortHost := strings.SplitN(hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = id
	}
	now := time.Date(2025, 1, 15, 8, 0, 0, 0, time.UTC).Format(time.RFC3339)

	st := DeviceState{
		Profile:       p.ID,
		Hostname:      shortHost,
		Engine:        p.Engine,
		Version:       p.Version,
		VersionBanner: p.VersionBanner,
		Database:      p.DefaultDatabase,
		ClusterName:   p.DefaultCluster,
		ClusterUUID:   deterministicUUID("cluster", id, p.ID),
		Username:      p.DefaultUsername,
		Password:      p.DefaultPassword,
		Tables:        make(map[string]*SQLTable),
		Redis: RedisData{
			Strings: make(map[string]string),
			Hashes:  make(map[string]map[string]string),
			Lists:   make(map[string][]string),
		},
		Indices: make(map[string]*ESIndex),
		SNMP: SNMPConfig{
			Community:   "public",
			SysDescr:    p.SysDescr,
			SysObjectID: p.SysObjectID,
			SysContact:  "dba@simverse.local",
			SysLocation: "Data Center 1",
		},
	}

	switch p.ID {
	case "postgres":
		st.Databases = []string{"postgres", "appdb"}
		st.Tables["users"] = &SQLTable{
			Name:    "users",
			Schema:  "public",
			Columns: []string{"id", "username", "email", "role"},
			Rows: []map[string]string{
				{"id": "1", "username": "alice", "email": "alice@simverse.local", "role": "admin"},
				{"id": "2", "username": "bob", "email": "bob@simverse.local", "role": "engineer"},
			},
		}
		st.Tables["audit_logs"] = &SQLTable{
			Name:    "audit_logs",
			Schema:  "public",
			Columns: []string{"id", "action", "actor", "created_at"},
			Rows: []map[string]string{
				{"id": "1", "action": "schema_init", "actor": "postgres", "created_at": now},
				{"id": "2", "action": "user_login", "actor": "alice", "created_at": now},
			},
		}
	case "mysql":
		st.Databases = []string{"information_schema", "mysql", "performance_schema", "sys", "appdb"}
		st.Tables["users"] = &SQLTable{
			Name:    "users",
			Schema:  "appdb",
			Columns: []string{"id", "username", "email", "role"},
			Rows: []map[string]string{
				{"id": "1", "username": "alice", "email": "alice@simverse.local", "role": "admin"},
				{"id": "2", "username": "bob", "email": "bob@simverse.local", "role": "analyst"},
			},
		}
		st.Tables["orders"] = &SQLTable{
			Name:    "orders",
			Schema:  "appdb",
			Columns: []string{"id", "customer", "total", "status"},
			Rows: []map[string]string{
				{"id": "1001", "customer": "acme-corp", "total": "450.00", "status": "paid"},
				{"id": "1002", "customer": "globex", "total": "1299.50", "status": "pending"},
			},
		}
	case "redis":
		st.Redis.Strings["app:version"] = "2.4.1"
		st.Redis.Strings["config:maintenance"] = "false"
		st.Redis.Strings["stats:requests"] = "1024"
		st.Redis.Hashes["session:1001"] = map[string]string{
			"user": "alice",
			"role": "admin",
		}
		st.Redis.Lists["queue:jobs"] = []string{"job-101", "job-102"}
	case "elasticsearch":
		st.Indices["logs-app"] = &ESIndex{
			Name:      "logs-app",
			UUID:      deterministicUUID("index", id, "logs-app"),
			CreatedAt: now,
			Docs: map[string]ESDocument{
				"1": {
					ID:      "1",
					Version: 1,
					Source: map[string]any{
						"service": "api-gateway",
						"level":   "info",
						"message": "startup complete",
						"ts":      now,
					},
				},
				"2": {
					ID:      "2",
					Version: 1,
					Source: map[string]any{
						"service": "auth-service",
						"level":   "warn",
						"message": "token near expiry",
						"ts":      now,
					},
				},
			},
		}
		st.Indices["products"] = &ESIndex{
			Name:      "products",
			UUID:      deterministicUUID("index", id, "products"),
			CreatedAt: now,
			Docs: map[string]ESDocument{
				"sku-1": {
					ID:      "sku-1",
					Version: 1,
					Source: map[string]any{
						"name":     "Simverse Edge Switch",
						"category": "networking",
						"price":    float64(1299),
					},
				},
			},
		}
	case "mssql":
		st.Databases = []string{"master", "tempdb", "model", "msdb", "appdb"}
		st.Tables["users"] = &SQLTable{
			Name:    "users",
			Schema:  "dbo",
			Columns: []string{"id", "username", "email", "role"},
			Rows: []map[string]string{
				{"id": "1", "username": "sa", "email": "dba@simverse.local", "role": "sysadmin"},
				{"id": "2", "username": "svc_app", "email": "svc@simverse.local", "role": "db_datareader"},
			},
		}
	}

	return st
}

// SeedConfig defines the scenario YAML/JSON configuration keys accepted by Twin.Seed.
type SeedConfig struct {
	Profile       string                         `json:"profile"`
	Hostname      string                         `json:"hostname"`
	Version       string                         `json:"version"`
	VersionBanner string                         `json:"version_banner"`
	Database      string                         `json:"database"`
	ClusterName   string                         `json:"cluster_name"`
	Username      *string                        `json:"username"`
	Password      *string                        `json:"password"`
	AuthRequired  *bool                          `json:"auth_required"`
	Databases     []string                       `json:"databases"`
	Tables        map[string]SeedTable           `json:"tables"`
	RedisKeys     map[string]any                 `json:"redis_keys"`
	RedisHashes   map[string]map[string]string   `json:"redis_hashes"`
	RedisLists    map[string][]string            `json:"redis_lists"`
	Indices       map[string]map[string]any      `json:"indices"`
	Services      *ServicesConfig                `json:"services"`
	SNMP          *SNMPConfig                    `json:"snmp"`
	Community     string                         `json:"community"`
	TLS           *TLSConfig                     `json:"tls"`
}

// SeedTable describes an initial SQL table provided via Seed.
type SeedTable struct {
	Schema  string           `json:"schema,omitempty"`
	Columns []string         `json:"columns"`
	Rows    []map[string]any `json:"rows"`
}

func decodeSeed(data map[string]any) (SeedConfig, error) {
	var cfg SeedConfig
	if len(data) == 0 {
		return cfg, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return cfg, fmt.Errorf("encode database seed data: %w", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("decode database seed config: %w", err)
	}
	return cfg, nil
}

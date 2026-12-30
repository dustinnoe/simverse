package database

import "strings"

const (
	// DefaultProfileID is the default database engine profile when none is specified.
	DefaultProfileID = "postgres"

	PortPostgres      uint16 = 5432
	PortMySQL         uint16 = 3306
	PortRedis         uint16 = 6379
	PortElasticsearch uint16 = 9200
	PortMSSQL         uint16 = 1433
)

// Profile defines the engine identity, version banner, default credentials, and
// protocol listeners for a built-in database/search/cache platform.
type Profile struct {
	ID              string
	Engine          string
	VendorName      string
	Version         string
	VersionBanner   string
	DefaultDatabase string
	DefaultCluster  string
	DefaultUsername string
	DefaultPassword string
	DefaultAuthReq  bool
	SysDescr        string
	SysObjectID     string

	EnablePostgres      bool
	EnableMySQL         bool
	EnableRedis         bool
	EnableElasticsearch bool
	EnableMSSQL         bool
	EnableHTTPS         bool
	EnableSNMP          bool
}

var builtinProfiles = map[string]Profile{
	"postgres": {
		ID:              "postgres",
		Engine:          "PostgreSQL",
		VendorName:      "PostgreSQL Global Development Group",
		Version:         "16.4",
		VersionBanner:   "PostgreSQL 16.4 on x86_64-pc-linux-gnu, compiled by gcc 12.2.0, 64-bit",
		DefaultDatabase: "appdb",
		DefaultUsername: "postgres",
		DefaultPassword: "simverse",
		DefaultAuthReq:  true,
		SysDescr:        "PostgreSQL 16.4 Database Server (Linux x86_64)",
		SysObjectID:     ".1.3.6.1.4.1.8072.3.2.10",
		EnablePostgres:  true,
		EnableHTTPS:     true,
		EnableSNMP:      false,
	},
	"mysql": {
		ID:              "mysql",
		Engine:          "MySQL",
		VendorName:      "Oracle Corporation",
		Version:         "8.0.39",
		VersionBanner:   "8.0.39",
		DefaultDatabase: "appdb",
		DefaultUsername: "root",
		DefaultPassword: "simverse",
		DefaultAuthReq:  true,
		SysDescr:        "MySQL 8.0.39 Community Server (Linux x86_64)",
		SysObjectID:     ".1.3.6.1.4.1.8072.3.2.10",
		EnableMySQL:     true,
		EnableHTTPS:     true,
		EnableSNMP:      false,
	},
	"redis": {
		ID:              "redis",
		Engine:          "Redis",
		VendorName:      "Redis Ltd.",
		Version:         "7.4.1",
		VersionBanner:   "Redis 7.4.1",
		DefaultDatabase: "0",
		DefaultUsername: "default",
		DefaultPassword: "",
		DefaultAuthReq:  false,
		SysDescr:        "Redis 7.4.1 In-Memory Data Store (Linux x86_64)",
		SysObjectID:     ".1.3.6.1.4.1.8072.3.2.10",
		EnableRedis:     true,
		EnableHTTPS:     true,
		EnableSNMP:      false,
	},
	"elasticsearch": {
		ID:                  "elasticsearch",
		Engine:              "Elasticsearch",
		VendorName:          "Elastic NV",
		Version:             "8.15.2",
		VersionBanner:       "Elasticsearch 8.15.2",
		DefaultCluster:      "simverse-es",
		DefaultUsername:     "elastic",
		DefaultPassword:     "",
		DefaultAuthReq:      false,
		SysDescr:            "Elasticsearch 8.15.2 Search & Analytics Engine (Linux x86_64)",
		SysObjectID:         ".1.3.6.1.4.1.8072.3.2.10",
		EnableElasticsearch: true,
		EnableHTTPS:         true,
		EnableSNMP:          false,
	},
	"mssql": {
		ID:              "mssql",
		Engine:          "Microsoft SQL Server",
		VendorName:      "Microsoft Corporation",
		Version:         "16.0.1000",
		VersionBanner:   "Microsoft SQL Server 2022 (RTM) - 16.0.1000.6 (X64)",
		DefaultDatabase: "master",
		DefaultUsername: "sa",
		DefaultPassword: "simverse",
		DefaultAuthReq:  true,
		SysDescr:        "Microsoft SQL Server 2022 (16.0.1000) on Windows Server",
		SysObjectID:     ".1.3.6.1.4.1.311.1.1.3.1.2",
		EnableMSSQL:     true,
		EnableHTTPS:     true,
		EnableSNMP:      false,
	},
}

// ResolveProfile maps a profile name or common alias to a built-in Profile,
// falling back to postgres when empty or unrecognized.
func ResolveProfile(name string) Profile {
	key := strings.ToLower(strings.TrimSpace(name))
	switch key {
	case "", "postgres", "postgresql", "pg", "pgsql":
		return builtinProfiles["postgres"]
	case "mysql", "mariadb", "mysql8":
		return builtinProfiles["mysql"]
	case "redis", "valkey", "cache":
		return builtinProfiles["redis"]
	case "elasticsearch", "elastic", "es", "opensearch":
		return builtinProfiles["elasticsearch"]
	case "mssql", "sqlserver", "sql_server", "mssql2022":
		return builtinProfiles["mssql"]
	default:
		if p, ok := builtinProfiles[key]; ok {
			return p
		}
		return builtinProfiles[DefaultProfileID]
	}
}

// ProfileIDs returns the canonical names of all built-in profiles in stable order.
func ProfileIDs() []string {
	return []string{"postgres", "mysql", "redis", "elasticsearch", "mssql"}
}

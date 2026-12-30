package vault

import "time"

const (
	// DefaultRootToken is the built-in root Vault token accepted via X-Vault-Token or Authorization: Bearer.
	DefaultRootToken = "hvs.simverse-root-token"
	// DefaultAppRoleID is the built-in AppRole role_id for POST /v1/auth/approle/login.
	DefaultAppRoleID = "simverse-role-id"
	// DefaultAppRoleSecretID is the built-in AppRole secret_id for POST /v1/auth/approle/login.
	DefaultAppRoleSecretID = "simverse-secret-id"
	// DefaultUnsealKey is the built-in unseal key for POST /v1/sys/unseal.
	DefaultUnsealKey = "simverse-unseal-key"

	vaultVersion = "1.18.0"
	clusterName  = "vault-cluster-simverse"
	clusterID    = "simverse-vault-cluster-01"
)

const (
	kindSysState   = "sys_state"
	kindToken      = "token"
	kindAppRole    = "approle"
	kindKVSecret   = "kv_secret"
	kindPKICA      = "pki_ca"
	kindPKICert    = "pki_cert"
	kindTransitKey = "transit_key"
)

// SysState represents persisted Vault system seal and cluster state.
type SysState struct {
	Initialized bool     `json:"initialized"`
	Sealed      bool     `json:"sealed"`
	UnsealKeys  []string `json:"unseal_keys,omitempty"`
	ClusterName string   `json:"cluster_name"`
	ClusterID   string   `json:"cluster_id"`
}

// TokenRecord represents a persisted Vault authentication token.
type TokenRecord struct {
	ID           string            `json:"id"`
	Accessor     string            `json:"accessor"`
	DisplayName  string            `json:"display_name"`
	Policies     []string          `json:"policies"`
	Meta         map[string]string `json:"meta,omitempty"`
	EntityID     string            `json:"entity_id"`
	Path         string            `json:"path"`
	TokenType    string            `json:"token_type"`
	Orphan       bool              `json:"orphan"`
	Renewable    bool              `json:"renewable"`
	CreationTime int64             `json:"creation_time"`
	CreationTTL  int               `json:"creation_ttl"`
	IssueTime    string            `json:"issue_time"`
	ExpireTime   string            `json:"expire_time,omitempty"`
	Revoked      bool              `json:"revoked,omitempty"`
	RevokedAt    string            `json:"revoked_at,omitempty"`
}

// IsExpired reports whether the token has a non-empty RFC3339 ExpireTime in the past.
func (tr TokenRecord) IsExpired() bool {
	if tr.ExpireTime == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, tr.ExpireTime)
	if err != nil {
		return false
	}
	return time.Now().UTC().After(t)
}

// RemainingTTL returns the remaining lifetime in seconds, or 0 for non-expiring tokens.
func (tr TokenRecord) RemainingTTL() int {
	if tr.ExpireTime == "" {
		return tr.CreationTTL
	}
	t, err := time.Parse(time.RFC3339, tr.ExpireTime)
	if err != nil {
		return 0
	}
	rem := int(time.Until(t).Seconds())
	if rem < 0 {
		return 0
	}
	return rem
}

// AppRoleRecord represents a Vault AppRole authentication role.
type AppRoleRecord struct {
	RoleName string   `json:"role_name"`
	RoleID   string   `json:"role_id"`
	SecretID string   `json:"secret_id"`
	Policies []string `json:"policies"`
	TokenTTL int      `json:"token_ttl"`
}

// KVVersion stores one immutable version of a KV v2 secret.
type KVVersion struct {
	Version      int            `json:"version"`
	Data         map[string]any `json:"data"`
	CreatedTime  string         `json:"created_time"`
	DeletionTime string         `json:"deletion_time"`
	Destroyed    bool           `json:"destroyed"`
}

// KVSecret stores all versions and metadata for a single KV v2 secret path.
type KVSecret struct {
	Path           string            `json:"path"`
	CurrentVersion int               `json:"current_version"`
	OldestVersion  int               `json:"oldest_version"`
	CreatedTime    string            `json:"created_time"`
	UpdatedTime    string            `json:"updated_time"`
	CustomMetadata map[string]string `json:"custom_metadata,omitempty"`
	Versions       map[int]KVVersion `json:"versions"`
}

// PKICARecord stores the persisted ECDSA root CA certificate and private key in PEM format.
type PKICARecord struct {
	SerialNumber   string `json:"serial_number"`
	CommonName     string `json:"common_name"`
	CertificatePEM string `json:"certificate_pem"`
	PrivateKeyPEM  string `json:"private_key_pem"`
	Expiration     int64  `json:"expiration"`
	CreatedAt      string `json:"created_at"`
}

// PKICertRecord stores an issued X.509 leaf certificate and its revocation state.
type PKICertRecord struct {
	SerialNumber          string   `json:"serial_number"`
	Role                  string   `json:"role"`
	CommonName            string   `json:"common_name"`
	AltNames              []string `json:"alt_names,omitempty"`
	CertificatePEM        string   `json:"certificate_pem"`
	IssuingCAPEM          string   `json:"issuing_ca_pem"`
	PrivateKeyType        string   `json:"private_key_type"`
	Expiration            int64    `json:"expiration"`
	Revoked               bool     `json:"revoked"`
	RevocationTime        int64    `json:"revocation_time"`
	RevocationTimeRFC3339 string   `json:"revocation_time_rfc3339,omitempty"`
	CreatedAt             string   `json:"created_at"`
}

// TransitKeyRecord stores a versioned AES-256-GCM encryption keyring.
type TransitKeyRecord struct {
	Name                 string          `json:"name"`
	Type                 string          `json:"type"`
	LatestVersion        int             `json:"latest_version"`
	MinDecryptionVersion int             `json:"min_decryption_version"`
	MinEncryptionVersion int             `json:"min_encryption_version"`
	DeletionAllowed      bool            `json:"deletion_allowed"`
	Exportable           bool            `json:"exportable"`
	Keys                 map[int]string  `json:"keys"`        // version -> base64(32-byte AES key)
	KeyCreated           map[int]int64   `json:"key_created"` // version -> unix timestamp
	CreatedAt            string          `json:"created_at"`
	UpdatedAt            string          `json:"updated_at"`
}

// vaultResponse is the standard HashiCorp Vault HTTP API v1 response envelope.
type vaultResponse struct {
	RequestID     string    `json:"request_id"`
	LeaseID       string    `json:"lease_id"`
	Renewable     bool      `json:"renewable"`
	LeaseDuration int       `json:"lease_duration"`
	Data          any       `json:"data"`
	WrapInfo      any       `json:"wrap_info"`
	Warnings      []string  `json:"warnings"`
	Auth          *authInfo `json:"auth"`
}

type authInfo struct {
	ClientToken   string            `json:"client_token"`
	Accessor      string            `json:"accessor"`
	Policies      []string          `json:"policies"`
	TokenPolicies []string          `json:"token_policies"`
	Metadata      map[string]string `json:"metadata"`
	LeaseDuration int               `json:"lease_duration"`
	Renewable     bool              `json:"renewable"`
	EntityID      string            `json:"entity_id"`
	TokenType     string            `json:"token_type"`
	Orphan        bool              `json:"orphan"`
}

type vaultErrorResponse struct {
	Errors []string `json:"errors"`
}

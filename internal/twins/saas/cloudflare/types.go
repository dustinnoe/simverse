package cloudflare

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"

	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	// DefaultAPIToken is the built-in Cloudflare Scoped API Token accepted via
	// Authorization: Bearer <token>.
	DefaultAPIToken = "cf_simverse_api_token"
	// DefaultAPITokenID is the stable identifier of the built-in Scoped API Token.
	DefaultAPITokenID = "cf000000000000000000000000000001"

	// DefaultAuthEmail is the built-in email accepted with DefaultGlobalAPIKey via X-Auth-Email.
	DefaultAuthEmail = "admin@acme.simverse"
	// DefaultGlobalAPIKey is the built-in Global API Key accepted with DefaultAuthEmail via X-Auth-Key.
	DefaultGlobalAPIKey = "simverse_cf_global_key"
	// DefaultGlobalAPIKeyID is the stable identifier of the built-in Global API Key credential.
	DefaultGlobalAPIKeyID = "cf000000000000000000000000000002"

	// DefaultAccountID is the built-in Cloudflare account identifier.
	DefaultAccountID = "0123456789abcdef0123456789abcdef"
	// DefaultAccountName is the built-in Cloudflare account name.
	DefaultAccountName = "Acme Corp"

	kindAccount      = "account"
	kindToken        = "api_token"
	kindZone         = "zone"
	kindDNSRecord    = "dns_record"
	kindAccessRule   = "access_rule"
	kindRuleset      = "ruleset"
	kindKVNamespace  = "kv_namespace"
	kindKVEntry      = "kv_entry"
	kindCachePurge   = "cache_purge"
	kindWebhook      = "webhook"
)

// Envelope is Cloudflare REST API v4's uniform JSON response structure.
type Envelope struct {
	Success    bool         `json:"success"`
	Errors     []APIError   `json:"errors"`
	Messages   []APIMessage `json:"messages"`
	Result     any          `json:"result"`
	ResultInfo any          `json:"result_info,omitempty"`
}

// APIError represents an entry in Cloudflare's errors array.
type APIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// APIMessage represents an entry in Cloudflare's messages array.
type APIMessage struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Type    any    `json:"type,omitempty"`
}

// ResultInfo carries standard Cloudflare v4 list pagination metadata.
type ResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
	TotalPages int `json:"total_pages"`
}

// KVResultInfo carries Workers KV key listing pagination metadata.
type KVResultInfo struct {
	Count  int    `json:"count"`
	Cursor string `json:"cursor"`
}

// Account represents a Cloudflare account resource.
type Account struct {
	ID        string `json:"id" yaml:"id"`
	Name      string `json:"name" yaml:"name"`
	Type      string `json:"type,omitempty" yaml:"type,omitempty"`
	CreatedOn string `json:"created_on,omitempty" yaml:"created_on,omitempty"`
}

// AccountRef is the compact account reference embedded inside a Zone.
type AccountRef struct {
	ID   string `json:"id" yaml:"id"`
	Name string `json:"name" yaml:"name"`
}

// PlanRef describes a zone's billing plan.
type PlanRef struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Price     int    `json:"price"`
	Currency  string `json:"currency"`
	Frequency string `json:"frequency"`
	LegacyID  string `json:"legacy_id"`
}

// TokenPolicy represents a Cloudflare API token permission policy.
type TokenPolicy struct {
	ID               string            `json:"id" yaml:"id"`
	Effect           string            `json:"effect" yaml:"effect"`
	Resources        map[string]string `json:"resources" yaml:"resources"`
	PermissionGroups []PermissionGroup `json:"permission_groups" yaml:"permission_groups"`
}

// PermissionGroup identifies a permission group attached to a token policy.
type PermissionGroup struct {
	ID   string `json:"id" yaml:"id"`
	Name string `json:"name,omitempty" yaml:"name,omitempty"`
}

// APIToken represents a Cloudflare user or account API token.
type APIToken struct {
	ID         string         `json:"id" yaml:"id"`
	Name       string         `json:"name" yaml:"name"`
	Status     string         `json:"status" yaml:"status"`
	IssuedOn   string         `json:"issued_on,omitempty" yaml:"issued_on,omitempty"`
	ModifiedOn string         `json:"modified_on,omitempty" yaml:"modified_on,omitempty"`
	NotBefore  string         `json:"not_before,omitempty" yaml:"not_before,omitempty"`
	ExpiresOn  string         `json:"expires_on,omitempty" yaml:"expires_on,omitempty"`
	Policies   []TokenPolicy  `json:"policies,omitempty" yaml:"policies,omitempty"`
	Condition  map[string]any `json:"condition,omitempty" yaml:"condition,omitempty"`
	Value      string         `json:"value,omitempty" yaml:"-"`
}

type storedToken struct {
	Token     APIToken `json:"token"`
	Secret    string   `json:"secret,omitempty"`
	AccountID string   `json:"account_id,omitempty"` // empty for user tokens
	Owner     string   `json:"owner,omitempty"`
	Deleted   bool     `json:"deleted,omitempty"`
}

// Zone represents a Cloudflare DNS/edge zone.
type Zone struct {
	ID                  string     `json:"id" yaml:"id"`
	Name                string     `json:"name" yaml:"name"`
	Status              string     `json:"status" yaml:"status"`
	Paused              bool       `json:"paused" yaml:"paused"`
	Type                string     `json:"type" yaml:"type"`
	DevelopmentMode     int        `json:"development_mode" yaml:"development_mode"`
	NameServers         []string   `json:"name_servers" yaml:"name_servers"`
	OriginalNameServers []string   `json:"original_name_servers,omitempty" yaml:"original_name_servers,omitempty"`
	VanityNameServers   []string   `json:"vanity_name_servers,omitempty" yaml:"vanity_name_servers,omitempty"`
	CreatedOn           string     `json:"created_on" yaml:"created_on"`
	ModifiedOn          string     `json:"modified_on" yaml:"modified_on"`
	ActivatedOn         string     `json:"activated_on,omitempty" yaml:"activated_on,omitempty"`
	Account             AccountRef `json:"account" yaml:"account"`
	Plan                PlanRef    `json:"plan" yaml:"plan"`
}

// DNSRecord represents a Cloudflare DNS record within a zone.
type DNSRecord struct {
	ID         string         `json:"id" yaml:"id"`
	ZoneID     string         `json:"zone_id" yaml:"zone_id"`
	ZoneName   string         `json:"zone_name" yaml:"zone_name"`
	Name       string         `json:"name" yaml:"name"`
	Type       string         `json:"type" yaml:"type"`
	Content    string         `json:"content" yaml:"content"`
	Proxiable  bool           `json:"proxiable" yaml:"proxiable"`
	Proxied    bool           `json:"proxied" yaml:"proxied"`
	TTL        int            `json:"ttl" yaml:"ttl"`
	Locked     bool           `json:"locked" yaml:"locked"`
	Priority   *int           `json:"priority,omitempty" yaml:"priority,omitempty"`
	Comment    string         `json:"comment,omitempty" yaml:"comment,omitempty"`
	Tags       []string       `json:"tags" yaml:"tags"`
	Meta       map[string]any `json:"meta,omitempty" yaml:"meta,omitempty"`
	CreatedOn  string         `json:"created_on" yaml:"created_on"`
	ModifiedOn string         `json:"modified_on" yaml:"modified_on"`
}

// AccessRuleConfig defines the matching target and value for an IP access rule.
type AccessRuleConfig struct {
	Target string `json:"target" yaml:"target"`
	Value  string `json:"value" yaml:"value"`
}

// AccessRuleScope identifies the zone or account scope of a firewall access rule.
type AccessRuleScope struct {
	ID   string `json:"id" yaml:"id"`
	Name string `json:"name,omitempty" yaml:"name,omitempty"`
	Type string `json:"type" yaml:"type"`
}

// FirewallAccessRule represents a Cloudflare zone IP Access Rule.
type FirewallAccessRule struct {
	ID            string           `json:"id" yaml:"id"`
	Paused        bool             `json:"paused" yaml:"paused"`
	Mode          string           `json:"mode" yaml:"mode"`
	Notes         string           `json:"notes" yaml:"notes"`
	AllowedModes  []string         `json:"allowed_modes" yaml:"allowed_modes"`
	Configuration AccessRuleConfig `json:"configuration" yaml:"configuration"`
	Scope         AccessRuleScope  `json:"scope" yaml:"scope"`
	CreatedOn     string           `json:"created_on" yaml:"created_on"`
	ModifiedOn    string           `json:"modified_on" yaml:"modified_on"`
}

// RulesetRule represents an individual rule inside a Cloudflare Ruleset.
type RulesetRule struct {
	ID               string         `json:"id" yaml:"id"`
	Version          string         `json:"version,omitempty" yaml:"version,omitempty"`
	Action           string         `json:"action" yaml:"action"`
	Expression       string         `json:"expression" yaml:"expression"`
	Description      string         `json:"description,omitempty" yaml:"description,omitempty"`
	Enabled          *bool          `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Ref              string         `json:"ref,omitempty" yaml:"ref,omitempty"`
	ActionParameters map[string]any `json:"action_parameters,omitempty" yaml:"action_parameters,omitempty"`
	RateLimit        map[string]any `json:"ratelimit,omitempty" yaml:"ratelimit,omitempty"`
	Logging          map[string]any `json:"logging,omitempty" yaml:"logging,omitempty"`
	LastUpdated      string         `json:"last_updated,omitempty" yaml:"last_updated,omitempty"`
}

// Ruleset represents a Cloudflare zone WAF / Ruleset Engine ruleset.
type Ruleset struct {
	ID          string        `json:"id" yaml:"id"`
	ZoneID      string        `json:"zone_id,omitempty" yaml:"zone_id,omitempty"`
	Name        string        `json:"name" yaml:"name"`
	Description string        `json:"description" yaml:"description"`
	Kind        string        `json:"kind" yaml:"kind"`
	Phase       string        `json:"phase" yaml:"phase"`
	Version     string        `json:"version" yaml:"version"`
	Source      string        `json:"source,omitempty" yaml:"source,omitempty"`
	LastUpdated string        `json:"last_updated" yaml:"last_updated"`
	Rules       []RulesetRule `json:"rules" yaml:"rules"`
}

// KVNamespace represents a Cloudflare Workers KV namespace.
type KVNamespace struct {
	ID                  string `json:"id" yaml:"id"`
	AccountID           string `json:"-"`
	Title               string `json:"title" yaml:"title"`
	SupportsURLEncoding bool   `json:"supports_url_encoding" yaml:"supports_url_encoding"`
}

type storedKVNamespace struct {
	Namespace KVNamespace `json:"namespace"`
	AccountID string      `json:"account_id"`
}

// KVKeyInfo represents a key entry returned by GET .../keys.
type KVKeyInfo struct {
	Name       string         `json:"name"`
	Expiration int64          `json:"expiration,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}

type storedKVEntry struct {
	NamespaceID string         `json:"namespace_id"`
	AccountID   string         `json:"account_id"`
	Key         string         `json:"key"`
	ValueBase64 string         `json:"value_base64"`
	ContentType string         `json:"content_type"`
	Expiration  int64          `json:"expiration,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	UpdatedOn   string         `json:"updated_on"`
}

// CachePurgeEvent records a cache purge call for persistence and auditing.
type CachePurgeEvent struct {
	ID              string   `json:"id"`
	ZoneID          string   `json:"zone_id"`
	PurgeEverything bool     `json:"purge_everything,omitempty"`
	Files           []string `json:"files,omitempty"`
	Tags            []string `json:"tags,omitempty"`
	Hosts           []string `json:"hosts,omitempty"`
	Prefixes        []string `json:"prefixes,omitempty"`
	PurgedOn        string   `json:"purged_on"`
}

// WebhookDestination represents a Cloudflare Alerting v3 webhook destination.
type WebhookDestination struct {
	ID          string `json:"id" yaml:"id"`
	AccountID   string `json:"-" yaml:"account_id,omitempty"`
	Name        string `json:"name" yaml:"name"`
	URL         string `json:"url" yaml:"url"`
	Type        string `json:"type" yaml:"type"`
	Secret      string `json:"-" yaml:"secret,omitempty"`
	CreatedAt   string `json:"created_at" yaml:"created_at"`
	LastSuccess string `json:"last_success,omitempty" yaml:"last_success,omitempty"`
	LastFailure string `json:"last_failure,omitempty" yaml:"last_failure,omitempty"`
}

type storedWebhook struct {
	Destination WebhookDestination `json:"destination"`
	AccountID   string             `json:"account_id"`
	Secret      string             `json:"secret,omitempty"`
}

// newCFID returns a 32-character lowercase hexadecimal identifier matching Cloudflare's ID format.
func newCFID() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func defaultPlan() PlanRef {
	return PlanRef{
		ID:        "94f3b7b768b0458b56d2cac4fe5ec0f9",
		Name:      "Enterprise Website",
		Price:     0,
		Currency:  "USD",
		Frequency: "monthly",
		LegacyID:  "enterprise",
	}
}

func writeCFSuccess(w http.ResponseWriter, status int, result any, resultInfo any, messages ...APIMessage) {
	if messages == nil {
		messages = []APIMessage{}
	}
	saasutil.WriteJSON(w, status, Envelope{
		Success:    true,
		Errors:     []APIError{},
		Messages:   messages,
		Result:     result,
		ResultInfo: resultInfo,
	})
}

func writeCFError(w http.ResponseWriter, status, code int, message string) {
	saasutil.WriteJSON(w, status, Envelope{
		Success:  false,
		Errors:   []APIError{{Code: code, Message: message}},
		Messages: []APIMessage{},
		Result:   nil,
	})
}

func writeCFAuthError(w http.ResponseWriter) {
	writeCFError(w, http.StatusUnauthorized, 10000, "Authentication error")
}

func boolPtr(v bool) *bool {
	return &v
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

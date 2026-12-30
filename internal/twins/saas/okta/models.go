package okta

import (
	"fmt"
	"strings"

	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// ErrorCause represents a single validation or root-cause detail in an Okta API error.
type ErrorCause struct {
	ErrorSummary string `json:"errorSummary"`
}

// ErrorResponse matches the official Okta Management API v1 error envelope.
type ErrorResponse struct {
	ErrorCode    string       `json:"errorCode"`
	ErrorSummary string       `json:"errorSummary"`
	ErrorLink    string       `json:"errorLink"`
	ErrorID      string       `json:"errorId"`
	ErrorCauses  []ErrorCause `json:"errorCauses"`
}

// UserTypeRef identifies the Okta user type reference.
type UserTypeRef struct {
	ID string `json:"id"`
}

// UserCredentials holds Okta user credential metadata (password hash is never returned).
type UserCredentials struct {
	Password         map[string]any `json:"password,omitempty" yaml:"password,omitempty"`
	RecoveryQuestion map[string]any `json:"recovery_question,omitempty" yaml:"recovery_question,omitempty"`
	Provider         map[string]any `json:"provider,omitempty" yaml:"provider,omitempty"`
}

// User represents an Okta User resource (/api/v1/users).
type User struct {
	ID              string           `json:"id" yaml:"id"`
	Status          string           `json:"status" yaml:"status"`
	Created         string           `json:"created" yaml:"created"`
	Activated       *string          `json:"activated" yaml:"activated"`
	StatusChanged   *string          `json:"statusChanged" yaml:"statusChanged"`
	LastLogin       *string          `json:"lastLogin" yaml:"lastLogin"`
	LastUpdated     string           `json:"lastUpdated" yaml:"lastUpdated"`
	PasswordChanged *string          `json:"passwordChanged" yaml:"passwordChanged"`
	Type            *UserTypeRef     `json:"type,omitempty" yaml:"type,omitempty"`
	Profile         map[string]any   `json:"profile" yaml:"profile"`
	Credentials     *UserCredentials `json:"credentials,omitempty" yaml:"credentials,omitempty"`
	Links           map[string]any   `json:"_links,omitempty" yaml:"-"`
}

// UserSession represents an active Okta user session stored per user.
type UserSession struct {
	ID        string `json:"id"`
	UserID    string `json:"userId"`
	CreatedAt string `json:"createdAt"`
	ExpiresAt string `json:"expiresAt,omitempty"`
}

// Factor represents an enrolled Okta MFA UserFactor (/api/v1/users/{id}/factors).
type Factor struct {
	ID          string         `json:"id" yaml:"id"`
	FactorType  string         `json:"factorType" yaml:"factorType"`
	Provider    string         `json:"provider" yaml:"provider"`
	VendorName  string         `json:"vendorName,omitempty" yaml:"vendorName,omitempty"`
	Status      string         `json:"status" yaml:"status"`
	Created     string         `json:"created" yaml:"created"`
	LastUpdated string         `json:"lastUpdated" yaml:"lastUpdated"`
	Profile     map[string]any `json:"profile,omitempty" yaml:"profile,omitempty"`
	Links       map[string]any `json:"_links,omitempty" yaml:"-"`
}

type storedFactor struct {
	UserID string `json:"userId"`
	Factor Factor `json:"factor"`
}

// GroupProfile holds the profile attributes of an Okta Group.
type GroupProfile struct {
	Name        string `json:"name" yaml:"name"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// Group represents an Okta Group resource (/api/v1/groups).
type Group struct {
	ID                    string         `json:"id" yaml:"id"`
	Created               string         `json:"created" yaml:"created"`
	LastUpdated           string         `json:"lastUpdated" yaml:"lastUpdated"`
	LastMembershipUpdated string         `json:"lastMembershipUpdated" yaml:"lastMembershipUpdated"`
	ObjectClass           []string       `json:"objectClass" yaml:"objectClass"`
	Type                  string         `json:"type" yaml:"type"`
	Profile               GroupProfile   `json:"profile" yaml:"profile"`
	Links                 map[string]any `json:"_links,omitempty" yaml:"-"`
}

type groupMembership struct {
	GroupID string `json:"groupId"`
	UserID  string `json:"userId"`
	AddedAt string `json:"addedAt"`
}

// Application represents an Okta Application resource (/api/v1/apps).
type Application struct {
	ID          string         `json:"id" yaml:"id"`
	Name        string         `json:"name" yaml:"name"`
	Label       string         `json:"label" yaml:"label"`
	Status      string         `json:"status" yaml:"status"`
	Created     string         `json:"created" yaml:"created"`
	LastUpdated string         `json:"lastUpdated" yaml:"lastUpdated"`
	SignOnMode  string         `json:"signOnMode" yaml:"signOnMode"`
	Visibility  map[string]any `json:"visibility,omitempty" yaml:"visibility,omitempty"`
	Credentials map[string]any `json:"credentials,omitempty" yaml:"credentials,omitempty"`
	Settings    map[string]any `json:"settings,omitempty" yaml:"settings,omitempty"`
	Links       map[string]any `json:"_links,omitempty" yaml:"-"`
}

// AppUser represents a user assignment to an Okta Application (/api/v1/apps/{id}/users).
type AppUser struct {
	ID            string         `json:"id" yaml:"id"`
	ExternalID    string         `json:"externalId,omitempty" yaml:"externalId,omitempty"`
	Created       string         `json:"created" yaml:"created"`
	LastUpdated   string         `json:"lastUpdated" yaml:"lastUpdated"`
	Scope         string         `json:"scope" yaml:"scope"`
	Status        string         `json:"status" yaml:"status"`
	StatusChanged string         `json:"statusChanged,omitempty" yaml:"statusChanged,omitempty"`
	SyncState     string         `json:"syncState,omitempty" yaml:"syncState,omitempty"`
	Credentials   map[string]any `json:"credentials,omitempty" yaml:"credentials,omitempty"`
	Profile       map[string]any `json:"profile,omitempty" yaml:"profile,omitempty"`
	Links         map[string]any `json:"_links,omitempty" yaml:"-"`
}

type storedAppUser struct {
	AppID   string  `json:"appId"`
	AppUser AppUser `json:"appUser"`
}

// ZoneAddress defines an IP CIDR or range entry in an Okta IP Network Zone.
type ZoneAddress struct {
	Type  string `json:"type" yaml:"type"`
	Value string `json:"value" yaml:"value"`
}

// ZoneLocation defines a geographic location entry in an Okta Dynamic Network Zone.
type ZoneLocation struct {
	Country string `json:"country" yaml:"country"`
	Region  string `json:"region,omitempty" yaml:"region,omitempty"`
}

// NetworkZone represents an Okta Network Zone resource (/api/v1/zones).
type NetworkZone struct {
	ID          string         `json:"id" yaml:"id"`
	Type        string         `json:"type" yaml:"type"`
	Name        string         `json:"name" yaml:"name"`
	Status      string         `json:"status" yaml:"status"`
	Usage       string         `json:"usage" yaml:"usage"`
	System      bool           `json:"system" yaml:"system"`
	Created     string         `json:"created" yaml:"created"`
	LastUpdated string         `json:"lastUpdated" yaml:"lastUpdated"`
	Gateways    []ZoneAddress  `json:"gateways,omitempty" yaml:"gateways,omitempty"`
	Proxies     []ZoneAddress  `json:"proxies,omitempty" yaml:"proxies,omitempty"`
	Locations   []ZoneLocation `json:"locations,omitempty" yaml:"locations,omitempty"`
	ASNs        []string       `json:"asns,omitempty" yaml:"asns,omitempty"`
	ProxyType   string         `json:"proxyType,omitempty" yaml:"proxyType,omitempty"`
	Links       map[string]any `json:"_links,omitempty" yaml:"-"`
}

// LogActor identifies the actor who performed a System Log event.
type LogActor struct {
	ID          string `json:"id" yaml:"id"`
	Type        string `json:"type" yaml:"type"`
	AlternateID string `json:"alternateId,omitempty" yaml:"alternateId,omitempty"`
	DisplayName string `json:"displayName,omitempty" yaml:"displayName,omitempty"`
}

// LogTarget identifies a resource affected by a System Log event.
type LogTarget struct {
	ID          string `json:"id" yaml:"id"`
	Type        string `json:"type" yaml:"type"`
	AlternateID string `json:"alternateId,omitempty" yaml:"alternateId,omitempty"`
	DisplayName string `json:"displayName,omitempty" yaml:"displayName,omitempty"`
}

// LogOutcome records the result of a System Log event.
type LogOutcome struct {
	Result string `json:"result" yaml:"result"`
	Reason string `json:"reason,omitempty" yaml:"reason,omitempty"`
}

// LogUserAgent stores raw client user-agent information.
type LogUserAgent struct {
	RawUserAgent string `json:"rawUserAgent,omitempty" yaml:"rawUserAgent,omitempty"`
}

// LogClient records client metadata for a System Log event.
type LogClient struct {
	UserAgent *LogUserAgent `json:"userAgent,omitempty" yaml:"userAgent,omitempty"`
	IPAddress string        `json:"ipAddress,omitempty" yaml:"ipAddress,omitempty"`
}

// LogEvent represents an Okta System Log entry (/api/v1/logs).
type LogEvent struct {
	UUID           string         `json:"uuid" yaml:"uuid"`
	Published      string         `json:"published" yaml:"published"`
	EventType      string         `json:"eventType" yaml:"eventType"`
	Version        string         `json:"version" yaml:"version"`
	Severity       string         `json:"severity" yaml:"severity"`
	DisplayMessage string         `json:"displayMessage" yaml:"displayMessage"`
	Actor          LogActor       `json:"actor" yaml:"actor"`
	Client         *LogClient     `json:"client,omitempty" yaml:"client,omitempty"`
	Outcome        LogOutcome     `json:"outcome" yaml:"outcome"`
	Target         []LogTarget    `json:"target,omitempty" yaml:"target,omitempty"`
	DebugContext   map[string]any `json:"debugContext,omitempty" yaml:"debugContext,omitempty"`
}

// EventHookHeader defines a custom HTTP header attached to outbound Event Hook deliveries.
type EventHookHeader struct {
	Key   string `json:"key" yaml:"key"`
	Value string `json:"value" yaml:"value"`
}

// EventHookAuthScheme defines the authentication header for outbound Event Hook deliveries.
type EventHookAuthScheme struct {
	Type  string `json:"type" yaml:"type"`
	Key   string `json:"key" yaml:"key"`
	Value string `json:"value" yaml:"value"`
}

// EventHookChannelConfig defines the HTTP destination and headers for an Event Hook.
type EventHookChannelConfig struct {
	URI        string               `json:"uri" yaml:"uri"`
	Headers    []EventHookHeader    `json:"headers,omitempty" yaml:"headers,omitempty"`
	AuthScheme *EventHookAuthScheme `json:"authScheme,omitempty" yaml:"authScheme,omitempty"`
}

// EventHookChannel defines the delivery channel for an Event Hook.
type EventHookChannel struct {
	Type    string                 `json:"type" yaml:"type"`
	Version string                 `json:"version" yaml:"version"`
	Config  EventHookChannelConfig `json:"config" yaml:"config"`
}

// EventHookEvents defines the subscribed Okta event types for an Event Hook.
type EventHookEvents struct {
	Type  string   `json:"type" yaml:"type"`
	Items []string `json:"items" yaml:"items"`
}

// EventHook represents an Okta Event Hook resource (/api/v1/eventHooks).
type EventHook struct {
	ID                 string           `json:"id" yaml:"id"`
	Status             string           `json:"status" yaml:"status"`
	Name               string           `json:"name" yaml:"name"`
	Events             EventHookEvents  `json:"events" yaml:"events"`
	Channel            EventHookChannel `json:"channel" yaml:"channel"`
	VerificationStatus string           `json:"verificationStatus" yaml:"verificationStatus"`
	Created            string           `json:"created" yaml:"created"`
	LastUpdated        string           `json:"lastUpdated" yaml:"lastUpdated"`
	CreatedBy          string           `json:"createdBy,omitempty" yaml:"createdBy,omitempty"`
	Links              map[string]any   `json:"_links,omitempty" yaml:"-"`
}

// Helper constructors for realistic Okta resource identifiers.

func newUserID() string  { return saasutil.RandomID("00u", 8) }
func newGroupID() string { return saasutil.RandomID("00g", 8) }
func newAppID() string   { return saasutil.RandomID("0oa", 8) }
func newZoneID() string  { return saasutil.RandomID("nzo", 8) }
func newHookID() string  { return saasutil.RandomID("whk", 8) }
func newErrorID() string { return saasutil.RandomID("oae", 8) }

func newFactorID(factorType string) string {
	switch strings.ToLower(strings.TrimSpace(factorType)) {
	case "push":
		return saasutil.RandomID("opf", 8)
	case "token:software:totp":
		return saasutil.RandomID("ost", 8)
	case "sms":
		return saasutil.RandomID("sms", 8)
	case "email":
		return saasutil.RandomID("emf", 8)
	case "webauthn":
		return saasutil.RandomID("fwc", 8)
	default:
		return saasutil.RandomID("ufc", 8)
	}
}

func strPtr(s string) *string {
	v := s
	return &v
}

func profileStr(profile map[string]any, key string) string {
	if profile == nil {
		return ""
	}
	v, ok := profile[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func userDisplayName(u User) string {
	if dn := profileStr(u.Profile, "displayName"); dn != "" {
		return dn
	}
	first := profileStr(u.Profile, "firstName")
	last := profileStr(u.Profile, "lastName")
	if first != "" || last != "" {
		return strings.TrimSpace(first + " " + last)
	}
	if login := profileStr(u.Profile, "login"); login != "" {
		return login
	}
	return u.ID
}

func userLogin(u User) string {
	if l := profileStr(u.Profile, "login"); l != "" {
		return l
	}
	return profileStr(u.Profile, "email")
}

func (t *Twin) baseURL() string {
	return "https://okta." + t.tld
}

func (t *Twin) enrichUserLinks(u *User) {
	base := t.baseURL() + "/api/v1/users/" + u.ID
	links := map[string]any{
		"self": map[string]any{"href": base},
	}
	switch u.Status {
	case "STAGED", "PROVISIONED":
		links["activate"] = map[string]any{"href": base + "/lifecycle/activate", "method": "POST"}
		links["deactivate"] = map[string]any{"href": base + "/lifecycle/deactivate", "method": "POST"}
	case "ACTIVE":
		links["suspend"] = map[string]any{"href": base + "/lifecycle/suspend", "method": "POST"}
		links["deactivate"] = map[string]any{"href": base + "/lifecycle/deactivate", "method": "POST"}
		links["resetFactors"] = map[string]any{"href": base + "/lifecycle/reset_factors", "method": "POST"}
	case "SUSPENDED":
		links["unsuspend"] = map[string]any{"href": base + "/lifecycle/unsuspend", "method": "POST"}
		links["deactivate"] = map[string]any{"href": base + "/lifecycle/deactivate", "method": "POST"}
	case "DEPROVISIONED":
		links["activate"] = map[string]any{"href": base + "/lifecycle/activate", "method": "POST"}
	}
	u.Links = links
}

func (t *Twin) enrichFactorLinks(userID string, f *Factor) {
	base := fmt.Sprintf("%s/api/v1/users/%s/factors/%s", t.baseURL(), userID, f.ID)
	f.Links = map[string]any{
		"self": map[string]any{"href": base},
		"user": map[string]any{"href": fmt.Sprintf("%s/api/v1/users/%s", t.baseURL(), userID)},
	}
}

func (t *Twin) enrichGroupLinks(g *Group) {
	base := t.baseURL() + "/api/v1/groups/" + g.ID
	g.Links = map[string]any{
		"self":  map[string]any{"href": base},
		"users": map[string]any{"href": base + "/users"},
	}
}

func (t *Twin) enrichAppLinks(a *Application) {
	base := t.baseURL() + "/api/v1/apps/" + a.ID
	links := map[string]any{
		"self":  map[string]any{"href": base},
		"users": map[string]any{"href": base + "/users"},
	}
	if a.Status == "ACTIVE" {
		links["deactivate"] = map[string]any{"href": base + "/lifecycle/deactivate", "method": "POST"}
	} else {
		links["activate"] = map[string]any{"href": base + "/lifecycle/activate", "method": "POST"}
	}
	a.Links = links
}

func (t *Twin) enrichAppUserLinks(appID string, au *AppUser) {
	au.Links = map[string]any{
		"app":  map[string]any{"href": fmt.Sprintf("%s/api/v1/apps/%s", t.baseURL(), appID)},
		"user": map[string]any{"href": fmt.Sprintf("%s/api/v1/users/%s", t.baseURL(), au.ID)},
	}
}

func (t *Twin) enrichZoneLinks(z *NetworkZone) {
	base := t.baseURL() + "/api/v1/zones/" + z.ID
	z.Links = map[string]any{
		"self": map[string]any{"href": base},
	}
}

func (t *Twin) enrichHookLinks(h *EventHook) {
	base := t.baseURL() + "/api/v1/eventHooks/" + h.ID
	h.Links = map[string]any{
		"self": map[string]any{"href": base},
	}
}

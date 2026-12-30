package hubspot

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	// DefaultPrivateAppToken is the built-in HubSpot Private App Bearer token.
	DefaultPrivateAppToken = "pat-na1-simverse-hubspot-token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client_id.
	DefaultOAuthClientID = "simverse-hubspot-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client_secret.
	DefaultOAuthClientSecret = "simverse-hubspot-secret"

	// DefaultPortalID is the simulated HubSpot Hub / Portal ID.
	DefaultPortalID int64 = 12345678
	// DefaultAppID is the default simulated HubSpot App ID.
	DefaultAppID int64 = 1001
	// DefaultOwnerID is the built-in default CRM Owner ID.
	DefaultOwnerID = "101"
	// DefaultOAuthScopes lists the default scopes granted to OAuth tokens.
	DefaultOAuthScopes = "crm.objects.contacts.read crm.objects.contacts.write crm.objects.companies.read crm.objects.companies.write crm.objects.deals.read crm.objects.deals.write tickets oauth"
)

// Repository record kinds persisted under twin "hubspot".
const (
	kindCounter         = "counter"
	kindObjectPrefix    = "obj_"
	kindAssociation     = "association"
	kindPipeline        = "pipeline"
	kindOwner           = "owner"
	kindWebhookSub      = "webhook_sub"
	kindWebhookSettings = "webhook_settings"
)

// CRMObject represents a HubSpot CRM v3 object (contact, company, deal, or ticket).
type CRMObject struct {
	ID         string            `json:"id"`
	Properties map[string]string `json:"properties"`
	CreatedAt  string            `json:"createdAt"`
	UpdatedAt  string            `json:"updatedAt"`
	Archived   bool              `json:"archived"`
	ArchivedAt string            `json:"archivedAt,omitempty"`
}

// AssociationTypeSpec identifies a HubSpot v4 association label/type.
type AssociationTypeSpec struct {
	Category string  `json:"category"`
	TypeID   int     `json:"typeId"`
	Label    *string `json:"label"`
}

// AssociationInputSpec matches the HubSpot v4 PUT request item schema.
type AssociationInputSpec struct {
	AssociationCategory string `json:"associationCategory"`
	AssociationTypeID   int    `json:"associationTypeId"`
	Category            string `json:"category,omitempty"`
	TypeID              int    `json:"typeId,omitempty"`
	Label               string `json:"label,omitempty"`
}

// AssociationRecord persists a directed association between two CRM objects.
type AssociationRecord struct {
	FromType string                `json:"fromType"`
	FromID   string                `json:"fromId"`
	ToType   string                `json:"toType"`
	ToID     string                `json:"toId"`
	Types    []AssociationTypeSpec `json:"types"`
}

// Pipeline represents a HubSpot CRM v3 deal or ticket pipeline.
type Pipeline struct {
	ID           string          `json:"id"`
	ObjectType   string          `json:"objectType,omitempty"`
	Label        string          `json:"label"`
	DisplayOrder int             `json:"displayOrder"`
	Stages       []PipelineStage `json:"stages"`
	CreatedAt    string          `json:"createdAt"`
	UpdatedAt    string          `json:"updatedAt"`
	Archived     bool            `json:"archived"`
}

func (p Pipeline) toAPI() map[string]any {
	stages := p.Stages
	if stages == nil {
		stages = []PipelineStage{}
	}
	return map[string]any{
		"id":           p.ID,
		"label":        p.Label,
		"displayOrder": p.DisplayOrder,
		"stages":       stages,
		"createdAt":    p.CreatedAt,
		"updatedAt":    p.UpdatedAt,
		"archived":     p.Archived,
	}
}

// PipelineStage represents a single stage within a HubSpot CRM pipeline.
type PipelineStage struct {
	ID           string            `json:"id"`
	Label        string            `json:"label"`
	DisplayOrder int               `json:"displayOrder"`
	Metadata     map[string]string `json:"metadata"`
	CreatedAt    string            `json:"createdAt"`
	UpdatedAt    string            `json:"updatedAt"`
	Archived     bool              `json:"archived"`
}

// Owner represents a HubSpot CRM v3 owner record.
type Owner struct {
	ID        string `json:"id"`
	Email     string `json:"email"`
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
	UserID    int64  `json:"userId"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
	Archived  bool   `json:"archived"`
}

// WebhookSubscription represents a HubSpot Webhooks v3 app subscription.
type WebhookSubscription struct {
	ID           string `json:"id"`
	AppID        string `json:"appId,omitempty"`
	EventType    string `json:"eventType"`
	PropertyName string `json:"propertyName,omitempty"`
	Active       bool   `json:"active"`
	TargetURL    string `json:"targetUrl,omitempty"`
	Secret       string `json:"secret,omitempty"`
	CreatedAt    string `json:"createdAt"`
	UpdatedAt    string `json:"updatedAt"`
}

func (s WebhookSubscription) toAPI() map[string]any {
	m := map[string]any{
		"id":        s.ID,
		"eventType": s.EventType,
		"active":    s.Active,
		"createdAt": s.CreatedAt,
		"updatedAt": s.UpdatedAt,
	}
	if s.PropertyName != "" {
		m["propertyName"] = s.PropertyName
	}
	if s.TargetURL != "" {
		m["targetUrl"] = s.TargetURL
	}
	return m
}

// WebhookSettings represents app-level HubSpot Webhooks v3 target configuration.
type WebhookSettings struct {
	AppID      string            `json:"appId,omitempty"`
	TargetURL  string            `json:"targetUrl"`
	Secret     string            `json:"secret,omitempty"`
	Throttling WebhookThrottling `json:"throttling"`
	CreatedAt  string            `json:"createdAt"`
	UpdatedAt  string            `json:"updatedAt"`
}

func (s WebhookSettings) toAPI() map[string]any {
	return map[string]any{
		"targetUrl":  s.TargetURL,
		"throttling": s.Throttling,
		"createdAt":  s.CreatedAt,
		"updatedAt":  s.UpdatedAt,
	}
}

// WebhookThrottling models HubSpot's webhook concurrency settings.
type WebhookThrottling struct {
	MaxConcurrentRequests int    `json:"maxConcurrentRequests"`
	Period                string `json:"period,omitempty"`
}

// WebhookEvent represents a single event element in HubSpot's batch webhook delivery array.
type WebhookEvent struct {
	EventID          int64  `json:"eventId"`
	SubscriptionID   int64  `json:"subscriptionId"`
	PortalID         int64  `json:"portalId"`
	AppID            int64  `json:"appId"`
	OccurredAt       int64  `json:"occurredAt"`
	SubscriptionType string `json:"subscriptionType"`
	AttemptNumber    int    `json:"attemptNumber"`
	ObjectID         any    `json:"objectId"`
	ChangeSource     string `json:"changeSource"`
	PropertyName     string `json:"propertyName,omitempty"`
	PropertyValue    string `json:"propertyValue,omitempty"`
	AssociationType  string `json:"associationType,omitempty"`
	FromObjectID     any    `json:"fromObjectId,omitempty"`
	ToObjectID       any    `json:"toObjectId,omitempty"`
}

type counterRecord struct {
	Value int64 `json:"value"`
}

// normalizeObjectType maps HubSpot CRM v3/v4 plural, singular, or numeric object type IDs
// to their canonical plural API names.
func normalizeObjectType(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "contacts", "contact", "0-1":
		return "contacts", true
	case "companies", "company", "0-2":
		return "companies", true
	case "deals", "deal", "0-3":
		return "deals", true
	case "tickets", "ticket", "0-5":
		return "tickets", true
	default:
		return "", false
	}
}

func objectTypeID(canonical string) string {
	switch canonical {
	case "contacts":
		return "0-1"
	case "companies":
		return "0-2"
	case "deals":
		return "0-3"
	case "tickets":
		return "0-5"
	default:
		return "0-0"
	}
}

func objectSingular(canonical string) string {
	switch canonical {
	case "contacts":
		return "contact"
	case "companies":
		return "company"
	case "deals":
		return "deal"
	case "tickets":
		return "ticket"
	default:
		return canonical
	}
}

// defaultAssociationTypeID returns HubSpot's standard HUBSPOT_DEFINED association type ID
// for a directed pair of object types.
func defaultAssociationTypeID(fromType, toType string) int {
	switch fromType + "->" + toType {
	case "contacts->companies":
		return 1
	case "companies->contacts":
		return 2
	case "deals->contacts":
		return 3
	case "contacts->deals":
		return 4
	case "deals->companies":
		return 5
	case "companies->deals":
		return 6
	case "companies->tickets":
		return 25
	case "tickets->companies":
		return 26
	case "tickets->contacts":
		return 16
	case "contacts->tickets":
		return 15
	case "tickets->deals":
		return 28
	case "deals->tickets":
		return 27
	default:
		return 1
	}
}

// inferToObjectTypeFromAssocID resolves standard HubSpot-defined association type IDs
// to their target object type when inline associations omit an explicit object type.
func inferToObjectTypeFromAssocID(fromType string, typeID int) string {
	switch typeID {
	case 1, 279:
		return "companies"
	case 2, 280:
		return "contacts"
	case 3:
		return "contacts"
	case 4:
		return "deals"
	case 5, 341:
		return "companies"
	case 6, 342:
		return "deals"
	case 15:
		return "tickets"
	case 16:
		return "contacts"
	case 25:
		return "tickets"
	case 26, 339:
		return "companies"
	case 27:
		return "tickets"
	case 28:
		return "deals"
	default:
		if fromType == "contacts" {
			return "companies"
		}
		return "contacts"
	}
}

func reverseAssociationTypeID(fromType, toType string, typeID int) int {
	switch typeID {
	case 1:
		return 2
	case 2:
		return 1
	case 3:
		return 4
	case 4:
		return 3
	case 5:
		return 6
	case 6:
		return 5
	case 15:
		return 16
	case 16:
		return 15
	case 25:
		return 26
	case 26:
		return 25
	case 27:
		return 28
	case 28:
		return 27
	case 279:
		return 280
	case 280:
		return 279
	default:
		return defaultAssociationTypeID(toType, fromType)
	}
}

func parseIDOrString(id string) any {
	if n, err := strconv.ParseInt(id, 10, 64); err == nil {
		return n
	}
	return id
}

func assocKey(fromType, fromID, toType, toID string) string {
	return fmt.Sprintf("%s:%s->%s:%s", fromType, fromID, toType, toID)
}

func pipelineKey(objectType, id string) string {
	return objectType + ":" + id
}

func webhookSubKey(appID, subID string) string {
	return appID + ":" + subID
}

// writeAuthError writes HubSpot's exact documented 401 INVALID_AUTHENTICATION JSON response.
func writeAuthError(w http.ResponseWriter) {
	saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
		"status":   "error",
		"message":  "Authentication credentials not found.",
		"category": "INVALID_AUTHENTICATION",
	})
}

// writeHubSpotError writes a standard HubSpot API v3 error response.
func writeHubSpotError(w http.ResponseWriter, status int, category, message string) {
	saasutil.WriteJSON(w, status, map[string]any{
		"status":        "error",
		"message":       message,
		"correlationId": store.NewUUIDv7(),
		"category":      category,
	})
}

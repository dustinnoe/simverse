package shippo

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const (
	// DefaultShippoToken is the built-in Shippo API token for Authorization: ShippoToken <token>.
	DefaultShippoToken = "shippo_test_simverse_token"
	// DefaultOAuthToken is the built-in OAuth 2.0 Bearer access token for Authorization: Bearer <token>.
	DefaultOAuthToken = "simverse_shippo_oauth_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client identifier for /oauth/access_token.
	DefaultOAuthClientID = "simverse-shippo-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client secret for /oauth/access_token.
	DefaultOAuthClientSecret = "simverse-shippo-secret"
	// DefaultWebhookSecret is the default HMAC-SHA256 signing secret for Shippo-Auth-Signature.
	DefaultWebhookSecret = "simverse-shippo-webhook-secret"
	// DefaultAPIVersion is the default Shippo API version echoed in Shippo-API-Version headers.
	DefaultAPIVersion = "2018-02-08"

	// invalidTokenDetail is Shippo's exact documented 401 error message.
	invalidTokenDetail = "Invalid token."

	kindAddress     = "address"
	kindParcel      = "parcel"
	kindShipment    = "shipment"
	kindRate        = "rate"
	kindTransaction = "transaction"
	kindTrack       = "track"
	kindWebhook     = "webhook"
)

// FlexibleString unmarshals either a JSON string or a JSON number into a string,
// matching Shippo's API behavior where numeric parcel dimensions/weights are stored as strings.
type FlexibleString string

// UnmarshalJSON decodes a string, integer, float, or null into a FlexibleString.
func (f *FlexibleString) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*f = FlexibleString(strings.TrimSpace(s))
		return nil
	}
	var num json.Number
	if err := json.Unmarshal(data, &num); err == nil {
		*f = FlexibleString(num.String())
		return nil
	}
	return fmt.Errorf("expected string or number, got %s", trimmed)
}

// Float64 parses the string as a float64, returning 0 on error.
func (f FlexibleString) Float64() float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(string(f)), 64)
	if err != nil {
		return 0
	}
	return v
}

// ValidationMessage describes a single address validation notice.
type ValidationMessage struct {
	Source string `json:"source,omitempty"`
	Code   string `json:"code,omitempty"`
	Type   string `json:"type,omitempty"`
	Text   string `json:"text,omitempty"`
}

// ValidationResults represents Shippo address validation output.
type ValidationResults struct {
	IsValid  bool                `json:"is_valid"`
	Messages []ValidationMessage `json:"messages"`
}

// Address represents a Shippo Address resource.
type Address struct {
	ObjectID          string             `json:"object_id"`
	ObjectCreated     string             `json:"object_created"`
	ObjectUpdated     string             `json:"object_updated"`
	ObjectOwner       string             `json:"object_owner"`
	IsComplete        bool               `json:"is_complete"`
	Name              string             `json:"name"`
	Company           string             `json:"company,omitempty"`
	Street1           string             `json:"street1"`
	Street2           string             `json:"street2,omitempty"`
	Street3           string             `json:"street3,omitempty"`
	StreetNo          string             `json:"street_no,omitempty"`
	City              string             `json:"city"`
	State             string             `json:"state"`
	Zip               string             `json:"zip"`
	Country           string             `json:"country"`
	Phone             string             `json:"phone,omitempty"`
	Email             string             `json:"email,omitempty"`
	IsResidential     *bool              `json:"is_residential,omitempty"`
	Validate          bool               `json:"validate,omitempty"`
	ValidationResults *ValidationResults `json:"validation_results,omitempty"`
	Metadata          string             `json:"metadata,omitempty"`
	Test              bool               `json:"test"`
}

// Parcel represents a Shippo Parcel resource.
type Parcel struct {
	ObjectID      string         `json:"object_id"`
	ObjectCreated string         `json:"object_created"`
	ObjectUpdated string         `json:"object_updated"`
	ObjectOwner   string         `json:"object_owner"`
	ObjectState   string         `json:"object_state"`
	Length        FlexibleString `json:"length"`
	Width         FlexibleString `json:"width"`
	Height        FlexibleString `json:"height"`
	DistanceUnit  string         `json:"distance_unit"`
	Weight        FlexibleString `json:"weight"`
	MassUnit      string         `json:"mass_unit"`
	Template      string         `json:"template,omitempty"`
	Extra         map[string]any `json:"extra,omitempty"`
	Metadata      string         `json:"metadata,omitempty"`
	Test          bool           `json:"test"`
}

// ServiceLevel identifies a carrier's shipping service tier.
type ServiceLevel struct {
	Name          string `json:"name"`
	Token         string `json:"token"`
	Terms         string `json:"terms,omitempty"`
	ExtendedToken string `json:"extended_token,omitempty"`
}

// Rate represents a carrier shipping rate generated for a Shipment.
type Rate struct {
	ObjectID         string       `json:"object_id"`
	ObjectCreated    string       `json:"object_created"`
	ObjectOwner      string       `json:"object_owner"`
	Shipment         string       `json:"shipment"`
	Attributes       []string     `json:"attributes"`
	Amount           string       `json:"amount"`
	Currency         string       `json:"currency"`
	AmountLocal      string       `json:"amount_local"`
	CurrencyLocal    string       `json:"currency_local"`
	Provider         string       `json:"provider"`
	ProviderImage75  string       `json:"provider_image_75,omitempty"`
	ProviderImage200 string       `json:"provider_image_200,omitempty"`
	ServiceLevel     ServiceLevel `json:"servicelevel"`
	EstimatedDays    int          `json:"estimated_days"`
	ArrivesBy        string       `json:"arrives_by,omitempty"`
	DurationTerms    string       `json:"duration_terms,omitempty"`
	CarrierAccount   string       `json:"carrier_account"`
	Zone             string       `json:"zone,omitempty"`
	Test             bool         `json:"test"`
}

// ResponseMessage represents a carrier or system notice on Shipments or Transactions.
type ResponseMessage struct {
	Source string `json:"source,omitempty"`
	Code   string `json:"code,omitempty"`
	Text   string `json:"text,omitempty"`
}

// Shipment represents a Shippo Shipment resource containing addresses, parcels, and rates.
type Shipment struct {
	ObjectID           string            `json:"object_id"`
	ObjectCreated      string            `json:"object_created"`
	ObjectUpdated      string            `json:"object_updated"`
	ObjectOwner        string            `json:"object_owner"`
	Status             string            `json:"status"`
	AddressFrom        Address           `json:"address_from"`
	AddressTo          Address           `json:"address_to"`
	AddressReturn      *Address          `json:"address_return,omitempty"`
	Parcels            []Parcel          `json:"parcels"`
	ShipmentDate       string            `json:"shipment_date"`
	Rates              []Rate            `json:"rates"`
	CarrierAccounts    []string          `json:"carrier_accounts,omitempty"`
	CustomsDeclaration string            `json:"customs_declaration,omitempty"`
	Extra              map[string]any    `json:"extra,omitempty"`
	Messages           []ResponseMessage `json:"messages"`
	Metadata           string            `json:"metadata,omitempty"`
	Test               bool              `json:"test"`
}

// Transaction represents a purchased Shippo shipping label.
type Transaction struct {
	ObjectID             string            `json:"object_id"`
	ObjectCreated        string            `json:"object_created"`
	ObjectUpdated        string            `json:"object_updated"`
	ObjectOwner          string            `json:"object_owner"`
	ObjectState          string            `json:"object_state"`
	Status               string            `json:"status"`
	Rate                 string            `json:"rate"`
	Carrier              string            `json:"carrier,omitempty"`
	ServiceLevelToken    string            `json:"servicelevel_token,omitempty"`
	TrackingNumber       string            `json:"tracking_number"`
	TrackingStatus       string            `json:"tracking_status"`
	TrackingURLProvider  string            `json:"tracking_url_provider"`
	ETA                  string            `json:"eta,omitempty"`
	LabelURL             string            `json:"label_url"`
	LabelFileType        string            `json:"label_file_type"`
	CommercialInvoiceURL string            `json:"commercial_invoice_url,omitempty"`
	Parcel               string            `json:"parcel,omitempty"`
	Shipment             string            `json:"shipment,omitempty"`
	Messages             []ResponseMessage `json:"messages"`
	Metadata             string            `json:"metadata,omitempty"`
	Test                 bool              `json:"test"`
}

// TrackingLocation represents a city/state/zip/country checkpoint in a tracking event.
type TrackingLocation struct {
	City    string `json:"city,omitempty"`
	State   string `json:"state,omitempty"`
	Zip     string `json:"zip,omitempty"`
	Country string `json:"country,omitempty"`
}

// TrackingSubstatus represents optional structured substatus metadata.
type TrackingSubstatus struct {
	Code           string `json:"code,omitempty"`
	Text           string `json:"text,omitempty"`
	ActionRequired bool   `json:"action_required,omitempty"`
}

// TrackingStatus represents a single carrier scan or milestone event.
type TrackingStatus struct {
	ObjectID      string             `json:"object_id"`
	ObjectCreated string             `json:"object_created"`
	ObjectUpdated string             `json:"object_updated"`
	Status        string             `json:"status"`
	Substatus     *TrackingSubstatus `json:"substatus,omitempty"`
	StatusDetails string             `json:"status_details"`
	StatusDate    string             `json:"status_date"`
	Location      *TrackingLocation  `json:"location,omitempty"`
}

// Track represents a Shippo package tracking record.
type Track struct {
	Carrier         string            `json:"carrier"`
	TrackingNumber  string            `json:"tracking_number"`
	AddressFrom     *TrackingLocation `json:"address_from,omitempty"`
	AddressTo       *TrackingLocation `json:"address_to,omitempty"`
	ETA             string            `json:"eta,omitempty"`
	OriginalETA     string            `json:"original_eta,omitempty"`
	ServiceLevel    *ServiceLevel     `json:"servicelevel,omitempty"`
	Metadata        string            `json:"metadata,omitempty"`
	TrackingStatus  *TrackingStatus   `json:"tracking_status"`
	TrackingHistory []TrackingStatus  `json:"tracking_history"`
	Transaction     string            `json:"transaction,omitempty"`
	Test            bool              `json:"test"`
}

// Webhook represents a Shippo webhook subscription managed via /webhooks.
type Webhook struct {
	ID            string `json:"id"`
	URL           string `json:"url"`
	Event         string `json:"event"`
	IsTest        bool   `json:"is_test"`
	Active        bool   `json:"active"`
	Secret        string `json:"secret,omitempty"`
	ObjectCreated string `json:"object_created"`
	ObjectUpdated string `json:"object_updated"`
	ObjectOwner   string `json:"object_owner"`
}

// PaginatedList is Shippo's standard paginated list envelope.
type PaginatedList[T any] struct {
	Count    *int    `json:"count,omitempty"`
	Next     *string `json:"next"`
	Previous *string `json:"previous"`
	Results  []T     `json:"results"`
}

var validTrackingStatuses = map[string]bool{
	"UNKNOWN":     true,
	"PRE_TRANSIT": true,
	"TRANSIT":     true,
	"DELIVERED":   true,
	"RETURNED":    true,
	"FAILURE":     true,
}

var validWebhookEvents = map[string]bool{
	"all":                 true,
	"transaction_created": true,
	"transaction_updated": true,
	"track_updated":       true,
	"batch_created":       true,
	"batch_purchased":     true,
}

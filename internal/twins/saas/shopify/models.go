package shopify

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"
)

const (
	// DefaultAccessToken is the built-in Shopify Admin API access token for X-Shopify-Access-Token.
	DefaultAccessToken = "shpat_simverse_shopify_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 app client ID.
	DefaultOAuthClientID = "simverse-shopify-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 app client secret (also default webhook HMAC secret).
	DefaultOAuthClientSecret = "simverse-shopify-secret"
	// DefaultWebhookSecret is the default HMAC-SHA256 signing secret for outbound webhooks.
	DefaultWebhookSecret = DefaultOAuthClientSecret
	// DefaultOAuthScope is the default comma-separated Shopify Admin API scope string.
	DefaultOAuthScope = "read_products,write_products,read_orders,write_orders,read_customers,write_customers,read_inventory,write_inventory,read_fulfillments,write_fulfillments,read_locations"
	// DefaultAPIVersion is used when an API version is not explicitly supplied.
	DefaultAPIVersion = "2025-01"
)

// Record kinds stored in store.RecordRepository for the shopify twin.
const (
	kindShop           = "shop"
	kindCounters       = "counters"
	kindProduct        = "product"
	kindLocation       = "location"
	kindInventoryLevel = "inventory_level"
	kindCustomer       = "customer"
	kindOrder          = "order"
	kindWebhook        = "webhook"
)

// Counters persists auto-incrementing Shopify numeric resource IDs across snapshots and restarts.
type Counters struct {
	NextProductID       int64 `json:"next_product_id"`
	NextVariantID       int64 `json:"next_variant_id"`
	NextInventoryItemID int64 `json:"next_inventory_item_id"`
	NextLocationID      int64 `json:"next_location_id"`
	NextCustomerID      int64 `json:"next_customer_id"`
	NextOrderID         int64 `json:"next_order_id"`
	NextOrderNumber     int64 `json:"next_order_number"`
	NextLineItemID      int64 `json:"next_line_item_id"`
	NextFulfillmentID   int64 `json:"next_fulfillment_id"`
	NextRefundID        int64 `json:"next_refund_id"`
	NextTransactionID   int64 `json:"next_transaction_id"`
	NextWebhookID       int64 `json:"next_webhook_id"`
}

func defaultCounters() Counters {
	return Counters{
		NextProductID:       1001,
		NextVariantID:       2001,
		NextInventoryItemID: 3001,
		NextLocationID:      10001,
		NextCustomerID:      4001,
		NextOrderID:         5001,
		NextOrderNumber:     1001,
		NextLineItemID:      6001,
		NextFulfillmentID:   7001,
		NextRefundID:        8001,
		NextTransactionID:   9001,
		NextWebhookID:       20001,
	}
}

// Shop represents a Shopify store's configuration metadata.
type Shop struct {
	ID                int64  `json:"id"`
	Name              string `json:"name"`
	Email             string `json:"email"`
	Domain            string `json:"domain"`
	MyshopifyDomain   string `json:"myshopify_domain"`
	ShopOwner         string `json:"shop_owner"`
	Currency          string `json:"currency"`
	MoneyFormat       string `json:"money_format"`
	IANATimezone      string `json:"iana_timezone"`
	PlanName          string `json:"plan_name"`
	PlanDisplayName   string `json:"plan_display_name"`
	CountryCode       string `json:"country_code"`
	CountryName       string `json:"country_name"`
	PrimaryLocationID int64  `json:"primary_location_id"`
	WebhookSecret     string `json:"-"`
	CreatedAt         string `json:"created_at"`
	UpdatedAt         string `json:"updated_at"`
}

// Product represents a Shopify catalog product.
type Product struct {
	ID                int64     `json:"id"`
	Title             string    `json:"title"`
	BodyHTML          string    `json:"body_html"`
	Vendor            string    `json:"vendor"`
	ProductType       string    `json:"product_type"`
	Handle            string    `json:"handle"`
	Status            string    `json:"status"`
	Tags              string    `json:"tags"`
	PublishedScope    string    `json:"published_scope"`
	Variants          []Variant `json:"variants"`
	CreatedAt         string    `json:"created_at"`
	UpdatedAt         string    `json:"updated_at"`
	PublishedAt       string    `json:"published_at,omitempty"`
	AdminGraphQLAPIID string    `json:"admin_graphql_api_id"`
}

// Variant represents a purchasable SKU / variant belonging to a Product.
type Variant struct {
	ID                  int64   `json:"id"`
	ProductID           int64   `json:"product_id"`
	Title               string  `json:"title"`
	Price               string  `json:"price"`
	CompareAtPrice      string  `json:"compare_at_price,omitempty"`
	SKU                 string  `json:"sku"`
	Position            int     `json:"position"`
	InventoryPolicy     string  `json:"inventory_policy"`
	InventoryManagement string  `json:"inventory_management"`
	InventoryItemID     int64   `json:"inventory_item_id"`
	InventoryQuantity   int     `json:"inventory_quantity"`
	Option1             string  `json:"option1,omitempty"`
	Option2             string  `json:"option2,omitempty"`
	Option3             string  `json:"option3,omitempty"`
	Barcode             string  `json:"barcode,omitempty"`
	Taxable             bool    `json:"taxable"`
	RequiresShipping    bool    `json:"requires_shipping"`
	Weight              float64 `json:"weight"`
	WeightUnit          string  `json:"weight_unit"`
	CreatedAt           string  `json:"created_at"`
	UpdatedAt           string  `json:"updated_at"`
	AdminGraphQLAPIID   string  `json:"admin_graphql_api_id"`
}

// Location represents a Shopify fulfillment or inventory warehouse location.
type Location struct {
	ID                int64  `json:"id"`
	Name              string `json:"name"`
	Address1          string `json:"address1,omitempty"`
	City              string `json:"city,omitempty"`
	Province          string `json:"province,omitempty"`
	ProvinceCode      string `json:"province_code,omitempty"`
	Country           string `json:"country,omitempty"`
	CountryCode       string `json:"country_code,omitempty"`
	Zip               string `json:"zip,omitempty"`
	Active            bool   `json:"active"`
	Legacy            bool   `json:"legacy"`
	CreatedAt         string `json:"created_at"`
	UpdatedAt         string `json:"updated_at"`
	AdminGraphQLAPIID string `json:"admin_graphql_api_id"`
}

// InventoryLevel tracks available stock of an inventory item at a specific location.
type InventoryLevel struct {
	InventoryItemID   int64  `json:"inventory_item_id"`
	LocationID        int64  `json:"location_id"`
	Available         int    `json:"available"`
	UpdatedAt         string `json:"updated_at"`
	AdminGraphQLAPIID string `json:"admin_graphql_api_id"`
}

// Address represents a Shopify postal address on a customer or order.
type Address struct {
	ID           int64  `json:"id,omitempty"`
	FirstName    string `json:"first_name,omitempty"`
	LastName     string `json:"last_name,omitempty"`
	Company      string `json:"company,omitempty"`
	Address1     string `json:"address1,omitempty"`
	Address2     string `json:"address2,omitempty"`
	City         string `json:"city,omitempty"`
	Province     string `json:"province,omitempty"`
	ProvinceCode string `json:"province_code,omitempty"`
	Country      string `json:"country,omitempty"`
	CountryCode  string `json:"country_code,omitempty"`
	Zip          string `json:"zip,omitempty"`
	Phone        string `json:"phone,omitempty"`
	Default      bool   `json:"default,omitempty"`
}

// Customer represents a Shopify store customer.
type Customer struct {
	ID                int64     `json:"id"`
	Email             string    `json:"email"`
	FirstName         string    `json:"first_name"`
	LastName          string    `json:"last_name"`
	Phone             string    `json:"phone,omitempty"`
	State             string    `json:"state"`
	VerifiedEmail     bool      `json:"verified_email"`
	OrdersCount       int       `json:"orders_count"`
	TotalSpent        string    `json:"total_spent"`
	Currency          string    `json:"currency"`
	Note              string    `json:"note,omitempty"`
	Tags              string    `json:"tags"`
	Addresses         []Address `json:"addresses,omitempty"`
	DefaultAddress    *Address  `json:"default_address,omitempty"`
	CreatedAt         string    `json:"created_at"`
	UpdatedAt         string    `json:"updated_at"`
	AdminGraphQLAPIID string    `json:"admin_graphql_api_id"`
}

// LineItem represents a single purchased line item within an Order.
type LineItem struct {
	ID                  int64   `json:"id"`
	ProductID           int64   `json:"product_id,omitempty"`
	VariantID           int64   `json:"variant_id,omitempty"`
	Title               string  `json:"title"`
	Name                string  `json:"name,omitempty"`
	SKU                 string  `json:"sku,omitempty"`
	Vendor              string  `json:"vendor,omitempty"`
	Quantity            int     `json:"quantity"`
	FulfillableQuantity int     `json:"fulfillable_quantity"`
	FulfillmentStatus   *string `json:"fulfillment_status"`
	Price               string  `json:"price"`
	TotalDiscount       string  `json:"total_discount,omitempty"`
	RequiresShipping    bool    `json:"requires_shipping"`
	Taxable             bool    `json:"taxable"`
	AdminGraphQLAPIID   string  `json:"admin_graphql_api_id"`
}

// Order represents a Shopify store order with embedded fulfillments and refunds.
type Order struct {
	ID                    int64         `json:"id"`
	Number                int64         `json:"number"`
	OrderNumber           int64         `json:"order_number"`
	Name                  string        `json:"name"`
	Email                 string        `json:"email"`
	Phone                 string        `json:"phone,omitempty"`
	Currency              string        `json:"currency"`
	FinancialStatus       string        `json:"financial_status"`
	FulfillmentStatus     *string       `json:"fulfillment_status"`
	SubtotalPrice         string        `json:"subtotal_price"`
	TotalDiscounts        string        `json:"total_discounts"`
	TotalTax              string        `json:"total_tax"`
	TotalPrice            string        `json:"total_price"`
	Note                  string        `json:"note,omitempty"`
	Tags                  string        `json:"tags"`
	CancelReason          *string       `json:"cancel_reason"`
	CancelledAt           *string       `json:"cancelled_at"`
	ClosedAt              *string       `json:"closed_at"`
	ProcessedAt           string        `json:"processed_at"`
	CreatedAt             string        `json:"created_at"`
	UpdatedAt             string        `json:"updated_at"`
	Customer              *Customer     `json:"customer,omitempty"`
	BillingAddress        *Address      `json:"billing_address,omitempty"`
	ShippingAddress       *Address      `json:"shipping_address,omitempty"`
	LineItems             []LineItem    `json:"line_items"`
	Fulfillments          []Fulfillment `json:"fulfillments"`
	Refunds               []Refund      `json:"refunds"`
	BuyerAcceptsMarketing bool          `json:"buyer_accepts_marketing"`
	AdminGraphQLAPIID     string        `json:"admin_graphql_api_id"`
}

// Fulfillment represents a shipment or fulfillment event on an Order.
type Fulfillment struct {
	ID                int64      `json:"id"`
	OrderID           int64      `json:"order_id"`
	Status            string     `json:"status"`
	LocationID        int64      `json:"location_id"`
	TrackingCompany   string     `json:"tracking_company,omitempty"`
	TrackingNumber    string     `json:"tracking_number,omitempty"`
	TrackingNumbers   []string   `json:"tracking_numbers,omitempty"`
	TrackingURL       string     `json:"tracking_url,omitempty"`
	TrackingURLs      []string   `json:"tracking_urls,omitempty"`
	NotifyCustomer    bool       `json:"notify_customer,omitempty"`
	LineItems         []LineItem `json:"line_items,omitempty"`
	CreatedAt         string     `json:"created_at"`
	UpdatedAt         string     `json:"updated_at"`
	AdminGraphQLAPIID string     `json:"admin_graphql_api_id"`
}

// RefundLineItem represents a refunded line item entry within a Refund.
type RefundLineItem struct {
	ID         int64  `json:"id"`
	LineItemID int64  `json:"line_item_id"`
	Quantity   int    `json:"quantity"`
	Subtotal   string `json:"subtotal"`
	TotalTax   string `json:"total_tax,omitempty"`
	Restock    bool   `json:"restock,omitempty"`
}

// Transaction represents a financial transaction (such as a refund disbursement).
type Transaction struct {
	ID       int64  `json:"id"`
	OrderID  int64  `json:"order_id"`
	Kind     string `json:"kind"`
	Status   string `json:"status"`
	Amount   string `json:"amount"`
	Currency string `json:"currency"`
	Gateway  string `json:"gateway,omitempty"`
}

// Refund represents a monetary and/or line-item refund attached to an Order.
type Refund struct {
	ID                int64            `json:"id"`
	OrderID           int64            `json:"order_id"`
	Note              string           `json:"note,omitempty"`
	Restock           bool             `json:"restock,omitempty"`
	RefundLineItems   []RefundLineItem `json:"refund_line_items"`
	Transactions      []Transaction    `json:"transactions"`
	CreatedAt         string           `json:"created_at"`
	ProcessedAt       string           `json:"processed_at"`
	AdminGraphQLAPIID string           `json:"admin_graphql_api_id"`
}

// Webhook represents a Shopify webhook subscription.
type Webhook struct {
	ID         int64  `json:"id"`
	Topic      string `json:"topic"`
	Address    string `json:"address"`
	Format     string `json:"format"`
	APIVersion string `json:"api_version"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
	// Secret is persisted internally for HMAC-SHA256 signing but omitted from API responses.
	Secret string `json:"secret,omitempty"`
}

// webhookAPIResponse returns the public representation of a Webhook without exposing the signing secret.
type webhookAPIResponse struct {
	ID         int64  `json:"id"`
	Topic      string `json:"topic"`
	Address    string `json:"address"`
	Format     string `json:"format"`
	APIVersion string `json:"api_version"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

func (w Webhook) public() webhookAPIResponse {
	return webhookAPIResponse{
		ID:         w.ID,
		Topic:      w.Topic,
		Address:    w.Address,
		Format:     w.Format,
		APIVersion: w.APIVersion,
		CreatedAt:  w.CreatedAt,
		UpdatedAt:  w.UpdatedAt,
	}
}

func productGID(id int64) string     { return fmt.Sprintf("gid://shopify/Product/%d", id) }
func variantGID(id int64) string     { return fmt.Sprintf("gid://shopify/ProductVariant/%d", id) }
func invItemGID(id int64) string     { return fmt.Sprintf("gid://shopify/InventoryItem/%d", id) }
func invLevelGID(itemID, locID int64) string {
	return fmt.Sprintf("gid://shopify/InventoryLevel/%d?inventory_item_id=%d", locID, itemID)
}
func locationGID(id int64) string    { return fmt.Sprintf("gid://shopify/Location/%d", id) }
func customerGID(id int64) string    { return fmt.Sprintf("gid://shopify/Customer/%d", id) }
func orderGID(id int64) string       { return fmt.Sprintf("gid://shopify/Order/%d", id) }
func lineItemGID(id int64) string    { return fmt.Sprintf("gid://shopify/LineItem/%d", id) }
func fulfillmentGID(id int64) string { return fmt.Sprintf("gid://shopify/Fulfillment/%d", id) }
func refundGID(id int64) string      { return fmt.Sprintf("gid://shopify/Refund/%d", id) }
func shopGID(id int64) string        { return fmt.Sprintf("gid://shopify/Shop/%d", id) }

func invLevelKey(inventoryItemID, locationID int64) string {
	return fmt.Sprintf("%d:%d", inventoryItemID, locationID)
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func parseMoney(s string) float64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

func formatMoney(v float64) string {
	if math.Abs(v) < 0.005 {
		v = 0
	}
	return fmt.Sprintf("%.2f", v)
}

func parseGIDOrInt(raw string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, fmt.Errorf("empty id")
	}
	if idx := strings.LastIndex(raw, "/"); idx >= 0 {
		raw = raw[idx+1:]
	}
	if q := strings.Index(raw, "?"); q >= 0 {
		raw = raw[:q]
	}
	return strconv.ParseInt(raw, 10, 64)
}

func splitTags(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{}
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func parseIDSet(raw string) map[int64]bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make(map[int64]bool)
	for _, part := range strings.Split(raw, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil {
			out[id] = true
		}
	}
	return out
}

func strPtr(s string) *string { return &s }

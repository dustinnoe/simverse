package stripe

import "encoding/json"

// ListResponse is the standard Stripe v1 collection envelope.
type ListResponse struct {
	Object  string `json:"object"`
	Data    any    `json:"data"`
	HasMore bool   `json:"has_more"`
	URL     string `json:"url"`
}

// DeleteResponse is the standard Stripe v1 deletion response for deletable resources.
type DeleteResponse struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Deleted bool   `json:"deleted"`
}

// ErrorEnvelope wraps Stripe's documented error object.
type ErrorEnvelope struct {
	Error APIError `json:"error"`
}

// APIError represents the inner Stripe error payload.
type APIError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
	Code    string `json:"code,omitempty"`
	Param   string `json:"param,omitempty"`
}

// Address represents a Stripe billing or shipping address.
type Address struct {
	City       string `json:"city,omitempty"`
	Country    string `json:"country,omitempty"`
	Line1      string `json:"line1,omitempty"`
	Line2      string `json:"line2,omitempty"`
	PostalCode string `json:"postal_code,omitempty"`
	State      string `json:"state,omitempty"`
}

// ShippingDetails represents shipping information on a Customer or PaymentIntent.
type ShippingDetails struct {
	Address *Address `json:"address,omitempty"`
	Name    string   `json:"name,omitempty"`
	Phone   string   `json:"phone,omitempty"`
}

// InvoiceSettings holds customer-level invoice defaults.
type InvoiceSettings struct {
	DefaultPaymentMethod string `json:"default_payment_method,omitempty"`
}

// Customer represents a Stripe Customer object (cus_...).
type Customer struct {
	ID              string            `json:"id"`
	Object          string            `json:"object"`
	Address         *Address          `json:"address,omitempty"`
	Balance         int64             `json:"balance"`
	Created         int64             `json:"created"`
	Currency        string            `json:"currency,omitempty"`
	DefaultSource   string            `json:"default_source,omitempty"`
	Delinquent      bool              `json:"delinquent"`
	Description     string            `json:"description,omitempty"`
	Email           string            `json:"email,omitempty"`
	InvoicePrefix   string            `json:"invoice_prefix,omitempty"`
	InvoiceSettings InvoiceSettings   `json:"invoice_settings"`
	Livemode        bool              `json:"livemode"`
	Metadata        map[string]string `json:"metadata"`
	Name            string            `json:"name,omitempty"`
	Phone           string            `json:"phone,omitempty"`
	Shipping        *ShippingDetails  `json:"shipping,omitempty"`
}

// Product represents a Stripe Product object (prod_...).
type Product struct {
	ID                  string            `json:"id"`
	Object              string            `json:"object"`
	Active              bool              `json:"active"`
	Created             int64             `json:"created"`
	DefaultPrice        string            `json:"default_price,omitempty"`
	Description         string            `json:"description,omitempty"`
	Images              []string          `json:"images"`
	Livemode            bool              `json:"livemode"`
	Metadata            map[string]string `json:"metadata"`
	Name                string            `json:"name"`
	StatementDescriptor string            `json:"statement_descriptor,omitempty"`
	Type                string            `json:"type"`
	UnitLabel           string            `json:"unit_label,omitempty"`
	Updated             int64             `json:"updated"`
	URL                 string            `json:"url,omitempty"`
}

// Recurring describes recurring billing intervals on a Price.
type Recurring struct {
	Interval      string `json:"interval"`
	IntervalCount int64  `json:"interval_count"`
	UsageType     string `json:"usage_type"`
}

// Price represents a Stripe Price object (price_...).
type Price struct {
	ID            string            `json:"id"`
	Object        string            `json:"object"`
	Active        bool              `json:"active"`
	BillingScheme string            `json:"billing_scheme"`
	Created       int64             `json:"created"`
	Currency      string            `json:"currency"`
	Livemode      bool              `json:"livemode"`
	LookupKey     string            `json:"lookup_key,omitempty"`
	Metadata      map[string]string `json:"metadata"`
	Nickname      string            `json:"nickname,omitempty"`
	Product       string            `json:"product"`
	Recurring     *Recurring        `json:"recurring"`
	Type          string            `json:"type"`
	UnitAmount    int64             `json:"unit_amount"`
}

// PaymentIntent represents a Stripe PaymentIntent object (pi_...).
type PaymentIntent struct {
	ID                  string            `json:"id"`
	Object              string            `json:"object"`
	Amount              int64             `json:"amount"`
	AmountCapturable    int64             `json:"amount_capturable"`
	AmountReceived      int64             `json:"amount_received"`
	CanceledAt          *int64            `json:"canceled_at"`
	CancellationReason  string            `json:"cancellation_reason,omitempty"`
	CaptureMethod       string            `json:"capture_method"`
	ClientSecret        string            `json:"client_secret"`
	ConfirmationMethod  string            `json:"confirmation_method"`
	Created             int64             `json:"created"`
	Currency            string            `json:"currency"`
	Customer            string            `json:"customer,omitempty"`
	Description         string            `json:"description,omitempty"`
	LatestCharge        string            `json:"latest_charge,omitempty"`
	Livemode            bool              `json:"livemode"`
	Metadata            map[string]string `json:"metadata"`
	PaymentMethod       string            `json:"payment_method,omitempty"`
	PaymentMethodTypes  []string          `json:"payment_method_types"`
	ReceiptEmail        string            `json:"receipt_email,omitempty"`
	SetupFutureUsage    string            `json:"setup_future_usage,omitempty"`
	StatementDescriptor string            `json:"statement_descriptor,omitempty"`
	Status              string            `json:"status"`
}

// Charge represents a Stripe Charge object (ch_...).
type Charge struct {
	ID             string            `json:"id"`
	Object         string            `json:"object"`
	Amount         int64             `json:"amount"`
	AmountCaptured int64             `json:"amount_captured"`
	AmountRefunded int64             `json:"amount_refunded"`
	Captured       bool              `json:"captured"`
	Created        int64             `json:"created"`
	Currency       string            `json:"currency"`
	Customer       string            `json:"customer,omitempty"`
	Description    string            `json:"description,omitempty"`
	Disputed       bool              `json:"disputed"`
	Livemode       bool              `json:"livemode"`
	Metadata       map[string]string `json:"metadata"`
	Paid           bool              `json:"paid"`
	PaymentIntent  string            `json:"payment_intent,omitempty"`
	PaymentMethod  string            `json:"payment_method,omitempty"`
	ReceiptEmail   string            `json:"receipt_email,omitempty"`
	Refunded       bool              `json:"refunded"`
	Status         string            `json:"status"`
}

// Refund represents a Stripe Refund object (re_...).
type Refund struct {
	ID            string            `json:"id"`
	Object        string            `json:"object"`
	Amount        int64             `json:"amount"`
	Charge        string            `json:"charge"`
	Created       int64             `json:"created"`
	Currency      string            `json:"currency"`
	Metadata      map[string]string `json:"metadata"`
	PaymentIntent string            `json:"payment_intent,omitempty"`
	Reason        string            `json:"reason,omitempty"`
	Status        string            `json:"status"`
}

// DisputeEvidence represents evidence attached to a Dispute.
type DisputeEvidence struct {
	CustomerEmailAddress string `json:"customer_email_address,omitempty"`
	CustomerName         string `json:"customer_name,omitempty"`
	ProductDescription   string `json:"product_description,omitempty"`
	UncategorizedText    string `json:"uncategorized_text,omitempty"`
}

// Dispute represents a Stripe Dispute object (dp_...).
type Dispute struct {
	ID            string            `json:"id"`
	Object        string            `json:"object"`
	Amount        int64             `json:"amount"`
	Charge        string            `json:"charge"`
	Created       int64             `json:"created"`
	Currency      string            `json:"currency"`
	Evidence      DisputeEvidence   `json:"evidence"`
	IsChargeable  bool              `json:"is_charge_refundable"`
	Livemode      bool              `json:"livemode"`
	Metadata      map[string]string `json:"metadata"`
	PaymentIntent string            `json:"payment_intent,omitempty"`
	Reason        string            `json:"reason"`
	Status        string            `json:"status"`
}

// CheckoutLineItem represents a line item stored on a Checkout Session.
type CheckoutLineItem struct {
	Price       string `json:"price,omitempty"`
	Description string `json:"description,omitempty"`
	Currency    string `json:"currency,omitempty"`
	UnitAmount  int64  `json:"unit_amount"`
	Quantity    int64  `json:"quantity"`
	AmountTotal int64  `json:"amount_total"`
}

// CheckoutSession represents a Stripe Checkout Session object (cs_test_...).
type CheckoutSession struct {
	ID                string             `json:"id"`
	Object            string             `json:"object"`
	AmountSubtotal    int64              `json:"amount_subtotal"`
	AmountTotal       int64              `json:"amount_total"`
	CancelURL         string             `json:"cancel_url,omitempty"`
	ClientReferenceID string             `json:"client_reference_id,omitempty"`
	Created           int64              `json:"created"`
	Currency          string             `json:"currency"`
	Customer          string             `json:"customer,omitempty"`
	CustomerEmail     string             `json:"customer_email,omitempty"`
	ExpiresAt         int64              `json:"expires_at"`
	Livemode          bool               `json:"livemode"`
	Metadata          map[string]string  `json:"metadata"`
	Mode              string             `json:"mode"`
	PaymentIntent     string             `json:"payment_intent,omitempty"`
	PaymentStatus     string             `json:"payment_status"`
	Status            string             `json:"status"`
	Subscription      string             `json:"subscription,omitempty"`
	SuccessURL        string             `json:"success_url,omitempty"`
	URL               string             `json:"url"`
	LineItems         []CheckoutLineItem `json:"line_items,omitempty"`
}

// SubscriptionItem represents a line item inside a Subscription (si_...).
type SubscriptionItem struct {
	ID           string            `json:"id"`
	Object       string            `json:"object"`
	Created      int64             `json:"created"`
	Metadata     map[string]string `json:"metadata"`
	Price        Price             `json:"price"`
	Quantity     int64             `json:"quantity"`
	Subscription string            `json:"subscription"`
}

// SubscriptionItemsList is Stripe's list envelope embedded in Subscription.Items.
type SubscriptionItemsList struct {
	Object  string             `json:"object"`
	Data    []SubscriptionItem `json:"data"`
	HasMore bool               `json:"has_more"`
	URL     string             `json:"url"`
}

// Subscription represents a Stripe Subscription object (sub_...).
type Subscription struct {
	ID                   string                `json:"id"`
	Object               string                `json:"object"`
	CancelAtPeriodEnd    bool                  `json:"cancel_at_period_end"`
	CanceledAt           *int64                `json:"canceled_at"`
	CollectionMethod     string                `json:"collection_method"`
	Created              int64                 `json:"created"`
	Currency             string                `json:"currency"`
	CurrentPeriodEnd     int64                 `json:"current_period_end"`
	CurrentPeriodStart   int64                 `json:"current_period_start"`
	Customer             string                `json:"customer"`
	DefaultPaymentMethod string                `json:"default_payment_method,omitempty"`
	EndedAt              *int64                `json:"ended_at"`
	Items                SubscriptionItemsList `json:"items"`
	LatestInvoice        string                `json:"latest_invoice,omitempty"`
	Livemode             bool                  `json:"livemode"`
	Metadata             map[string]string     `json:"metadata"`
	StartDate            int64                 `json:"start_date"`
	Status               string                `json:"status"`
	TrialEnd             *int64                `json:"trial_end"`
}

// InvoiceLine represents a line item on a Stripe Invoice (il_...).
type InvoiceLine struct {
	ID          string            `json:"id"`
	Object      string            `json:"object"`
	Amount      int64             `json:"amount"`
	Currency    string            `json:"currency"`
	Description string            `json:"description,omitempty"`
	Metadata    map[string]string `json:"metadata"`
	Price       string            `json:"price,omitempty"`
	Quantity    int64             `json:"quantity"`
	Type        string            `json:"type"`
}

// InvoiceLinesList is Stripe's list envelope embedded in Invoice.Lines.
type InvoiceLinesList struct {
	Object  string        `json:"object"`
	Data    []InvoiceLine `json:"data"`
	HasMore bool          `json:"has_more"`
	URL     string        `json:"url"`
}

// InvoiceStatusTransitions captures timestamps for invoice lifecycle transitions.
type InvoiceStatusTransitions struct {
	FinalizedAt *int64 `json:"finalized_at"`
	PaidAt      *int64 `json:"paid_at"`
	VoidedAt    *int64 `json:"voided_at"`
}

// Invoice represents a Stripe Invoice object (in_...).
type Invoice struct {
	ID                string                   `json:"id"`
	Object            string                   `json:"object"`
	AmountDue         int64                    `json:"amount_due"`
	AmountPaid        int64                    `json:"amount_paid"`
	AmountRemaining   int64                    `json:"amount_remaining"`
	AutoAdvance       bool                     `json:"auto_advance"`
	Charge            string                   `json:"charge,omitempty"`
	CollectionMethod  string                   `json:"collection_method"`
	Created           int64                    `json:"created"`
	Currency          string                   `json:"currency"`
	Customer          string                   `json:"customer"`
	CustomerEmail     string                   `json:"customer_email,omitempty"`
	Description       string                   `json:"description,omitempty"`
	HostedInvoiceURL  string                   `json:"hosted_invoice_url,omitempty"`
	InvoicePDF        string                   `json:"invoice_pdf,omitempty"`
	Lines             InvoiceLinesList         `json:"lines"`
	Livemode          bool                     `json:"livemode"`
	Metadata          map[string]string        `json:"metadata"`
	Number            string                   `json:"number,omitempty"`
	Paid              bool                     `json:"paid"`
	PaymentIntent     string                   `json:"payment_intent,omitempty"`
	Status            string                   `json:"status"`
	StatusTransitions InvoiceStatusTransitions `json:"status_transitions"`
	Subscription      string                   `json:"subscription,omitempty"`
	Subtotal          int64                    `json:"subtotal"`
	Total             int64                    `json:"total"`
}

// EventRequest records the API request that triggered an Event.
type EventRequest struct {
	ID             string  `json:"id,omitempty"`
	IdempotencyKey *string `json:"idempotency_key"`
}

// EventData carries the affected Stripe resource and optional previous attributes.
type EventData struct {
	Object             json.RawMessage `json:"object"`
	PreviousAttributes map[string]any  `json:"previous_attributes,omitempty"`
}

// Event represents a Stripe Event object (evt_...).
type Event struct {
	ID              string       `json:"id"`
	Object          string       `json:"object"`
	APIVersion      string       `json:"api_version"`
	Created         int64        `json:"created"`
	Data            EventData    `json:"data"`
	Livemode        bool         `json:"livemode"`
	PendingWebhooks int          `json:"pending_webhooks"`
	Request         EventRequest `json:"request"`
	Type            string       `json:"type"`
}

// WebhookEndpoint represents a Stripe WebhookEndpoint object (we_...).
type WebhookEndpoint struct {
	ID            string            `json:"id"`
	Object        string            `json:"object"`
	APIVersion    string            `json:"api_version,omitempty"`
	Created       int64             `json:"created"`
	Description   string            `json:"description,omitempty"`
	EnabledEvents []string          `json:"enabled_events"`
	Livemode      bool              `json:"livemode"`
	Metadata      map[string]string `json:"metadata"`
	Secret        string            `json:"secret,omitempty"`
	Status        string            `json:"status"`
	URL           string            `json:"url"`
}

// redacted returns a copy of WebhookEndpoint with Secret omitted, matching Stripe's GET behavior.
func (we WebhookEndpoint) redacted() WebhookEndpoint {
	we.Secret = ""
	return we
}

// IdempotencyRecord caches the outcome of an idempotent mutating request.
type IdempotencyRecord struct {
	Key         string          `json:"key"`
	Account     string          `json:"account,omitempty"`
	Method      string          `json:"method"`
	Path        string          `json:"path"`
	RequestHash string          `json:"request_hash"`
	StatusCode  int             `json:"status_code"`
	Body        json.RawMessage `json:"body"`
	CreatedAt   int64           `json:"created_at"`
}

package xero

// ProblemError represents the Xero API gateway error envelope (RFC 7807 / Xero Problem Details)
// returned for 401 Unauthorized, 403 Forbidden, and 404/405 gateway responses.
type ProblemError struct {
	Type     *string `json:"Type"`
	Title    string  `json:"Title"`
	Status   int     `json:"Status"`
	Detail   string  `json:"Detail"`
	Instance string  `json:"Instance,omitempty"`
}

// ValidationError represents a single field or rule failure inside a Xero ValidationException.
type ValidationError struct {
	Message string `json:"Message"`
}

// ValidationElement wraps one or more ValidationErrors for a submitted element.
type ValidationElement struct {
	ValidationErrors []ValidationError `json:"ValidationErrors"`
}

// ValidationException represents Xero Accounting API 2.0 HTTP 400 validation errors.
type ValidationException struct {
	ErrorNumber int                 `json:"ErrorNumber"`
	Type        string              `json:"Type"`
	Message     string              `json:"Message"`
	Elements    []ValidationElement `json:"Elements,omitempty"`
}

// Connection represents an authorised tenant returned by GET /connections.
type Connection struct {
	ID             string `json:"id"`
	AuthEventID    string `json:"authEventId,omitempty"`
	TenantID       string `json:"tenantId"`
	TenantType     string `json:"tenantType"`
	TenantName     string `json:"tenantName"`
	CreatedDateUTC string `json:"createdDateUtc"`
	UpdatedDateUTC string `json:"updatedDateUtc"`
}

// Organisation represents a Xero Organisation returned by GET /api.xro/2.0/Organisation.
type Organisation struct {
	OrganisationID        string `json:"OrganisationID"`
	APIKey                string `json:"APIKey,omitempty"`
	Name                  string `json:"Name"`
	LegalName             string `json:"LegalName,omitempty"`
	PaysTax               bool   `json:"PaysTax"`
	Version               string `json:"Version,omitempty"`
	OrganisationType      string `json:"OrganisationType,omitempty"`
	BaseCurrency          string `json:"BaseCurrency,omitempty"`
	CountryCode           string `json:"CountryCode,omitempty"`
	IsDemoCompany         bool   `json:"IsDemoCompany"`
	OrganisationStatus    string `json:"OrganisationStatus,omitempty"`
	RegistrationNumber    string `json:"RegistrationNumber,omitempty"`
	TaxNumber             string `json:"TaxNumber,omitempty"`
	FinancialYearEndDay   int    `json:"FinancialYearEndDay,omitempty"`
	FinancialYearEndMonth int    `json:"FinancialYearEndMonth,omitempty"`
	SalesTaxBasis         string `json:"SalesTaxBasis,omitempty"`
	SalesTaxPeriod        string `json:"SalesTaxPeriod,omitempty"`
	ShortCode             string `json:"ShortCode,omitempty"`
	Timezone              string `json:"Timezone,omitempty"`
	CreatedDateUTC        string `json:"CreatedDateUTC,omitempty"`
}

// Address represents a physical or postal address on a Xero Contact.
type Address struct {
	AddressType  string `json:"AddressType,omitempty"`
	AddressLine1 string `json:"AddressLine1,omitempty"`
	AddressLine2 string `json:"AddressLine2,omitempty"`
	City         string `json:"City,omitempty"`
	Region       string `json:"Region,omitempty"`
	PostalCode   string `json:"PostalCode,omitempty"`
	Country      string `json:"Country,omitempty"`
}

// Phone represents a phone number on a Xero Contact.
type Phone struct {
	PhoneType        string `json:"PhoneType,omitempty"`
	PhoneNumber      string `json:"PhoneNumber,omitempty"`
	PhoneAreaCode    string `json:"PhoneAreaCode,omitempty"`
	PhoneCountryCode string `json:"PhoneCountryCode,omitempty"`
}

// Contact represents a Xero Accounting API 2.0 Contact.
type Contact struct {
	TenantID           string    `json:"-"`
	ContactID          string    `json:"ContactID"`
	ContactNumber      string    `json:"ContactNumber,omitempty"`
	AccountNumber      string    `json:"AccountNumber,omitempty"`
	ContactStatus      string    `json:"ContactStatus"`
	Name               string    `json:"Name"`
	FirstName          string    `json:"FirstName,omitempty"`
	LastName           string    `json:"LastName,omitempty"`
	EmailAddress       string    `json:"EmailAddress,omitempty"`
	TaxNumber          string    `json:"TaxNumber,omitempty"`
	BankAccountDetails string    `json:"BankAccountDetails,omitempty"`
	IsSupplier         bool      `json:"IsSupplier"`
	IsCustomer         bool      `json:"IsCustomer"`
	DefaultCurrency    string    `json:"DefaultCurrency,omitempty"`
	Addresses          []Address `json:"Addresses,omitempty"`
	Phones             []Phone   `json:"Phones,omitempty"`
	UpdatedDateUTC     string    `json:"UpdatedDateUTC"`
}

// ContactRef is a lightweight Contact reference embedded in Invoices and BankTransactions.
type ContactRef struct {
	ContactID    string `json:"ContactID,omitempty"`
	Name         string `json:"Name,omitempty"`
	EmailAddress string `json:"EmailAddress,omitempty"`
}

// LineItem represents a line item on an Invoice or BankTransaction.
type LineItem struct {
	LineItemID   string  `json:"LineItemID,omitempty"`
	Description  string  `json:"Description"`
	Quantity     float64 `json:"Quantity"`
	UnitAmount   float64 `json:"UnitAmount"`
	ItemCode     string  `json:"ItemCode,omitempty"`
	AccountCode  string  `json:"AccountCode,omitempty"`
	TaxType      string  `json:"TaxType,omitempty"`
	TaxAmount    float64 `json:"TaxAmount"`
	LineAmount   float64 `json:"LineAmount"`
	DiscountRate float64 `json:"DiscountRate,omitempty"`
}

// PaymentSummary is a compact payment reference attached to an Invoice.
type PaymentSummary struct {
	PaymentID    string  `json:"PaymentID"`
	Date         string  `json:"Date"`
	Amount       float64 `json:"Amount"`
	Reference    string  `json:"Reference,omitempty"`
	CurrencyRate float64 `json:"CurrencyRate,omitempty"`
}

// Invoice represents a Xero Accounting API 2.0 Invoice (sales ACCREC or bill ACCPAY).
type Invoice struct {
	TenantID        string           `json:"-"`
	InvoiceID       string           `json:"InvoiceID"`
	Type            string           `json:"Type"`
	InvoiceNumber   string           `json:"InvoiceNumber"`
	Reference       string           `json:"Reference,omitempty"`
	Contact         ContactRef       `json:"Contact"`
	Date            string           `json:"Date"`
	DueDate         string           `json:"DueDate"`
	Status          string           `json:"Status"`
	LineAmountTypes string           `json:"LineAmountTypes"`
	LineItems       []LineItem       `json:"LineItems"`
	SubTotal        float64          `json:"SubTotal"`
	TotalTax        float64          `json:"TotalTax"`
	Total           float64          `json:"Total"`
	AmountDue       float64          `json:"AmountDue"`
	AmountPaid      float64          `json:"AmountPaid"`
	AmountCredited  float64          `json:"AmountCredited"`
	CurrencyCode    string           `json:"CurrencyCode"`
	CurrencyRate    float64          `json:"CurrencyRate"`
	FullyPaidOnDate string           `json:"FullyPaidOnDate,omitempty"`
	Payments        []PaymentSummary `json:"Payments,omitempty"`
	UpdatedDateUTC  string           `json:"UpdatedDateUTC"`
}

// InvoiceRef is a compact Invoice reference embedded in a Payment.
type InvoiceRef struct {
	InvoiceID     string     `json:"InvoiceID,omitempty"`
	InvoiceNumber string     `json:"InvoiceNumber,omitempty"`
	Type          string     `json:"Type,omitempty"`
	Contact       ContactRef `json:"Contact,omitempty"`
}

// AccountRef is a compact Account reference embedded in a Payment or BankTransaction.
type AccountRef struct {
	AccountID string `json:"AccountID,omitempty"`
	Code      string `json:"Code,omitempty"`
	Name      string `json:"Name,omitempty"`
}

// Payment represents a Xero Accounting API 2.0 Payment against an Invoice.
type Payment struct {
	TenantID       string     `json:"-"`
	PaymentID      string     `json:"PaymentID"`
	Invoice        InvoiceRef `json:"Invoice"`
	Account        AccountRef `json:"Account"`
	Date           string     `json:"Date"`
	Amount         float64    `json:"Amount"`
	CurrencyRate   float64    `json:"CurrencyRate"`
	Reference      string     `json:"Reference,omitempty"`
	PaymentType    string     `json:"PaymentType"`
	Status         string     `json:"Status"`
	IsReconciled   bool       `json:"IsReconciled"`
	UpdatedDateUTC string     `json:"UpdatedDateUTC"`
}

// Account represents a Chart of Accounts entry in Xero Accounting API 2.0.
type Account struct {
	TenantID                string `json:"-"`
	AccountID               string `json:"AccountID"`
	Code                    string `json:"Code"`
	Name                    string `json:"Name"`
	Type                    string `json:"Type"`
	Class                   string `json:"Class"`
	Status                  string `json:"Status"`
	Description             string `json:"Description,omitempty"`
	TaxType                 string `json:"TaxType,omitempty"`
	EnablePaymentsToAccount bool   `json:"EnablePaymentsToAccount"`
	BankAccountNumber       string `json:"BankAccountNumber,omitempty"`
	CurrencyCode            string `json:"CurrencyCode,omitempty"`
	UpdatedDateUTC          string `json:"UpdatedDateUTC"`
}

// ItemDetails holds purchase or sales pricing metadata for a Xero Item.
type ItemDetails struct {
	UnitPrice       float64 `json:"UnitPrice,omitempty"`
	AccountCode     string  `json:"AccountCode,omitempty"`
	COGSAccountCode string  `json:"COGSAccountCode,omitempty"`
	TaxType         string  `json:"TaxType,omitempty"`
}

// Item represents an inventory or service Item in Xero Accounting API 2.0.
type Item struct {
	TenantID             string       `json:"-"`
	ItemID               string       `json:"ItemID"`
	Code                 string       `json:"Code"`
	Name                 string       `json:"Name,omitempty"`
	IsSold               bool         `json:"IsSold"`
	IsPurchased          bool         `json:"IsPurchased"`
	Description          string       `json:"Description,omitempty"`
	PurchaseDescription  string       `json:"PurchaseDescription,omitempty"`
	PurchaseDetails      *ItemDetails `json:"PurchaseDetails,omitempty"`
	SalesDetails         *ItemDetails `json:"SalesDetails,omitempty"`
	IsTrackedAsInventory bool         `json:"IsTrackedAsInventory"`
	QuantityOnHand       float64      `json:"QuantityOnHand,omitempty"`
	TotalCostPool        float64      `json:"TotalCostPool,omitempty"`
	UpdatedDateUTC       string       `json:"UpdatedDateUTC"`
}

// BankTransaction represents a Xero BankTransaction (SPEND/RECEIVE).
type BankTransaction struct {
	TenantID          string     `json:"-"`
	BankTransactionID string     `json:"BankTransactionID"`
	Type              string     `json:"Type"`
	Contact           ContactRef `json:"Contact"`
	LineItems         []LineItem `json:"LineItems"`
	BankAccount       AccountRef `json:"BankAccount"`
	IsReconciled      bool       `json:"IsReconciled"`
	Date              string     `json:"Date"`
	Reference         string     `json:"Reference,omitempty"`
	CurrencyCode      string     `json:"CurrencyCode"`
	CurrencyRate      float64    `json:"CurrencyRate"`
	Status            string     `json:"Status"`
	LineAmountTypes   string     `json:"LineAmountTypes"`
	SubTotal          float64    `json:"SubTotal"`
	TotalTax          float64    `json:"TotalTax"`
	Total             float64    `json:"Total"`
	UpdatedDateUTC    string     `json:"UpdatedDateUTC"`
}

// JournalLine represents an individual debit or credit line in a Xero Journal.
type JournalLine struct {
	JournalLineID string  `json:"JournalLineID"`
	AccountID     string  `json:"AccountID,omitempty"`
	AccountCode   string  `json:"AccountCode"`
	AccountType   string  `json:"AccountType,omitempty"`
	AccountName   string  `json:"AccountName,omitempty"`
	Description   string  `json:"Description,omitempty"`
	NetAmount     float64 `json:"NetAmount"`
	GrossAmount   float64 `json:"GrossAmount"`
	TaxAmount     float64 `json:"TaxAmount"`
	TaxType       string  `json:"TaxType,omitempty"`
	TaxName       string  `json:"TaxName,omitempty"`
}

// Journal represents a read-only Xero general ledger Journal entry.
type Journal struct {
	TenantID       string        `json:"-"`
	JournalID      string        `json:"JournalID"`
	JournalDate    string        `json:"JournalDate"`
	JournalNumber  int           `json:"JournalNumber"`
	CreatedDateUTC string        `json:"CreatedDateUTC"`
	Reference      string        `json:"Reference,omitempty"`
	SourceID       string        `json:"SourceID,omitempty"`
	SourceType     string        `json:"SourceType,omitempty"`
	JournalLines   []JournalLine `json:"JournalLines"`
}

// WebhookConfig stores a seeded Xero outbound webhook configuration.
type WebhookConfig struct {
	ID        string   `json:"id"`
	URL       string   `json:"url"`
	Key       string   `json:"key"`
	Events    []string `json:"events"`
	TenantID  string   `json:"tenant_id,omitempty"`
	Active    bool     `json:"active"`
	Sequence  int      `json:"sequence"`
	CreatedAt string   `json:"created_at"`
}

// WebhookEvent represents one event entry inside a Xero outbound webhook payload.
type WebhookEvent struct {
	ResourceURL   string `json:"resourceUrl"`
	ResourceID    string `json:"resourceId"`
	EventDateUTC  string `json:"eventDateUtc"`
	EventType     string `json:"eventType"`
	EventCategory string `json:"eventCategory"`
	TenantID      string `json:"tenantId"`
	TenantType    string `json:"tenantType"`
}

// WebhookPayload is the exact top-level Xero webhook JSON payload signed by x-xero-signature.
type WebhookPayload struct {
	Events             []WebhookEvent `json:"events"`
	FirstEventSequence int            `json:"firstEventSequence"`
	LastEventSequence  int            `json:"lastEventSequence"`
	Entropy            string         `json:"entropy"`
}

// storedTenantRecord wraps a tenant-scoped document inside twin_records so multi-tenant
// state stays isolated and survives snapshots/resets cleanly.
type storedRecord[T any] struct {
	TenantID string `json:"tenant_id"`
	Item     T      `json:"item"`
}

package xero

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

const (
	// DefaultAccessToken is the built-in Xero OAuth 2.0 Bearer access token.
	DefaultAccessToken = "eyJhbGci.simverse_xero_token"
	// DefaultTenantID is the built-in Xero tenant UUID accepted in the Xero-Tenant-Id header.
	DefaultTenantID = "simverse-tenant-001"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client_id for identity.xero.<tld>.
	DefaultOAuthClientID = "simverse-xero-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client_secret for identity.xero.<tld>.
	DefaultOAuthClientSecret = "simverse-xero-secret"
	// DefaultConnectionID is the built-in connection ID returned by GET /connections.
	DefaultConnectionID = "conn-simverse-001"
	// DefaultOrganisationName is the built-in organisation name for DefaultTenantID.
	DefaultOrganisationName = "Acme Corp"
)

const (
	kindConnection      = "connection"
	kindDeletedConn     = "deleted_connection"
	kindOrganisation    = "organisation"
	kindContact         = "contact"
	kindInvoice         = "invoice"
	kindPayment         = "payment"
	kindAccount         = "account"
	kindDeletedAccount  = "deleted_account"
	kindItem            = "item"
	kindBankTransaction = "bank_transaction"
	kindJournal         = "journal"
	kindWebhook         = "webhook"
)

// Twin implements the Xero Accounting API 2.0 + Identity/OAuth 2.0 SaaS twin
// (xero.<tld>, api.xero.<tld>, identity.xero.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:       "default-xero-access-token",
			Kind:     saasutil.AuthKindBearer,
			Token:    DefaultAccessToken,
			Owner:    "simverse-xero-user",
			Email:    "finance@acme.simverse",
			TenantID: DefaultTenantID,
			Scopes: []string{
				"openid", "profile", "email", "offline_access",
				"accounting.transactions", "accounting.contacts",
				"accounting.settings", "accounting.journals.read",
			},
		},
		{
			ID:           "default-xero-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        "simverse-xero-app",
			Email:        "finance@acme.simverse",
			TenantID:     DefaultTenantID,
		},
	}
}

func defaultConnection() Connection {
	return Connection{
		ID:             DefaultConnectionID,
		AuthEventID:    "auth-simverse-001",
		TenantID:       DefaultTenantID,
		TenantType:     "ORGANISATION",
		TenantName:     DefaultOrganisationName,
		CreatedDateUTC: "2026-01-01T00:00:00.0000000",
		UpdatedDateUTC: "2026-01-01T00:00:00.0000000",
	}
}

func defaultOrganisation() Organisation {
	return Organisation{
		OrganisationID:        DefaultTenantID,
		APIKey:                "simverse-xero-org-key",
		Name:                  DefaultOrganisationName,
		LegalName:             "Acme Corporation Inc.",
		PaysTax:               true,
		Version:               "US",
		OrganisationType:      "COMPANY",
		BaseCurrency:          "USD",
		CountryCode:           "US",
		IsDemoCompany:         false,
		OrganisationStatus:    "ACTIVE",
		FinancialYearEndDay:   31,
		FinancialYearEndMonth: 12,
		SalesTaxBasis:         "ACCRUAL",
		SalesTaxPeriod:        "QUARTERLY",
		ShortCode:             "!acme01",
		Timezone:              "UTC",
		CreatedDateUTC:        "2026-01-01T00:00:00Z",
	}
}

func defaultAccounts(tenantID string) []Account {
	return []Account{
		{
			TenantID:                tenantID,
			AccountID:               "acct-simverse-090",
			Code:                    "090",
			Name:                    "Business Bank Account",
			Type:                    "BANK",
			Class:                   "ASSET",
			Status:                  "ACTIVE",
			TaxType:                 "NONE",
			EnablePaymentsToAccount: true,
			BankAccountNumber:       "12345678",
			CurrencyCode:            "USD",
			UpdatedDateUTC:          "2026-01-01T00:00:00Z",
		},
		{
			TenantID:                tenantID,
			AccountID:               "acct-simverse-200",
			Code:                    "200",
			Name:                    "Sales",
			Type:                    "REVENUE",
			Class:                   "REVENUE",
			Status:                  "ACTIVE",
			TaxType:                 "OUTPUT",
			EnablePaymentsToAccount: false,
			UpdatedDateUTC:          "2026-01-01T00:00:00Z",
		},
		{
			TenantID:                tenantID,
			AccountID:               "acct-simverse-400",
			Code:                    "400",
			Name:                    "Operating Expenses",
			Type:                    "EXPENSE",
			Class:                   "EXPENSE",
			Status:                  "ACTIVE",
			TaxType:                 "INPUT",
			EnablePaymentsToAccount: false,
			UpdatedDateUTC:          "2026-01-01T00:00:00Z",
		},
		{
			TenantID:                tenantID,
			AccountID:               "acct-simverse-610",
			Code:                    "610",
			Name:                    "Accounts Receivable",
			Type:                    "CURRENT",
			Class:                   "ASSET",
			Status:                  "ACTIVE",
			TaxType:                 "NONE",
			EnablePaymentsToAccount: false,
			UpdatedDateUTC:          "2026-01-01T00:00:00Z",
		},
		{
			TenantID:                tenantID,
			AccountID:               "acct-simverse-800",
			Code:                    "800",
			Name:                    "Accounts Payable",
			Type:                    "CURRLIAB",
			Class:                   "LIABILITY",
			Status:                  "ACTIVE",
			TaxType:                 "NONE",
			EnablePaymentsToAccount: false,
			UpdatedDateUTC:          "2026-01-01T00:00:00Z",
		},
	}
}

// New creates a new Xero SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("xero")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse SaaS twin name.
func (t *Twin) Name() string { return "xero" }

// Hostnames returns the virtual hostnames routed to the Xero twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"xero." + t.tld,
		"api.xero." + t.tld,
		"identity.xero." + t.tld,
	}
}

// Handler returns the HTTP handler for the Xero twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Xero records from the store, restoring built-in defaults.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// WebhookDeliveries returns all recorded outbound webhook deliveries for inspection.
func (t *Twin) WebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

// Seed populates initial Xero credentials, connections, organisations, contacts, invoices,
// payments, accounts, items, bank transactions, journals, and webhook configurations.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}

	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed xero auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedConnection struct {
		ID             string `json:"id"`
		AuthEventID    string `json:"authEventId"`
		AuthEventIDAlt string `json:"auth_event_id"`
		TenantID       string `json:"tenantId"`
		TenantIDAlt    string `json:"tenant_id"`
		TenantType     string `json:"tenantType"`
		TenantTypeAlt  string `json:"tenant_type"`
		TenantName     string `json:"tenantName"`
		TenantNameAlt  string `json:"tenant_name"`
		CreatedDateUTC string `json:"createdDateUtc"`
		UpdatedDateUTC string `json:"updatedDateUtc"`
	}
	type seedOrg struct {
		Organisation
		TenantIDAlt string `json:"tenant_id"`
	}
	type seedContact struct {
		Contact
		TenantIDAlt string `json:"tenant_id"`
	}
	type seedInvoice struct {
		Invoice
		TenantIDAlt string `json:"tenant_id"`
	}
	type seedPayment struct {
		Payment
		TenantIDAlt string `json:"tenant_id"`
	}
	type seedAccount struct {
		Account
		TenantIDAlt string `json:"tenant_id"`
	}
	type seedItem struct {
		Item
		TenantIDAlt string `json:"tenant_id"`
	}
	type seedBankTx struct {
		BankTransaction
		TenantIDAlt string `json:"tenant_id"`
	}
	type seedJournal struct {
		Journal
		TenantIDAlt string `json:"tenant_id"`
	}
	type seedWebhook struct {
		ID          string   `json:"id"`
		URL         string   `json:"url"`
		DeliveryURL string   `json:"delivery_url"`
		EndpointURL string   `json:"endpoint_url"`
		Key         string   `json:"key"`
		WebhookKey  string   `json:"webhook_key"`
		Secret      string   `json:"secret"`
		Events      []string `json:"events"`
		TenantID    string   `json:"tenant_id"`
		TenantIDAlt string   `json:"tenantId"`
		Active      *bool    `json:"active"`
	}

	var seed struct {
		Connections      []seedConnection `json:"connections"`
		Organisation     *seedOrg         `json:"organisation"`
		Organisations    []seedOrg        `json:"organisations"`
		Contacts         []seedContact    `json:"contacts"`
		Invoices         []seedInvoice    `json:"invoices"`
		Payments         []seedPayment    `json:"payments"`
		Accounts         []seedAccount    `json:"accounts"`
		Items            []seedItem       `json:"items"`
		BankTransactions []seedBankTx     `json:"bank_transactions"`
		Journals         []seedJournal    `json:"journals"`
		Webhooks         []seedWebhook    `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode xero seed: %w", err)
	}

	now := store.NowUTC()

	// 1. Connections
	for _, sc := range seed.Connections {
		tid := firstNonEmpty(sc.TenantID, sc.TenantIDAlt)
		if tid == "" {
			tid = store.NewUUIDv7()
		}
		id := sc.ID
		if id == "" {
			if tid == DefaultTenantID {
				id = DefaultConnectionID
			} else {
				id = store.NewUUIDv7()
			}
		}
		conn := Connection{
			ID:             id,
			AuthEventID:    firstNonEmpty(sc.AuthEventID, sc.AuthEventIDAlt, store.NewUUIDv7()),
			TenantID:       tid,
			TenantType:     firstNonEmpty(sc.TenantType, sc.TenantTypeAlt, "ORGANISATION"),
			TenantName:     firstNonEmpty(sc.TenantName, sc.TenantNameAlt, DefaultOrganisationName),
			CreatedDateUTC: firstNonEmpty(sc.CreatedDateUTC, now),
			UpdatedDateUTC: firstNonEmpty(sc.UpdatedDateUTC, now),
		}
		if err := t.repo.Put(ctx, kindConnection, conn.ID, conn); err != nil {
			return err
		}
		_, _ = t.repo.Delete(ctx, kindDeletedConn, conn.ID)
	}

	// 2. Organisations (also ensures a matching connection exists for any custom tenant)
	orgs := seed.Organisations
	if seed.Organisation != nil {
		orgs = append([]seedOrg{*seed.Organisation}, orgs...)
	}
	for _, so := range orgs {
		org := so.Organisation
		tid := firstNonEmpty(org.OrganisationID, so.TenantIDAlt, DefaultTenantID)
		org.OrganisationID = tid
		if org.Name == "" {
			org.Name = DefaultOrganisationName
		}
		if org.LegalName == "" {
			org.LegalName = org.Name
		}
		if org.BaseCurrency == "" {
			org.BaseCurrency = "USD"
		}
		if org.CountryCode == "" {
			org.CountryCode = "US"
		}
		if org.OrganisationStatus == "" {
			org.OrganisationStatus = "ACTIVE"
		}
		if org.OrganisationType == "" {
			org.OrganisationType = "COMPANY"
		}
		if org.CreatedDateUTC == "" {
			org.CreatedDateUTC = now
		}
		if err := t.repo.Put(ctx, kindOrganisation, tid, org); err != nil {
			return err
		}
		// Ensure a connection exists for this tenant.
		if !t.tenantHasConnectionLocked(ctx, tid) {
			connID := store.NewUUIDv7()
			if tid == DefaultTenantID {
				connID = DefaultConnectionID
			}
			conn := Connection{
				ID:             connID,
				AuthEventID:    store.NewUUIDv7(),
				TenantID:       tid,
				TenantType:     "ORGANISATION",
				TenantName:     org.Name,
				CreatedDateUTC: now,
				UpdatedDateUTC: now,
			}
			if err := t.repo.Put(ctx, kindConnection, conn.ID, conn); err != nil {
				return err
			}
		}
	}

	// 3. Accounts
	for _, sa := range seed.Accounts {
		tid := firstNonEmpty(sa.TenantID, sa.TenantIDAlt, DefaultTenantID)
		a := sa.Account
		a.TenantID = tid
		if a.AccountID == "" {
			a.AccountID = store.NewUUIDv7()
		}
		if a.Status == "" {
			a.Status = "ACTIVE"
		}
		if a.Type == "" {
			a.Type = "EXPENSE"
		}
		if a.Class == "" {
			a.Class = accountClassForType(a.Type)
		}
		if a.UpdatedDateUTC == "" {
			a.UpdatedDateUTC = now
		}
		if err := t.putTenantRecord(ctx, kindAccount, tid, a.AccountID, a); err != nil {
			return err
		}
	}

	// 4. Contacts
	for _, sc := range seed.Contacts {
		tid := firstNonEmpty(sc.TenantID, sc.TenantIDAlt, DefaultTenantID)
		c := sc.Contact
		c.TenantID = tid
		if c.ContactID == "" {
			c.ContactID = store.NewUUIDv7()
		}
		if c.ContactStatus == "" {
			c.ContactStatus = "ACTIVE"
		}
		if c.DefaultCurrency == "" {
			c.DefaultCurrency = "USD"
		}
		if c.UpdatedDateUTC == "" {
			c.UpdatedDateUTC = now
		}
		if err := t.putTenantRecord(ctx, kindContact, tid, c.ContactID, c); err != nil {
			return err
		}
	}

	// 5. Items
	for _, si := range seed.Items {
		tid := firstNonEmpty(si.TenantID, si.TenantIDAlt, DefaultTenantID)
		it := si.Item
		it.TenantID = tid
		if it.ItemID == "" {
			it.ItemID = store.NewUUIDv7()
		}
		if it.UpdatedDateUTC == "" {
			it.UpdatedDateUTC = now
		}
		if err := t.putTenantRecord(ctx, kindItem, tid, it.ItemID, it); err != nil {
			return err
		}
	}

	// 6. Invoices
	for _, si := range seed.Invoices {
		tid := firstNonEmpty(si.TenantID, si.TenantIDAlt, DefaultTenantID)
		inv := si.Invoice
		inv.TenantID = tid
		if inv.InvoiceID == "" {
			inv.InvoiceID = store.NewUUIDv7()
		}
		if inv.Type == "" {
			inv.Type = "ACCREC"
		}
		if inv.Status == "" {
			inv.Status = "DRAFT"
		}
		if inv.LineAmountTypes == "" {
			inv.LineAmountTypes = "Exclusive"
		}
		if inv.CurrencyCode == "" {
			inv.CurrencyCode = "USD"
		}
		if inv.CurrencyRate == 0 {
			inv.CurrencyRate = 1.0
		}
		if inv.Date == "" {
			inv.Date = time.Now().UTC().Format("2006-01-02")
		}
		if inv.DueDate == "" {
			inv.DueDate = time.Now().UTC().AddDate(0, 0, 30).Format("2006-01-02")
		}
		if inv.InvoiceNumber == "" {
			inv.InvoiceNumber = t.nextInvoiceNumberLocked(ctx, tid)
		}
		if len(inv.LineItems) > 0 {
			for i := range inv.LineItems {
				if inv.LineItems[i].LineItemID == "" {
					inv.LineItems[i].LineItemID = store.NewUUIDv7()
				}
			}
			inv.LineItems, inv.SubTotal, inv.TotalTax, inv.Total = computeLineItems(inv.LineItems, inv.LineAmountTypes)
		} else {
			inv.LineItems = []LineItem{}
		}
		if inv.Status == "PAID" && inv.AmountPaid == 0 && inv.Total > 0 {
			inv.AmountPaid = inv.Total
		}
		if inv.Status == "VOIDED" || inv.Status == "DELETED" {
			inv.AmountDue = 0
		} else {
			inv.AmountDue = round2(inv.Total - inv.AmountPaid - inv.AmountCredited)
			if inv.AmountDue < 0 {
				inv.AmountDue = 0
			}
		}
		if inv.UpdatedDateUTC == "" {
			inv.UpdatedDateUTC = now
		}
		if err := t.putTenantRecord(ctx, kindInvoice, tid, inv.InvoiceID, inv); err != nil {
			return err
		}
	}

	// 7. Payments
	for _, sp := range seed.Payments {
		tid := firstNonEmpty(sp.TenantID, sp.TenantIDAlt, DefaultTenantID)
		p := sp.Payment
		p.TenantID = tid
		if p.PaymentID == "" {
			p.PaymentID = store.NewUUIDv7()
		}
		if p.Status == "" {
			p.Status = "AUTHORISED"
		}
		if p.PaymentType == "" {
			p.PaymentType = "ACCRECPAYMENT"
		}
		if p.CurrencyRate == 0 {
			p.CurrencyRate = 1.0
		}
		if p.Date == "" {
			p.Date = time.Now().UTC().Format("2006-01-02")
		}
		if p.UpdatedDateUTC == "" {
			p.UpdatedDateUTC = now
		}
		if err := t.putTenantRecord(ctx, kindPayment, tid, p.PaymentID, p); err != nil {
			return err
		}
	}

	// 8. BankTransactions
	for _, sbt := range seed.BankTransactions {
		tid := firstNonEmpty(sbt.TenantID, sbt.TenantIDAlt, DefaultTenantID)
		bt := sbt.BankTransaction
		bt.TenantID = tid
		if bt.BankTransactionID == "" {
			bt.BankTransactionID = store.NewUUIDv7()
		}
		if bt.Type == "" {
			bt.Type = "SPEND"
		}
		if bt.Status == "" {
			bt.Status = "AUTHORISED"
		}
		if bt.LineAmountTypes == "" {
			bt.LineAmountTypes = "Exclusive"
		}
		if bt.CurrencyCode == "" {
			bt.CurrencyCode = "USD"
		}
		if bt.CurrencyRate == 0 {
			bt.CurrencyRate = 1.0
		}
		if bt.Date == "" {
			bt.Date = time.Now().UTC().Format("2006-01-02")
		}
		if len(bt.LineItems) > 0 {
			for i := range bt.LineItems {
				if bt.LineItems[i].LineItemID == "" {
					bt.LineItems[i].LineItemID = store.NewUUIDv7()
				}
			}
			bt.LineItems, bt.SubTotal, bt.TotalTax, bt.Total = computeLineItems(bt.LineItems, bt.LineAmountTypes)
		} else {
			bt.LineItems = []LineItem{}
		}
		if bt.UpdatedDateUTC == "" {
			bt.UpdatedDateUTC = now
		}
		if err := t.putTenantRecord(ctx, kindBankTransaction, tid, bt.BankTransactionID, bt); err != nil {
			return err
		}
	}

	// 9. Journals
	for _, sj := range seed.Journals {
		tid := firstNonEmpty(sj.TenantID, sj.TenantIDAlt, DefaultTenantID)
		j := sj.Journal
		j.TenantID = tid
		if j.JournalID == "" {
			j.JournalID = store.NewUUIDv7()
		}
		if j.JournalNumber <= 0 {
			j.JournalNumber = t.nextJournalNumberLocked(ctx, tid)
		}
		if j.JournalDate == "" {
			j.JournalDate = time.Now().UTC().Format("2006-01-02")
		}
		if j.CreatedDateUTC == "" {
			j.CreatedDateUTC = now
		}
		for i := range j.JournalLines {
			if j.JournalLines[i].JournalLineID == "" {
				j.JournalLines[i].JournalLineID = store.NewUUIDv7()
			}
		}
		if err := t.putTenantRecord(ctx, kindJournal, tid, j.JournalID, j); err != nil {
			return err
		}
	}

	// 10. Webhooks
	for _, swh := range seed.Webhooks {
		targetURL := firstNonEmpty(swh.URL, swh.DeliveryURL, swh.EndpointURL)
		if targetURL == "" {
			continue
		}
		id := firstNonEmpty(swh.ID, "wh_"+saasutil.RandomID("", 8))
		key := firstNonEmpty(swh.Key, swh.WebhookKey, swh.Secret, saasutil.RandomID("xero_whkey_", 16))
		events := swh.Events
		if len(events) == 0 {
			events = []string{"*"}
		}
		active := true
		if swh.Active != nil {
			active = *swh.Active
		}
		wh := WebhookConfig{
			ID:        id,
			URL:       targetURL,
			Key:       key,
			Events:    events,
			TenantID:  firstNonEmpty(swh.TenantID, swh.TenantIDAlt),
			Active:    active,
			CreatedAt: now,
		}
		if err := t.repo.Put(ctx, kindWebhook, wh.ID, wh); err != nil {
			return err
		}
	}

	return nil
}

// -----------------------------------------------------------------------------
// HTTP Routing & Xero Error Envelopes
// -----------------------------------------------------------------------------

func writeProblemError(w http.ResponseWriter, status int, title, detail string) {
	saasutil.WriteJSON(w, status, ProblemError{
		Type:   nil,
		Title:  title,
		Status: status,
		Detail: detail,
	})
}

func writeUnauthorized(w http.ResponseWriter, detail string) {
	writeProblemError(w, http.StatusUnauthorized, "Unauthorized", detail)
}

func writeForbidden(w http.ResponseWriter, detail string) {
	writeProblemError(w, http.StatusForbidden, "Forbidden", detail)
}

func writeNotFound(w http.ResponseWriter, detail string) {
	writeProblemError(w, http.StatusNotFound, "Not Found", detail)
}

func writeValidationError(w http.ResponseWriter, msg string) {
	saasutil.WriteJSON(w, http.StatusBadRequest, ValidationException{
		ErrorNumber: 10,
		Type:        "ValidationException",
		Message:     "A validation exception occurred",
		Elements: []ValidationElement{
			{
				ValidationErrors: []ValidationError{
					{Message: msg},
				},
			},
		},
	})
}

func writeXeroEnvelope(w http.ResponseWriter, status int, resourceKey string, items any) {
	saasutil.WriteJSON(w, status, map[string]any{
		"Id":           store.NewUUIDv7(),
		"Status":       "OK",
		"ProviderName": "Simverse Xero",
		"DateTimeUTC":  fmt.Sprintf("/Date(%d)/", time.Now().UTC().UnixMilli()),
		resourceKey:    items,
	})
}

func (t *Twin) authenticateBearer(r *http.Request) (saasutil.Credential, bool, string) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if raw == "" {
		return saasutil.Credential{}, false, "Authorization header is missing"
	}
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false, "Authorization header must use Bearer scheme"
	}
	cred, valid := t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
	if !valid {
		return saasutil.Credential{}, false, "Access token is invalid, expired, or revoked"
	}
	return cred, true, ""
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		if r.Method == http.MethodGet {
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"service":     "simverse-xero",
				"status":      "ok",
				"api_version": "2.0",
			})
			return
		}
		writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Method not allowed")
		return
	}

	// 1. OAuth 2.0 Identity endpoints (identity.xero.<tld> and xero.<tld>)
	switch path {
	case "/connect/token":
		t.handleOAuthToken(w, r)
		return
	case "/connect/revocation":
		t.handleOAuthRevocation(w, r)
		return
	}

	// 2. Connections API (requires valid Bearer token, does NOT require Xero-Tenant-Id)
	if path == "/connections" || strings.HasPrefix(path, "/connections/") {
		_, ok, detail := t.authenticateBearer(r)
		if !ok {
			writeUnauthorized(w, detail)
			return
		}
		t.routeConnections(w, r, path)
		return
	}

	// 3. Accounting API 2.0 (/api.xro/2.0/*) — requires BOTH valid Bearer token AND valid Xero-Tenant-Id!
	const apiPrefix = "/api.xro/2.0/"
	if !strings.HasPrefix(path, apiPrefix) {
		writeNotFound(w, "The requested resource was not found")
		return
	}

	_, ok, detail := t.authenticateBearer(r)
	if !ok {
		writeUnauthorized(w, detail)
		return
	}

	tenantID := strings.TrimSpace(r.Header.Get("Xero-Tenant-Id"))
	if tenantID == "" {
		writeForbidden(w, "Xero-Tenant-Id header is required")
		return
	}

	t.mu.Lock()
	tenantValid := t.tenantHasConnectionLocked(r.Context(), tenantID)
	t.mu.Unlock()
	if !tenantValid {
		writeForbidden(w, fmt.Sprintf("Tenant %q is not connected or authorized", tenantID))
		return
	}

	sub := strings.TrimPrefix(path, apiPrefix)
	parts := splitPath(sub)
	if len(parts) == 0 {
		writeNotFound(w, "The requested resource was not found")
		return
	}

	resource := strings.ToLower(parts[0])
	switch resource {
	case "organisation", "organisations":
		t.handleOrganisation(w, r, tenantID, parts)
	case "contacts":
		t.handleContacts(w, r, tenantID, parts)
	case "invoices":
		t.handleInvoices(w, r, tenantID, parts)
	case "payments":
		t.handlePayments(w, r, tenantID, parts)
	case "accounts":
		t.handleAccounts(w, r, tenantID, parts)
	case "items":
		t.handleItems(w, r, tenantID, parts)
	case "banktransactions":
		t.handleBankTransactions(w, r, tenantID, parts)
	case "journals":
		t.handleJournals(w, r, tenantID, parts)
	default:
		writeNotFound(w, fmt.Sprintf("Unknown Accounting API resource %q", parts[0]))
	}
}

// -----------------------------------------------------------------------------
// OAuth 2.0 Identity Endpoints (POST /connect/token, POST /connect/revocation)
// -----------------------------------------------------------------------------

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":             "invalid_request",
			"error_description": "token endpoint requires POST",
		})
		return
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "failed to read request body",
		})
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(bodyBytes))

	params := parseCombinedParams(r, bodyBytes)
	grantType := saasutil.StringParam(params, "grant_type")

	clientID := saasutil.StringParam(params, "client_id")
	clientSecret := saasutil.StringParam(params, "client_secret")
	if basicUser, basicPass, ok := saasutil.ExtractBasic(r); ok {
		if clientID == "" {
			clientID = basicUser
		}
		if clientSecret == "" {
			clientSecret = basicPass
		}
	}

	if grantType == "refresh_token" && (clientID != "" || r.Header.Get("Authorization") != "") {
		if _, ok := t.findOAuthClient(r.Context(), clientID, clientSecret); !ok {
			saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_client",
				"error_description": "invalid client credentials",
			})
			return
		}
	}

	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "eyJhbGci.",
		RefreshPrefix: "xero_rt_",
		DefaultScope:  "openid profile email accounting.transactions accounting.contacts accounting.settings accounting.journals.read offline_access",
		ExpiresIn:     1800,
		AllowedGrants: []string{
			"authorization_code",
			"refresh_token",
			"client_credentials",
		},
		ExtraFields: func(req map[string]any, access, refresh string) map[string]any {
			if saasutil.StringParam(req, "grant_type") == "authorization_code" {
				return map[string]any{
					"id_token": "eyJhbGci.simverse_xero_id_token",
				}
			}
			return nil
		},
	})
}

func (t *Twin) handleOAuthRevocation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":             "invalid_request",
			"error_description": "revocation endpoint requires POST",
		})
		return
	}

	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "malformed request body",
		})
		return
	}
	for k, vals := range r.URL.Query() {
		if _, exists := params[k]; !exists && len(vals) > 0 {
			params[k] = vals[0]
		}
	}

	clientID := saasutil.StringParam(params, "client_id")
	clientSecret := saasutil.StringParam(params, "client_secret")
	hasClientAuth := clientID != "" || r.Header.Get("Authorization") != ""
	if basicUser, basicPass, ok := saasutil.ExtractBasic(r); ok {
		if clientID == "" {
			clientID = basicUser
		}
		if clientSecret == "" {
			clientSecret = basicPass
		}
	}
	if hasClientAuth {
		if _, ok := t.findOAuthClient(r.Context(), clientID, clientSecret); !ok {
			saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_client",
				"error_description": "invalid client credentials",
			})
			return
		}
	}

	tok := saasutil.StringParam(params, "token")
	if tok == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "token is required",
		})
		return
	}

	if _, err := t.auth.RevokeByToken(r.Context(), tok); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{
			"error":             "server_error",
			"error_description": "failed to revoke token",
		})
		return
	}

	// RFC 7009 & Xero Identity return 200 OK with an empty body.
	w.WriteHeader(http.StatusOK)
}

func (t *Twin) findOAuthClient(ctx context.Context, clientID, clientSecret string) (saasutil.Credential, bool) {
	if clientID == "" {
		return saasutil.Credential{}, false
	}
	creds, err := t.auth.ListEffective(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID == clientID && (c.ClientSecret == "" || c.ClientSecret == clientSecret) {
			if c.Revoked || c.IsExpired() {
				return saasutil.Credential{}, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

// -----------------------------------------------------------------------------
// Connections API (GET /connections, DELETE /connections/{id})
// -----------------------------------------------------------------------------

func (t *Twin) routeConnections(w http.ResponseWriter, r *http.Request, path string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if path == "/connections" {
		if r.Method != http.MethodGet {
			writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "GET required on /connections")
			return
		}
		conns := t.listConnectionsLocked(r.Context())
		if authEventID := strings.TrimSpace(r.URL.Query().Get("authEventId")); authEventID != "" {
			filtered := make([]Connection, 0, len(conns))
			for _, c := range conns {
				if strings.EqualFold(c.AuthEventID, authEventID) {
					filtered = append(filtered, c)
				}
			}
			conns = filtered
		}
		saasutil.WriteJSON(w, http.StatusOK, conns)
		return
	}

	connID := strings.TrimPrefix(path, "/connections/")
	if strings.Contains(connID, "/") || connID == "" {
		writeNotFound(w, "Connection not found")
		return
	}
	if r.Method != http.MethodDelete {
		writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "DELETE required on /connections/{id}")
		return
	}

	conns := t.listConnectionsLocked(r.Context())
	found := false
	for _, c := range conns {
		if c.ID == connID {
			found = true
			break
		}
	}
	if !found {
		writeNotFound(w, fmt.Sprintf("Connection %q not found", connID))
		return
	}

	_, _ = t.repo.Delete(r.Context(), kindConnection, connID)
	if connID == DefaultConnectionID {
		_ = t.repo.Put(r.Context(), kindDeletedConn, DefaultConnectionID, map[string]bool{"deleted": true})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) listConnectionsLocked(ctx context.Context) []Connection {
	recs, err := t.repo.List(ctx, kindConnection)
	if err != nil {
		return []Connection{}
	}
	out := make([]Connection, 0, len(recs)+1)
	hasDefault := false
	for _, rec := range recs {
		var c Connection
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			if c.ID == DefaultConnectionID || c.TenantID == DefaultTenantID {
				hasDefault = true
			}
			out = append(out, c)
		}
	}
	if !hasDefault {
		var tombstone map[string]bool
		if err := t.repo.Get(ctx, kindDeletedConn, DefaultConnectionID, &tombstone); err != nil {
			out = append([]Connection{defaultConnection()}, out...)
		}
	}
	return out
}

func (t *Twin) tenantHasConnectionLocked(ctx context.Context, tenantID string) bool {
	for _, c := range t.listConnectionsLocked(ctx) {
		if c.TenantID == tenantID {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Webhook Dispatch (Xero Base64 HMAC-SHA256 x-xero-signature)
// -----------------------------------------------------------------------------

func (t *Twin) dispatchWebhookEventLocked(ctx context.Context, tenantID, category, eventType, resourceID string) {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil || len(recs) == 0 {
		return
	}

	resourceSegment := "Invoices"
	if strings.EqualFold(category, "CONTACT") {
		resourceSegment = "Contacts"
	}
	resourceURL := fmt.Sprintf("https://api.xero.%s/api.xro/2.0/%s/%s", t.tld, resourceSegment, resourceID)
	eventTime := time.Now().UTC().Format("2006-01-02T15:04:05.000")

	for _, rec := range recs {
		var wh WebhookConfig
		if err := json.Unmarshal(rec.Payload, &wh); err != nil {
			continue
		}
		if !wh.Active || strings.TrimSpace(wh.URL) == "" {
			continue
		}
		if wh.TenantID != "" && wh.TenantID != tenantID {
			continue
		}
		if !xeroWebhookMatches(wh.Events, category, eventType) {
			continue
		}

		wh.Sequence++
		_ = t.repo.Put(ctx, kindWebhook, wh.ID, wh)

		payloadObj := WebhookPayload{
			Events: []WebhookEvent{
				{
					ResourceURL:   resourceURL,
					ResourceID:    resourceID,
					EventDateUTC:  eventTime,
					EventType:     strings.ToUpper(eventType),
					EventCategory: strings.ToUpper(category),
					TenantID:      tenantID,
					TenantType:    "ORGANISATION",
				},
			},
			FirstEventSequence: wh.Sequence,
			LastEventSequence:  wh.Sequence,
			Entropy:            saasutil.RandomID("", 10),
		}
		body, err := json.Marshal(payloadObj)
		if err != nil {
			continue
		}
		sig := saasutil.HMACSHA256Base64(wh.Key, body)
		headers := map[string]string{
			"x-xero-signature": sig,
		}
		eventName := strings.ToUpper(category) + "." + strings.ToUpper(eventType)
		t.webhooks.DispatchAsync(wh.ID, eventName, wh.URL, body, headers)
	}
}

func xeroWebhookMatches(subscribed []string, category, eventType string) bool {
	if len(subscribed) == 0 {
		return true
	}
	cat := strings.ToUpper(category)
	full := cat + "." + strings.ToUpper(eventType)
	for _, pat := range subscribed {
		p := strings.ToUpper(strings.TrimSpace(pat))
		if p == "*" || p == cat || p == full || p == cat+".*" {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Tenant-Scoped Persistence Helpers
// -----------------------------------------------------------------------------

func tenantKey(tenantID, id string) string {
	return tenantID + "::" + id
}

func (t *Twin) putTenantRecord(ctx context.Context, kind, tenantID, id string, val any) error {
	return t.repo.Put(ctx, kind, tenantKey(tenantID, id), storedRecord[any]{
		TenantID: tenantID,
		Item:     val,
	})
}

func getTenantRecord[T any](ctx context.Context, repo *store.RecordRepository, kind, tenantID, id string) (T, bool) {
	var zero T
	var env storedRecord[T]
	if err := repo.Get(ctx, kind, tenantKey(tenantID, id), &env); err != nil {
		return zero, false
	}
	return env.Item, true
}

func listTenantRecords[T any](ctx context.Context, repo *store.RecordRepository, kind, tenantID string) []T {
	recs, err := repo.List(ctx, kind)
	if err != nil {
		return []T{}
	}
	out := make([]T, 0, len(recs))
	for _, rec := range recs {
		var env storedRecord[T]
		if err := json.Unmarshal(rec.Payload, &env); err == nil && env.TenantID == tenantID {
			out = append(out, env.Item)
		}
	}
	return out
}

// -----------------------------------------------------------------------------
// Generic Parsing Helpers
// -----------------------------------------------------------------------------

func splitPath(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func parseCombinedParams(r *http.Request, bodyBytes []byte) map[string]any {
	params := map[string]any{}
	trimmed := strings.TrimSpace(string(bodyBytes))
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if trimmed != "" {
		if strings.Contains(ct, "application/json") || strings.HasPrefix(trimmed, "{") {
			var m map[string]any
			if err := json.Unmarshal(bodyBytes, &m); err == nil && m != nil {
				params = m
			}
		} else if vals, err := url.ParseQuery(trimmed); err == nil {
			for k, v := range vals {
				if len(v) > 0 {
					params[k] = v[0]
				}
			}
		}
	}
	for k, vals := range r.URL.Query() {
		if _, exists := params[k]; !exists && len(vals) > 0 {
			params[k] = vals[0]
		}
	}
	return params
}

// decodeXeroBatch decodes either a Xero collection wrapper (e.g., {"Invoices": [...]})
// or a single object ({...}) into a typed slice.
func decodeXeroBatch[T any](r *http.Request, wrapperKey string) ([]T, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("request body is empty")
	}

	// Check if body is a JSON array directly.
	if trimmed[0] == '[' {
		var list []T
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, err
		}
		return list, nil
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return nil, err
	}

	for k, v := range rawMap {
		if strings.EqualFold(k, wrapperKey) {
			var list []T
			if err := json.Unmarshal(v, &list); err != nil {
				return nil, err
			}
			return list, nil
		}
	}

	// Fallback: treat the body as a single resource object.
	var single T
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, err
	}
	return []T{single}, nil
}

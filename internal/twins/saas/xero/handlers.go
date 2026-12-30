package xero

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// -----------------------------------------------------------------------------
// Organisation (GET /api.xro/2.0/Organisation)
// -----------------------------------------------------------------------------

func (t *Twin) handleOrganisation(w http.ResponseWriter, r *http.Request, tenantID string, parts []string) {
	if len(parts) > 1 {
		writeNotFound(w, "Organisation endpoint does not accept subpaths")
		return
	}
	if r.Method != http.MethodGet {
		writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Organisation supports GET only")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var org Organisation
	if err := t.repo.Get(r.Context(), kindOrganisation, tenantID, &org); err != nil {
		org = defaultOrganisation()
		org.OrganisationID = tenantID
		// Derive organisation name from active connection if available.
		for _, c := range t.listConnectionsLocked(r.Context()) {
			if c.TenantID == tenantID && c.TenantName != "" {
				org.Name = c.TenantName
				org.LegalName = c.TenantName
				break
			}
		}
	}
	writeXeroEnvelope(w, http.StatusOK, "Organisations", []Organisation{org})
}

// -----------------------------------------------------------------------------
// Contacts (GET/POST/PUT /api.xro/2.0/Contacts, GET/POST /api.xro/2.0/Contacts/{ContactID})
// -----------------------------------------------------------------------------

func (t *Twin) handleContacts(w http.ResponseWriter, r *http.Request, tenantID string, parts []string) {
	if len(parts) > 2 {
		writeNotFound(w, "Invalid Contacts path")
		return
	}

	if len(parts) == 2 {
		contactID := parts[1]
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			c, ok := getTenantRecord[Contact](r.Context(), t.repo, kindContact, tenantID, contactID)
			t.mu.Unlock()
			if !ok {
				writeNotFound(w, fmt.Sprintf("Contact %q not found", contactID))
				return
			}
			writeXeroEnvelope(w, http.StatusOK, "Contacts", []Contact{c})
		case http.MethodPost:
			t.updateContactByID(w, r, tenantID, contactID)
		default:
			writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Supported methods: GET, POST")
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		t.listContacts(w, r, tenantID)
	case http.MethodPost:
		t.upsertContacts(w, r, tenantID, true)
	case http.MethodPut:
		t.upsertContacts(w, r, tenantID, false)
	default:
		writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Supported methods: GET, POST, PUT")
	}
}

func (t *Twin) listContacts(w http.ResponseWriter, r *http.Request, tenantID string) {
	t.mu.Lock()
	all := listTenantRecords[Contact](r.Context(), t.repo, kindContact, tenantID)
	t.mu.Unlock()

	q := r.URL.Query()
	ids := parseCSVSet(q.Get("IDs"))
	where := strings.TrimSpace(q.Get("where"))
	searchTerm := strings.ToLower(strings.TrimSpace(firstNonEmpty(q.Get("searchTerm"), q.Get("SearchTerm"))))
	includeArchived := strings.EqualFold(q.Get("includeArchived"), "true")
	whereMentionsStatus := strings.Contains(strings.ToLower(where), "contactstatus")

	filtered := make([]Contact, 0, len(all))
	for _, c := range all {
		if !includeArchived && !whereMentionsStatus && strings.EqualFold(c.ContactStatus, "ARCHIVED") {
			continue
		}
		if ids != nil && !ids[strings.ToLower(c.ContactID)] {
			continue
		}
		if searchTerm != "" {
			haystack := strings.ToLower(c.Name + " " + c.FirstName + " " + c.LastName + " " + c.EmailAddress + " " + c.ContactNumber)
			if !strings.Contains(haystack, searchTerm) {
				continue
			}
		}
		if where != "" && !matchesWhere(c, where) {
			continue
		}
		filtered = append(filtered, c)
	}

	sortRecordsByOrder(filtered, q.Get("order"))
	page := saasutil.IntQuery(r, "page", 0, 10000)
	writeXeroEnvelope(w, http.StatusOK, "Contacts", paginateXero(filtered, page))
}

func (t *Twin) upsertContacts(w http.ResponseWriter, r *http.Request, tenantID string, allowUpdate bool) {
	inputs, err := decodeXeroBatch[Contact](r, "Contacts")
	if err != nil || len(inputs) == 0 {
		writeValidationError(w, "Invalid Contacts request payload")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	now := store.NowUTC()
	out := make([]Contact, 0, len(inputs))

	for _, in := range inputs {
		var existing Contact
		hasExisting := false
		if in.ContactID != "" {
			existing, hasExisting = getTenantRecord[Contact](r.Context(), t.repo, kindContact, tenantID, in.ContactID)
		}
		if hasExisting && !allowUpdate {
			writeValidationError(w, fmt.Sprintf("Contact %q already exists; use POST to update", in.ContactID))
			return
		}

		if hasExisting {
			updated := mergeContact(existing, in, now)
			if err := t.putTenantRecord(r.Context(), kindContact, tenantID, updated.ContactID, updated); err != nil {
				writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
				return
			}
			t.dispatchWebhookEventLocked(r.Context(), tenantID, "CONTACT", "UPDATE", updated.ContactID)
			out = append(out, updated)
			continue
		}

		if strings.TrimSpace(in.Name) == "" {
			writeValidationError(w, "Contact Name is required")
			return
		}
		c := in
		c.TenantID = tenantID
		if c.ContactID == "" {
			c.ContactID = store.NewUUIDv7()
		}
		if c.ContactStatus == "" {
			c.ContactStatus = "ACTIVE"
		}
		if c.DefaultCurrency == "" {
			c.DefaultCurrency = "USD"
		}
		c.UpdatedDateUTC = now
		if err := t.putTenantRecord(r.Context(), kindContact, tenantID, c.ContactID, c); err != nil {
			writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
			return
		}
		t.dispatchWebhookEventLocked(r.Context(), tenantID, "CONTACT", "CREATE", c.ContactID)
		out = append(out, c)
	}

	writeXeroEnvelope(w, http.StatusOK, "Contacts", out)
}

func (t *Twin) updateContactByID(w http.ResponseWriter, r *http.Request, tenantID, contactID string) {
	inputs, err := decodeXeroBatch[Contact](r, "Contacts")
	if err != nil || len(inputs) == 0 {
		writeValidationError(w, "Invalid Contact update payload")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	existing, ok := getTenantRecord[Contact](r.Context(), t.repo, kindContact, tenantID, contactID)
	if !ok {
		writeNotFound(w, fmt.Sprintf("Contact %q not found", contactID))
		return
	}

	updated := mergeContact(existing, inputs[0], store.NowUTC())
	if err := t.putTenantRecord(r.Context(), kindContact, tenantID, updated.ContactID, updated); err != nil {
		writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	t.dispatchWebhookEventLocked(r.Context(), tenantID, "CONTACT", "UPDATE", updated.ContactID)
	writeXeroEnvelope(w, http.StatusOK, "Contacts", []Contact{updated})
}

func mergeContact(existing, patch Contact, now string) Contact {
	c := existing
	if patch.Name != "" {
		c.Name = patch.Name
	}
	if patch.ContactNumber != "" {
		c.ContactNumber = patch.ContactNumber
	}
	if patch.AccountNumber != "" {
		c.AccountNumber = patch.AccountNumber
	}
	if patch.ContactStatus != "" {
		c.ContactStatus = strings.ToUpper(patch.ContactStatus)
	}
	if patch.FirstName != "" {
		c.FirstName = patch.FirstName
	}
	if patch.LastName != "" {
		c.LastName = patch.LastName
	}
	if patch.EmailAddress != "" {
		c.EmailAddress = patch.EmailAddress
	}
	if patch.TaxNumber != "" {
		c.TaxNumber = patch.TaxNumber
	}
	if patch.BankAccountDetails != "" {
		c.BankAccountDetails = patch.BankAccountDetails
	}
	if patch.DefaultCurrency != "" {
		c.DefaultCurrency = patch.DefaultCurrency
	}
	if patch.IsCustomer {
		c.IsCustomer = true
	}
	if patch.IsSupplier {
		c.IsSupplier = true
	}
	if len(patch.Addresses) > 0 {
		c.Addresses = patch.Addresses
	}
	if len(patch.Phones) > 0 {
		c.Phones = patch.Phones
	}
	c.UpdatedDateUTC = now
	return c
}

// -----------------------------------------------------------------------------
// Invoices (GET/POST/PUT /api.xro/2.0/Invoices, GET/POST /api.xro/2.0/Invoices/{InvoiceID})
// -----------------------------------------------------------------------------

func (t *Twin) handleInvoices(w http.ResponseWriter, r *http.Request, tenantID string, parts []string) {
	if len(parts) > 2 {
		writeNotFound(w, "Invalid Invoices path")
		return
	}

	if len(parts) == 2 {
		idOrNum := parts[1]
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			inv, ok := t.findInvoiceLocked(r.Context(), tenantID, idOrNum)
			t.mu.Unlock()
			if !ok {
				writeNotFound(w, fmt.Sprintf("Invoice %q not found", idOrNum))
				return
			}
			writeXeroEnvelope(w, http.StatusOK, "Invoices", []Invoice{inv})
		case http.MethodPost:
			t.updateInvoiceByID(w, r, tenantID, idOrNum)
		default:
			writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Supported methods: GET, POST")
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		t.listInvoices(w, r, tenantID)
	case http.MethodPost:
		t.upsertInvoices(w, r, tenantID, true)
	case http.MethodPut:
		t.upsertInvoices(w, r, tenantID, false)
	default:
		writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Supported methods: GET, POST, PUT")
	}
}

func (t *Twin) listInvoices(w http.ResponseWriter, r *http.Request, tenantID string) {
	t.mu.Lock()
	all := listTenantRecords[Invoice](r.Context(), t.repo, kindInvoice, tenantID)
	t.mu.Unlock()

	q := r.URL.Query()
	ids := parseCSVSet(q.Get("IDs"))
	statuses := parseCSVSet(q.Get("Statuses"))
	contactIDs := parseCSVSet(q.Get("ContactIDs"))
	invoiceNumbers := parseCSVSet(q.Get("InvoiceNumbers"))
	where := strings.TrimSpace(q.Get("where"))
	searchTerm := strings.ToLower(strings.TrimSpace(firstNonEmpty(q.Get("SearchTerm"), q.Get("searchTerm"))))

	filtered := make([]Invoice, 0, len(all))
	for _, inv := range all {
		if ids != nil && !ids[strings.ToLower(inv.InvoiceID)] {
			continue
		}
		if statuses != nil && !statuses[strings.ToLower(inv.Status)] {
			continue
		}
		if contactIDs != nil && !contactIDs[strings.ToLower(inv.Contact.ContactID)] {
			continue
		}
		if invoiceNumbers != nil && !invoiceNumbers[strings.ToLower(inv.InvoiceNumber)] {
			continue
		}
		if searchTerm != "" {
			haystack := strings.ToLower(inv.InvoiceNumber + " " + inv.Reference + " " + inv.Contact.Name)
			if !strings.Contains(haystack, searchTerm) {
				continue
			}
		}
		if where != "" && !matchesWhere(inv, where) {
			continue
		}
		filtered = append(filtered, inv)
	}

	sortRecordsByOrder(filtered, q.Get("order"))
	page := saasutil.IntQuery(r, "page", 0, 10000)
	writeXeroEnvelope(w, http.StatusOK, "Invoices", paginateXero(filtered, page))
}

func (t *Twin) upsertInvoices(w http.ResponseWriter, r *http.Request, tenantID string, allowUpdate bool) {
	inputs, err := decodeXeroBatch[Invoice](r, "Invoices")
	if err != nil || len(inputs) == 0 {
		writeValidationError(w, "Invalid Invoices request payload")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	now := store.NowUTC()
	out := make([]Invoice, 0, len(inputs))

	for _, in := range inputs {
		var existing Invoice
		hasExisting := false
		if in.InvoiceID != "" {
			existing, hasExisting = getTenantRecord[Invoice](r.Context(), t.repo, kindInvoice, tenantID, in.InvoiceID)
		}
		if hasExisting && !allowUpdate {
			writeValidationError(w, fmt.Sprintf("Invoice %q already exists; use POST to update", in.InvoiceID))
			return
		}

		if hasExisting {
			updated, valErr := t.applyInvoiceUpdateLocked(r.Context(), tenantID, existing, in, now)
			if valErr != "" {
				writeValidationError(w, valErr)
				return
			}
			if err := t.putTenantRecord(r.Context(), kindInvoice, tenantID, updated.InvoiceID, updated); err != nil {
				writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
				return
			}
			if existing.Status != "AUTHORISED" && updated.Status == "AUTHORISED" {
				t.recordInvoiceJournalLocked(r.Context(), tenantID, updated)
			}
			t.dispatchWebhookEventLocked(r.Context(), tenantID, "INVOICE", "UPDATE", updated.InvoiceID)
			out = append(out, updated)
			continue
		}

		inv, valErr := t.buildNewInvoiceLocked(r.Context(), tenantID, in, now)
		if valErr != "" {
			writeValidationError(w, valErr)
			return
		}
		if err := t.putTenantRecord(r.Context(), kindInvoice, tenantID, inv.InvoiceID, inv); err != nil {
			writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
			return
		}
		if inv.Status == "AUTHORISED" {
			t.recordInvoiceJournalLocked(r.Context(), tenantID, inv)
		}
		t.dispatchWebhookEventLocked(r.Context(), tenantID, "INVOICE", "CREATE", inv.InvoiceID)
		out = append(out, inv)
	}

	writeXeroEnvelope(w, http.StatusOK, "Invoices", out)
}

func (t *Twin) updateInvoiceByID(w http.ResponseWriter, r *http.Request, tenantID, idOrNum string) {
	inputs, err := decodeXeroBatch[Invoice](r, "Invoices")
	if err != nil || len(inputs) == 0 {
		writeValidationError(w, "Invalid Invoice update payload")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	existing, ok := t.findInvoiceLocked(r.Context(), tenantID, idOrNum)
	if !ok {
		writeNotFound(w, fmt.Sprintf("Invoice %q not found", idOrNum))
		return
	}

	updated, valErr := t.applyInvoiceUpdateLocked(r.Context(), tenantID, existing, inputs[0], store.NowUTC())
	if valErr != "" {
		writeValidationError(w, valErr)
		return
	}

	if err := t.putTenantRecord(r.Context(), kindInvoice, tenantID, updated.InvoiceID, updated); err != nil {
		writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	if existing.Status != "AUTHORISED" && updated.Status == "AUTHORISED" {
		t.recordInvoiceJournalLocked(r.Context(), tenantID, updated)
	}
	t.dispatchWebhookEventLocked(r.Context(), tenantID, "INVOICE", "UPDATE", updated.InvoiceID)
	writeXeroEnvelope(w, http.StatusOK, "Invoices", []Invoice{updated})
}

func (t *Twin) buildNewInvoiceLocked(ctx context.Context, tenantID string, in Invoice, now string) (Invoice, string) {
	invType := strings.ToUpper(strings.TrimSpace(in.Type))
	if invType == "" {
		invType = "ACCREC"
	}
	if invType != "ACCREC" && invType != "ACCPAY" {
		return Invoice{}, fmt.Sprintf("Invalid Invoice Type %q; must be ACCREC or ACCPAY", in.Type)
	}

	status := strings.ToUpper(strings.TrimSpace(in.Status))
	if status == "" {
		status = "DRAFT"
	}
	switch status {
	case "DRAFT", "SUBMITTED", "AUTHORISED":
		// Valid initial statuses
	default:
		return Invoice{}, fmt.Sprintf("Cannot create invoice directly in %q status; valid initial statuses are DRAFT, SUBMITTED, or AUTHORISED", status)
	}

	if strings.TrimSpace(in.Contact.ContactID) == "" && strings.TrimSpace(in.Contact.Name) == "" {
		return Invoice{}, "Invoice Contact (ContactID or Name) is required"
	}
	contactRef := t.resolveContactRefLocked(ctx, tenantID, in.Contact, now)

	inv := in
	inv.TenantID = tenantID
	if inv.InvoiceID == "" {
		inv.InvoiceID = store.NewUUIDv7()
	}
	inv.Type = invType
	inv.Status = status
	inv.Contact = contactRef
	if inv.InvoiceNumber == "" {
		inv.InvoiceNumber = t.nextInvoiceNumberLocked(ctx, tenantID)
	}
	if inv.Date == "" {
		inv.Date = time.Now().UTC().Format("2006-01-02")
	}
	if inv.DueDate == "" {
		inv.DueDate = time.Now().UTC().AddDate(0, 0, 30).Format("2006-01-02")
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
	for i := range inv.LineItems {
		if inv.LineItems[i].LineItemID == "" {
			inv.LineItems[i].LineItemID = store.NewUUIDv7()
		}
	}
	inv.LineItems, inv.SubTotal, inv.TotalTax, inv.Total = computeLineItems(inv.LineItems, inv.LineAmountTypes)
	inv.AmountPaid = 0
	inv.AmountCredited = 0
	inv.AmountDue = inv.Total
	inv.UpdatedDateUTC = now
	return inv, ""
}

func (t *Twin) applyInvoiceUpdateLocked(ctx context.Context, tenantID string, existing, patch Invoice, now string) (Invoice, string) {
	// Terminal states cannot be modified.
	switch existing.Status {
	case "PAID":
		return Invoice{}, "Invoice is PAID and cannot be modified"
	case "VOIDED":
		return Invoice{}, "Invoice is VOIDED and cannot be modified"
	case "DELETED":
		return Invoice{}, "Invoice is DELETED and cannot be modified"
	}

	nextStatus := existing.Status
	if strings.TrimSpace(patch.Status) != "" {
		nextStatus = strings.ToUpper(strings.TrimSpace(patch.Status))
	}

	if errMsg := validateInvoiceTransition(existing.Status, nextStatus, existing.AmountPaid); errMsg != "" {
		return Invoice{}, errMsg
	}

	inv := existing
	inv.Status = nextStatus
	if patch.Reference != "" {
		inv.Reference = patch.Reference
	}
	if patch.InvoiceNumber != "" {
		inv.InvoiceNumber = patch.InvoiceNumber
	}
	if patch.Date != "" {
		inv.Date = patch.Date
	}
	if patch.DueDate != "" {
		inv.DueDate = patch.DueDate
	}
	if patch.LineAmountTypes != "" {
		inv.LineAmountTypes = patch.LineAmountTypes
	}
	if patch.CurrencyCode != "" {
		inv.CurrencyCode = patch.CurrencyCode
	}
	if patch.CurrencyRate != 0 {
		inv.CurrencyRate = patch.CurrencyRate
	}
	if patch.Contact.ContactID != "" || patch.Contact.Name != "" {
		inv.Contact = t.resolveContactRefLocked(ctx, tenantID, patch.Contact, now)
	}
	if len(patch.LineItems) > 0 {
		for i := range patch.LineItems {
			if patch.LineItems[i].LineItemID == "" {
				patch.LineItems[i].LineItemID = store.NewUUIDv7()
			}
		}
		inv.LineItems, inv.SubTotal, inv.TotalTax, inv.Total = computeLineItems(patch.LineItems, inv.LineAmountTypes)
	}

	if inv.Status == "VOIDED" || inv.Status == "DELETED" {
		inv.AmountDue = 0
	} else {
		inv.AmountDue = round2(inv.Total - inv.AmountPaid - inv.AmountCredited)
		if inv.AmountDue < 0 {
			inv.AmountDue = 0
		}
	}
	inv.UpdatedDateUTC = now
	return inv, ""
}

// validateInvoiceTransition enforces Xero's Invoice status lifecycle:
// DRAFT -> SUBMITTED -> AUTHORISED -> PAID (via Payment) / VOIDED (if unpaid).
// DRAFT/SUBMITTED may also be DELETED or promoted directly to AUTHORISED.
func validateInvoiceTransition(from, to string, amountPaid float64) string {
	if from == to {
		return ""
	}
	switch from {
	case "DRAFT":
		switch to {
		case "SUBMITTED", "AUTHORISED", "DELETED":
			return ""
		case "PAID":
			return "Invoice cannot transition directly from DRAFT to PAID; authorise and record a Payment instead"
		case "VOIDED":
			return "DRAFT invoices cannot be VOIDED; transition to DELETED or authorise first"
		default:
			return fmt.Sprintf("Invalid invoice status %q", to)
		}
	case "SUBMITTED":
		switch to {
		case "DRAFT", "AUTHORISED", "DELETED":
			return ""
		case "PAID":
			return "Invoice cannot transition directly from SUBMITTED to PAID; authorise and record a Payment instead"
		case "VOIDED":
			return "SUBMITTED invoices cannot be VOIDED; transition to DELETED or authorise first"
		default:
			return fmt.Sprintf("Invalid invoice status %q", to)
		}
	case "AUTHORISED":
		switch to {
		case "VOIDED":
			if amountPaid > 0 {
				return "Cannot void an AUTHORISED invoice that already has payments applied"
			}
			return ""
		case "PAID":
			return "Invoice cannot be set to PAID directly; record a Payment against this invoice instead"
		case "DRAFT", "SUBMITTED", "DELETED":
			return fmt.Sprintf("AUTHORISED invoice cannot transition to %s", to)
		default:
			return fmt.Sprintf("Invalid invoice status %q", to)
		}
	default:
		return fmt.Sprintf("Invoice in %s status cannot transition to %s", from, to)
	}
}

func (t *Twin) findInvoiceLocked(ctx context.Context, tenantID, idOrNum string) (Invoice, bool) {
	if inv, ok := getTenantRecord[Invoice](ctx, t.repo, kindInvoice, tenantID, idOrNum); ok {
		return inv, true
	}
	for _, inv := range listTenantRecords[Invoice](ctx, t.repo, kindInvoice, tenantID) {
		if strings.EqualFold(inv.InvoiceNumber, idOrNum) {
			return inv, true
		}
	}
	return Invoice{}, false
}

func (t *Twin) nextInvoiceNumberLocked(ctx context.Context, tenantID string) string {
	all := listTenantRecords[Invoice](ctx, t.repo, kindInvoice, tenantID)
	return fmt.Sprintf("INV-%04d", len(all)+1)
}

func (t *Twin) resolveContactRefLocked(ctx context.Context, tenantID string, ref ContactRef, now string) ContactRef {
	if ref.ContactID != "" {
		if c, ok := getTenantRecord[Contact](ctx, t.repo, kindContact, tenantID, ref.ContactID); ok {
			return ContactRef{ContactID: c.ContactID, Name: c.Name, EmailAddress: c.EmailAddress}
		}
	}
	if ref.Name != "" {
		for _, c := range listTenantRecords[Contact](ctx, t.repo, kindContact, tenantID) {
			if strings.EqualFold(c.Name, ref.Name) {
				return ContactRef{ContactID: c.ContactID, Name: c.Name, EmailAddress: c.EmailAddress}
			}
		}
		// Auto-create contact when referenced by Name, matching Xero API behavior.
		newContact := Contact{
			TenantID:        tenantID,
			ContactID:       firstNonEmpty(ref.ContactID, store.NewUUIDv7()),
			ContactStatus:   "ACTIVE",
			Name:            ref.Name,
			EmailAddress:    ref.EmailAddress,
			DefaultCurrency: "USD",
			UpdatedDateUTC:  now,
		}
		_ = t.putTenantRecord(ctx, kindContact, tenantID, newContact.ContactID, newContact)
		return ContactRef{ContactID: newContact.ContactID, Name: newContact.Name, EmailAddress: newContact.EmailAddress}
	}
	return ref
}

// -----------------------------------------------------------------------------
// Payments (GET/POST/PUT /api.xro/2.0/Payments, GET/POST /api.xro/2.0/Payments/{PaymentID})
// -----------------------------------------------------------------------------

func (t *Twin) handlePayments(w http.ResponseWriter, r *http.Request, tenantID string, parts []string) {
	if len(parts) > 2 {
		writeNotFound(w, "Invalid Payments path")
		return
	}

	if len(parts) == 2 {
		paymentID := parts[1]
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			p, ok := getTenantRecord[Payment](r.Context(), t.repo, kindPayment, tenantID, paymentID)
			t.mu.Unlock()
			if !ok {
				writeNotFound(w, fmt.Sprintf("Payment %q not found", paymentID))
				return
			}
			writeXeroEnvelope(w, http.StatusOK, "Payments", []Payment{p})
		case http.MethodPost:
			t.updatePaymentByID(w, r, tenantID, paymentID)
		default:
			writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Supported methods: GET, POST")
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		t.listPayments(w, r, tenantID)
	case http.MethodPost, http.MethodPut:
		t.createPayments(w, r, tenantID)
	default:
		writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Supported methods: GET, POST, PUT")
	}
}

func (t *Twin) listPayments(w http.ResponseWriter, r *http.Request, tenantID string) {
	t.mu.Lock()
	all := listTenantRecords[Payment](r.Context(), t.repo, kindPayment, tenantID)
	t.mu.Unlock()

	q := r.URL.Query()
	where := strings.TrimSpace(q.Get("where"))
	filtered := make([]Payment, 0, len(all))
	for _, p := range all {
		if where != "" && !matchesWhere(p, where) {
			continue
		}
		filtered = append(filtered, p)
	}
	sortRecordsByOrder(filtered, q.Get("order"))
	page := saasutil.IntQuery(r, "page", 0, 10000)
	writeXeroEnvelope(w, http.StatusOK, "Payments", paginateXero(filtered, page))
}

func (t *Twin) createPayments(w http.ResponseWriter, r *http.Request, tenantID string) {
	inputs, err := decodeXeroBatch[Payment](r, "Payments")
	if err != nil || len(inputs) == 0 {
		writeValidationError(w, "Invalid Payments request payload")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	now := store.NowUTC()
	out := make([]Payment, 0, len(inputs))

	for _, in := range inputs {
		invKey := firstNonEmpty(in.Invoice.InvoiceID, in.Invoice.InvoiceNumber)
		if invKey == "" {
			writeValidationError(w, "Payment must specify Invoice.InvoiceID or Invoice.InvoiceNumber")
			return
		}
		inv, ok := t.findInvoiceLocked(r.Context(), tenantID, invKey)
		if !ok {
			writeValidationError(w, fmt.Sprintf("Invoice %q not found", invKey))
			return
		}
		if inv.Status != "AUTHORISED" {
			writeValidationError(w, fmt.Sprintf("Payments can only be applied to AUTHORISED invoices (current status: %s)", inv.Status))
			return
		}
		if in.Amount <= 0 {
			writeValidationError(w, "Payment Amount must be greater than zero")
			return
		}
		if in.Amount > inv.AmountDue+0.005 {
			writeValidationError(w, fmt.Sprintf("Payment amount %.2f exceeds invoice AmountDue %.2f", in.Amount, inv.AmountDue))
			return
		}

		acctRef := t.resolveAccountRefLocked(r.Context(), tenantID, in.Account)
		p := Payment{
			TenantID:  tenantID,
			PaymentID: firstNonEmpty(in.PaymentID, store.NewUUIDv7()),
			Invoice: InvoiceRef{
				InvoiceID:     inv.InvoiceID,
				InvoiceNumber: inv.InvoiceNumber,
				Type:          inv.Type,
				Contact:       inv.Contact,
			},
			Account:      acctRef,
			Date:         firstNonEmpty(in.Date, time.Now().UTC().Format("2006-01-02")),
			Amount:       round2(in.Amount),
			CurrencyRate: in.CurrencyRate,
			Reference:    in.Reference,
			Status:       "AUTHORISED",
			IsReconciled: in.IsReconciled,
			UpdatedDateUTC: now,
		}
		if p.CurrencyRate == 0 {
			p.CurrencyRate = 1.0
		}
		if inv.Type == "ACCPAY" {
			p.PaymentType = "ACCPAYPAYMENT"
		} else {
			p.PaymentType = "ACCRECPAYMENT"
		}

		// Update Invoice balances and transition to PAID when settled.
		inv.AmountPaid = round2(inv.AmountPaid + p.Amount)
		inv.AmountDue = round2(inv.Total - inv.AmountPaid - inv.AmountCredited)
		if inv.AmountDue <= 0.005 {
			inv.AmountDue = 0
			inv.Status = "PAID"
			inv.FullyPaidOnDate = p.Date
		}
		inv.Payments = append(inv.Payments, PaymentSummary{
			PaymentID:    p.PaymentID,
			Date:         p.Date,
			Amount:       p.Amount,
			Reference:    p.Reference,
			CurrencyRate: p.CurrencyRate,
		})
		inv.UpdatedDateUTC = now

		if err := t.putTenantRecord(r.Context(), kindPayment, tenantID, p.PaymentID, p); err != nil {
			writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
			return
		}
		if err := t.putTenantRecord(r.Context(), kindInvoice, tenantID, inv.InvoiceID, inv); err != nil {
			writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
			return
		}

		t.recordPaymentJournalLocked(r.Context(), tenantID, p, inv)
		t.dispatchWebhookEventLocked(r.Context(), tenantID, "INVOICE", "UPDATE", inv.InvoiceID)
		out = append(out, p)
	}

	writeXeroEnvelope(w, http.StatusOK, "Payments", out)
}

func (t *Twin) updatePaymentByID(w http.ResponseWriter, r *http.Request, tenantID, paymentID string) {
	inputs, err := decodeXeroBatch[Payment](r, "Payments")
	if err != nil || len(inputs) == 0 {
		writeValidationError(w, "Invalid Payment update payload")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	existing, ok := getTenantRecord[Payment](r.Context(), t.repo, kindPayment, tenantID, paymentID)
	if !ok {
		writeNotFound(w, fmt.Sprintf("Payment %q not found", paymentID))
		return
	}

	patch := inputs[0]
	wantStatus := strings.ToUpper(strings.TrimSpace(patch.Status))
	if wantStatus == "" {
		writeValidationError(w, "Status is required when updating a Payment (use DELETED to reverse)")
		return
	}
	if wantStatus != "DELETED" {
		writeValidationError(w, fmt.Sprintf("Unsupported Payment status update %q; only DELETED is allowed", wantStatus))
		return
	}
	if existing.Status == "DELETED" {
		writeValidationError(w, "Payment is already DELETED")
		return
	}

	now := store.NowUTC()
	existing.Status = "DELETED"
	existing.UpdatedDateUTC = now
	if err := t.putTenantRecord(r.Context(), kindPayment, tenantID, existing.PaymentID, existing); err != nil {
		writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	// Reverse payment effect on the associated invoice.
	if inv, found := getTenantRecord[Invoice](r.Context(), t.repo, kindInvoice, tenantID, existing.Invoice.InvoiceID); found {
		inv.AmountPaid = round2(math.Max(0, inv.AmountPaid-existing.Amount))
		inv.AmountDue = round2(math.Max(0, inv.Total-inv.AmountPaid-inv.AmountCredited))
		if inv.Status == "PAID" && inv.AmountDue > 0 {
			inv.Status = "AUTHORISED"
			inv.FullyPaidOnDate = ""
		}
		kept := make([]PaymentSummary, 0, len(inv.Payments))
		for _, ps := range inv.Payments {
			if ps.PaymentID != existing.PaymentID {
				kept = append(kept, ps)
			}
		}
		inv.Payments = kept
		inv.UpdatedDateUTC = now
		_ = t.putTenantRecord(r.Context(), kindInvoice, tenantID, inv.InvoiceID, inv)
		t.dispatchWebhookEventLocked(r.Context(), tenantID, "INVOICE", "UPDATE", inv.InvoiceID)
	}

	writeXeroEnvelope(w, http.StatusOK, "Payments", []Payment{existing})
}

// -----------------------------------------------------------------------------
// Accounts (GET/POST/PUT /api.xro/2.0/Accounts, GET/POST/DELETE /api.xro/2.0/Accounts/{AccountID})
// -----------------------------------------------------------------------------

func (t *Twin) handleAccounts(w http.ResponseWriter, r *http.Request, tenantID string, parts []string) {
	if len(parts) > 2 {
		writeNotFound(w, "Invalid Accounts path")
		return
	}

	if len(parts) == 2 {
		acctID := parts[1]
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			acct, ok := t.findAccountLocked(r.Context(), tenantID, acctID)
			t.mu.Unlock()
			if !ok {
				writeNotFound(w, fmt.Sprintf("Account %q not found", acctID))
				return
			}
			writeXeroEnvelope(w, http.StatusOK, "Accounts", []Account{acct})
		case http.MethodPost:
			t.updateAccountByID(w, r, tenantID, acctID)
		case http.MethodDelete:
			t.deleteAccountByID(w, r, tenantID, acctID)
		default:
			writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Supported methods: GET, POST, DELETE")
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		t.listAccounts(w, r, tenantID)
	case http.MethodPost:
		t.upsertAccounts(w, r, tenantID, true)
	case http.MethodPut:
		t.upsertAccounts(w, r, tenantID, false)
	default:
		writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Supported methods: GET, POST, PUT")
	}
}

func (t *Twin) listAccountsLocked(ctx context.Context, tenantID string) []Account {
	stored := listTenantRecords[Account](ctx, t.repo, kindAccount, tenantID)
	seenID := make(map[string]bool, len(stored))
	seenCode := make(map[string]bool, len(stored))
	for _, a := range stored {
		seenID[a.AccountID] = true
		seenCode[strings.ToLower(a.Code)] = true
	}

	out := append([]Account(nil), stored...)
	if tenantID == DefaultTenantID {
		for _, def := range defaultAccounts(tenantID) {
			if seenID[def.AccountID] || seenCode[strings.ToLower(def.Code)] {
				continue
			}
			var del map[string]bool
			if err := t.repo.Get(ctx, kindDeletedAccount, tenantKey(tenantID, def.AccountID), &del); err == nil {
				continue
			}
			out = append(out, def)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}

func (t *Twin) findAccountLocked(ctx context.Context, tenantID, idOrCode string) (Account, bool) {
	for _, a := range t.listAccountsLocked(ctx, tenantID) {
		if a.AccountID == idOrCode || strings.EqualFold(a.Code, idOrCode) {
			return a, true
		}
	}
	return Account{}, false
}

func (t *Twin) resolveAccountRefLocked(ctx context.Context, tenantID string, ref AccountRef) AccountRef {
	key := firstNonEmpty(ref.AccountID, ref.Code)
	if key != "" {
		if a, ok := t.findAccountLocked(ctx, tenantID, key); ok {
			return AccountRef{AccountID: a.AccountID, Code: a.Code, Name: a.Name}
		}
		return ref
	}
	// Default to bank account 090 if present.
	if a, ok := t.findAccountLocked(ctx, tenantID, "090"); ok {
		return AccountRef{AccountID: a.AccountID, Code: a.Code, Name: a.Name}
	}
	return AccountRef{Code: "090", Name: "Business Bank Account"}
}

func (t *Twin) listAccounts(w http.ResponseWriter, r *http.Request, tenantID string) {
	t.mu.Lock()
	all := t.listAccountsLocked(r.Context(), tenantID)
	t.mu.Unlock()

	q := r.URL.Query()
	where := strings.TrimSpace(q.Get("where"))
	filtered := make([]Account, 0, len(all))
	for _, a := range all {
		if where != "" && !matchesWhere(a, where) {
			continue
		}
		filtered = append(filtered, a)
	}
	sortRecordsByOrder(filtered, q.Get("order"))
	writeXeroEnvelope(w, http.StatusOK, "Accounts", filtered)
}

func (t *Twin) upsertAccounts(w http.ResponseWriter, r *http.Request, tenantID string, allowUpdate bool) {
	inputs, err := decodeXeroBatch[Account](r, "Accounts")
	if err != nil || len(inputs) == 0 {
		writeValidationError(w, "Invalid Accounts request payload")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	now := store.NowUTC()
	out := make([]Account, 0, len(inputs))

	for _, in := range inputs {
		var existing Account
		hasExisting := false
		if in.AccountID != "" {
			existing, hasExisting = t.findAccountLocked(r.Context(), tenantID, in.AccountID)
		}
		if hasExisting && !allowUpdate {
			writeValidationError(w, fmt.Sprintf("Account %q already exists; use POST to update", in.AccountID))
			return
		}
		if hasExisting {
			updated := mergeAccount(existing, in, now)
			if err := t.putTenantRecord(r.Context(), kindAccount, tenantID, updated.AccountID, updated); err != nil {
				writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
				return
			}
			out = append(out, updated)
			continue
		}

		if strings.TrimSpace(in.Code) == "" || strings.TrimSpace(in.Name) == "" {
			writeValidationError(w, "Account Code and Name are required")
			return
		}
		if _, dup := t.findAccountLocked(r.Context(), tenantID, in.Code); dup {
			writeValidationError(w, fmt.Sprintf("Account with Code %q already exists", in.Code))
			return
		}
		a := in
		a.TenantID = tenantID
		if a.AccountID == "" {
			a.AccountID = store.NewUUIDv7()
		}
		if a.Type == "" {
			a.Type = "EXPENSE"
		}
		a.Type = strings.ToUpper(a.Type)
		if a.Class == "" {
			a.Class = accountClassForType(a.Type)
		}
		if a.Status == "" {
			a.Status = "ACTIVE"
		}
		a.UpdatedDateUTC = now
		if err := t.putTenantRecord(r.Context(), kindAccount, tenantID, a.AccountID, a); err != nil {
			writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
			return
		}
		out = append(out, a)
	}

	writeXeroEnvelope(w, http.StatusOK, "Accounts", out)
}

func (t *Twin) updateAccountByID(w http.ResponseWriter, r *http.Request, tenantID, acctID string) {
	inputs, err := decodeXeroBatch[Account](r, "Accounts")
	if err != nil || len(inputs) == 0 {
		writeValidationError(w, "Invalid Account update payload")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	existing, ok := t.findAccountLocked(r.Context(), tenantID, acctID)
	if !ok {
		writeNotFound(w, fmt.Sprintf("Account %q not found", acctID))
		return
	}
	updated := mergeAccount(existing, inputs[0], store.NowUTC())
	if err := t.putTenantRecord(r.Context(), kindAccount, tenantID, updated.AccountID, updated); err != nil {
		writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	writeXeroEnvelope(w, http.StatusOK, "Accounts", []Account{updated})
}

func (t *Twin) deleteAccountByID(w http.ResponseWriter, r *http.Request, tenantID, acctID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	existing, ok := t.findAccountLocked(r.Context(), tenantID, acctID)
	if !ok {
		writeNotFound(w, fmt.Sprintf("Account %q not found", acctID))
		return
	}
	_, _ = t.repo.Delete(r.Context(), kindAccount, tenantKey(tenantID, existing.AccountID))
	_ = t.repo.Put(r.Context(), kindDeletedAccount, tenantKey(tenantID, existing.AccountID), map[string]bool{"deleted": true})
	existing.Status = "DELETED"
	writeXeroEnvelope(w, http.StatusOK, "Accounts", []Account{existing})
}

func mergeAccount(existing, patch Account, now string) Account {
	a := existing
	if patch.Code != "" {
		a.Code = patch.Code
	}
	if patch.Name != "" {
		a.Name = patch.Name
	}
	if patch.Type != "" {
		a.Type = strings.ToUpper(patch.Type)
		a.Class = accountClassForType(a.Type)
	}
	if patch.Status != "" {
		a.Status = strings.ToUpper(patch.Status)
	}
	if patch.Description != "" {
		a.Description = patch.Description
	}
	if patch.TaxType != "" {
		a.TaxType = patch.TaxType
	}
	if patch.EnablePaymentsToAccount {
		a.EnablePaymentsToAccount = true
	}
	a.UpdatedDateUTC = now
	return a
}

func accountClassForType(acctType string) string {
	switch strings.ToUpper(acctType) {
	case "BANK", "CURRENT", "FIXED", "INVENTORY", "NONCURRENT", "PREPAYMENT":
		return "ASSET"
	case "EQUITY":
		return "EQUITY"
	case "DEPRECIATN", "DIRECTCOSTS", "EXPENSE", "OVERHEADS", "SUPERANNUATIONEXPENSE", "WAGESEXPENSE":
		return "EXPENSE"
	case "CURRLIAB", "LIABILITY", "TERMLIAB", "PAYGLIABILITY", "SUPERANNUATIONLIABILITY":
		return "LIABILITY"
	case "OTHERINCOME", "REVENUE", "SALES":
		return "REVENUE"
	default:
		return "EXPENSE"
	}
}

// -----------------------------------------------------------------------------
// Items (GET/POST/PUT /api.xro/2.0/Items, GET/POST/DELETE /api.xro/2.0/Items/{ItemID})
// -----------------------------------------------------------------------------

func (t *Twin) handleItems(w http.ResponseWriter, r *http.Request, tenantID string, parts []string) {
	if len(parts) > 2 {
		writeNotFound(w, "Invalid Items path")
		return
	}

	if len(parts) == 2 {
		idOrCode := parts[1]
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			item, ok := t.findItemLocked(r.Context(), tenantID, idOrCode)
			t.mu.Unlock()
			if !ok {
				writeNotFound(w, fmt.Sprintf("Item %q not found", idOrCode))
				return
			}
			writeXeroEnvelope(w, http.StatusOK, "Items", []Item{item})
		case http.MethodPost:
			t.updateItemByID(w, r, tenantID, idOrCode)
		case http.MethodDelete:
			t.mu.Lock()
			item, ok := t.findItemLocked(r.Context(), tenantID, idOrCode)
			if ok {
				_, _ = t.repo.Delete(r.Context(), kindItem, tenantKey(tenantID, item.ItemID))
			}
			t.mu.Unlock()
			if !ok {
				writeNotFound(w, fmt.Sprintf("Item %q not found", idOrCode))
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Supported methods: GET, POST, DELETE")
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		t.listItems(w, r, tenantID)
	case http.MethodPost:
		t.upsertItems(w, r, tenantID, true)
	case http.MethodPut:
		t.upsertItems(w, r, tenantID, false)
	default:
		writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Supported methods: GET, POST, PUT")
	}
}

func (t *Twin) findItemLocked(ctx context.Context, tenantID, idOrCode string) (Item, bool) {
	if item, ok := getTenantRecord[Item](ctx, t.repo, kindItem, tenantID, idOrCode); ok {
		return item, true
	}
	for _, it := range listTenantRecords[Item](ctx, t.repo, kindItem, tenantID) {
		if strings.EqualFold(it.Code, idOrCode) {
			return it, true
		}
	}
	return Item{}, false
}

func (t *Twin) listItems(w http.ResponseWriter, r *http.Request, tenantID string) {
	t.mu.Lock()
	all := listTenantRecords[Item](r.Context(), t.repo, kindItem, tenantID)
	t.mu.Unlock()

	q := r.URL.Query()
	where := strings.TrimSpace(q.Get("where"))
	filtered := make([]Item, 0, len(all))
	for _, it := range all {
		if where != "" && !matchesWhere(it, where) {
			continue
		}
		filtered = append(filtered, it)
	}
	sortRecordsByOrder(filtered, q.Get("order"))
	writeXeroEnvelope(w, http.StatusOK, "Items", filtered)
}

func (t *Twin) upsertItems(w http.ResponseWriter, r *http.Request, tenantID string, allowUpdate bool) {
	inputs, err := decodeXeroBatch[Item](r, "Items")
	if err != nil || len(inputs) == 0 {
		writeValidationError(w, "Invalid Items request payload")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	now := store.NowUTC()
	out := make([]Item, 0, len(inputs))

	for _, in := range inputs {
		var existing Item
		hasExisting := false
		if in.ItemID != "" {
			existing, hasExisting = getTenantRecord[Item](r.Context(), t.repo, kindItem, tenantID, in.ItemID)
		} else if in.Code != "" {
			existing, hasExisting = t.findItemLocked(r.Context(), tenantID, in.Code)
		}
		if hasExisting && !allowUpdate {
			writeValidationError(w, fmt.Sprintf("Item %q already exists; use POST to update", firstNonEmpty(in.ItemID, in.Code)))
			return
		}
		if hasExisting {
			updated := mergeItem(existing, in, now)
			if err := t.putTenantRecord(r.Context(), kindItem, tenantID, updated.ItemID, updated); err != nil {
				writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
				return
			}
			out = append(out, updated)
			continue
		}

		if strings.TrimSpace(in.Code) == "" {
			writeValidationError(w, "Item Code is required")
			return
		}
		it := in
		it.TenantID = tenantID
		if it.ItemID == "" {
			it.ItemID = store.NewUUIDv7()
		}
		if it.SalesDetails != nil && !it.IsSold {
			it.IsSold = true
		}
		if it.PurchaseDetails != nil && !it.IsPurchased {
			it.IsPurchased = true
		}
		it.UpdatedDateUTC = now
		if err := t.putTenantRecord(r.Context(), kindItem, tenantID, it.ItemID, it); err != nil {
			writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
			return
		}
		out = append(out, it)
	}

	writeXeroEnvelope(w, http.StatusOK, "Items", out)
}

func (t *Twin) updateItemByID(w http.ResponseWriter, r *http.Request, tenantID, idOrCode string) {
	inputs, err := decodeXeroBatch[Item](r, "Items")
	if err != nil || len(inputs) == 0 {
		writeValidationError(w, "Invalid Item update payload")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	existing, ok := t.findItemLocked(r.Context(), tenantID, idOrCode)
	if !ok {
		writeNotFound(w, fmt.Sprintf("Item %q not found", idOrCode))
		return
	}
	updated := mergeItem(existing, inputs[0], store.NowUTC())
	if err := t.putTenantRecord(r.Context(), kindItem, tenantID, updated.ItemID, updated); err != nil {
		writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	writeXeroEnvelope(w, http.StatusOK, "Items", []Item{updated})
}

func mergeItem(existing, patch Item, now string) Item {
	it := existing
	if patch.Code != "" {
		it.Code = patch.Code
	}
	if patch.Name != "" {
		it.Name = patch.Name
	}
	if patch.Description != "" {
		it.Description = patch.Description
	}
	if patch.PurchaseDescription != "" {
		it.PurchaseDescription = patch.PurchaseDescription
	}
	if patch.PurchaseDetails != nil {
		it.PurchaseDetails = patch.PurchaseDetails
		it.IsPurchased = true
	}
	if patch.SalesDetails != nil {
		it.SalesDetails = patch.SalesDetails
		it.IsSold = true
	}
	if patch.IsSold {
		it.IsSold = true
	}
	if patch.IsPurchased {
		it.IsPurchased = true
	}
	if patch.QuantityOnHand != 0 {
		it.QuantityOnHand = patch.QuantityOnHand
	}
	it.UpdatedDateUTC = now
	return it
}

// -----------------------------------------------------------------------------
// BankTransactions (GET/POST/PUT /api.xro/2.0/BankTransactions)
// -----------------------------------------------------------------------------

func (t *Twin) handleBankTransactions(w http.ResponseWriter, r *http.Request, tenantID string, parts []string) {
	if len(parts) > 2 {
		writeNotFound(w, "Invalid BankTransactions path")
		return
	}

	if len(parts) == 2 {
		btID := parts[1]
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			bt, ok := getTenantRecord[BankTransaction](r.Context(), t.repo, kindBankTransaction, tenantID, btID)
			t.mu.Unlock()
			if !ok {
				writeNotFound(w, fmt.Sprintf("BankTransaction %q not found", btID))
				return
			}
			writeXeroEnvelope(w, http.StatusOK, "BankTransactions", []BankTransaction{bt})
		case http.MethodPost:
			t.updateBankTransactionByID(w, r, tenantID, btID)
		default:
			writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Supported methods: GET, POST")
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		t.listBankTransactions(w, r, tenantID)
	case http.MethodPost:
		t.upsertBankTransactions(w, r, tenantID, true)
	case http.MethodPut:
		t.upsertBankTransactions(w, r, tenantID, false)
	default:
		writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Supported methods: GET, POST, PUT")
	}
}

func (t *Twin) listBankTransactions(w http.ResponseWriter, r *http.Request, tenantID string) {
	t.mu.Lock()
	all := listTenantRecords[BankTransaction](r.Context(), t.repo, kindBankTransaction, tenantID)
	t.mu.Unlock()

	q := r.URL.Query()
	where := strings.TrimSpace(q.Get("where"))
	filtered := make([]BankTransaction, 0, len(all))
	for _, bt := range all {
		if where != "" && !matchesWhere(bt, where) {
			continue
		}
		filtered = append(filtered, bt)
	}
	sortRecordsByOrder(filtered, q.Get("order"))
	page := saasutil.IntQuery(r, "page", 0, 10000)
	writeXeroEnvelope(w, http.StatusOK, "BankTransactions", paginateXero(filtered, page))
}

func (t *Twin) upsertBankTransactions(w http.ResponseWriter, r *http.Request, tenantID string, allowUpdate bool) {
	inputs, err := decodeXeroBatch[BankTransaction](r, "BankTransactions")
	if err != nil || len(inputs) == 0 {
		writeValidationError(w, "Invalid BankTransactions request payload")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	now := store.NowUTC()
	out := make([]BankTransaction, 0, len(inputs))

	for _, in := range inputs {
		var existing BankTransaction
		hasExisting := false
		if in.BankTransactionID != "" {
			existing, hasExisting = getTenantRecord[BankTransaction](r.Context(), t.repo, kindBankTransaction, tenantID, in.BankTransactionID)
		}
		if hasExisting && !allowUpdate {
			writeValidationError(w, fmt.Sprintf("BankTransaction %q already exists; use POST to update", in.BankTransactionID))
			return
		}
		if hasExisting {
			updated := mergeBankTransaction(existing, in, now)
			if err := t.putTenantRecord(r.Context(), kindBankTransaction, tenantID, updated.BankTransactionID, updated); err != nil {
				writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
				return
			}
			out = append(out, updated)
			continue
		}

		if len(in.LineItems) == 0 {
			writeValidationError(w, "BankTransaction requires at least one LineItem")
			return
		}
		bt := in
		bt.TenantID = tenantID
		if bt.BankTransactionID == "" {
			bt.BankTransactionID = store.NewUUIDv7()
		}
		if bt.Type == "" {
			bt.Type = "SPEND"
		}
		bt.Type = strings.ToUpper(bt.Type)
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
		bt.BankAccount = t.resolveAccountRefLocked(r.Context(), tenantID, bt.BankAccount)
		if bt.Contact.ContactID != "" || bt.Contact.Name != "" {
			bt.Contact = t.resolveContactRefLocked(r.Context(), tenantID, bt.Contact, now)
		}
		for i := range bt.LineItems {
			if bt.LineItems[i].LineItemID == "" {
				bt.LineItems[i].LineItemID = store.NewUUIDv7()
			}
		}
		bt.LineItems, bt.SubTotal, bt.TotalTax, bt.Total = computeLineItems(bt.LineItems, bt.LineAmountTypes)
		bt.UpdatedDateUTC = now

		if err := t.putTenantRecord(r.Context(), kindBankTransaction, tenantID, bt.BankTransactionID, bt); err != nil {
			writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
			return
		}
		t.recordBankTxJournalLocked(r.Context(), tenantID, bt)
		out = append(out, bt)
	}

	writeXeroEnvelope(w, http.StatusOK, "BankTransactions", out)
}

func (t *Twin) updateBankTransactionByID(w http.ResponseWriter, r *http.Request, tenantID, btID string) {
	inputs, err := decodeXeroBatch[BankTransaction](r, "BankTransactions")
	if err != nil || len(inputs) == 0 {
		writeValidationError(w, "Invalid BankTransaction update payload")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	existing, ok := getTenantRecord[BankTransaction](r.Context(), t.repo, kindBankTransaction, tenantID, btID)
	if !ok {
		writeNotFound(w, fmt.Sprintf("BankTransaction %q not found", btID))
		return
	}
	updated := mergeBankTransaction(existing, inputs[0], store.NowUTC())
	if err := t.putTenantRecord(r.Context(), kindBankTransaction, tenantID, updated.BankTransactionID, updated); err != nil {
		writeProblemError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	writeXeroEnvelope(w, http.StatusOK, "BankTransactions", []BankTransaction{updated})
}

func mergeBankTransaction(existing, patch BankTransaction, now string) BankTransaction {
	bt := existing
	if patch.Status != "" {
		bt.Status = strings.ToUpper(patch.Status)
	}
	if patch.Reference != "" {
		bt.Reference = patch.Reference
	}
	if patch.Date != "" {
		bt.Date = patch.Date
	}
	if patch.IsReconciled {
		bt.IsReconciled = true
	}
	if len(patch.LineItems) > 0 {
		for i := range patch.LineItems {
			if patch.LineItems[i].LineItemID == "" {
				patch.LineItems[i].LineItemID = store.NewUUIDv7()
			}
		}
		bt.LineItems, bt.SubTotal, bt.TotalTax, bt.Total = computeLineItems(patch.LineItems, bt.LineAmountTypes)
	}
	bt.UpdatedDateUTC = now
	return bt
}

// -----------------------------------------------------------------------------
// Journals (GET /api.xro/2.0/Journals, GET /api.xro/2.0/Journals/{JournalID})
// -----------------------------------------------------------------------------

func (t *Twin) handleJournals(w http.ResponseWriter, r *http.Request, tenantID string, parts []string) {
	if len(parts) > 2 {
		writeNotFound(w, "Invalid Journals path")
		return
	}
	if r.Method != http.MethodGet {
		writeProblemError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Journals are read-only (GET only)")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if len(parts) == 2 {
		idOrNum := parts[1]
		if j, ok := getTenantRecord[Journal](r.Context(), t.repo, kindJournal, tenantID, idOrNum); ok {
			writeXeroEnvelope(w, http.StatusOK, "Journals", []Journal{j})
			return
		}
		if num, err := strconv.Atoi(idOrNum); err == nil {
			for _, j := range listTenantRecords[Journal](r.Context(), t.repo, kindJournal, tenantID) {
				if j.JournalNumber == num {
					writeXeroEnvelope(w, http.StatusOK, "Journals", []Journal{j})
					return
				}
			}
		}
		writeNotFound(w, fmt.Sprintf("Journal %q not found", idOrNum))
		return
	}

	all := listTenantRecords[Journal](r.Context(), t.repo, kindJournal, tenantID)
	sort.Slice(all, func(i, j int) bool { return all[i].JournalNumber < all[j].JournalNumber })

	q := r.URL.Query()
	offset := saasutil.IntQuery(r, "offset", 0, 1000000)
	paymentsOnly := strings.EqualFold(q.Get("paymentsOnly"), "true")

	filtered := make([]Journal, 0, len(all))
	for _, j := range all {
		if offset > 0 && j.JournalNumber <= offset {
			continue
		}
		if paymentsOnly && !strings.Contains(strings.ToUpper(j.SourceType), "PAYMENT") && !strings.HasPrefix(strings.ToUpper(j.SourceType), "CASH") {
			continue
		}
		filtered = append(filtered, j)
	}
	if len(filtered) > 100 {
		filtered = filtered[:100]
	}
	writeXeroEnvelope(w, http.StatusOK, "Journals", filtered)
}

func (t *Twin) nextJournalNumberLocked(ctx context.Context, tenantID string) int {
	all := listTenantRecords[Journal](ctx, t.repo, kindJournal, tenantID)
	maxNum := 0
	for _, j := range all {
		if j.JournalNumber > maxNum {
			maxNum = j.JournalNumber
		}
	}
	return maxNum + 1
}

func (t *Twin) recordInvoiceJournalLocked(ctx context.Context, tenantID string, inv Invoice) {
	if inv.Total <= 0 {
		return
	}
	sign := 1.0
	arAccountCode := "610"
	arAccountName := "Accounts Receivable"
	revAccountCode := "200"
	revAccountName := "Sales"
	if inv.Type == "ACCPAY" {
		sign = -1.0
		arAccountCode = "800"
		arAccountName = "Accounts Payable"
		revAccountCode = "400"
		revAccountName = "Operating Expenses"
	}
	j := Journal{
		TenantID:       tenantID,
		JournalID:      store.NewUUIDv7(),
		JournalDate:    inv.Date,
		JournalNumber:  t.nextJournalNumberLocked(ctx, tenantID),
		CreatedDateUTC: store.NowUTC(),
		Reference:      inv.InvoiceNumber,
		SourceID:       inv.InvoiceID,
		SourceType:     inv.Type,
		JournalLines: []JournalLine{
			{
				JournalLineID: store.NewUUIDv7(),
				AccountCode:   arAccountCode,
				AccountName:   arAccountName,
				Description:   inv.Contact.Name,
				NetAmount:     round2(sign * inv.Total),
				GrossAmount:   round2(sign * inv.Total),
			},
			{
				JournalLineID: store.NewUUIDv7(),
				AccountCode:   revAccountCode,
				AccountName:   revAccountName,
				Description:   inv.InvoiceNumber,
				NetAmount:     round2(-sign * inv.Total),
				GrossAmount:   round2(-sign * inv.Total),
			},
		},
	}
	_ = t.putTenantRecord(ctx, kindJournal, tenantID, j.JournalID, j)
}

func (t *Twin) recordPaymentJournalLocked(ctx context.Context, tenantID string, p Payment, inv Invoice) {
	sign := 1.0
	counterCode := "610"
	counterName := "Accounts Receivable"
	if inv.Type == "ACCPAY" {
		sign = -1.0
		counterCode = "800"
		counterName = "Accounts Payable"
	}
	bankCode := firstNonEmpty(p.Account.Code, "090")
	bankName := firstNonEmpty(p.Account.Name, "Business Bank Account")
	j := Journal{
		TenantID:       tenantID,
		JournalID:      store.NewUUIDv7(),
		JournalDate:    p.Date,
		JournalNumber:  t.nextJournalNumberLocked(ctx, tenantID),
		CreatedDateUTC: store.NowUTC(),
		Reference:      firstNonEmpty(p.Reference, inv.InvoiceNumber),
		SourceID:       p.PaymentID,
		SourceType:     p.PaymentType,
		JournalLines: []JournalLine{
			{
				JournalLineID: store.NewUUIDv7(),
				AccountID:     p.Account.AccountID,
				AccountCode:   bankCode,
				AccountName:   bankName,
				Description:   "Payment for " + inv.InvoiceNumber,
				NetAmount:     round2(sign * p.Amount),
				GrossAmount:   round2(sign * p.Amount),
			},
			{
				JournalLineID: store.NewUUIDv7(),
				AccountCode:   counterCode,
				AccountName:   counterName,
				Description:   "Payment for " + inv.InvoiceNumber,
				NetAmount:     round2(-sign * p.Amount),
				GrossAmount:   round2(-sign * p.Amount),
			},
		},
	}
	_ = t.putTenantRecord(ctx, kindJournal, tenantID, j.JournalID, j)
}

func (t *Twin) recordBankTxJournalLocked(ctx context.Context, tenantID string, bt BankTransaction) {
	if bt.Total <= 0 {
		return
	}
	sign := -1.0
	sourceType := "CASHPAID"
	counterCode := "400"
	if strings.HasPrefix(bt.Type, "RECEIVE") {
		sign = 1.0
		sourceType = "CASHREC"
		counterCode = "200"
	}
	if len(bt.LineItems) > 0 && bt.LineItems[0].AccountCode != "" {
		counterCode = bt.LineItems[0].AccountCode
	}
	bankCode := firstNonEmpty(bt.BankAccount.Code, "090")
	j := Journal{
		TenantID:       tenantID,
		JournalID:      store.NewUUIDv7(),
		JournalDate:    bt.Date,
		JournalNumber:  t.nextJournalNumberLocked(ctx, tenantID),
		CreatedDateUTC: store.NowUTC(),
		Reference:      bt.Reference,
		SourceID:       bt.BankTransactionID,
		SourceType:     sourceType,
		JournalLines: []JournalLine{
			{
				JournalLineID: store.NewUUIDv7(),
				AccountID:     bt.BankAccount.AccountID,
				AccountCode:   bankCode,
				AccountName:   bt.BankAccount.Name,
				Description:   bt.Reference,
				NetAmount:     round2(sign * bt.Total),
				GrossAmount:   round2(sign * bt.Total),
			},
			{
				JournalLineID: store.NewUUIDv7(),
				AccountCode:   counterCode,
				Description:   bt.Reference,
				NetAmount:     round2(-sign * bt.Total),
				GrossAmount:   round2(-sign * bt.Total),
			},
		},
	}
	_ = t.putTenantRecord(ctx, kindJournal, tenantID, j.JournalID, j)
}

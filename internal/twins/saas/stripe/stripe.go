package stripe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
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
	// DefaultSecretKey is the built-in Stripe test secret API key.
	DefaultSecretKey = "sk_test_simverse_stripe_key"
	// DefaultRestrictedKey is the built-in Stripe test restricted API key.
	DefaultRestrictedKey = "rk_test_simverse_stripe_key"
	// DefaultAPIVersion is the Stripe API version advertised in headers and Event payloads.
	DefaultAPIVersion = "2024-06-20"

	kindCustomer        = "customer"
	kindProduct         = "product"
	kindPrice           = "price"
	kindPaymentIntent   = "payment_intent"
	kindCharge          = "charge"
	kindRefund          = "refund"
	kindDispute         = "dispute"
	kindCheckoutSession = "checkout_session"
	kindSubscription    = "subscription"
	kindInvoice         = "invoice"
	kindEvent           = "event"
	kindWebhookEndpoint = "webhook_endpoint"
	kindIdempotency     = "idempotency"
)

// Twin implements the high-fidelity Stripe REST API v1 SaaS twin
// (stripe.<tld>, api.stripe.<tld>).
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
			ID:    "default-stripe-secret-key",
			Kind:  saasutil.AuthKindAPIKey,
			Token: DefaultSecretKey,
			Owner: "acct_simverse_default",
		},
		{
			ID:    "default-stripe-restricted-key",
			Kind:  saasutil.AuthKindAPIKey,
			Token: DefaultRestrictedKey,
			Owner: "acct_simverse_default",
		},
	}
}

// New creates a new Stripe SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("stripe")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "stripe" }

// Hostnames returns the virtual hostnames routed to the Stripe twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"stripe." + t.tld,
		"api.stripe." + t.tld,
	}
}

// Handler returns the HTTP handler for the Stripe twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Stripe records, returning the twin to built-in defaults.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// AuthStore exposes the twin's credential store for testing and administration.
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth
}

type reqMeta struct {
	reqID          string
	idempotencyKey string
	stripeAccount  string
	cred           saasutil.Credential
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := saasutil.RandomID("req_", 8)
	w.Header().Set("Request-Id", reqID)
	w.Header().Set("Stripe-Version", DefaultAPIVersion)

	// Unauthenticated health probe at root only.
	if r.URL.Path == "/" && r.Method == http.MethodGet {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"service":     "simverse-stripe",
			"status":      "ok",
			"api_version": DefaultAPIVersion,
		})
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	cred, ok := t.authenticate(r)
	if !ok {
		writeStripeError(w, http.StatusUnauthorized, "invalid_request_error", "Invalid API Key provided.", "", "")
		return
	}

	stripeAccount := strings.TrimSpace(r.Header.Get("Stripe-Account"))
	if stripeAccount != "" {
		w.Header().Set("Stripe-Account", stripeAccount)
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	meta := reqMeta{
		reqID:          reqID,
		idempotencyKey: idemKey,
		stripeAccount:  stripeAccount,
		cred:           cred,
	}

	// Enforce Stripe Idempotency-Key caching on mutating requests.
	if idemKey != "" && (r.Method == http.MethodPost || r.Method == http.MethodDelete) {
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeStripeError(w, http.StatusBadRequest, "invalid_request_error", "Unable to read request body.", "", "")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(rawBody))
		digest := requestDigest(r.Method, r.URL.Path, stripeAccount, rawBody)
		cacheKey := stripeAccount + "|" + idemKey

		var existing IdempotencyRecord
		if err := t.repo.Get(r.Context(), kindIdempotency, cacheKey, &existing); err == nil {
			if existing.Method != r.Method || existing.Path != r.URL.Path || existing.RequestHash != digest {
				writeStripeError(
					w,
					http.StatusBadRequest,
					"idempotency_error",
					"Keys for idempotent requests can only be used with the same parameters they were first used with.",
					"",
					"",
				)
				return
			}
			w.Header().Set("Idempotency-Key", idemKey)
			w.Header().Set("Idempotent-Replayed", "true")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(existing.StatusCode)
			_, _ = w.Write(existing.Body)
			return
		}

		capW := &captureResponseWriter{
			header:     make(http.Header),
			statusCode: http.StatusOK,
		}
		t.route(capW, r, meta)

		for k, vals := range capW.header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("Idempotency-Key", idemKey)
		w.WriteHeader(capW.statusCode)
		_, _ = w.Write(capW.buf.Bytes())

		if capW.statusCode < 500 {
			rec := IdempotencyRecord{
				Key:         idemKey,
				Account:     stripeAccount,
				Method:      r.Method,
				Path:        r.URL.Path,
				RequestHash: digest,
				StatusCode:  capW.statusCode,
				Body:        json.RawMessage(append([]byte(nil), capW.buf.Bytes()...)),
				CreatedAt:   time.Now().Unix(),
			}
			_ = t.repo.Put(r.Context(), kindIdempotency, cacheKey, rec)
		}
		return
	}

	t.route(w, r, meta)
}

type captureResponseWriter struct {
	header     http.Header
	buf        bytes.Buffer
	statusCode int
}

func (c *captureResponseWriter) Header() http.Header { return c.header }
func (c *captureResponseWriter) WriteHeader(code int) {
	c.statusCode = code
}
func (c *captureResponseWriter) Write(p []byte) (int, error) {
	return c.buf.Write(p)
}

// authenticate enforces Stripe's documented authentication schemes:
// 1. Authorization: Bearer <sk_test_... / rk_test_...>
// 2. Authorization: Basic base64(<sk_test_...> + ":") (API key as username, empty password)
func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	scheme, _ := saasutil.ParseAuthHeader(r)
	if scheme == "" {
		return saasutil.Credential{}, false
	}
	if strings.EqualFold(scheme, "Bearer") {
		tok, ok := saasutil.ExtractBearer(r)
		if !ok {
			return saasutil.Credential{}, false
		}
		return t.auth.ValidateToken(r.Context(), tok)
	}
	if strings.EqualFold(scheme, "Basic") {
		user, pass, ok := saasutil.ExtractBasic(r)
		if !ok || strings.TrimSpace(user) == "" || pass != "" {
			return saasutil.Credential{}, false
		}
		return t.auth.ValidateToken(r.Context(), user)
	}
	return saasutil.Credential{}, false
}

func writeStripeError(w http.ResponseWriter, status int, errType, message, code, param string) {
	saasutil.WriteJSON(w, status, ErrorEnvelope{
		Error: APIError{
			Type:    errType,
			Message: message,
			Code:    code,
			Param:   param,
		},
	})
}

func (t *Twin) route(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if !strings.HasPrefix(path, "/v1/") {
		writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
		return
	}
	rel := strings.TrimPrefix(path, "/v1/")
	parts := strings.Split(rel, "/")

	switch parts[0] {
	case "customers":
		t.routeCustomers(w, r, parts[1:], meta)
	case "products":
		t.routeProducts(w, r, parts[1:], meta)
	case "prices":
		t.routePrices(w, r, parts[1:], meta)
	case "payment_intents":
		t.routePaymentIntents(w, r, parts[1:], meta)
	case "charges":
		t.routeCharges(w, r, parts[1:], meta)
	case "refunds":
		t.routeRefunds(w, r, parts[1:], meta)
	case "disputes":
		t.routeDisputes(w, r, parts[1:], meta)
	case "checkout":
		if len(parts) >= 2 && parts[1] == "sessions" {
			t.routeCheckoutSessions(w, r, parts[2:], meta)
			return
		}
		writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
	case "subscriptions":
		t.routeSubscriptions(w, r, parts[1:], meta)
	case "invoices":
		t.routeInvoices(w, r, parts[1:], meta)
	case "events":
		t.routeEvents(w, r, parts[1:], meta)
	case "webhook_endpoints":
		t.routeWebhookEndpoints(w, r, parts[1:], meta)
	default:
		writeStripeError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Unrecognized request URL (%s: %s).", r.Method, r.URL.Path), "", "")
	}
}

// emitEvent persists a Stripe Event object and asynchronously dispatches signed webhooks
// to all enabled webhook endpoints subscribed to eventType (or "*").
func (t *Twin) emitEvent(ctx context.Context, eventType string, obj any, prevAttrs map[string]any, meta reqMeta) Event {
	rawObj, _ := json.Marshal(obj)

	var idemPtr *string
	if meta.idempotencyKey != "" {
		k := meta.idempotencyKey
		idemPtr = &k
	}

	endpoints, _ := t.listWebhookEndpointsRaw(ctx)
	matching := make([]WebhookEndpoint, 0)
	for _, ep := range endpoints {
		if ep.Status != "enabled" {
			continue
		}
		if webhookMatchesEvent(ep.EnabledEvents, eventType) {
			matching = append(matching, ep)
		}
	}

	evt := Event{
		ID:         saasutil.RandomID("evt_", 12),
		Object:     "event",
		APIVersion: DefaultAPIVersion,
		Created:    time.Now().Unix(),
		Data: EventData{
			Object:             json.RawMessage(rawObj),
			PreviousAttributes: prevAttrs,
		},
		Livemode:        false,
		PendingWebhooks: len(matching),
		Request: EventRequest{
			ID:             meta.reqID,
			IdempotencyKey: idemPtr,
		},
		Type: eventType,
	}
	_ = t.repo.Put(ctx, kindEvent, evt.ID, evt)

	if len(matching) > 0 {
		payload, err := json.Marshal(evt)
		if err == nil {
			for _, ep := range matching {
				ts := strconv.FormatInt(time.Now().Unix(), 10)
				signedPayload := ts + "." + string(payload)
				sig := saasutil.HMACSHA256Hex(ep.Secret, []byte(signedPayload))
				headers := map[string]string{
					"Stripe-Signature": fmt.Sprintf("t=%s,v1=%s", ts, sig),
					"User-Agent":       "Stripe/1.0 (+https://stripe.com/docs/webhooks)",
				}
				t.webhooks.DispatchAsync(ep.ID, eventType, ep.URL, payload, headers)
			}
		}
	}

	return evt
}

func webhookMatchesEvent(enabled []string, eventType string) bool {
	for _, e := range enabled {
		if e == "*" || e == eventType {
			return true
		}
	}
	return false
}

// stripeItem wraps a decoded entity with its storage record ID so lists sort deterministically
// newest-first by (created DESC, recordID DESC).
type stripeItem[T any] struct {
	id      string
	created int64
	recID   string
	val     T
}

func loadAll[T any](ctx context.Context, repo *store.RecordRepository, kind string, idFn func(T) string, createdFn func(T) int64) ([]stripeItem[T], error) {
	recs, err := repo.List(ctx, kind)
	if err != nil {
		return nil, err
	}
	items := make([]stripeItem[T], 0, len(recs))
	for _, rec := range recs {
		var v T
		if err := json.Unmarshal(rec.Payload, &v); err != nil {
			continue
		}
		items = append(items, stripeItem[T]{
			id:      idFn(v),
			created: createdFn(v),
			recID:   rec.ID,
			val:     v,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].created != items[j].created {
			return items[i].created > items[j].created
		}
		return items[i].recID > items[j].recID
	})
	return items, nil
}

// paginateCursor implements Stripe's standard cursor pagination (limit, starting_after, ending_before).
func paginateCursor[T any](r *http.Request, items []stripeItem[T]) ([]T, bool, *APIError) {
	limit := 10
	if rawLim := strings.TrimSpace(r.URL.Query().Get("limit")); rawLim != "" {
		n, err := strconv.Atoi(rawLim)
		if err != nil || n < 1 || n > 100 {
			return nil, false, &APIError{
				Type:    "invalid_request_error",
				Message: "Invalid integer: limit must be between 1 and 100.",
				Param:   "limit",
			}
		}
		limit = n
	}

	startingAfter := strings.TrimSpace(r.URL.Query().Get("starting_after"))
	endingBefore := strings.TrimSpace(r.URL.Query().Get("ending_before"))

	filtered := items
	if startingAfter != "" {
		idx := -1
		for i, it := range filtered {
			if it.id == startingAfter {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, false, &APIError{
				Type:    "invalid_request_error",
				Message: fmt.Sprintf("No such object: '%s'", startingAfter),
				Param:   "starting_after",
				Code:    "resource_missing",
			}
		}
		filtered = filtered[idx+1:]
	}

	if endingBefore != "" {
		idx := -1
		for i, it := range filtered {
			if it.id == endingBefore {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, false, &APIError{
				Type:    "invalid_request_error",
				Message: fmt.Sprintf("No such object: '%s'", endingBefore),
				Param:   "ending_before",
				Code:    "resource_missing",
			}
		}
		filtered = filtered[:idx]
		hasMore := len(filtered) > limit
		if hasMore {
			filtered = filtered[len(filtered)-limit:]
		}
		out := make([]T, len(filtered))
		for i, it := range filtered {
			out[i] = it.val
		}
		return out, hasMore, nil
	}

	hasMore := len(filtered) > limit
	if hasMore {
		filtered = filtered[:limit]
	}
	out := make([]T, len(filtered))
	for i, it := range filtered {
		out[i] = it.val
	}
	return out, hasMore, nil
}

func (t *Twin) listWebhookEndpointsRaw(ctx context.Context) ([]WebhookEndpoint, error) {
	items, err := loadAll(ctx, t.repo, kindWebhookEndpoint,
		func(v WebhookEndpoint) string { return v.ID },
		func(v WebhookEndpoint) int64 { return v.Created },
	)
	if err != nil {
		return nil, err
	}
	out := make([]WebhookEndpoint, len(items))
	for i, it := range items {
		out[i] = it.val
	}
	return out, nil
}

// Seed populates initial Stripe credentials and domain objects from scenario YAML data.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindAPIKey); err != nil {
		return err
	}

	now := time.Now().Unix()

	if err := seedSlice(data, "customers", func(c Customer) error {
		if c.ID == "" {
			c.ID = saasutil.RandomID("cus_", 8)
		}
		c.Object = "customer"
		if c.Created == 0 {
			c.Created = now
		}
		if c.Metadata == nil {
			c.Metadata = map[string]string{}
		}
		if c.InvoicePrefix == "" {
			c.InvoicePrefix = strings.ToUpper(saasutil.RandomID("", 4))
		}
		return t.repo.Put(ctx, kindCustomer, c.ID, c)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "products", func(p Product) error {
		if p.ID == "" {
			p.ID = saasutil.RandomID("prod_", 8)
		}
		p.Object = "product"
		if p.Created == 0 {
			p.Created = now
		}
		if p.Updated == 0 {
			p.Updated = p.Created
		}
		if p.Type == "" {
			p.Type = "service"
		}
		if p.Images == nil {
			p.Images = []string{}
		}
		if p.Metadata == nil {
			p.Metadata = map[string]string{}
		}
		return t.repo.Put(ctx, kindProduct, p.ID, p)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "prices", func(p Price) error {
		if p.ID == "" {
			p.ID = saasutil.RandomID("price_", 8)
		}
		p.Object = "price"
		if p.Created == 0 {
			p.Created = now
		}
		if p.Currency == "" {
			p.Currency = "usd"
		} else {
			p.Currency = strings.ToLower(p.Currency)
		}
		if p.BillingScheme == "" {
			p.BillingScheme = "per_unit"
		}
		if p.Type == "" {
			if p.Recurring != nil {
				p.Type = "recurring"
			} else {
				p.Type = "one_time"
			}
		}
		if p.Metadata == nil {
			p.Metadata = map[string]string{}
		}
		return t.repo.Put(ctx, kindPrice, p.ID, p)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "payment_intents", func(pi PaymentIntent) error {
		if pi.ID == "" {
			pi.ID = saasutil.RandomID("pi_", 10)
		}
		pi.Object = "payment_intent"
		if pi.ClientSecret == "" {
			pi.ClientSecret = pi.ID + "_secret_" + saasutil.RandomID("", 10)
		}
		if pi.Created == 0 {
			pi.Created = now
		}
		if pi.Currency == "" {
			pi.Currency = "usd"
		} else {
			pi.Currency = strings.ToLower(pi.Currency)
		}
		if pi.CaptureMethod == "" {
			pi.CaptureMethod = "automatic"
		}
		if pi.ConfirmationMethod == "" {
			pi.ConfirmationMethod = "automatic"
		}
		if pi.Status == "" {
			pi.Status = "requires_payment_method"
		}
		if len(pi.PaymentMethodTypes) == 0 {
			pi.PaymentMethodTypes = []string{"card"}
		}
		if pi.Metadata == nil {
			pi.Metadata = map[string]string{}
		}
		return t.repo.Put(ctx, kindPaymentIntent, pi.ID, pi)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "charges", func(ch Charge) error {
		if ch.ID == "" {
			ch.ID = saasutil.RandomID("ch_", 10)
		}
		ch.Object = "charge"
		if ch.Created == 0 {
			ch.Created = now
		}
		if ch.Currency == "" {
			ch.Currency = "usd"
		} else {
			ch.Currency = strings.ToLower(ch.Currency)
		}
		if ch.Status == "" {
			ch.Status = "succeeded"
		}
		if ch.Metadata == nil {
			ch.Metadata = map[string]string{}
		}
		return t.repo.Put(ctx, kindCharge, ch.ID, ch)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "refunds", func(rf Refund) error {
		if rf.ID == "" {
			rf.ID = saasutil.RandomID("re_", 10)
		}
		rf.Object = "refund"
		if rf.Created == 0 {
			rf.Created = now
		}
		if rf.Currency == "" {
			rf.Currency = "usd"
		} else {
			rf.Currency = strings.ToLower(rf.Currency)
		}
		if rf.Status == "" {
			rf.Status = "succeeded"
		}
		if rf.Metadata == nil {
			rf.Metadata = map[string]string{}
		}
		return t.repo.Put(ctx, kindRefund, rf.ID, rf)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "disputes", func(dp Dispute) error {
		if dp.ID == "" {
			dp.ID = saasutil.RandomID("dp_", 10)
		}
		dp.Object = "dispute"
		if dp.Created == 0 {
			dp.Created = now
		}
		if dp.Currency == "" {
			dp.Currency = "usd"
		} else {
			dp.Currency = strings.ToLower(dp.Currency)
		}
		if dp.Status == "" {
			dp.Status = "needs_response"
		}
		if dp.Reason == "" {
			dp.Reason = "general"
		}
		if dp.Metadata == nil {
			dp.Metadata = map[string]string{}
		}
		return t.repo.Put(ctx, kindDispute, dp.ID, dp)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "checkout_sessions", func(cs CheckoutSession) error {
		if cs.ID == "" {
			cs.ID = saasutil.RandomID("cs_test_", 10)
		}
		cs.Object = "checkout.session"
		if cs.Created == 0 {
			cs.Created = now
		}
		if cs.ExpiresAt == 0 {
			cs.ExpiresAt = cs.Created + 86400
		}
		if cs.Currency == "" {
			cs.Currency = "usd"
		} else {
			cs.Currency = strings.ToLower(cs.Currency)
		}
		if cs.Mode == "" {
			cs.Mode = "payment"
		}
		if cs.Status == "" {
			cs.Status = "open"
		}
		if cs.PaymentStatus == "" {
			cs.PaymentStatus = "unpaid"
		}
		if cs.URL == "" {
			cs.URL = fmt.Sprintf("https://stripe.%s/c/pay/%s", t.tld, cs.ID)
		}
		if cs.Metadata == nil {
			cs.Metadata = map[string]string{}
		}
		return t.repo.Put(ctx, kindCheckoutSession, cs.ID, cs)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "subscriptions", func(sub Subscription) error {
		if sub.ID == "" {
			sub.ID = saasutil.RandomID("sub_", 10)
		}
		sub.Object = "subscription"
		if sub.Created == 0 {
			sub.Created = now
		}
		if sub.StartDate == 0 {
			sub.StartDate = sub.Created
		}
		if sub.CurrentPeriodStart == 0 {
			sub.CurrentPeriodStart = sub.Created
		}
		if sub.CurrentPeriodEnd == 0 {
			sub.CurrentPeriodEnd = sub.CurrentPeriodStart + 30*86400
		}
		if sub.Currency == "" {
			sub.Currency = "usd"
		} else {
			sub.Currency = strings.ToLower(sub.Currency)
		}
		if sub.CollectionMethod == "" {
			sub.CollectionMethod = "charge_automatically"
		}
		if sub.Status == "" {
			sub.Status = "active"
		}
		if sub.Items.Object == "" {
			sub.Items.Object = "list"
			sub.Items.URL = "/v1/subscription_items?subscription=" + sub.ID
		}
		if sub.Items.Data == nil {
			sub.Items.Data = []SubscriptionItem{}
		}
		if sub.Metadata == nil {
			sub.Metadata = map[string]string{}
		}
		return t.repo.Put(ctx, kindSubscription, sub.ID, sub)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "invoices", func(inv Invoice) error {
		if inv.ID == "" {
			inv.ID = saasutil.RandomID("in_", 10)
		}
		inv.Object = "invoice"
		if inv.Created == 0 {
			inv.Created = now
		}
		if inv.Currency == "" {
			inv.Currency = "usd"
		} else {
			inv.Currency = strings.ToLower(inv.Currency)
		}
		if inv.CollectionMethod == "" {
			inv.CollectionMethod = "charge_automatically"
		}
		if inv.Status == "" {
			inv.Status = "draft"
		}
		if inv.Lines.Object == "" {
			inv.Lines.Object = "list"
			inv.Lines.URL = "/v1/invoices/" + inv.ID + "/lines"
		}
		if inv.Lines.Data == nil {
			inv.Lines.Data = []InvoiceLine{}
		}
		if inv.Metadata == nil {
			inv.Metadata = map[string]string{}
		}
		return t.repo.Put(ctx, kindInvoice, inv.ID, inv)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "events", func(ev Event) error {
		if ev.ID == "" {
			ev.ID = saasutil.RandomID("evt_", 12)
		}
		ev.Object = "event"
		if ev.APIVersion == "" {
			ev.APIVersion = DefaultAPIVersion
		}
		if ev.Created == 0 {
			ev.Created = now
		}
		if len(ev.Data.Object) == 0 {
			ev.Data.Object = json.RawMessage(`{}`)
		}
		return t.repo.Put(ctx, kindEvent, ev.ID, ev)
	}); err != nil {
		return err
	}

	seedWebhook := func(we WebhookEndpoint) error {
		if we.ID == "" {
			we.ID = saasutil.RandomID("we_", 10)
		}
		we.Object = "webhook_endpoint"
		if we.Created == 0 {
			we.Created = now
		}
		if we.Status == "" {
			we.Status = "enabled"
		}
		if we.Secret == "" {
			we.Secret = saasutil.RandomID("whsec_", 16)
		}
		if len(we.EnabledEvents) == 0 {
			we.EnabledEvents = []string{"*"}
		}
		if we.Metadata == nil {
			we.Metadata = map[string]string{}
		}
		return t.repo.Put(ctx, kindWebhookEndpoint, we.ID, we)
	}
	if err := seedSlice(data, "webhook_endpoints", seedWebhook); err != nil {
		return err
	}
	if err := seedSlice(data, "webhooks", seedWebhook); err != nil {
		return err
	}

	return nil
}

func seedSlice[T any](data map[string]any, key string, fn func(T) error) error {
	raw, ok := data[key]
	if !ok || raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	var list []T
	if err := json.Unmarshal(b, &list); err != nil {
		return fmt.Errorf("seed %s: %w", key, err)
	}
	for _, item := range list {
		if err := fn(item); err != nil {
			return err
		}
	}
	return nil
}

func isNotFound(err error) bool {
	return errors.Is(err, store.ErrNotFound)
}

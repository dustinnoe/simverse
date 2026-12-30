package shopify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time check that Twin implements core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// Shopify's documented 401 authentication error message.
const invalidAuthError = "[API] Invalid API key or access token (unrecognized login or wrong password)"

// Twin implements the Shopify Admin REST & GraphQL SaaS twin.
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials(tld string) []saasutil.Credential {
	ownerEmail := "owner@store.myshopify." + tld
	return []saasutil.Credential{
		{
			ID:     "default-shopify-access-token",
			Kind:   saasutil.AuthKindShopify,
			Token:  DefaultAccessToken,
			Owner:  "Simverse Merchant",
			Email:  ownerEmail,
			Scopes: strings.Split(DefaultOAuthScope, ","),
		},
		{
			ID:           "default-shopify-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        "Simverse Shopify App",
			Email:        ownerEmail,
			Scopes:       strings.Split(DefaultOAuthScope, ","),
		},
	}
}

// New creates a new Shopify SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	if strings.TrimSpace(tld) == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("shopify")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials(tld)),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin identifier.
func (t *Twin) Name() string { return "shopify" }

// Hostnames returns the virtual hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"shopify." + t.tld,
		"store.myshopify." + t.tld,
	}
}

// Handler returns the HTTP handler serving the Shopify Admin REST, GraphQL, and OAuth endpoints.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted Shopify domain records and credentials.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// AuthStore exposes the twin's persistent credential store for inspection and revocation.
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth
}

// WebhookDeliveries returns all recorded outbound webhook delivery attempts.
func (t *Twin) WebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

// Seed populates credentials, shop metadata, locations, products, inventory levels,
// customers, orders, and webhooks from scenario YAML/JSON data.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindShopify); err != nil {
		return fmt.Errorf("seed shopify auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedShop struct {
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
		WebhookSecret     string `json:"webhook_secret"`
	}
	var seed struct {
		Shop            *seedShop        `json:"shop"`
		Locations       []Location       `json:"locations"`
		Products        []Product        `json:"products"`
		InventoryLevels []InventoryLevel `json:"inventory_levels"`
		Customers       []Customer       `json:"customers"`
		Orders          []Order          `json:"orders"`
		Webhooks        []Webhook        `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode shopify seed: %w", err)
	}

	now := store.NowUTC()
	counters := t.loadCounters(ctx)

	// Locations
	var primaryLocID int64
	if len(seed.Locations) > 0 {
		for _, loc := range seed.Locations {
			if loc.ID == 0 {
				loc.ID = counters.NextLocationID
				counters.NextLocationID++
			} else if loc.ID >= counters.NextLocationID {
				counters.NextLocationID = loc.ID + 1
			}
			if loc.Name == "" {
				loc.Name = "Primary Location"
			}
			if loc.CreatedAt == "" {
				loc.CreatedAt = now
			}
			if loc.UpdatedAt == "" {
				loc.UpdatedAt = now
			}
			if loc.AdminGraphQLAPIID == "" {
				loc.AdminGraphQLAPIID = locationGID(loc.ID)
			}
			if primaryLocID == 0 {
				primaryLocID = loc.ID
			}
			if err := t.repo.Put(ctx, kindLocation, strconv.FormatInt(loc.ID, 10), loc); err != nil {
				return err
			}
		}
	} else {
		loc := t.ensurePrimaryLocationLocked(ctx, &counters)
		primaryLocID = loc.ID
	}

	// Shop
	shop := t.defaultShop(primaryLocID, now)
	if seed.Shop != nil {
		if seed.Shop.ID != 0 {
			shop.ID = seed.Shop.ID
		}
		if seed.Shop.Name != "" {
			shop.Name = seed.Shop.Name
		}
		if seed.Shop.Email != "" {
			shop.Email = seed.Shop.Email
		}
		if seed.Shop.Domain != "" {
			shop.Domain = seed.Shop.Domain
		}
		if seed.Shop.MyshopifyDomain != "" {
			shop.MyshopifyDomain = seed.Shop.MyshopifyDomain
		}
		if seed.Shop.ShopOwner != "" {
			shop.ShopOwner = seed.Shop.ShopOwner
		}
		if seed.Shop.Currency != "" {
			shop.Currency = seed.Shop.Currency
		}
		if seed.Shop.MoneyFormat != "" {
			shop.MoneyFormat = seed.Shop.MoneyFormat
		}
		if seed.Shop.IANATimezone != "" {
			shop.IANATimezone = seed.Shop.IANATimezone
		}
		if seed.Shop.PlanName != "" {
			shop.PlanName = seed.Shop.PlanName
		}
		if seed.Shop.PlanDisplayName != "" {
			shop.PlanDisplayName = seed.Shop.PlanDisplayName
		}
		if seed.Shop.CountryCode != "" {
			shop.CountryCode = seed.Shop.CountryCode
		}
		if seed.Shop.CountryName != "" {
			shop.CountryName = seed.Shop.CountryName
		}
		if seed.Shop.PrimaryLocationID != 0 {
			shop.PrimaryLocationID = seed.Shop.PrimaryLocationID
		}
		if seed.Shop.WebhookSecret != "" {
			shop.WebhookSecret = seed.Shop.WebhookSecret
		}
	}
	if err := t.repo.Put(ctx, kindShop, "default", shop); err != nil {
		return err
	}

	// Products & variants
	for _, p := range seed.Products {
		p = t.normalizeProductLocked(p, &counters, now)
		if err := t.repo.Put(ctx, kindProduct, strconv.FormatInt(p.ID, 10), p); err != nil {
			return err
		}
		for _, v := range p.Variants {
			lvl := InventoryLevel{
				InventoryItemID:   v.InventoryItemID,
				LocationID:        shop.PrimaryLocationID,
				Available:         v.InventoryQuantity,
				UpdatedAt:         now,
				AdminGraphQLAPIID: invLevelGID(v.InventoryItemID, shop.PrimaryLocationID),
			}
			if err := t.repo.Put(ctx, kindInventoryLevel, invLevelKey(lvl.InventoryItemID, lvl.LocationID), lvl); err != nil {
				return err
			}
		}
	}

	// Explicit inventory levels
	for _, lvl := range seed.InventoryLevels {
		if lvl.LocationID == 0 {
			lvl.LocationID = shop.PrimaryLocationID
		}
		if lvl.UpdatedAt == "" {
			lvl.UpdatedAt = now
		}
		if lvl.AdminGraphQLAPIID == "" {
			lvl.AdminGraphQLAPIID = invLevelGID(lvl.InventoryItemID, lvl.LocationID)
		}
		if err := t.repo.Put(ctx, kindInventoryLevel, invLevelKey(lvl.InventoryItemID, lvl.LocationID), lvl); err != nil {
			return err
		}
	}

	// Customers
	for _, c := range seed.Customers {
		c = t.normalizeCustomerLocked(c, &counters, shop.Currency, now)
		if err := t.repo.Put(ctx, kindCustomer, strconv.FormatInt(c.ID, 10), c); err != nil {
			return err
		}
	}

	// Orders
	for _, o := range seed.Orders {
		o = t.normalizeOrderLocked(ctx, o, &counters, shop.Currency, now)
		if err := t.repo.Put(ctx, kindOrder, strconv.FormatInt(o.ID, 10), o); err != nil {
			return err
		}
	}

	// Webhooks
	for _, wh := range seed.Webhooks {
		if wh.ID == 0 {
			wh.ID = counters.NextWebhookID
			counters.NextWebhookID++
		} else if wh.ID >= counters.NextWebhookID {
			counters.NextWebhookID = wh.ID + 1
		}
		if wh.Format == "" {
			wh.Format = "json"
		}
		if wh.APIVersion == "" {
			wh.APIVersion = DefaultAPIVersion
		}
		if wh.CreatedAt == "" {
			wh.CreatedAt = now
		}
		if wh.UpdatedAt == "" {
			wh.UpdatedAt = now
		}
		if err := t.repo.Put(ctx, kindWebhook, strconv.FormatInt(wh.ID, 10), wh); err != nil {
			return err
		}
	}

	return t.saveCounters(ctx, counters)
}

func (t *Twin) defaultShop(primaryLocID int64, now string) Shop {
	return Shop{
		ID:                1,
		Name:              "Simverse Store",
		Email:             "owner@store.myshopify." + t.tld,
		Domain:            "shopify." + t.tld,
		MyshopifyDomain:   "store.myshopify." + t.tld,
		ShopOwner:         "Simverse Merchant",
		Currency:          "USD",
		MoneyFormat:       "${{amount}}",
		IANATimezone:      "America/New_York",
		PlanName:          "developer",
		PlanDisplayName:   "Development",
		CountryCode:       "US",
		CountryName:       "United States",
		PrimaryLocationID: primaryLocID,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
}

func (t *Twin) loadCounters(ctx context.Context) Counters {
	var c Counters
	if err := t.repo.Get(ctx, kindCounters, "default", &c); err != nil {
		return defaultCounters()
	}
	def := defaultCounters()
	if c.NextProductID == 0 {
		c.NextProductID = def.NextProductID
	}
	if c.NextVariantID == 0 {
		c.NextVariantID = def.NextVariantID
	}
	if c.NextInventoryItemID == 0 {
		c.NextInventoryItemID = def.NextInventoryItemID
	}
	if c.NextLocationID == 0 {
		c.NextLocationID = def.NextLocationID
	}
	if c.NextCustomerID == 0 {
		c.NextCustomerID = def.NextCustomerID
	}
	if c.NextOrderID == 0 {
		c.NextOrderID = def.NextOrderID
	}
	if c.NextOrderNumber == 0 {
		c.NextOrderNumber = def.NextOrderNumber
	}
	if c.NextLineItemID == 0 {
		c.NextLineItemID = def.NextLineItemID
	}
	if c.NextFulfillmentID == 0 {
		c.NextFulfillmentID = def.NextFulfillmentID
	}
	if c.NextRefundID == 0 {
		c.NextRefundID = def.NextRefundID
	}
	if c.NextTransactionID == 0 {
		c.NextTransactionID = def.NextTransactionID
	}
	if c.NextWebhookID == 0 {
		c.NextWebhookID = def.NextWebhookID
	}
	return c
}

func (t *Twin) saveCounters(ctx context.Context, c Counters) error {
	return t.repo.Put(ctx, kindCounters, "default", c)
}

func (t *Twin) ensurePrimaryLocationLocked(ctx context.Context, counters *Counters) Location {
	locs, _ := t.listLocationsLocked(ctx)
	if len(locs) > 0 {
		return locs[0]
	}
	now := store.NowUTC()
	id := counters.NextLocationID
	counters.NextLocationID++
	loc := Location{
		ID:                id,
		Name:              "Main Warehouse",
		Address1:          "100 Commerce Way",
		City:              "Austin",
		Province:          "Texas",
		ProvinceCode:      "TX",
		Country:           "United States",
		CountryCode:       "US",
		Zip:               "78701",
		Active:            true,
		Legacy:            false,
		CreatedAt:         now,
		UpdatedAt:         now,
		AdminGraphQLAPIID: locationGID(id),
	}
	_ = t.repo.Put(ctx, kindLocation, strconv.FormatInt(loc.ID, 10), loc)
	return loc
}

func (t *Twin) ensureShopLocked(ctx context.Context) Shop {
	var shop Shop
	if err := t.repo.Get(ctx, kindShop, "default", &shop); err == nil {
		return shop
	}
	counters := t.loadCounters(ctx)
	loc := t.ensurePrimaryLocationLocked(ctx, &counters)
	shop = t.defaultShop(loc.ID, store.NowUTC())
	_ = t.repo.Put(ctx, kindShop, "default", shop)
	_ = t.saveCounters(ctx, counters)
	return shop
}

// serveHTTP routes incoming HTTP requests across health, OAuth 2.0, and versioned Admin REST/GraphQL APIs.
func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// Unauthenticated service health check.
	if r.Method == http.MethodGet && (path == "/" || path == "/health") {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "shopify",
		})
		return
	}

	// Shopify OAuth 2.0 access token exchange endpoint.
	if path == "/admin/oauth/access_token" {
		t.handleOAuthAccessToken(w, r)
		return
	}

	// Parse versioned Admin API path: /admin/api/{version}/{rest}
	if !strings.HasPrefix(path, "/admin/api/") {
		writeShopifyError(w, http.StatusNotFound, "Not Found")
		return
	}
	trimmed := strings.TrimPrefix(path, "/admin/api/")
	slashIdx := strings.IndexByte(trimmed, '/')
	if slashIdx <= 0 || slashIdx == len(trimmed)-1 {
		writeShopifyError(w, http.StatusNotFound, "Not Found")
		return
	}
	apiVersion := trimmed[:slashIdx]
	subPath := trimmed[slashIdx:] // begins with "/"
	w.Header().Set("X-Shopify-API-Version", apiVersion)

	// Authenticate strictly via X-Shopify-Access-Token (Bearer-only requests MUST be rejected with 401).
	if _, ok := t.authenticateRequest(r); !ok {
		writeShopifyError(w, http.StatusUnauthorized, invalidAuthError)
		return
	}

	// Admin GraphQL API.
	if subPath == "/graphql.json" {
		t.handleGraphQL(w, r, apiVersion)
		return
	}

	// Admin REST API routing.
	t.routeREST(w, r, apiVersion, subPath)
}

func writeShopifyError(w http.ResponseWriter, status int, msg any) {
	saasutil.WriteJSON(w, status, map[string]any{"errors": msg})
}

// authenticateRequest enforces Shopify's documented X-Shopify-Access-Token header.
// Requests carrying only Authorization: Bearer (or Basic/other headers) are rejected.
func (t *Twin) authenticateRequest(r *http.Request) (saasutil.Credential, bool) {
	token := strings.TrimSpace(r.Header.Get("X-Shopify-Access-Token"))
	if token == "" {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(r.Context(), token)
}

// handleOAuthAccessToken implements Shopify's documented POST /admin/oauth/access_token exchange.
// Accepts client_id, client_secret, and code (or optional grant_type=client_credentials) via JSON or form body,
// returning {"access_token":"shpat_...","scope":"..."}.
func (t *Twin) handleOAuthAccessToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":             "invalid_request",
			"error_description": "OAuth token endpoint requires POST",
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
	if basicUser, basicPass, ok := saasutil.ExtractBasic(r); ok {
		if clientID == "" {
			clientID = basicUser
		}
		if clientSecret == "" {
			clientSecret = basicPass
		}
	}
	code := saasutil.StringParam(params, "code")
	grantType := saasutil.StringParam(params, "grant_type")

	if clientID == "" || clientSecret == "" {
		saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
			"error":             "invalid_client",
			"error_description": "client_id and client_secret are required",
		})
		return
	}

	// Validate OAuth client against AuthStore.
	ctx := r.Context()
	creds, err := t.auth.ListEffective(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{
			"error": "server_error",
		})
		return
	}
	var matched *saasutil.Credential
	for i := range creds {
		c := &creds[i]
		if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID == clientID && c.ClientSecret == clientSecret {
			matched = c
			break
		}
	}
	if matched == nil || matched.Revoked || matched.IsExpired() {
		saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
			"error":             "invalid_client",
			"error_description": "invalid client_id or client_secret",
		})
		return
	}

	if grantType != "client_credentials" && code == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "authorization code is required",
		})
		return
	}

	scope := saasutil.StringParam(params, "scope")
	if scope == "" {
		if len(matched.Scopes) > 0 {
			scope = strings.Join(matched.Scopes, ",")
		} else {
			scope = DefaultOAuthScope
		}
	}

	accessTok := saasutil.RandomID("shpat_", 16)
	owner := matched.Owner
	if owner == "" {
		owner = "Simverse Shopify App"
	}

	t.mu.Lock()
	putErr := t.auth.Put(ctx, saasutil.Credential{
		ID:     store.NewUUIDv7(),
		Kind:   saasutil.AuthKindShopify,
		Token:  accessTok,
		Owner:  owner,
		Email:  matched.Email,
		Scopes: strings.Split(scope, ","),
	})
	t.mu.Unlock()
	if putErr != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{
			"error": "server_error",
		})
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"access_token": accessTok,
		"scope":        scope,
	})
}

// dispatchWebhookLocked sends signed Shopify webhooks to all subscribers matching topic.
func (t *Twin) dispatchWebhookLocked(ctx context.Context, topic string, payload any, apiVersion string) {
	hooks, err := t.listWebhooksLocked(ctx)
	if err != nil || len(hooks) == 0 {
		return
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	shop := t.ensureShopLocked(ctx)
	defaultSecret := shop.WebhookSecret
	if defaultSecret == "" {
		defaultSecret = DefaultWebhookSecret
	}

	for _, wh := range hooks {
		if wh.Topic != topic && wh.Topic != "*" {
			continue
		}
		secret := wh.Secret
		if secret == "" {
			secret = defaultSecret
		}
		ver := wh.APIVersion
		if ver == "" {
			ver = apiVersion
		}
		if ver == "" {
			ver = DefaultAPIVersion
		}
		headers := map[string]string{
			"X-Shopify-Topic":       topic,
			"X-Shopify-Shop-Domain": shop.MyshopifyDomain,
			"X-Shopify-Hmac-Sha256": saasutil.HMACSHA256Base64(secret, raw),
			"X-Shopify-API-Version": ver,
			"X-Shopify-Webhook-Id":  store.NewUUIDv7(),
		}
		t.webhooks.DispatchAsync(strconv.FormatInt(wh.ID, 10), topic, wh.Address, raw, headers)
	}
}

// Persistence list helpers (caller holds t.mu).

func (t *Twin) listProductsLocked(ctx context.Context) ([]Product, error) {
	recs, err := t.repo.List(ctx, kindProduct)
	if err != nil {
		return nil, err
	}
	out := make([]Product, 0, len(recs))
	for _, rec := range recs {
		var p Product
		if err := json.Unmarshal(rec.Payload, &p); err == nil {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getProductLocked(ctx context.Context, id int64) (Product, error) {
	var p Product
	err := t.repo.Get(ctx, kindProduct, strconv.FormatInt(id, 10), &p)
	return p, err
}

func (t *Twin) listLocationsLocked(ctx context.Context) ([]Location, error) {
	recs, err := t.repo.List(ctx, kindLocation)
	if err != nil {
		return nil, err
	}
	out := make([]Location, 0, len(recs))
	for _, rec := range recs {
		var loc Location
		if err := json.Unmarshal(rec.Payload, &loc); err == nil {
			out = append(out, loc)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getLocationLocked(ctx context.Context, id int64) (Location, error) {
	var loc Location
	err := t.repo.Get(ctx, kindLocation, strconv.FormatInt(id, 10), &loc)
	return loc, err
}

func (t *Twin) listInventoryLevelsLocked(ctx context.Context) ([]InventoryLevel, error) {
	recs, err := t.repo.List(ctx, kindInventoryLevel)
	if err != nil {
		return nil, err
	}
	out := make([]InventoryLevel, 0, len(recs))
	for _, rec := range recs {
		var lvl InventoryLevel
		if err := json.Unmarshal(rec.Payload, &lvl); err == nil {
			out = append(out, lvl)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].InventoryItemID != out[j].InventoryItemID {
			return out[i].InventoryItemID < out[j].InventoryItemID
		}
		return out[i].LocationID < out[j].LocationID
	})
	return out, nil
}

func (t *Twin) listCustomersLocked(ctx context.Context) ([]Customer, error) {
	recs, err := t.repo.List(ctx, kindCustomer)
	if err != nil {
		return nil, err
	}
	out := make([]Customer, 0, len(recs))
	for _, rec := range recs {
		var c Customer
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getCustomerLocked(ctx context.Context, id int64) (Customer, error) {
	var c Customer
	err := t.repo.Get(ctx, kindCustomer, strconv.FormatInt(id, 10), &c)
	return c, err
}

func (t *Twin) listOrdersLocked(ctx context.Context) ([]Order, error) {
	recs, err := t.repo.List(ctx, kindOrder)
	if err != nil {
		return nil, err
	}
	out := make([]Order, 0, len(recs))
	for _, rec := range recs {
		var o Order
		if err := json.Unmarshal(rec.Payload, &o); err == nil {
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getOrderLocked(ctx context.Context, id int64) (Order, error) {
	var o Order
	err := t.repo.Get(ctx, kindOrder, strconv.FormatInt(id, 10), &o)
	return o, err
}

func (t *Twin) listWebhooksLocked(ctx context.Context) ([]Webhook, error) {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil {
		return nil, err
	}
	out := make([]Webhook, 0, len(recs))
	for _, rec := range recs {
		var wh Webhook
		if err := json.Unmarshal(rec.Payload, &wh); err == nil {
			out = append(out, wh)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) findVariantLocked(ctx context.Context, variantID int64) (Product, int, bool) {
	products, err := t.listProductsLocked(ctx)
	if err != nil {
		return Product{}, -1, false
	}
	for _, p := range products {
		for idx, v := range p.Variants {
			if v.ID == variantID {
				return p, idx, true
			}
		}
	}
	return Product{}, -1, false
}

func (t *Twin) syncVariantInventoryLocked(ctx context.Context, inventoryItemID int64, now string) {
	levels, err := t.listInventoryLevelsLocked(ctx)
	if err != nil {
		return
	}
	total := 0
	for _, lvl := range levels {
		if lvl.InventoryItemID == inventoryItemID {
			total += lvl.Available
		}
	}
	products, err := t.listProductsLocked(ctx)
	if err != nil {
		return
	}
	for _, p := range products {
		changed := false
		for i := range p.Variants {
			if p.Variants[i].InventoryItemID == inventoryItemID {
				p.Variants[i].InventoryQuantity = total
				p.Variants[i].UpdatedAt = now
				changed = true
			}
		}
		if changed {
			p.UpdatedAt = now
			_ = t.repo.Put(ctx, kindProduct, strconv.FormatInt(p.ID, 10), p)
		}
	}
}

func (t *Twin) normalizeProductLocked(p Product, counters *Counters, now string) Product {
	if p.ID == 0 {
		p.ID = counters.NextProductID
		counters.NextProductID++
	} else if p.ID >= counters.NextProductID {
		counters.NextProductID = p.ID + 1
	}
	if p.Handle == "" {
		p.Handle = slugify(p.Title)
		if p.Handle == "" {
			p.Handle = fmt.Sprintf("product-%d", p.ID)
		}
	}
	if p.Status == "" {
		p.Status = "active"
	} else {
		p.Status = strings.ToLower(strings.TrimSpace(p.Status))
	}
	if p.PublishedScope == "" {
		p.PublishedScope = "web"
	}
	if p.CreatedAt == "" {
		p.CreatedAt = now
	}
	if p.UpdatedAt == "" {
		p.UpdatedAt = now
	}
	if p.Status == "active" && p.PublishedAt == "" {
		p.PublishedAt = now
	}
	p.AdminGraphQLAPIID = productGID(p.ID)

	if len(p.Variants) == 0 {
		p.Variants = []Variant{{
			Title:               "Default Title",
			Price:               "0.00",
			Position:            1,
			InventoryPolicy:     "deny",
			InventoryManagement: "shopify",
			Taxable:             true,
			RequiresShipping:    true,
			WeightUnit:          "kg",
		}}
	}
	for i := range p.Variants {
		v := &p.Variants[i]
		if v.ID == 0 {
			v.ID = counters.NextVariantID
			counters.NextVariantID++
		} else if v.ID >= counters.NextVariantID {
			counters.NextVariantID = v.ID + 1
		}
		v.ProductID = p.ID
		if v.InventoryItemID == 0 {
			v.InventoryItemID = counters.NextInventoryItemID
			counters.NextInventoryItemID++
		} else if v.InventoryItemID >= counters.NextInventoryItemID {
			counters.NextInventoryItemID = v.InventoryItemID + 1
		}
		if v.Title == "" {
			v.Title = "Default Title"
		}
		if v.Option1 == "" {
			v.Option1 = v.Title
		}
		if v.Price == "" {
			v.Price = "0.00"
		} else {
			v.Price = formatMoney(parseMoney(v.Price))
		}
		if v.Position == 0 {
			v.Position = i + 1
		}
		if v.InventoryPolicy == "" {
			v.InventoryPolicy = "deny"
		}
		if v.InventoryManagement == "" {
			v.InventoryManagement = "shopify"
		}
		if v.WeightUnit == "" {
			v.WeightUnit = "kg"
		}
		if v.CreatedAt == "" {
			v.CreatedAt = now
		}
		if v.UpdatedAt == "" {
			v.UpdatedAt = now
		}
		v.AdminGraphQLAPIID = variantGID(v.ID)
	}
	return p
}

func (t *Twin) normalizeCustomerLocked(c Customer, counters *Counters, currency, now string) Customer {
	if c.ID == 0 {
		c.ID = counters.NextCustomerID
		counters.NextCustomerID++
	} else if c.ID >= counters.NextCustomerID {
		counters.NextCustomerID = c.ID + 1
	}
	if c.State == "" {
		c.State = "enabled"
	}
	if c.Currency == "" {
		c.Currency = currency
	}
	if c.TotalSpent == "" {
		c.TotalSpent = "0.00"
	} else {
		c.TotalSpent = formatMoney(parseMoney(c.TotalSpent))
	}
	if len(c.Addresses) > 0 && c.DefaultAddress == nil {
		addr := c.Addresses[0]
		addr.Default = true
		c.Addresses[0] = addr
		c.DefaultAddress = &addr
	}
	if c.CreatedAt == "" {
		c.CreatedAt = now
	}
	if c.UpdatedAt == "" {
		c.UpdatedAt = now
	}
	c.AdminGraphQLAPIID = customerGID(c.ID)
	return c
}

func (t *Twin) normalizeOrderLocked(ctx context.Context, o Order, counters *Counters, currency, now string) Order {
	if o.ID == 0 {
		o.ID = counters.NextOrderID
		counters.NextOrderID++
	} else if o.ID >= counters.NextOrderID {
		counters.NextOrderID = o.ID + 1
	}
	if o.OrderNumber == 0 {
		o.OrderNumber = counters.NextOrderNumber
		counters.NextOrderNumber++
	} else if o.OrderNumber >= counters.NextOrderNumber {
		counters.NextOrderNumber = o.OrderNumber + 1
	}
	if o.Number == 0 {
		o.Number = o.OrderNumber - 1000
		if o.Number <= 0 {
			o.Number = o.OrderNumber
		}
	}
	if o.Name == "" {
		o.Name = fmt.Sprintf("#%d", o.OrderNumber)
	}
	if o.Currency == "" {
		o.Currency = currency
	}
	if o.FinancialStatus == "" {
		o.FinancialStatus = "paid"
	}
	if o.CreatedAt == "" {
		o.CreatedAt = now
	}
	if o.UpdatedAt == "" {
		o.UpdatedAt = now
	}
	if o.ProcessedAt == "" {
		o.ProcessedAt = o.CreatedAt
	}

	// Resolve customer reference if provided.
	if o.Customer != nil && o.Customer.ID != 0 {
		if existing, err := t.getCustomerLocked(ctx, o.Customer.ID); err == nil {
			o.Customer = &existing
			if o.Email == "" {
				o.Email = existing.Email
			}
		}
	} else if o.Email != "" && o.Customer == nil {
		if customers, err := t.listCustomersLocked(ctx); err == nil {
			for i := range customers {
				if strings.EqualFold(customers[i].Email, o.Email) {
					c := customers[i]
					o.Customer = &c
					break
				}
			}
		}
	}

	// Normalize line items and compute totals.
	var subtotal float64
	for i := range o.LineItems {
		li := &o.LineItems[i]
		if li.ID == 0 {
			li.ID = counters.NextLineItemID
			counters.NextLineItemID++
		} else if li.ID >= counters.NextLineItemID {
			counters.NextLineItemID = li.ID + 1
		}
		if li.VariantID != 0 {
			if p, vIdx, found := t.findVariantLocked(ctx, li.VariantID); found {
				v := p.Variants[vIdx]
				if li.ProductID == 0 {
					li.ProductID = p.ID
				}
				if li.Title == "" {
					li.Title = p.Title
				}
				if li.SKU == "" {
					li.SKU = v.SKU
				}
				if li.Vendor == "" {
					li.Vendor = p.Vendor
				}
				if li.Price == "" {
					li.Price = v.Price
				}
			}
		}
		if li.Quantity <= 0 {
			li.Quantity = 1
		}
		if li.FulfillableQuantity == 0 && (li.FulfillmentStatus == nil || *li.FulfillmentStatus != "fulfilled") {
			li.FulfillableQuantity = li.Quantity
		}
		if li.Name == "" {
			li.Name = li.Title
		}
		if li.Price == "" {
			li.Price = "0.00"
		} else {
			li.Price = formatMoney(parseMoney(li.Price))
		}
		if li.TotalDiscount == "" {
			li.TotalDiscount = "0.00"
		}
		li.AdminGraphQLAPIID = lineItemGID(li.ID)
		subtotal += parseMoney(li.Price) * float64(li.Quantity)
	}

	if o.SubtotalPrice == "" {
		o.SubtotalPrice = formatMoney(subtotal)
	}
	if o.TotalDiscounts == "" {
		o.TotalDiscounts = "0.00"
	}
	if o.TotalTax == "" {
		o.TotalTax = "0.00"
	}
	if o.TotalPrice == "" {
		total := parseMoney(o.SubtotalPrice) - parseMoney(o.TotalDiscounts) + parseMoney(o.TotalTax)
		if total < 0 {
			total = 0
		}
		o.TotalPrice = formatMoney(total)
	}
	if o.Fulfillments == nil {
		o.Fulfillments = []Fulfillment{}
	}
	if o.Refunds == nil {
		o.Refunds = []Refund{}
	}
	o.AdminGraphQLAPIID = orderGID(o.ID)
	return o
}

func isNotFound(err error) bool {
	return errors.Is(err, store.ErrNotFound)
}

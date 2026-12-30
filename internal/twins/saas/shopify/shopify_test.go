package shopify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) *Twin {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	tw := New("simverse", st)
	if err := tw.Reset(context.Background()); err != nil {
		t.Fatalf("reset twin: %v", err)
	}
	return tw
}

func doReq(t *testing.T, tw *Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rdr = strings.NewReader(v)
		case []byte:
			rdr = bytes.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal request body: %v", err)
			}
			rdr = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil && headers["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func authHeaders(token string) map[string]string {
	return map[string]string{
		"X-Shopify-Access-Token": token,
	}
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON response (%d): %v; body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func TestMetadataAndHealth(t *testing.T) {
	tw := newTestTwin(t)
	if tw.Name() != "shopify" {
		t.Fatalf("Name() = %q, want shopify", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "shopify.simverse" || hosts[1] != "store.myshopify.simverse" {
		t.Fatalf("Hostnames() = %v, want [shopify.simverse store.myshopify.simverse]", hosts)
	}

	for _, path := range []string{"/", "/health"} {
		rec := doReq(t, tw, http.MethodGet, path, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
		}
		m := decodeMap(t, rec)
		if m["status"] != "ok" || m["service"] != "shopify" {
			t.Fatalf("GET %s body = %v", path, m)
		}
	}
}

func TestAuthenticationAndRevocation(t *testing.T) {
	tw := newTestTwin(t)

	assertUnauthorized := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d, want 401; body=%s", name, rec.Code, rec.Body.String())
		}
		m := decodeMap(t, rec)
		if m["errors"] != invalidAuthError {
			t.Fatalf("%s: errors = %q, want %q", name, m["errors"], invalidAuthError)
		}
	}

	// Missing auth header on REST & GraphQL
	assertUnauthorized("missing REST auth", doReq(t, tw, http.MethodGet, "/admin/api/2025-01/shop.json", nil, nil))
	assertUnauthorized("missing GraphQL auth", doReq(t, tw, http.MethodPost, "/admin/api/2025-01/graphql.json", map[string]any{"query": "{ shop { name } }"}, nil))

	// Bearer-only MUST be rejected with 401!
	assertUnauthorized("Bearer-only header", doReq(t, tw, http.MethodGet, "/admin/api/2025-01/shop.json", nil, map[string]string{
		"Authorization": "Bearer " + DefaultAccessToken,
	}))

	// Invalid token in X-Shopify-Access-Token
	assertUnauthorized("unknown token", doReq(t, tw, http.MethodGet, "/admin/api/2025-01/shop.json", nil, authHeaders("shpat_wrong")))

	// Valid default credential across multiple API versions
	for _, ver := range []string{"2024-10", "2025-01", "2025-04"} {
		rec := doReq(t, tw, http.MethodGet, "/admin/api/"+ver+"/shop.json", nil, authHeaders(DefaultAccessToken))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET shop (%s) status = %d, want 200; body=%s", ver, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("X-Shopify-API-Version"); got != ver {
			t.Fatalf("X-Shopify-API-Version = %q, want %q", got, ver)
		}
	}

	// Seed custom credential and verify it works
	if err := tw.Seed(context.Background(), map[string]any{
		"tokens": []string{"shpat_seeded_custom_999"},
	}); err != nil {
		t.Fatalf("seed custom token: %v", err)
	}
	rec := doReq(t, tw, http.MethodGet, "/admin/api/2025-01/shop.json", nil, authHeaders("shpat_seeded_custom_999"))
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded token status = %d, want 200", rec.Code)
	}

	// Revoke custom credential and verify 401
	revoked, err := tw.AuthStore().RevokeByToken(context.Background(), "shpat_seeded_custom_999")
	if err != nil || !revoked {
		t.Fatalf("RevokeByToken = (%v, %v), want (true, nil)", revoked, err)
	}
	assertUnauthorized("revoked token", doReq(t, tw, http.MethodGet, "/admin/api/2025-01/shop.json", nil, authHeaders("shpat_seeded_custom_999")))
}

func TestOAuth2TokenExchange(t *testing.T) {
	tw := newTestTwin(t)

	// Invalid client credentials -> 401
	rec := doReq(t, tw, http.MethodPost, "/admin/oauth/access_token", map[string]any{
		"client_id":     DefaultOAuthClientID,
		"client_secret": "wrong-secret",
		"code":          "auth-code-123",
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid client status = %d, want 401", rec.Code)
	}

	// Missing authorization code -> 400
	rec = doReq(t, tw, http.MethodPost, "/admin/oauth/access_token", map[string]any{
		"client_id":     DefaultOAuthClientID,
		"client_secret": DefaultOAuthClientSecret,
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing code status = %d, want 400", rec.Code)
	}

	// Valid JSON exchange -> 200 with shpat_ token
	rec = doReq(t, tw, http.MethodPost, "/admin/oauth/access_token", map[string]any{
		"client_id":     DefaultOAuthClientID,
		"client_secret": DefaultOAuthClientSecret,
		"code":          "auth-code-abc",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("oauth exchange status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	tok, _ := m["access_token"].(string)
	if !strings.HasPrefix(tok, "shpat_") {
		t.Fatalf("access_token = %q, want shpat_ prefix", tok)
	}
	if scope, _ := m["scope"].(string); scope == "" {
		t.Fatalf("expected non-empty scope in oauth response")
	}

	// Minted token works in X-Shopify-Access-Token
	shopRec := doReq(t, tw, http.MethodGet, "/admin/api/2025-01/shop.json", nil, authHeaders(tok))
	if shopRec.Code != http.StatusOK {
		t.Fatalf("minted token shop status = %d, want 200", shopRec.Code)
	}

	// Form-urlencoded exchange also works
	form := url.Values{
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
		"code":          {"form-code-456"},
	}.Encode()
	rec = doReq(t, tw, http.MethodPost, "/admin/oauth/access_token", form, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("form oauth exchange status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
}

func TestProductsVariantsAndInventory(t *testing.T) {
	tw := newTestTwin(t)
	h := authHeaders(DefaultAccessToken)

	// Validation: blank title -> 422
	rec := doReq(t, tw, http.MethodPost, "/admin/api/2025-01/products.json", map[string]any{
		"product": map[string]any{"vendor": "Acme"},
	}, h)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("blank title status = %d, want 422", rec.Code)
	}

	// Create product with two variants
	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/products.json", map[string]any{
		"product": map[string]any{
			"title":        "Mechanical Keyboard",
			"vendor":       "KeyCraft",
			"product_type": "Hardware",
			"tags":         "peripherals, mechanical",
			"variants": []map[string]any{
				{"title": "Tactile", "price": "149.99", "sku": "KB-TAC", "inventory_quantity": 25},
				{"title": "Linear", "price": "159.99", "sku": "KB-LIN", "inventory_quantity": 10},
			},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create product status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	var createResp struct {
		Product Product `json:"product"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("decode created product: %v", err)
	}
	prod := createResp.Product
	if prod.ID == 0 || prod.Handle != "mechanical-keyboard" || len(prod.Variants) != 2 {
		t.Fatalf("unexpected created product: %+v", prod)
	}
	v0 := prod.Variants[0]

	// List products with vendor filter
	rec = doReq(t, tw, http.MethodGet, "/admin/api/2025-01/products.json?vendor=KeyCraft", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("list products status = %d, want 200", rec.Code)
	}
	var listResp struct {
		Products []Product `json:"products"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if len(listResp.Products) != 1 {
		t.Fatalf("filtered products count = %d, want 1", len(listResp.Products))
	}

	// Update product
	rec = doReq(t, tw, http.MethodPut, fmt.Sprintf("/admin/api/2025-01/products/%d.json", prod.ID), map[string]any{
		"product": map[string]any{"status": "draft", "title": "Mechanical Keyboard Pro"},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("update product status = %d, want 200", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &createResp)
	if createResp.Product.Status != "draft" || createResp.Product.Title != "Mechanical Keyboard Pro" {
		t.Fatalf("updated product mismatch: %+v", createResp.Product)
	}

	// Get and update variant
	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/admin/api/2025-01/variants/%d.json", v0.ID), nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("get variant status = %d, want 200", rec.Code)
	}
	rec = doReq(t, tw, http.MethodPut, fmt.Sprintf("/admin/api/2025-01/variants/%d.json", v0.ID), map[string]any{
		"variant": map[string]any{"price": "139.50", "sku": "KB-TAC-V2"},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("update variant status = %d, want 200", rec.Code)
	}
	var varResp struct {
		Variant Variant `json:"variant"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &varResp)
	if varResp.Variant.Price != "139.50" || varResp.Variant.SKU != "KB-TAC-V2" {
		t.Fatalf("updated variant = %+v", varResp.Variant)
	}

	// Locations & Inventory levels
	rec = doReq(t, tw, http.MethodGet, "/admin/api/2025-01/locations.json", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("get locations status = %d, want 200", rec.Code)
	}
	var locsResp struct {
		Locations []Location `json:"locations"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &locsResp)
	if len(locsResp.Locations) == 0 {
		t.Fatalf("expected default primary location")
	}
	locID := locsResp.Locations[0].ID

	// Filter inventory levels by inventory_item_ids
	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/admin/api/2025-01/inventory_levels.json?inventory_item_ids=%d", v0.InventoryItemID), nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("get inventory levels status = %d, want 200", rec.Code)
	}
	var invResp struct {
		InventoryLevels []InventoryLevel `json:"inventory_levels"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &invResp)
	if len(invResp.InventoryLevels) != 1 || invResp.InventoryLevels[0].Available != 25 {
		t.Fatalf("unexpected initial inventory levels: %+v", invResp.InventoryLevels)
	}

	// Set inventory level
	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/inventory_levels/set.json", map[string]any{
		"location_id":       locID,
		"inventory_item_id": v0.InventoryItemID,
		"available":         40,
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("set inventory status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// Adjust inventory level (-7 -> 33)
	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/inventory_levels/adjust.json", map[string]any{
		"location_id":          locID,
		"inventory_item_id":    v0.InventoryItemID,
		"available_adjustment": -7,
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("adjust inventory status = %d, want 200", rec.Code)
	}
	var singleInv struct {
		InventoryLevel InventoryLevel `json:"inventory_level"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &singleInv)
	if singleInv.InventoryLevel.Available != 33 {
		t.Fatalf("adjusted available = %d, want 33", singleInv.InventoryLevel.Available)
	}

	// Verify variant inventory_quantity synced to 33
	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/admin/api/2025-01/variants/%d.json", v0.ID), nil, h)
	_ = json.Unmarshal(rec.Body.Bytes(), &varResp)
	if varResp.Variant.InventoryQuantity != 33 {
		t.Fatalf("variant inventory_quantity = %d, want 33", varResp.Variant.InventoryQuantity)
	}

	// Unknown location returns 404
	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/inventory_levels/set.json", map[string]any{
		"location_id":       999999,
		"inventory_item_id": v0.InventoryItemID,
		"available":         1,
	}, h)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown location status = %d, want 404", rec.Code)
	}

	// Delete product -> 200, subsequent GET -> 404
	rec = doReq(t, tw, http.MethodDelete, fmt.Sprintf("/admin/api/2025-01/products/%d.json", prod.ID), nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete product status = %d, want 200", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/admin/api/2025-01/products/%d.json", prod.ID), nil, h)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get deleted product status = %d, want 404", rec.Code)
	}
}

func TestCustomersCRUDAndSearch(t *testing.T) {
	tw := newTestTwin(t)
	h := authHeaders(DefaultAccessToken)

	// Missing identity -> 422
	rec := doReq(t, tw, http.MethodPost, "/admin/api/2025-01/customers.json", map[string]any{
		"customer": map[string]any{"note": "empty"},
	}, h)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("empty customer status = %d, want 422", rec.Code)
	}

	// Create two customers
	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/customers.json", map[string]any{
		"customer": map[string]any{
			"first_name": "Alice",
			"last_name":  "Mercer",
			"email":      "alice@example.com",
			"tags":       "vip, wholesale",
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create customer 1 status = %d, want 201", rec.Code)
	}
	var cResp struct {
		Customer Customer `json:"customer"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cResp)
	aliceID := cResp.Customer.ID

	// Duplicate email -> 422
	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/customers.json", map[string]any{
		"customer": map[string]any{
			"first_name": "Alice2",
			"email":      "ALICE@example.com",
		},
	}, h)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("duplicate email status = %d, want 422", rec.Code)
	}

	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/customers.json", map[string]any{
		"customer": map[string]any{
			"first_name": "Bob",
			"last_name":  "Stone",
			"email":      "bob@example.com",
			"tags":       "retail",
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create customer 2 status = %d, want 201", rec.Code)
	}

	// Search by tag and email
	rec = doReq(t, tw, http.MethodGet, "/admin/api/2025-01/customers/search.json?query="+url.QueryEscape("tag:vip email:alice"), nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("search customers status = %d, want 200", rec.Code)
	}
	var searchResp struct {
		Customers []Customer `json:"customers"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &searchResp)
	if len(searchResp.Customers) != 1 || searchResp.Customers[0].ID != aliceID {
		t.Fatalf("search results = %+v, want only Alice", searchResp.Customers)
	}

	// Update and delete customer
	rec = doReq(t, tw, http.MethodPut, fmt.Sprintf("/admin/api/2025-01/customers/%d.json", aliceID), map[string]any{
		"customer": map[string]any{"note": "Priority account"},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("update customer status = %d, want 200", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cResp)
	if cResp.Customer.Note != "Priority account" {
		t.Fatalf("updated customer note = %q", cResp.Customer.Note)
	}

	rec = doReq(t, tw, http.MethodDelete, fmt.Sprintf("/admin/api/2025-01/customers/%d.json", aliceID), nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete customer status = %d, want 200", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/admin/api/2025-01/customers/%d.json", aliceID), nil, h)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get deleted customer status = %d, want 404", rec.Code)
	}
}

func TestOrdersFulfillmentsRefundsAndWebhooks(t *testing.T) {
	tw := newTestTwin(t)
	h := authHeaders(DefaultAccessToken)

	// Set up a real HTTP receiver to verify signed outbound webhooks.
	type capturedHook struct {
		Topic      string
		ShopDomain string
		HMAC       string
		Body       []byte
	}
	var (
		hookMu sync.Mutex
		hooks  []capturedHook
		gotCh  = make(chan capturedHook, 10)
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ch := capturedHook{
			Topic:      r.Header.Get("X-Shopify-Topic"),
			ShopDomain: r.Header.Get("X-Shopify-Shop-Domain"),
			HMAC:       r.Header.Get("X-Shopify-Hmac-Sha256"),
			Body:       body,
		}
		hookMu.Lock()
		hooks = append(hooks, ch)
		hookMu.Unlock()
		gotCh <- ch
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	// Register webhook for orders/fulfilled
	rec := doReq(t, tw, http.MethodPost, "/admin/api/2025-01/webhooks.json", map[string]any{
		"webhook": map[string]any{
			"topic":   "orders/fulfilled",
			"address": receiver.URL,
			"format":  "json",
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create webhook status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	var whResp struct {
		Webhook Webhook `json:"webhook"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &whResp)
	whID := whResp.Webhook.ID

	// List webhooks
	rec = doReq(t, tw, http.MethodGet, "/admin/api/2025-01/webhooks.json", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("list webhooks status = %d, want 200", rec.Code)
	}

	// Order validation: empty line_items -> 422
	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/orders.json", map[string]any{
		"order": map[string]any{"email": "buyer@example.com"},
	}, h)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("empty order status = %d, want 422", rec.Code)
	}

	// Create order with 2 line items ($50 + $50 = $100)
	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/orders.json", map[string]any{
		"order": map[string]any{
			"email": "buyer@example.com",
			"line_items": []map[string]any{
				{"title": "Hoodie", "quantity": 2, "price": "50.00"},
			},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create order status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	var ordResp struct {
		Order Order `json:"order"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ordResp)
	order := ordResp.Order
	if order.OrderNumber != 1001 || order.Name != "#1001" || order.TotalPrice != "100.00" || order.FinancialStatus != "paid" || order.FulfillmentStatus != nil {
		t.Fatalf("unexpected created order: %+v", order)
	}

	// Fulfill the order -> transitions fulfillment_status to "fulfilled" and triggers orders/fulfilled webhook
	rec = doReq(t, tw, http.MethodPost, fmt.Sprintf("/admin/api/2025-01/orders/%d/fulfillments.json", order.ID), map[string]any{
		"fulfillment": map[string]any{
			"tracking_company": "UPS",
			"tracking_number":  "1Z999AA10123456784",
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create fulfillment status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}

	// Verify GET fulfillments and updated order fulfillment_status
	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/admin/api/2025-01/orders/%d/fulfillments.json", order.ID), nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("get fulfillments status = %d, want 200", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/admin/api/2025-01/orders/%d.json", order.ID), nil, h)
	_ = json.Unmarshal(rec.Body.Bytes(), &ordResp)
	if ordResp.Order.FulfillmentStatus == nil || *ordResp.Order.FulfillmentStatus != "fulfilled" {
		t.Fatalf("order fulfillment_status = %v, want fulfilled", ordResp.Order.FulfillmentStatus)
	}

	// Wait for webhook delivery and verify Shopify signature headers!
	select {
	case delivered := <-gotCh:
		if delivered.Topic != "orders/fulfilled" {
			t.Fatalf("X-Shopify-Topic = %q, want orders/fulfilled", delivered.Topic)
		}
		if delivered.ShopDomain != "store.myshopify.simverse" {
			t.Fatalf("X-Shopify-Shop-Domain = %q, want store.myshopify.simverse", delivered.ShopDomain)
		}
		wantHMAC := saasutil.HMACSHA256Base64(DefaultWebhookSecret, delivered.Body)
		if delivered.HMAC != wantHMAC {
			t.Fatalf("X-Shopify-Hmac-Sha256 = %q, want %q", delivered.HMAC, wantHMAC)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for orders/fulfilled webhook")
	}

	// Partial refund ($30 of $100) -> partially_refunded
	rec = doReq(t, tw, http.MethodPost, fmt.Sprintf("/admin/api/2025-01/orders/%d/refunds.json", order.ID), map[string]any{
		"refund": map[string]any{
			"note": "Partial discount refund",
			"transactions": []map[string]any{
				{"kind": "refund", "amount": "30.00"},
			},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("partial refund status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/admin/api/2025-01/orders/%d.json", order.ID), nil, h)
	_ = json.Unmarshal(rec.Body.Bytes(), &ordResp)
	if ordResp.Order.FinancialStatus != "partially_refunded" {
		t.Fatalf("financial_status after partial refund = %q, want partially_refunded", ordResp.Order.FinancialStatus)
	}

	// Remaining refund ($70) -> refunded
	rec = doReq(t, tw, http.MethodPost, fmt.Sprintf("/admin/api/2025-01/orders/%d/refunds.json", order.ID), map[string]any{
		"refund": map[string]any{
			"note": "Remaining balance refund",
			"transactions": []map[string]any{
				{"kind": "refund", "amount": "70.00"},
			},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("full refund status = %d, want 201", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/admin/api/2025-01/orders/%d.json", order.ID), nil, h)
	_ = json.Unmarshal(rec.Body.Bytes(), &ordResp)
	if ordResp.Order.FinancialStatus != "refunded" {
		t.Fatalf("financial_status after full refund = %q, want refunded", ordResp.Order.FinancialStatus)
	}

	// GET refunds returns both refunds
	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/admin/api/2025-01/orders/%d/refunds.json", order.ID), nil, h)
	var refList struct {
		Refunds []Refund `json:"refunds"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &refList)
	if len(refList.Refunds) != 2 {
		t.Fatalf("refunds count = %d, want 2", len(refList.Refunds))
	}

	// Close order -> closed_at set
	rec = doReq(t, tw, http.MethodPost, fmt.Sprintf("/admin/api/2025-01/orders/%d/close.json", order.ID), nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("close order status = %d, want 200", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ordResp)
	if ordResp.Order.ClosedAt == nil {
		t.Fatalf("expected closed_at to be set after close")
	}

	// Create a second order and cancel it
	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/orders.json", map[string]any{
		"order": map[string]any{
			"email": "cancel@example.com",
			"line_items": []map[string]any{
				{"title": "Cap", "quantity": 1, "price": "25.00"},
			},
		},
	}, h)
	_ = json.Unmarshal(rec.Body.Bytes(), &ordResp)
	order2ID := ordResp.Order.ID

	rec = doReq(t, tw, http.MethodPost, fmt.Sprintf("/admin/api/2025-01/orders/%d/cancel.json", order2ID), map[string]any{
		"reason": "customer",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel order status = %d, want 200", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ordResp)
	if ordResp.Order.CancelledAt == nil || ordResp.Order.CancelReason == nil || *ordResp.Order.CancelReason != "customer" {
		t.Fatalf("cancelled order mismatch: %+v", ordResp.Order)
	}

	// Second cancel -> 422
	rec = doReq(t, tw, http.MethodPost, fmt.Sprintf("/admin/api/2025-01/orders/%d/cancel.json", order2ID), nil, h)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("double cancel status = %d, want 422", rec.Code)
	}

	// Delete webhook
	rec = doReq(t, tw, http.MethodDelete, fmt.Sprintf("/admin/api/2025-01/webhooks/%d.json", whID), nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete webhook status = %d, want 200", rec.Code)
	}

	// Update and delete order, plus status filters (open / closed / cancelled / any)
	rec = doReq(t, tw, http.MethodPut, fmt.Sprintf("/admin/api/2025-01/orders/%d.json", order.ID), map[string]any{
		"order": map[string]any{"note": "Checked by ops", "tags": "audited"},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("update order status = %d, want 200", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/admin/api/2025-01/orders.json?status=cancelled", nil, h)
	var ordList struct {
		Orders []Order `json:"orders"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ordList)
	if len(ordList.Orders) != 1 || ordList.Orders[0].ID != order2ID {
		t.Fatalf("cancelled orders filter = %+v, want only order2", ordList.Orders)
	}
	rec = doReq(t, tw, http.MethodDelete, fmt.Sprintf("/admin/api/2025-01/orders/%d.json", order2ID), nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete order status = %d, want 200", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/admin/api/2025-01/orders/%d.json", order2ID), nil, h)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get deleted order status = %d, want 404", rec.Code)
	}
}

func TestPartialFulfillmentAndGraphQLErrors(t *testing.T) {
	tw := newTestTwin(t)
	h := authHeaders(DefaultAccessToken)

	// Create order with 2 units
	rec := doReq(t, tw, http.MethodPost, "/admin/api/2025-01/orders.json", map[string]any{
		"order": map[string]any{
			"email": "split@example.com",
			"line_items": []map[string]any{
				{"title": "Boots", "quantity": 2, "price": "120.00"},
			},
		},
	}, h)
	var ordEnv struct {
		Order Order `json:"order"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ordEnv)
	liID := ordEnv.Order.LineItems[0].ID

	// Partial fulfillment of 1 unit -> fulfillment_status == "partial"
	rec = doReq(t, tw, http.MethodPost, fmt.Sprintf("/admin/api/2025-01/orders/%d/fulfillments.json", ordEnv.Order.ID), map[string]any{
		"fulfillment": map[string]any{
			"line_items": []map[string]any{{"id": liID, "quantity": 1}},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("partial fulfill status = %d, want 201", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/admin/api/2025-01/orders/%d.json", ordEnv.Order.ID), nil, h)
	_ = json.Unmarshal(rec.Body.Bytes(), &ordEnv)
	if ordEnv.Order.FulfillmentStatus == nil || *ordEnv.Order.FulfillmentStatus != "partial" {
		t.Fatalf("fulfillment_status = %v, want partial", ordEnv.Order.FulfillmentStatus)
	}

	// GraphQL userErrors for missing title on productCreate and unknown order on orderUpdate
	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/graphql.json", map[string]any{
		"query": `mutation { productCreate(input: { vendor: "Test" }) { product { id } userErrors { field message } } }`,
	}, h)
	m := decodeMap(t, rec)
	pc := m["data"].(map[string]any)["productCreate"].(map[string]any)
	if errs := pc["userErrors"].([]any); len(errs) == 0 {
		t.Fatalf("expected userErrors for blank title in productCreate")
	}

	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/graphql.json", map[string]any{
		"query": `mutation { orderUpdate(input: { id: "gid://shopify/Order/999999", note: "nope" }) { order { id } userErrors { field message } } }`,
	}, h)
	m = decodeMap(t, rec)
	ou := m["data"].(map[string]any)["orderUpdate"].(map[string]any)
	if errs := ou["userErrors"].([]any); len(errs) == 0 {
		t.Fatalf("expected userErrors for unknown order in orderUpdate")
	}
}

func TestAdminGraphQL(t *testing.T) {
	tw := newTestTwin(t)
	h := authHeaders(DefaultAccessToken)

	// Seed a customer and order via REST
	doReq(t, tw, http.MethodPost, "/admin/api/2025-01/customers.json", map[string]any{
		"customer": map[string]any{"first_name": "Clara", "last_name": "Oswald", "email": "clara@example.com"},
	}, h)
	ordRec := doReq(t, tw, http.MethodPost, "/admin/api/2025-01/orders.json", map[string]any{
		"order": map[string]any{
			"email":      "clara@example.com",
			"line_items": []map[string]any{{"title": "Scarf", "quantity": 1, "price": "35.00"}},
		},
	}, h)
	var ordEnv struct {
		Order Order `json:"order"`
	}
	_ = json.Unmarshal(ordRec.Body.Bytes(), &ordEnv)

	// 1. Mutation: productCreate with variables
	rec := doReq(t, tw, http.MethodPost, "/admin/api/2025-01/graphql.json", map[string]any{
		"query": `mutation CreateProd($input: ProductInput!) {
			productCreate(input: $input) {
				product { id title status vendor variants(first: 5) { nodes { title price sku } } }
				userErrors { field message }
			}
		}`,
		"variables": map[string]any{
			"input": map[string]any{
				"title":  "GraphQL Espresso Mug",
				"vendor": "SimCoffee",
				"status": "ACTIVE",
				"variants": []map[string]any{
					{"title": "12oz", "price": "24.00", "sku": "MUG-12"},
				},
			},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("graphql productCreate status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	data := m["data"].(map[string]any)
	pc := data["productCreate"].(map[string]any)
	prodObj := pc["product"].(map[string]any)
	if prodObj["title"] != "GraphQL Espresso Mug" || prodObj["status"] != "ACTIVE" {
		t.Fatalf("unexpected productCreate result: %+v", prodObj)
	}

	// 2. Mutation: orderUpdate using GID
	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/graphql.json", map[string]any{
		"query": `mutation UpdateOrd($input: OrderInput!) {
			orderUpdate(input: $input) {
				order { id name note tags }
				userErrors { field message }
			}
		}`,
		"variables": map[string]any{
			"input": map[string]any{
				"id":   ordEnv.Order.AdminGraphQLAPIID,
				"note": "Updated via GraphQL",
				"tags": []string{"vip", "rush"},
			},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("graphql orderUpdate status = %d, want 200", rec.Code)
	}
	m = decodeMap(t, rec)
	ou := m["data"].(map[string]any)["orderUpdate"].(map[string]any)
	updatedOrd := ou["order"].(map[string]any)
	if updatedOrd["note"] != "Updated via GraphQL" {
		t.Fatalf("orderUpdate note = %v, want 'Updated via GraphQL'", updatedOrd["note"])
	}

	// 3. Query: shop, products, orders, customers in one request
	rec = doReq(t, tw, http.MethodPost, "/admin/api/2025-01/graphql.json", map[string]any{
		"query": `{
			storeInfo: shop { id name myshopifyDomain currencyCode }
			products(first: 10) { edges { node { id title } } pageInfo { hasNextPage } }
			orders(first: 10) { nodes { id name note displayFinancialStatus displayFulfillmentStatus totalPriceSet { shopMoney { amount currencyCode } } } }
			customers(first: 10) { nodes { id email displayName } }
		}`,
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("graphql query status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	m = decodeMap(t, rec)
	if m["errors"] != nil {
		t.Fatalf("unexpected graphql errors: %v", m["errors"])
	}
	qData := m["data"].(map[string]any)
	storeInfo := qData["storeInfo"].(map[string]any)
	if storeInfo["myshopifyDomain"] != "store.myshopify.simverse" {
		t.Fatalf("shop myshopifyDomain = %v", storeInfo["myshopifyDomain"])
	}
	prodEdges := qData["products"].(map[string]any)["edges"].([]any)
	if len(prodEdges) != 1 {
		t.Fatalf("graphql products count = %d, want 1", len(prodEdges))
	}
	ordNodes := qData["orders"].(map[string]any)["nodes"].([]any)
	if len(ordNodes) != 1 || ordNodes[0].(map[string]any)["note"] != "Updated via GraphQL" {
		t.Fatalf("graphql orders = %+v", ordNodes)
	}
	custNodes := qData["customers"].(map[string]any)["nodes"].([]any)
	if len(custNodes) != 1 || custNodes[0].(map[string]any)["email"] != "clara@example.com" {
		t.Fatalf("graphql customers = %+v", custNodes)
	}
}

func TestSeedAndReset(t *testing.T) {
	tw := newTestTwin(t)

	err := tw.Seed(context.Background(), map[string]any{
		"tokens": []string{"shpat_scenario_token_1"},
		"shop": map[string]any{
			"name":     "Acme Outfitters",
			"currency": "CAD",
		},
		"locations": []map[string]any{
			{"id": 50001, "name": "Toronto Hub", "active": true},
		},
		"products": []map[string]any{
			{
				"title":  "Winter Parka",
				"vendor": "Acme",
				"variants": []map[string]any{
					{"title": "Large", "price": "299.00", "sku": "PARKA-L", "inventory_quantity": 12},
				},
			},
		},
		"customers": []map[string]any{
			{"first_name": "Devon", "last_name": "Lee", "email": "devon@acme.simverse"},
		},
		"orders": []map[string]any{
			{
				"email":      "devon@acme.simverse",
				"line_items": []map[string]any{{"title": "Winter Parka", "quantity": 1, "price": "299.00"}},
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	h := authHeaders("shpat_scenario_token_1")
	rec := doReq(t, tw, http.MethodGet, "/admin/api/2025-01/shop.json", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded shop status = %d, want 200", rec.Code)
	}
	var shopResp struct {
		Shop Shop `json:"shop"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &shopResp)
	if shopResp.Shop.Name != "Acme Outfitters" || shopResp.Shop.Currency != "CAD" || shopResp.Shop.PrimaryLocationID != 50001 {
		t.Fatalf("unexpected seeded shop: %+v", shopResp.Shop)
	}

	// Reset clears all seeded state and custom tokens
	if err := tw.Reset(context.Background()); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}

	// Seeded token should no longer work after Reset
	rec = doReq(t, tw, http.MethodGet, "/admin/api/2025-01/shop.json", nil, h)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("seeded token after reset status = %d, want 401", rec.Code)
	}

	// Default token still works and returns clean default shop and zero products
	defH := authHeaders(DefaultAccessToken)
	rec = doReq(t, tw, http.MethodGet, "/admin/api/2025-01/shop.json", nil, defH)
	_ = json.Unmarshal(rec.Body.Bytes(), &shopResp)
	if shopResp.Shop.Name != "Simverse Store" || shopResp.Shop.Currency != "USD" {
		t.Fatalf("post-reset shop = %+v, want Simverse Store / USD", shopResp.Shop)
	}
	rec = doReq(t, tw, http.MethodGet, "/admin/api/2025-01/products.json", nil, defH)
	var pResp struct {
		Products []Product `json:"products"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pResp)
	if len(pResp.Products) != 0 {
		t.Fatalf("post-reset products count = %d, want 0", len(pResp.Products))
	}
}

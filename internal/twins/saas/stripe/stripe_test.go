package stripe_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/stripe"
)

func newTestTwin(t *testing.T) (*stripe.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "stripe.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return stripe.New("simverse", st), st
}

func bearerHeader(key string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + key}
}

func basicKeyHeader(key, pass string) map[string]string {
	raw := base64.StdEncoding.EncodeToString([]byte(key + ":" + pass))
	return map[string]string{"Authorization": "Basic " + raw}
}

func doForm(t *testing.T, tw *stripe.Twin, method, path, formBody string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(formBody))
	if formBody != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func doJSON(t *testing.T, tw *stripe.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode JSON (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return m
}

func assertInvalidAPIKey(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	errObj, ok := m["error"].(map[string]any)
	if !ok {
		t.Fatalf("expected error object, got: %v", m)
	}
	if errObj["type"] != "invalid_request_error" || errObj["message"] != "Invalid API Key provided." {
		t.Fatalf("expected exact Stripe 401 error envelope, got: %v", errObj)
	}
}

func assertStripeError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantType string) map[string]any {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected status %d, got %d: %s", wantStatus, rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	errObj, ok := m["error"].(map[string]any)
	if !ok {
		t.Fatalf("expected error object, got: %v", m)
	}
	if errObj["type"] != wantType {
		t.Fatalf("expected error.type %q, got %v", wantType, errObj)
	}
	return errObj
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "stripe" {
		t.Fatalf("expected Name()=stripe, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "stripe.simverse" || hosts[1] != "api.stripe.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}

	// Unauthenticated root health probe succeeds.
	rec := doForm(t, tw, http.MethodGet, "/", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", rec.Code)
	}
	m := decodeMap(t, rec)
	if m["service"] != "simverse-stripe" || m["status"] != "ok" {
		t.Fatalf("unexpected health body: %v", m)
	}
	if rec.Header().Get("Request-Id") == "" || rec.Header().Get("Stripe-Version") == "" {
		t.Fatalf("expected Request-Id and Stripe-Version headers")
	}
}

func TestAuthentication(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	// 1. Missing Authorization header -> 401
	assertInvalidAPIKey(t, doForm(t, tw, http.MethodGet, "/v1/customers", "", nil))

	// 2. Wrong auth scheme -> 401
	assertInvalidAPIKey(t, doForm(t, tw, http.MethodGet, "/v1/customers", "", map[string]string{
		"Authorization": "Token " + stripe.DefaultSecretKey,
	}))
	assertInvalidAPIKey(t, doForm(t, tw, http.MethodGet, "/v1/customers", "", map[string]string{
		"Authorization": stripe.DefaultSecretKey,
	}))

	// 3. Basic Auth with non-empty password -> 401
	assertInvalidAPIKey(t, doForm(t, tw, http.MethodGet, "/v1/customers", "", basicKeyHeader(stripe.DefaultSecretKey, "notempty")))

	// 4. Unknown key -> 401
	assertInvalidAPIKey(t, doForm(t, tw, http.MethodGet, "/v1/customers", "", bearerHeader("sk_test_unknown_key")))

	// 5. Valid default secret key via Bearer -> 200
	rec := doForm(t, tw, http.MethodGet, "/v1/customers", "", bearerHeader(stripe.DefaultSecretKey))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for Bearer default secret key, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. Valid default secret key via Basic Auth (empty password) -> 200
	rec = doForm(t, tw, http.MethodGet, "/v1/customers", "", basicKeyHeader(stripe.DefaultSecretKey, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for Basic default secret key, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. Valid default restricted key -> 200
	rec = doForm(t, tw, http.MethodGet, "/v1/customers", "", bearerHeader(stripe.DefaultRestrictedKey))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for default restricted key, got %d", rec.Code)
	}

	// 8. Seeded custom API key -> 200, then revoked -> 401
	if err := tw.Seed(ctx, map[string]any{
		"api_keys": []string{"sk_test_custom_seeded_key"},
	}); err != nil {
		t.Fatalf("seed api_keys: %v", err)
	}
	rec = doForm(t, tw, http.MethodGet, "/v1/customers", "", bearerHeader("sk_test_custom_seeded_key"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for seeded custom key, got %d", rec.Code)
	}
	revoked, err := tw.AuthStore().RevokeByToken(ctx, "sk_test_custom_seeded_key")
	if err != nil || !revoked {
		t.Fatalf("expected revoke to succeed, got revoked=%v err=%v", revoked, err)
	}
	assertInvalidAPIKey(t, doForm(t, tw, http.MethodGet, "/v1/customers", "", bearerHeader("sk_test_custom_seeded_key")))
	assertInvalidAPIKey(t, doForm(t, tw, http.MethodGet, "/v1/customers", "", basicKeyHeader("sk_test_custom_seeded_key", "")))
}

func TestCustomersCRUDPaginationAndBracketedMetadata(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := bearerHeader(stripe.DefaultSecretKey)

	// Create 3 customers (form-urlencoded with bracketed metadata + JSON).
	r1 := doForm(t, tw, http.MethodPost, "/v1/customers",
		"email=alice%40acme.test&name=Alice&metadata[order_id]=101&metadata[tier]=gold&address[city]=Austin&address[country]=US", h)
	if r1.Code != http.StatusOK {
		t.Fatalf("create customer 1 failed (%d): %s", r1.Code, r1.Body.String())
	}
	c1 := decodeMap(t, r1)
	id1 := c1["id"].(string)
	if !strings.HasPrefix(id1, "cus_") || c1["object"] != "customer" {
		t.Fatalf("unexpected customer 1: %v", c1)
	}
	meta1 := c1["metadata"].(map[string]any)
	if meta1["order_id"] != "101" || meta1["tier"] != "gold" {
		t.Fatalf("expected bracketed metadata, got %v", meta1)
	}
	addr1 := c1["address"].(map[string]any)
	if addr1["city"] != "Austin" || addr1["country"] != "US" {
		t.Fatalf("expected bracketed address, got %v", addr1)
	}

	r2 := doJSON(t, tw, http.MethodPost, "/v1/customers", map[string]any{
		"email":    "bob@acme.test",
		"name":     "Bob",
		"metadata": map[string]any{"order_id": "102"},
	}, h)
	if r2.Code != http.StatusOK {
		t.Fatalf("create customer 2 failed: %s", r2.Body.String())
	}
	id2 := decodeMap(t, r2)["id"].(string)

	r3 := doForm(t, tw, http.MethodPost, "/v1/customers", "email=carol%40acme.test&name=Carol", h)
	if r3.Code != http.StatusOK {
		t.Fatalf("create customer 3 failed: %s", r3.Body.String())
	}
	id3 := decodeMap(t, r3)["id"].(string)

	// Update customer 1 via POST (unset metadata[tier] by setting empty value).
	upd := doForm(t, tw, http.MethodPost, "/v1/customers/"+id1,
		"name=Alice+Updated&metadata[tier]=&metadata[env]=prod", h)
	if upd.Code != http.StatusOK {
		t.Fatalf("update customer 1 failed: %s", upd.Body.String())
	}
	u1 := decodeMap(t, upd)
	if u1["name"] != "Alice Updated" {
		t.Fatalf("expected updated name, got %v", u1["name"])
	}
	uMeta := u1["metadata"].(map[string]any)
	if uMeta["order_id"] != "101" || uMeta["env"] != "prod" {
		t.Fatalf("unexpected updated metadata: %v", uMeta)
	}
	if _, exists := uMeta["tier"]; exists {
		t.Fatalf("expected tier to be unset, got %v", uMeta)
	}

	// List with email filter.
	listEmail := doForm(t, tw, http.MethodGet, "/v1/customers?email=bob@acme.test", "", h)
	lm := decodeMap(t, listEmail)
	if lm["object"] != "list" || lm["url"] != "/v1/customers" || lm["has_more"] != false {
		t.Fatalf("unexpected list envelope: %v", lm)
	}
	data := lm["data"].([]any)
	if len(data) != 1 || data[0].(map[string]any)["id"] != id2 {
		t.Fatalf("expected only bob, got %v", data)
	}

	// Cursor pagination: newest first (id3, id2, id1), limit=2 -> [id3, id2], has_more=true.
	page1 := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/customers?limit=2", "", h))
	p1Data := page1["data"].([]any)
	if len(p1Data) != 2 || page1["has_more"] != true {
		t.Fatalf("expected 2 items with has_more=true, got %v", page1)
	}
	if p1Data[0].(map[string]any)["id"] != id3 || p1Data[1].(map[string]any)["id"] != id2 {
		t.Fatalf("unexpected page 1 order: %v", p1Data)
	}
	page2 := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/customers?limit=2&starting_after="+id2, "", h))
	p2Data := page2["data"].([]any)
	if len(p2Data) != 1 || page2["has_more"] != false || p2Data[0].(map[string]any)["id"] != id1 {
		t.Fatalf("unexpected page 2: %v", page2)
	}

	// Delete customer 1 and confirm 404 thereafter.
	delRec := doForm(t, tw, http.MethodDelete, "/v1/customers/"+id1, "", h)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete customer failed: %s", delRec.Body.String())
	}
	dm := decodeMap(t, delRec)
	if dm["id"] != id1 || dm["object"] != "customer" || dm["deleted"] != true {
		t.Fatalf("unexpected delete envelope: %v", dm)
	}
	assertStripeError(t, doForm(t, tw, http.MethodGet, "/v1/customers/"+id1, "", h), http.StatusNotFound, "invalid_request_error")
}

func TestIdempotencyKeyAndStripeAccount(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := map[string]string{
		"Authorization":   "Bearer " + stripe.DefaultSecretKey,
		"Idempotency-Key": "idem-cust-create-1",
		"Stripe-Account":  "acct_connected_42",
	}

	r1 := doForm(t, tw, http.MethodPost, "/v1/customers", "email=idem%40acme.test&name=Idem", h)
	if r1.Code != http.StatusOK {
		t.Fatalf("first idempotent call failed: %s", r1.Body.String())
	}
	if r1.Header().Get("Stripe-Account") != "acct_connected_42" {
		t.Fatalf("expected Stripe-Account echoed, got %q", r1.Header().Get("Stripe-Account"))
	}
	if r1.Header().Get("Idempotency-Key") != "idem-cust-create-1" {
		t.Fatalf("expected Idempotency-Key echoed")
	}
	id1 := decodeMap(t, r1)["id"].(string)

	// Replay with identical params returns exact same object & Idempotent-Replayed header.
	r2 := doForm(t, tw, http.MethodPost, "/v1/customers", "email=idem%40acme.test&name=Idem", h)
	if r2.Code != http.StatusOK {
		t.Fatalf("replayed idempotent call failed: %s", r2.Body.String())
	}
	if r2.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("expected Idempotent-Replayed=true")
	}
	if decodeMap(t, r2)["id"].(string) != id1 {
		t.Fatalf("expected same customer id %s on replay", id1)
	}

	// Same Idempotency-Key with different parameters -> 400 idempotency_error.
	r3 := doForm(t, tw, http.MethodPost, "/v1/customers", "email=different%40acme.test&name=Other", h)
	assertStripeError(t, r3, http.StatusBadRequest, "idempotency_error")
}

func TestProductsAndPrices(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := bearerHeader(stripe.DefaultSecretKey)

	// Missing name -> 400
	assertStripeError(t, doForm(t, tw, http.MethodPost, "/v1/products", "description=missing+name", h), http.StatusBadRequest, "invalid_request_error")

	// Create product
	prodRec := doForm(t, tw, http.MethodPost, "/v1/products", "name=Enterprise+Plan&description=Monthly+SaaS&metadata[sku]=ENT", h)
	if prodRec.Code != http.StatusOK {
		t.Fatalf("create product failed: %s", prodRec.Body.String())
	}
	prod := decodeMap(t, prodRec)
	prodID := prod["id"].(string)

	// Update product
	updProd := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/products/"+prodID, "active=false&name=Enterprise+V2", h))
	if updProd["active"] != false || updProd["name"] != "Enterprise V2" {
		t.Fatalf("unexpected updated product: %v", updProd)
	}

	// Create recurring price for product
	priceRec := doForm(t, tw, http.MethodPost, "/v1/prices",
		"currency=USD&unit_amount=4900&product="+prodID+"&recurring[interval]=month&recurring[interval_count]=1&nickname=Monthly+Seat", h)
	if priceRec.Code != http.StatusOK {
		t.Fatalf("create price failed: %s", priceRec.Body.String())
	}
	pr := decodeMap(t, priceRec)
	prID := pr["id"].(string)
	if pr["currency"] != "usd" || pr["type"] != "recurring" || pr["unit_amount"].(float64) != 4900 {
		t.Fatalf("unexpected recurring price: %v", pr)
	}
	recObj := pr["recurring"].(map[string]any)
	if recObj["interval"] != "month" || recObj["interval_count"].(float64) != 1 {
		t.Fatalf("unexpected recurring config: %v", recObj)
	}

	// Create one-time price with inline product_data
	inlineRec := doForm(t, tw, http.MethodPost, "/v1/prices",
		"currency=eur&unit_amount=1500&product_data[name]=Setup+Fee", h)
	if inlineRec.Code != http.StatusOK {
		t.Fatalf("create inline price failed: %s", inlineRec.Body.String())
	}
	inlinePr := decodeMap(t, inlineRec)
	if inlinePr["type"] != "one_time" || !strings.HasPrefix(inlinePr["product"].(string), "prod_") {
		t.Fatalf("unexpected inline price: %v", inlinePr)
	}

	// List prices filtered by type=recurring & product
	listRec := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/prices?type=recurring&product="+prodID, "", h))
	items := listRec["data"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != prID {
		t.Fatalf("expected only recurring price, got %v", items)
	}

	// Get price by ID
	gotPr := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/prices/"+prID, "", h))
	if gotPr["id"] != prID {
		t.Fatalf("expected price %s, got %v", prID, gotPr)
	}
}

func TestPaymentIntentsChargesRefundsAndDisputes(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := bearerHeader(stripe.DefaultSecretKey)

	// 1. Standard PaymentIntent lifecycle: requires_payment_method -> requires_confirmation -> succeeded
	pi1 := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/payment_intents",
		"amount=5000&currency=usd&description=Order+1&metadata[order_id]=ord_1", h))
	pi1ID := pi1["id"].(string)
	if pi1["status"] != "requires_payment_method" || !strings.HasPrefix(pi1["client_secret"].(string), pi1ID+"_secret_") {
		t.Fatalf("unexpected initial PaymentIntent: %v", pi1)
	}
	pi1Upd := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/payment_intents/"+pi1ID, "payment_method=pm_card_visa", h))
	if pi1Upd["status"] != "requires_confirmation" {
		t.Fatalf("expected requires_confirmation, got %v", pi1Upd["status"])
	}
	pi1Conf := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/payment_intents/"+pi1ID+"/confirm", "", h))
	if pi1Conf["status"] != "succeeded" || pi1Conf["amount_received"].(float64) != 5000 {
		t.Fatalf("expected succeeded PaymentIntent, got %v", pi1Conf)
	}
	chargeID := pi1Conf["latest_charge"].(string)
	if !strings.HasPrefix(chargeID, "ch_") {
		t.Fatalf("expected latest_charge ch_..., got %q", chargeID)
	}

	// Verify charge created and retrievable
	ch := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/charges/"+chargeID, "", h))
	if ch["amount"].(float64) != 5000 || ch["captured"] != true || ch["paid"] != true {
		t.Fatalf("unexpected charge: %v", ch)
	}

	// 2. Partial refund via payment_intent, then remaining refund via charge, then over-refund rejected
	rf1 := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/refunds", "payment_intent="+pi1ID+"&amount=2000&reason=requested_by_customer", h))
	if rf1["status"] != "succeeded" || rf1["amount"].(float64) != 2000 || rf1["charge"] != chargeID {
		t.Fatalf("unexpected partial refund: %v", rf1)
	}
	rf2 := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/refunds", "charge="+chargeID, h))
	if rf2["amount"].(float64) != 3000 {
		t.Fatalf("expected remaining refund 3000, got %v", rf2)
	}
	// Charge should now be marked fully refunded
	chAfter := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/charges/"+chargeID, "", h))
	if chAfter["refunded"] != true || chAfter["amount_refunded"].(float64) != 5000 {
		t.Fatalf("expected charge refunded=true, got %v", chAfter)
	}
	// Further refund must fail with 400
	assertStripeError(t, doForm(t, tw, http.MethodPost, "/v1/refunds", "charge="+chargeID+"&amount=100", h), http.StatusBadRequest, "invalid_request_error")

	// List & get refunds
	rfList := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/refunds?charge="+chargeID, "", h))
	if len(rfList["data"].([]any)) != 2 {
		t.Fatalf("expected 2 refunds for charge, got %v", rfList)
	}
	gotRf := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/refunds/"+rf1["id"].(string), "", h))
	if gotRf["id"] != rf1["id"] {
		t.Fatalf("unexpected refund get: %v", gotRf)
	}

	// 3. Immediate confirm=true with manual capture -> requires_capture -> partial capture -> succeeded
	piMan := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/payment_intents",
		"amount=8000&currency=usd&capture_method=manual&confirm=true&payment_method=pm_card_visa", h))
	if piMan["status"] != "requires_capture" || piMan["amount_capturable"].(float64) != 8000 {
		t.Fatalf("expected requires_capture, got %v", piMan)
	}
	piCap := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/payment_intents/"+piMan["id"].(string)+"/capture",
		"amount_to_capture=6500", h))
	if piCap["status"] != "succeeded" || piCap["amount_received"].(float64) != 6500 || piCap["amount_capturable"].(float64) != 0 {
		t.Fatalf("unexpected captured PaymentIntent: %v", piCap)
	}

	// 4. Cancel flow + invalid state transitions
	piCancel := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/payment_intents", "amount=1200&currency=usd", h))
	piCanceled := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/payment_intents/"+piCancel["id"].(string)+"/cancel",
		"cancellation_reason=abandoned", h))
	if piCanceled["status"] != "canceled" || piCanceled["cancellation_reason"] != "abandoned" {
		t.Fatalf("unexpected canceled PI: %v", piCanceled)
	}
	assertStripeError(t, doForm(t, tw, http.MethodPost, "/v1/payment_intents/"+piCancel["id"].(string)+"/confirm", "", h), http.StatusBadRequest, "invalid_request_error")
	assertStripeError(t, doForm(t, tw, http.MethodPost, "/v1/payment_intents/"+pi1ID+"/cancel", "", h), http.StatusBadRequest, "invalid_request_error")

	// 5. Declined test card -> 402 card_error
	assertStripeError(t, doForm(t, tw, http.MethodPost, "/v1/payment_intents",
		"amount=1000&currency=usd&confirm=true&payment_method=pm_card_chargeDeclined", h), http.StatusPaymentRequired, "card_error")

	// 6. Direct Charge + Dispute creation via test source tok_createDispute + Dispute close
	chDisp := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/charges",
		"amount=4200&currency=usd&source=tok_createDispute&description=Disputed+Charge", h))
	dispList := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/disputes?charge="+chDisp["id"].(string), "", h))
	disps := dispList["data"].([]any)
	if len(disps) != 1 {
		t.Fatalf("expected 1 dispute for charge, got %v", dispList)
	}
	dpID := disps[0].(map[string]any)["id"].(string)
	closed := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/disputes/"+dpID+"/close", "", h))
	if closed["status"] != "lost" {
		t.Fatalf("expected closed dispute status=lost, got %v", closed)
	}
	// Closing twice returns 400
	assertStripeError(t, doForm(t, tw, http.MethodPost, "/v1/disputes/"+dpID+"/close", "", h), http.StatusBadRequest, "invalid_request_error")
}

func TestCheckoutSessions(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := bearerHeader(stripe.DefaultSecretKey)

	// Create session with bracketed inline line_items
	csRec := doForm(t, tw, http.MethodPost, "/v1/checkout/sessions",
		"mode=payment&success_url=https://shop.simverse/ok&cancel_url=https://shop.simverse/cancel"+
			"&line_items[0][price_data][currency]=usd&line_items[0][price_data][unit_amount]=2500"+
			"&line_items[0][price_data][product_data][name]=Pro+Widget&line_items[0][quantity]=2"+
			"&metadata[cart]=cart_7", h)
	if csRec.Code != http.StatusOK {
		t.Fatalf("create checkout session failed: %s", csRec.Body.String())
	}
	cs := decodeMap(t, csRec)
	csID := cs["id"].(string)
	if !strings.HasPrefix(csID, "cs_test_") || cs["status"] != "open" || cs["amount_total"].(float64) != 5000 {
		t.Fatalf("unexpected checkout session: %v", cs)
	}

	// Complete session -> creates PaymentIntent & marks paid
	comp := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/checkout/sessions/"+csID+"/complete", "", h))
	if comp["status"] != "complete" || comp["payment_status"] != "paid" || !strings.HasPrefix(comp["payment_intent"].(string), "pi_") {
		t.Fatalf("unexpected completed session: %v", comp)
	}
	// Expiring a completed session fails with 400
	assertStripeError(t, doForm(t, tw, http.MethodPost, "/v1/checkout/sessions/"+csID+"/expire", "", h), http.StatusBadRequest, "invalid_request_error")

	// Create second session and expire it
	cs2 := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/checkout/sessions", "mode=setup", h))
	exp := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/checkout/sessions/"+cs2["id"].(string)+"/expire", "", h))
	if exp["status"] != "expired" {
		t.Fatalf("expected expired status, got %v", exp)
	}

	// List checkout sessions filtered by status=complete
	listed := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/checkout/sessions?status=complete", "", h))
	if len(listed["data"].([]any)) != 1 {
		t.Fatalf("expected 1 completed checkout session, got %v", listed)
	}
}

func TestSubscriptionsAndInvoices(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := bearerHeader(stripe.DefaultSecretKey)

	cust := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/customers", "email=sub%40acme.test&name=Sub+User", h))
	custID := cust["id"].(string)
	price := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/prices",
		"currency=usd&unit_amount=2900&product_data[name]=Starter&recurring[interval]=month", h))
	priceID := price["id"].(string)

	// Create subscription with Stripe bracketed items[0][price]=...
	subRec := doForm(t, tw, http.MethodPost, "/v1/subscriptions",
		"customer="+custID+"&items[0][price]="+priceID+"&items[0][quantity]=3&metadata[plan]=starter", h)
	if subRec.Code != http.StatusOK {
		t.Fatalf("create subscription failed: %s", subRec.Body.String())
	}
	sub := decodeMap(t, subRec)
	subID := sub["id"].(string)
	if sub["status"] != "active" || sub["customer"] != custID || !strings.HasPrefix(sub["latest_invoice"].(string), "in_") {
		t.Fatalf("unexpected subscription: %v", sub)
	}
	itemsData := sub["items"].(map[string]any)["data"].([]any)
	if len(itemsData) != 1 || itemsData[0].(map[string]any)["quantity"].(float64) != 3 {
		t.Fatalf("unexpected subscription items: %v", itemsData)
	}

	// Update subscription
	subUpd := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/subscriptions/"+subID, "cancel_at_period_end=true", h))
	if subUpd["cancel_at_period_end"] != true {
		t.Fatalf("expected cancel_at_period_end=true, got %v", subUpd)
	}

	// Cancel subscription via DELETE -> returns canceled subscription object
	subDel := decodeMap(t, doForm(t, tw, http.MethodDelete, "/v1/subscriptions/"+subID, "", h))
	if subDel["status"] != "canceled" || subDel["canceled_at"] == nil {
		t.Fatalf("expected canceled subscription, got %v", subDel)
	}

	// Manual Invoices lifecycle: draft -> finalize (open) -> pay (paid); plus open -> void
	inv1 := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/invoices",
		"customer="+custID+"&amount_due=9900&currency=usd&description=Consulting", h))
	inv1ID := inv1["id"].(string)
	if inv1["status"] != "draft" || inv1["amount_due"].(float64) != 9900 {
		t.Fatalf("unexpected draft invoice: %v", inv1)
	}
	inv1Fin := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/invoices/"+inv1ID+"/finalize", "", h))
	if inv1Fin["status"] != "open" || inv1Fin["number"] == "" {
		t.Fatalf("unexpected finalized invoice: %v", inv1Fin)
	}
	inv1Paid := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/invoices/"+inv1ID+"/pay", "", h))
	if inv1Paid["status"] != "paid" || inv1Paid["paid"] != true || inv1Paid["amount_remaining"].(float64) != 0 {
		t.Fatalf("unexpected paid invoice: %v", inv1Paid)
	}
	// Cannot void a paid invoice
	assertStripeError(t, doForm(t, tw, http.MethodPost, "/v1/invoices/"+inv1ID+"/void", "", h), http.StatusBadRequest, "invalid_request_error")

	// Second invoice: finalize -> void
	inv2 := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/invoices", "customer="+custID+"&amount_due=1500", h))
	inv2ID := inv2["id"].(string)
	_ = doForm(t, tw, http.MethodPost, "/v1/invoices/"+inv2ID+"/finalize", "", h)
	inv2Void := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/invoices/"+inv2ID+"/void", "", h))
	if inv2Void["status"] != "void" || inv2Void["amount_remaining"].(float64) != 0 {
		t.Fatalf("unexpected voided invoice: %v", inv2Void)
	}
}

func TestEventsAndSignedWebhookDelivery(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := bearerHeader(stripe.DefaultSecretKey)

	type capturedDelivery struct {
		sig  string
		body []byte
	}
	var (
		mu         sync.Mutex
		deliveries []capturedDelivery
		gotCh      = make(chan struct{}, 10)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		deliveries = append(deliveries, capturedDelivery{
			sig:  r.Header.Get("Stripe-Signature"),
			body: b,
		})
		mu.Unlock()
		gotCh <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Register webhook endpoint via bracketed enabled_events[]
	weRec := doForm(t, tw, http.MethodPost, "/v1/webhook_endpoints",
		"url="+srv.URL+"&enabled_events[]=checkout.session.completed&enabled_events[]=payment_intent.succeeded", h)
	if weRec.Code != http.StatusOK {
		t.Fatalf("create webhook endpoint failed: %s", weRec.Body.String())
	}
	we := decodeMap(t, weRec)
	weID := we["id"].(string)
	secret := we["secret"].(string)
	if !strings.HasPrefix(weID, "we_") || !strings.HasPrefix(secret, "whsec_") {
		t.Fatalf("expected we_ ID and whsec_ secret on create, got %v", we)
	}

	// GET webhook_endpoint must NOT expose secret
	weGet := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/webhook_endpoints/"+weID, "", h))
	if _, hasSecret := weGet["secret"]; hasSecret {
		t.Fatalf("expected secret omitted on GET webhook_endpoint, got %v", weGet)
	}

	// Create and complete checkout session -> emits payment_intent.succeeded AND checkout.session.completed
	cs := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/checkout/sessions",
		"mode=payment&line_items[0][price_data][currency]=usd&line_items[0][price_data][unit_amount]=3500&line_items[0][quantity]=1", h))
	_ = doForm(t, tw, http.MethodPost, "/v1/checkout/sessions/"+cs["id"].(string)+"/complete", "", h)

	// Wait for both webhook deliveries
	for i := 0; i < 2; i++ {
		select {
		case <-gotCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for webhook delivery #%d", i+1)
		}
	}

	mu.Lock()
	gotDeliveries := append([]capturedDelivery(nil), deliveries...)
	mu.Unlock()

	seenTypes := map[string]bool{}
	for _, d := range gotDeliveries {
		// Verify Stripe-Signature: t=<unix>,v1=<hmac_sha256_hex(ts+"."+body)>
		var ts, v1 string
		for _, part := range strings.Split(d.sig, ",") {
			if strings.HasPrefix(part, "t=") {
				ts = strings.TrimPrefix(part, "t=")
			} else if strings.HasPrefix(part, "v1=") {
				v1 = strings.TrimPrefix(part, "v1=")
			}
		}
		if ts == "" || v1 == "" {
			t.Fatalf("malformed Stripe-Signature header: %q", d.sig)
		}
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(ts + "." + string(d.body)))
		wantSig := hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(v1), []byte(wantSig)) {
			t.Fatalf("invalid Stripe-Signature HMAC: got %s, want %s", v1, wantSig)
		}

		var ev map[string]any
		if err := json.Unmarshal(d.body, &ev); err != nil {
			t.Fatalf("unmarshal webhook event: %v", err)
		}
		if ev["object"] != "event" || !strings.HasPrefix(ev["id"].(string), "evt_") {
			t.Fatalf("unexpected webhook event envelope: %v", ev)
		}
		seenTypes[ev["type"].(string)] = true
	}
	if !seenTypes["checkout.session.completed"] || !seenTypes["payment_intent.succeeded"] {
		t.Fatalf("expected both checkout.session.completed and payment_intent.succeeded, got %v", seenTypes)
	}

	// Query /v1/events filtered by type and retrieve single event
	evList := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/events?type=checkout.session.completed", "", h))
	evData := evList["data"].([]any)
	if len(evData) != 1 {
		t.Fatalf("expected 1 checkout.session.completed event, got %v", evList)
	}
	evID := evData[0].(map[string]any)["id"].(string)
	evSingle := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/events/"+evID, "", h))
	if evSingle["type"] != "checkout.session.completed" {
		t.Fatalf("unexpected single event: %v", evSingle)
	}

	// Update and delete webhook endpoint
	weUpd := decodeMap(t, doForm(t, tw, http.MethodPost, "/v1/webhook_endpoints/"+weID, "disabled=true&description=Paused", h))
	if weUpd["status"] != "disabled" || weUpd["description"] != "Paused" {
		t.Fatalf("unexpected updated webhook endpoint: %v", weUpd)
	}
	weDel := decodeMap(t, doForm(t, tw, http.MethodDelete, "/v1/webhook_endpoints/"+weID, "", h))
	if weDel["deleted"] != true || weDel["object"] != "webhook_endpoint" {
		t.Fatalf("unexpected webhook delete response: %v", weDel)
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	seedData := map[string]any{
		"api_keys": []string{"sk_test_scenario_key"},
		"customers": []map[string]any{
			{"id": "cus_seed_1", "email": "seed@acme.test", "name": "Seeded Customer"},
		},
		"products": []map[string]any{
			{"id": "prod_seed_1", "name": "Seeded Product", "active": true},
		},
		"prices": []map[string]any{
			{"id": "price_seed_1", "product": "prod_seed_1", "currency": "usd", "unit_amount": 1900},
		},
		"disputes": []map[string]any{
			{"id": "dp_seed_1", "charge": "ch_seed_1", "amount": 1900, "currency": "usd", "reason": "fraudulent", "status": "needs_response"},
		},
		"webhook_endpoints": []map[string]any{
			{"id": "we_seed_1", "url": "https://collector.simverse/stripe", "enabled_events": []string{"*"}},
		},
	}
	if err := tw.Seed(ctx, seedData); err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	h := bearerHeader("sk_test_scenario_key")
	cust := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/customers/cus_seed_1", "", h))
	if cust["email"] != "seed@acme.test" {
		t.Fatalf("unexpected seeded customer: %v", cust)
	}
	dp := decodeMap(t, doForm(t, tw, http.MethodGet, "/v1/disputes/dp_seed_1", "", h))
	if dp["status"] != "needs_response" {
		t.Fatalf("unexpected seeded dispute: %v", dp)
	}

	// Reset wipes all seeded records and custom API keys while keeping built-in defaults.
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	assertInvalidAPIKey(t, doForm(t, tw, http.MethodGet, "/v1/customers/cus_seed_1", "", h))
	assertStripeError(t, doForm(t, tw, http.MethodGet, "/v1/customers/cus_seed_1", "", bearerHeader(stripe.DefaultSecretKey)), http.StatusNotFound, "invalid_request_error")
}

package shippo

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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

func shippoTokenHeaders(tok string) map[string]string {
	return map[string]string{"Authorization": "ShippoToken " + tok}
}

func bearerHeaders(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok}
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON (%d): %v; body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func TestMetadataAndHealth(t *testing.T) {
	tw := newTestTwin(t)
	if tw.Name() != "shippo" {
		t.Fatalf("Name() = %q, want shippo", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "shippo.simverse" || hosts[1] != "api.goshippo.simverse" {
		t.Fatalf("Hostnames() = %v, want [shippo.simverse api.goshippo.simverse]", hosts)
	}

	for _, path := range []string{"/", "/health"} {
		rec := doReq(t, tw, http.MethodGet, path, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
		}
		m := decodeMap(t, rec)
		if m["status"] != "ok" || m["service"] != "shippo" {
			t.Fatalf("GET %s body = %v", path, m)
		}
	}
}

func TestAuthenticationSchemesOAuthAndRevocation(t *testing.T) {
	tw := newTestTwin(t)

	assertInvalidToken := func(label string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d, want 401; body=%s", label, rec.Code, rec.Body.String())
		}
		m := decodeMap(t, rec)
		if m["detail"] != "Invalid token." {
			t.Fatalf("%s: detail = %v, want %q", label, m["detail"], "Invalid token.")
		}
	}

	// Missing auth
	assertInvalidToken("missing auth", doReq(t, tw, http.MethodGet, "/addresses", nil, nil))

	// Unknown scheme: Basic auth must be rejected
	basic := base64.StdEncoding.EncodeToString([]byte(DefaultShippoToken + ":"))
	assertInvalidToken("Basic scheme", doReq(t, tw, http.MethodGet, "/addresses", nil, map[string]string{
		"Authorization": "Basic " + basic,
	}))

	// Unknown scheme: Token
	assertInvalidToken("Token scheme", doReq(t, tw, http.MethodGet, "/addresses", nil, map[string]string{
		"Authorization": "Token " + DefaultShippoToken,
	}))

	// Raw header without scheme
	assertInvalidToken("raw token", doReq(t, tw, http.MethodGet, "/addresses", nil, map[string]string{
		"Authorization": DefaultShippoToken,
	}))

	// Wrong scheme for credential kind (Bearer using ShippoToken, ShippoToken using OAuth Bearer)
	assertInvalidToken("Bearer with ShippoToken", doReq(t, tw, http.MethodGet, "/addresses", nil, bearerHeaders(DefaultShippoToken)))
	assertInvalidToken("ShippoToken with OAuth token", doReq(t, tw, http.MethodGet, "/addresses", nil, shippoTokenHeaders(DefaultOAuthToken)))

	// Invalid unknown tokens
	assertInvalidToken("unknown ShippoToken", doReq(t, tw, http.MethodGet, "/addresses", nil, shippoTokenHeaders("shippo_test_does_not_exist")))
	assertInvalidToken("unknown Bearer", doReq(t, tw, http.MethodGet, "/addresses", nil, bearerHeaders("not_a_real_oauth_token")))

	// Valid default ShippoToken
	rec := doReq(t, tw, http.MethodGet, "/addresses", nil, shippoTokenHeaders(DefaultShippoToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("default ShippoToken GET /addresses = %d; body=%s", rec.Code, rec.Body.String())
	}

	// Valid default OAuth Bearer token (also verifies trailing slash support)
	rec = doReq(t, tw, http.MethodGet, "/addresses/", nil, bearerHeaders(DefaultOAuthToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("default OAuth Bearer GET /addresses/ = %d; body=%s", rec.Code, rec.Body.String())
	}

	// OAuth 2.0 token exchange via POST /oauth/access_token
	tokRec := doReq(t, tw, http.MethodPost, "/oauth/access_token", map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     DefaultOAuthClientID,
		"client_secret": DefaultOAuthClientSecret,
		"code":          "simverse-auth-code-1",
	}, nil)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("POST /oauth/access_token = %d; body=%s", tokRec.Code, tokRec.Body.String())
	}
	tokResp := decodeMap(t, tokRec)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if !strings.HasPrefix(accessTok, "shippo_oauth_") || refreshTok == "" {
		t.Fatalf("unexpected OAuth token response: %v", tokResp)
	}

	// Use minted OAuth token with Bearer auth
	rec = doReq(t, tw, http.MethodGet, "/shipments", nil, bearerHeaders(accessTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("minted OAuth Bearer GET /shipments = %d; body=%s", rec.Code, rec.Body.String())
	}

	// Revoke the minted OAuth token and verify 401
	revoked, err := tw.AuthStore().RevokeByToken(context.Background(), accessTok)
	if err != nil || !revoked {
		t.Fatalf("RevokeByToken failed: revoked=%v err=%v", revoked, err)
	}
	assertInvalidToken("revoked OAuth token", doReq(t, tw, http.MethodGet, "/shipments", nil, bearerHeaders(accessTok)))

	// Revoke default ShippoToken and verify 401
	revoked, err = tw.AuthStore().RevokeByToken(context.Background(), DefaultShippoToken)
	if err != nil || !revoked {
		t.Fatalf("RevokeByToken default failed: revoked=%v err=%v", revoked, err)
	}
	assertInvalidToken("revoked default ShippoToken", doReq(t, tw, http.MethodGet, "/addresses", nil, shippoTokenHeaders(DefaultShippoToken)))

	// Refresh token grant still mints a fresh valid OAuth Bearer token
	refRec := doReq(t, tw, http.MethodPost, "/oauth/access_token", map[string]any{
		"grant_type":    "refresh_token",
		"refresh_token": refreshTok,
	}, nil)
	if refRec.Code != http.StatusOK {
		t.Fatalf("refresh_token grant = %d; body=%s", refRec.Code, refRec.Body.String())
	}
	refResp := decodeMap(t, refRec)
	newAccess, _ := refResp["access_token"].(string)
	rec = doReq(t, tw, http.MethodGet, "/parcels", nil, bearerHeaders(newAccess))
	if rec.Code != http.StatusOK {
		t.Fatalf("refreshed OAuth token GET /parcels = %d; body=%s", rec.Code, rec.Body.String())
	}
}

func TestAddressesAndParcelsLifecycle(t *testing.T) {
	tw := newTestTwin(t)
	h := shippoTokenHeaders(DefaultShippoToken)

	// Missing required country returns 400
	badAddr := doReq(t, tw, http.MethodPost, "/addresses", map[string]any{
		"name":    "Shawn Ippotle",
		"street1": "215 Clayton St.",
	}, h)
	if badAddr.Code != http.StatusBadRequest {
		t.Fatalf("POST /addresses without country = %d, want 400", badAddr.Code)
	}

	// Create valid address with validate=true
	addrRec := doReq(t, tw, http.MethodPost, "/addresses", map[string]any{
		"name":     "Shawn Ippotle",
		"company":  "Shippo",
		"street1":  "215 Clayton St.",
		"city":     "San Francisco",
		"state":    "CA",
		"zip":      "94117",
		"country":  "US",
		"email":    "shippotle@shippo.simverse",
		"validate": true,
	}, h)
	if addrRec.Code != http.StatusCreated {
		t.Fatalf("POST /addresses = %d; body=%s", addrRec.Code, addrRec.Body.String())
	}
	var addr Address
	if err := json.Unmarshal(addrRec.Body.Bytes(), &addr); err != nil {
		t.Fatalf("decode address: %v", err)
	}
	if addr.ObjectID == "" || !addr.IsComplete || addr.ValidationResults == nil || !addr.ValidationResults.IsValid {
		t.Fatalf("unexpected address response: %+v", addr)
	}

	// Fetch address by object_id
	getAddr := doReq(t, tw, http.MethodGet, "/addresses/"+addr.ObjectID, nil, h)
	if getAddr.Code != http.StatusOK {
		t.Fatalf("GET /addresses/{id} = %d", getAddr.Code)
	}

	// Missing address returns 404
	missAddr := doReq(t, tw, http.MethodGet, "/addresses/nonexistent", nil, h)
	if missAddr.Code != http.StatusNotFound {
		t.Fatalf("GET /addresses/nonexistent = %d, want 404", missAddr.Code)
	}

	// List addresses with country filter
	listAddr := doReq(t, tw, http.MethodGet, "/addresses?country=US&city=san", nil, h)
	if listAddr.Code != http.StatusOK {
		t.Fatalf("GET /addresses = %d", listAddr.Code)
	}
	var addrPage PaginatedList[Address]
	if err := json.Unmarshal(listAddr.Body.Bytes(), &addrPage); err != nil {
		t.Fatalf("decode address list: %v", err)
	}
	if len(addrPage.Results) != 1 || addrPage.Results[0].ObjectID != addr.ObjectID {
		t.Fatalf("unexpected address list: %+v", addrPage.Results)
	}

	// Parcel validation error (missing weight/dimensions)
	badParcel := doReq(t, tw, http.MethodPost, "/parcels", map[string]any{
		"distance_unit": "in",
	}, h)
	if badParcel.Code != http.StatusBadRequest {
		t.Fatalf("POST /parcels invalid = %d, want 400", badParcel.Code)
	}

	// Create parcel accepting numeric & string fields
	parcelRec := doReq(t, tw, http.MethodPost, "/parcels", map[string]any{
		"length":        "10",
		"width":         6.5,
		"height":        4,
		"distance_unit": "in",
		"weight":        "2.5",
		"mass_unit":     "lb",
	}, h)
	if parcelRec.Code != http.StatusCreated {
		t.Fatalf("POST /parcels = %d; body=%s", parcelRec.Code, parcelRec.Body.String())
	}
	var parcel Parcel
	if err := json.Unmarshal(parcelRec.Body.Bytes(), &parcel); err != nil {
		t.Fatalf("decode parcel: %v", err)
	}
	if parcel.ObjectID == "" || parcel.ObjectState != "VALID" || parcel.Weight != "2.5" || parcel.Width != "6.5" {
		t.Fatalf("unexpected parcel: %+v", parcel)
	}

	// Fetch parcel by ID and list parcels
	if rec := doReq(t, tw, http.MethodGet, "/parcels/"+parcel.ObjectID, nil, h); rec.Code != http.StatusOK {
		t.Fatalf("GET /parcels/{id} = %d", rec.Code)
	}
	if rec := doReq(t, tw, http.MethodGet, "/parcels/missing", nil, h); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /parcels/missing = %d, want 404", rec.Code)
	}
	listParcel := doReq(t, tw, http.MethodGet, "/parcels", nil, h)
	var parcelPage PaginatedList[Parcel]
	if err := json.Unmarshal(listParcel.Body.Bytes(), &parcelPage); err != nil {
		t.Fatalf("decode parcel list: %v", err)
	}
	if len(parcelPage.Results) != 1 {
		t.Fatalf("len(parcels) = %d, want 1", len(parcelPage.Results))
	}
}

func TestShipmentsRatesTransactionsTrackingAndWebhooks(t *testing.T) {
	tw := newTestTwin(t)
	h := shippoTokenHeaders(DefaultShippoToken)

	// Start local webhook receiver to verify signed transaction_created and track_updated events.
	type receivedHook struct {
		Event     string
		Signature string
		Body      []byte
		Envelope  map[string]any
	}
	var hookMu sync.Mutex
	var received []receivedHook
	hookCh := make(chan receivedHook, 10)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var env map[string]any
		_ = json.Unmarshal(raw, &env)
		ev := receivedHook{
			Event:     r.Header.Get("X-Shippo-Event"),
			Signature: r.Header.Get("Shippo-Auth-Signature"),
			Body:      raw,
			Envelope:  env,
		}
		hookMu.Lock()
		received = append(received, ev)
		hookMu.Unlock()
		hookCh <- ev
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Register a webhook for all events with a custom signing secret.
	const whSecret = "test_shippo_hmac_secret_123"
	whRec := doReq(t, tw, http.MethodPost, "/webhooks", map[string]any{
		"url":    srv.URL,
		"event":  "all",
		"active": true,
		"secret": whSecret,
	}, h)
	if whRec.Code != http.StatusCreated {
		t.Fatalf("POST /webhooks = %d; body=%s", whRec.Code, whRec.Body.String())
	}
	var wh Webhook
	if err := json.Unmarshal(whRec.Body.Bytes(), &wh); err != nil {
		t.Fatalf("decode webhook: %v", err)
	}

	// Create one stored address and one stored parcel, then create a shipment mixing IDs + inline objects.
	fromRec := doReq(t, tw, http.MethodPost, "/addresses", map[string]any{
		"name":    "Warehouse West",
		"street1": "215 Clayton St.",
		"city":    "San Francisco",
		"state":   "CA",
		"zip":     "94117",
		"country": "US",
	}, h)
	var fromAddr Address
	_ = json.Unmarshal(fromRec.Body.Bytes(), &fromAddr)

	parcelRec := doReq(t, tw, http.MethodPost, "/parcels", map[string]any{
		"length":        "12",
		"width":         "8",
		"height":        "6",
		"distance_unit": "in",
		"weight":        "3",
		"mass_unit":     "lb",
	}, h)
	var parcel Parcel
	_ = json.Unmarshal(parcelRec.Body.Bytes(), &parcel)

	shipRec := doReq(t, tw, http.MethodPost, "/shipments", map[string]any{
		"address_from": fromAddr.ObjectID,
		"address_to": map[string]any{
			"name":    "Alice Mercer",
			"street1": "965 Mission St.",
			"city":    "Austin",
			"state":   "TX",
			"zip":     "78701",
			"country": "US",
		},
		"parcels":  []any{parcel.ObjectID},
		"metadata": "order-9001",
	}, h)
	if shipRec.Code != http.StatusCreated {
		t.Fatalf("POST /shipments = %d; body=%s", shipRec.Code, shipRec.Body.String())
	}
	var ship Shipment
	if err := json.Unmarshal(shipRec.Body.Bytes(), &ship); err != nil {
		t.Fatalf("decode shipment: %v", err)
	}
	if ship.Status != "SUCCESS" || len(ship.Rates) < 6 {
		t.Fatalf("expected realistic multi-carrier rates, got status=%s rates=%d", ship.Status, len(ship.Rates))
	}

	// Verify USPS, UPS, and FedEx rates are all generated
	providers := map[string]bool{}
	var uspsPriority Rate
	for _, rt := range ship.Rates {
		providers[rt.Provider] = true
		if rt.ServiceLevel.Token == "usps_priority" {
			uspsPriority = rt
		}
	}
	for _, wantProv := range []string{"USPS", "UPS", "FedEx"} {
		if !providers[wantProv] {
			t.Fatalf("missing carrier %s in shipment rates: %v", wantProv, providers)
		}
	}
	if uspsPriority.ObjectID == "" || uspsPriority.Amount == "" || uspsPriority.Currency != "USD" || uspsPriority.EstimatedDays <= 0 {
		t.Fatalf("invalid usps_priority rate: %+v", uspsPriority)
	}

	// Verify GET /shipments, GET /shipments/{id}, GET /shipments/{id}/rates, GET /rates/{id}
	if rec := doReq(t, tw, http.MethodGet, "/shipments", nil, h); rec.Code != http.StatusOK {
		t.Fatalf("GET /shipments = %d", rec.Code)
	}
	if rec := doReq(t, tw, http.MethodGet, "/shipments/"+ship.ObjectID, nil, h); rec.Code != http.StatusOK {
		t.Fatalf("GET /shipments/{id} = %d", rec.Code)
	}
	ratesRec := doReq(t, tw, http.MethodGet, "/shipments/"+ship.ObjectID+"/rates?provider=UPS", nil, h)
	if ratesRec.Code != http.StatusOK {
		t.Fatalf("GET /shipments/{id}/rates = %d", ratesRec.Code)
	}
	var ratesPage PaginatedList[Rate]
	_ = json.Unmarshal(ratesRec.Body.Bytes(), &ratesPage)
	if len(ratesPage.Results) == 0 || ratesPage.Results[0].Provider != "UPS" {
		t.Fatalf("expected UPS rates, got %+v", ratesPage.Results)
	}
	rateGetRec := doReq(t, tw, http.MethodGet, "/rates/"+uspsPriority.ObjectID, nil, h)
	if rateGetRec.Code != http.StatusOK {
		t.Fatalf("GET /rates/{id} = %d", rateGetRec.Code)
	}
	if rec := doReq(t, tw, http.MethodGet, "/rates/missing-rate", nil, h); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /rates/missing = %d, want 404", rec.Code)
	}

	// Purchase a shipping label via POST /transactions using rate ID
	txRec := doReq(t, tw, http.MethodPost, "/transactions", map[string]any{
		"rate":            uspsPriority.ObjectID,
		"label_file_type": "PDF",
		"metadata":        "order-9001",
	}, h)
	if txRec.Code != http.StatusCreated {
		t.Fatalf("POST /transactions = %d; body=%s", txRec.Code, txRec.Body.String())
	}
	var tx Transaction
	if err := json.Unmarshal(txRec.Body.Bytes(), &tx); err != nil {
		t.Fatalf("decode transaction: %v", err)
	}
	if tx.Status != "SUCCESS" || tx.TrackingNumber == "" || !strings.HasSuffix(tx.LabelURL, ".pdf") {
		t.Fatalf("unexpected transaction: %+v", tx)
	}

	// Wait for transaction_created webhook and verify HMAC-SHA256 signature
	select {
	case ev := <-hookCh:
		if ev.Event != "transaction_created" {
			t.Fatalf("webhook event = %q, want transaction_created", ev.Event)
		}
		verifyShippoSignature(t, whSecret, ev.Signature, ev.Body)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for transaction_created webhook")
	}

	// Verify GET /transactions and GET /transactions/{id}
	if rec := doReq(t, tw, http.MethodGet, "/transactions/"+tx.ObjectID, nil, h); rec.Code != http.StatusOK {
		t.Fatalf("GET /transactions/{id} = %d", rec.Code)
	}
	if rec := doReq(t, tw, http.MethodGet, "/transactions?rate="+uspsPriority.ObjectID, nil, h); rec.Code != http.StatusOK {
		t.Fatalf("GET /transactions?rate=... = %d", rec.Code)
	}

	// Verify auto-registered tracking record via GET /tracks/{carrier}/{tracking_number}
	trkPath := "/tracks/usps/" + tx.TrackingNumber
	trkRec := doReq(t, tw, http.MethodGet, trkPath, nil, h)
	if trkRec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d; body=%s", trkPath, trkRec.Code, trkRec.Body.String())
	}
	var trk Track
	_ = json.Unmarshal(trkRec.Body.Bytes(), &trk)
	if trk.TrackingStatus == nil || trk.TrackingStatus.Status != "PRE_TRANSIT" || len(trk.TrackingHistory) != 1 {
		t.Fatalf("unexpected initial track: %+v", trk)
	}

	// Progress tracking: PRE_TRANSIT -> TRANSIT via PATCH /tracks/{carrier}/{tracking_number}
	patchTransit := doReq(t, tw, http.MethodPatch, trkPath, map[string]any{
		"status":         "TRANSIT",
		"status_details": "Arrived at regional USPS hub",
		"location": map[string]any{
			"city":    "Dallas",
			"state":   "TX",
			"zip":     "75201",
			"country": "US",
		},
	}, h)
	if patchTransit.Code != http.StatusOK {
		t.Fatalf("PATCH %s TRANSIT = %d; body=%s", trkPath, patchTransit.Code, patchTransit.Body.String())
	}
	select {
	case ev := <-hookCh:
		if ev.Event != "track_updated" {
			t.Fatalf("webhook event = %q, want track_updated", ev.Event)
		}
		verifyShippoSignature(t, whSecret, ev.Signature, ev.Body)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for track_updated webhook (TRANSIT)")
	}

	// Progress tracking: TRANSIT -> DELIVERED via POST /tracks
	postDelivered := doReq(t, tw, http.MethodPost, "/tracks", map[string]any{
		"carrier":         "usps",
		"tracking_number": tx.TrackingNumber,
		"status":          "DELIVERED",
		"status_details":  "Delivered at front porch",
	}, h)
	if postDelivered.Code != http.StatusOK {
		t.Fatalf("POST /tracks DELIVERED = %d; body=%s", postDelivered.Code, postDelivered.Body.String())
	}
	var deliveredTrack Track
	_ = json.Unmarshal(postDelivered.Body.Bytes(), &deliveredTrack)
	if deliveredTrack.TrackingStatus.Status != "DELIVERED" || len(deliveredTrack.TrackingHistory) != 3 {
		t.Fatalf("expected 3 tracking events ending in DELIVERED, got %+v", deliveredTrack)
	}
	select {
	case ev := <-hookCh:
		if ev.Event != "track_updated" {
			t.Fatalf("webhook event = %q, want track_updated", ev.Event)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for track_updated webhook (DELIVERED)")
	}

	// Verify transaction tracking_status stayed synchronized with tracking updates
	txAfterRec := doReq(t, tw, http.MethodGet, "/transactions/"+tx.ObjectID, nil, h)
	var txAfter Transaction
	_ = json.Unmarshal(txAfterRec.Body.Bytes(), &txAfter)
	if txAfter.TrackingStatus != "DELIVERED" {
		t.Fatalf("transaction tracking_status = %q, want DELIVERED", txAfter.TrackingStatus)
	}

	// Reject invalid tracking status on PATCH
	badTrack := doReq(t, tw, http.MethodPatch, trkPath, map[string]any{"status": "TELEPORTED"}, h)
	if badTrack.Code != http.StatusBadRequest {
		t.Fatalf("PATCH invalid status = %d, want 400", badTrack.Code)
	}

	// Instant shipment transaction (single call creating shipment + UPS label)
	instantRec := doReq(t, tw, http.MethodPost, "/transactions", map[string]any{
		"shipment": map[string]any{
			"address_from": map[string]any{
				"name": "Depot", "street1": "1 Main St", "city": "Denver", "state": "CO", "zip": "80202", "country": "US",
			},
			"address_to": map[string]any{
				"name": "Bob", "street1": "500 Oak Ave", "city": "Seattle", "state": "WA", "zip": "98101", "country": "US",
			},
			"parcels": []any{
				map[string]any{"length": "8", "width": "6", "height": "4", "distance_unit": "in", "weight": "1.5", "mass_unit": "lb"},
			},
		},
		"servicelevel_token": "ups_ground",
		"label_file_type":    "PNG",
	}, h)
	if instantRec.Code != http.StatusCreated {
		t.Fatalf("instant POST /transactions = %d; body=%s", instantRec.Code, instantRec.Body.String())
	}
	var instantTx Transaction
	_ = json.Unmarshal(instantRec.Body.Bytes(), &instantTx)
	if instantTx.Carrier != "ups" || !strings.HasPrefix(instantTx.TrackingNumber, "1Z") || !strings.HasSuffix(instantTx.LabelURL, ".png") {
		t.Fatalf("unexpected instant UPS transaction: %+v", instantTx)
	}
	select {
	case <-hookCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for instant transaction_created webhook")
	}

	// Webhook CRUD: GET, PUT, LIST, DELETE
	if rec := doReq(t, tw, http.MethodGet, "/webhooks/"+wh.ID, nil, h); rec.Code != http.StatusOK {
		t.Fatalf("GET /webhooks/{id} = %d", rec.Code)
	}
	putRec := doReq(t, tw, http.MethodPut, "/webhooks/"+wh.ID, map[string]any{
		"event":  "track_updated",
		"active": false,
	}, h)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /webhooks/{id} = %d; body=%s", putRec.Code, putRec.Body.String())
	}
	var updatedWH Webhook
	_ = json.Unmarshal(putRec.Body.Bytes(), &updatedWH)
	if updatedWH.Event != "track_updated" || updatedWH.Active {
		t.Fatalf("unexpected updated webhook: %+v", updatedWH)
	}

	listWH := doReq(t, tw, http.MethodGet, "/webhooks?active=false", nil, h)
	if listWH.Code != http.StatusOK {
		t.Fatalf("GET /webhooks = %d", listWH.Code)
	}
	var whPage PaginatedList[Webhook]
	_ = json.Unmarshal(listWH.Body.Bytes(), &whPage)
	if whPage.Count == nil || *whPage.Count != 1 || len(whPage.Results) != 1 {
		t.Fatalf("unexpected webhook list: %+v", whPage)
	}

	delRec := doReq(t, tw, http.MethodDelete, "/webhooks/"+wh.ID, nil, h)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /webhooks/{id} = %d, want 204", delRec.Code)
	}
	if rec := doReq(t, tw, http.MethodGet, "/webhooks/"+wh.ID, nil, h); rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted webhook = %d, want 404", rec.Code)
	}
}

func verifyShippoSignature(t *testing.T, secret, sigHeader string, body []byte) {
	t.Helper()
	var ts, v1 string
	for _, part := range strings.Split(sigHeader, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "t":
			ts = kv[1]
		case "v1":
			v1 = kv[1]
		}
	}
	if ts == "" || v1 == "" {
		t.Fatalf("invalid Shippo-Auth-Signature header: %q", sigHeader)
	}
	want := saasutil.HMACSHA256Hex(secret, append([]byte(ts+"."), body...))
	if v1 != want {
		t.Fatalf("signature mismatch: got %q, want %q", v1, want)
	}
}

func TestSeedAndReset(t *testing.T) {
	tw := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"tokens": []string{"shippo_test_seeded_custom_99"},
		"addresses": []map[string]any{
			{
				"object_id": "addr_seed_from",
				"name":      "Acme Fulfillment",
				"street1":   "100 Logistics Pkwy",
				"city":      "Austin",
				"state":     "TX",
				"zip":       "78701",
				"country":   "US",
			},
			{
				"object_id": "addr_seed_to",
				"name":      "Jordan Lee",
				"street1":   "42 Pine St",
				"city":      "Portland",
				"state":     "OR",
				"zip":       "97204",
				"country":   "US",
			},
		},
		"parcels": []map[string]any{
			{
				"object_id":     "parcel_seed_1",
				"length":        "10",
				"width":         "8",
				"height":        "4",
				"distance_unit": "in",
				"weight":        "2",
				"mass_unit":     "lb",
			},
		},
		"shipments": []map[string]any{
			{
				"object_id":    "ship_seed_1",
				"address_from": "addr_seed_from",
				"address_to":   "addr_seed_to",
				"parcels":      []string{"parcel_seed_1"},
			},
		},
		"transactions": []map[string]any{
			{
				"object_id":       "tx_seed_1",
				"carrier":         "fedex",
				"tracking_number": "794612345678",
				"tracking_status": "TRANSIT",
			},
		},
		"webhooks": []map[string]any{
			{
				"id":    "wh_seed_1",
				"url":   "https://erp.simverse/hooks/shippo",
				"event": "transaction_created",
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed() error: %v", err)
	}

	// Authenticate with seeded custom token
	customH := shippoTokenHeaders("shippo_test_seeded_custom_99")

	if rec := doReq(t, tw, http.MethodGet, "/shipments/ship_seed_1", nil, customH); rec.Code != http.StatusOK {
		t.Fatalf("GET seeded shipment = %d; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, tw, http.MethodGet, "/tracks/fedex/794612345678", nil, customH); rec.Code != http.StatusOK {
		t.Fatalf("GET seeded transaction auto-track = %d; body=%s", rec.Code, rec.Body.String())
	}
	whRec := doReq(t, tw, http.MethodGet, "/webhooks/wh_seed_1", nil, customH)
	if whRec.Code != http.StatusOK {
		t.Fatalf("GET seeded webhook = %d", whRec.Code)
	}
	var seededWH Webhook
	_ = json.Unmarshal(whRec.Body.Bytes(), &seededWH)
	if !seededWH.Active {
		t.Fatalf("seeded webhook should default to active=true")
	}

	// Reset clears seeded records and custom tokens, while restoring built-in defaults
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset() error: %v", err)
	}
	if rec := doReq(t, tw, http.MethodGet, "/shipments/ship_seed_1", nil, customH); rec.Code != http.StatusUnauthorized {
		t.Fatalf("seeded token after Reset() = %d, want 401", rec.Code)
	}
	defaultH := shippoTokenHeaders(DefaultShippoToken)
	if rec := doReq(t, tw, http.MethodGet, "/shipments/ship_seed_1", nil, defaultH); rec.Code != http.StatusNotFound {
		t.Fatalf("seeded shipment after Reset() = %d, want 404", rec.Code)
	}
	if rec := doReq(t, tw, http.MethodGet, "/addresses", nil, defaultH); rec.Code != http.StatusOK {
		t.Fatalf("default token after Reset() = %d, want 200", rec.Code)
	}
}

func TestEdgeCasesPaginationAndErrors(t *testing.T) {
	tw := newTestTwin(t)
	h := shippoTokenHeaders(DefaultShippoToken)

	// Create 3 addresses and verify pagination (page=1&results=2, page=2&results=2)
	var firstAddrID string
	for i := 0; i < 3; i++ {
		rec := doReq(t, tw, http.MethodPost, "/addresses", map[string]any{
			"name":    "Recipient",
			"street1": "100 Main St",
			"city":    "Austin",
			"state":   "TX",
			"zip":     "78701",
			"country": "US",
		}, h)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create address %d = %d", i, rec.Code)
		}
		if i == 0 {
			var a Address
			_ = json.Unmarshal(rec.Body.Bytes(), &a)
			firstAddrID = a.ObjectID
		}
	}

	p1Rec := doReq(t, tw, http.MethodGet, "/addresses?page=1&results=2", nil, h)
	var p1 PaginatedList[Address]
	_ = json.Unmarshal(p1Rec.Body.Bytes(), &p1)
	if len(p1.Results) != 2 || p1.Next == nil || p1.Previous != nil {
		t.Fatalf("page 1 pagination unexpected: len=%d next=%v prev=%v", len(p1.Results), p1.Next, p1.Previous)
	}
	p2Rec := doReq(t, tw, http.MethodGet, "/addresses?page=2&results=2", nil, h)
	var p2 PaginatedList[Address]
	_ = json.Unmarshal(p2Rec.Body.Bytes(), &p2)
	if len(p2.Results) != 1 || p2.Next != nil || p2.Previous == nil {
		t.Fatalf("page 2 pagination unexpected: len=%d next=%v prev=%v", len(p2.Results), p2.Next, p2.Previous)
	}

	// Validate address endpoint
	valRec := doReq(t, tw, http.MethodGet, "/addresses/"+firstAddrID+"/validate", nil, h)
	if valRec.Code != http.StatusOK {
		t.Fatalf("GET /addresses/{id}/validate = %d", valRec.Code)
	}

	// International shipment generates commercial invoice URL on label creation and supports EUR rate conversion
	intlShipRec := doReq(t, tw, http.MethodPost, "/shipments", map[string]any{
		"address_from": firstAddrID,
		"address_to": map[string]any{
			"name": "Marie Curie", "street1": "10 Rue de Rivoli", "city": "Paris", "state": "IDF", "zip": "75001", "country": "FR",
		},
		"parcels": []any{
			map[string]any{"template": "USPS_FlatRateEnvelope", "weight": "500", "mass_unit": "g"},
		},
	}, h)
	if intlShipRec.Code != http.StatusCreated {
		t.Fatalf("POST intl /shipments = %d; body=%s", intlShipRec.Code, intlShipRec.Body.String())
	}
	var intlShip Shipment
	_ = json.Unmarshal(intlShipRec.Body.Bytes(), &intlShip)
	eurRec := doReq(t, tw, http.MethodGet, "/shipments/"+intlShip.ObjectID+"/rates/EUR", nil, h)
	if eurRec.Code != http.StatusOK {
		t.Fatalf("GET /shipments/{id}/rates/EUR = %d", eurRec.Code)
	}
	var eurPage PaginatedList[Rate]
	_ = json.Unmarshal(eurRec.Body.Bytes(), &eurPage)
	if len(eurPage.Results) == 0 || eurPage.Results[0].Currency != "EUR" {
		t.Fatalf("expected EUR rates, got %+v", eurPage.Results)
	}

	intlTxRec := doReq(t, tw, http.MethodPost, "/transactions", map[string]any{
		"rate": intlShip.Rates[0].ObjectID,
	}, h)
	if intlTxRec.Code != http.StatusCreated {
		t.Fatalf("POST intl /transactions = %d; body=%s", intlTxRec.Code, intlTxRec.Body.String())
	}
	var intlTx Transaction
	_ = json.Unmarshal(intlTxRec.Body.Bytes(), &intlTx)
	if intlTx.CommercialInvoiceURL == "" {
		t.Fatalf("expected commercial_invoice_url for international shipment")
	}

	// Error cases: missing/unknown rate, missing track, invalid webhook event, RETURNED & FAILURE track progression
	if rec := doReq(t, tw, http.MethodPost, "/transactions", map[string]any{}, h); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /transactions empty = %d, want 400", rec.Code)
	}
	if rec := doReq(t, tw, http.MethodPost, "/transactions", map[string]any{"rate": "nonexistent_rate"}, h); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /transactions unknown rate = %d, want 400", rec.Code)
	}
	if rec := doReq(t, tw, http.MethodGet, "/tracks/usps/does_not_exist", nil, h); rec.Code != http.StatusNotFound {
		t.Fatalf("GET unknown track = %d, want 404", rec.Code)
	}
	if rec := doReq(t, tw, http.MethodPost, "/webhooks", map[string]any{"url": "https://example.com", "event": "bad_event"}, h); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST invalid webhook event = %d, want 400", rec.Code)
	}

	// Verify RETURNED and FAILURE tracking transitions
	regRec := doReq(t, tw, http.MethodPost, "/tracks", map[string]any{
		"carrier":         "fedex",
		"tracking_number": "794699990001",
		"status":          "FAILURE",
		"status_details":  "Recipient unavailable",
	}, h)
	if regRec.Code != http.StatusOK {
		t.Fatalf("POST /tracks FAILURE = %d", regRec.Code)
	}
	retRec := doReq(t, tw, http.MethodPatch, "/tracks/fedex/794699990001", map[string]any{
		"status": "RETURNED",
	}, h)
	if retRec.Code != http.StatusOK {
		t.Fatalf("PATCH /tracks RETURNED = %d", retRec.Code)
	}
	var retTrack Track
	_ = json.Unmarshal(retRec.Body.Bytes(), &retTrack)
	if retTrack.TrackingStatus.Status != "RETURNED" || len(retTrack.TrackingHistory) != 2 {
		t.Fatalf("unexpected RETURNED track: %+v", retTrack)
	}
}


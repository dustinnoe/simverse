package shippo

import (
	"context"
	"encoding/json"
	"fmt"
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

// Compile-time check that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// Twin implements the high-fidelity Shippo Shipping API v1 SaaS twin
// (shippo.<tld>, api.goshippo.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials(tld string) []saasutil.Credential {
	ownerEmail := "ops@shippo." + tld
	return []saasutil.Credential{
		{
			ID:     "default-shippo-token",
			Kind:   saasutil.AuthKindShippo,
			Token:  DefaultShippoToken,
			Owner:  ownerEmail,
			Email:  ownerEmail,
			Scopes: []string{"read", "write"},
		},
		{
			ID:     "default-shippo-oauth-token",
			Kind:   saasutil.AuthKindOAuthAccess,
			Token:  DefaultOAuthToken,
			Owner:  ownerEmail,
			Email:  ownerEmail,
			Scopes: []string{"read", "write"},
		},
		{
			ID:           "default-shippo-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        ownerEmail,
			Email:        ownerEmail,
			Scopes:       []string{"read", "write"},
		},
	}
}

// New creates a new Shippo SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	if strings.TrimSpace(tld) == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("shippo")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials(tld)),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "shippo" }

// Hostnames returns the virtual hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"shippo." + t.tld,
		"api.goshippo." + t.tld,
	}
}

// Handler returns the HTTP handler for the Shippo Shipping API v1 twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted Shippo domain records, webhooks, deliveries, and credentials.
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

// Seed populates credentials, addresses, parcels, shipments, rates, transactions, tracks, and webhooks
// from scenario YAML/JSON data.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindShippo); err != nil {
		return fmt.Errorf("seed shippo auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedWebhook struct {
		ID            string `json:"id"`
		URL           string `json:"url"`
		Event         string `json:"event"`
		IsTest        *bool  `json:"is_test"`
		Active        *bool  `json:"active"`
		Secret        string `json:"secret"`
		ObjectCreated string `json:"object_created"`
		ObjectUpdated string `json:"object_updated"`
		ObjectOwner   string `json:"object_owner"`
	}
	var seed struct {
		Addresses    []Address         `json:"addresses"`
		Parcels      []Parcel          `json:"parcels"`
		Shipments    []json.RawMessage `json:"shipments"`
		Rates        []Rate            `json:"rates"`
		Transactions []Transaction     `json:"transactions"`
		Tracks       []Track           `json:"tracks"`
		Webhooks     []seedWebhook     `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode shippo seed: %w", err)
	}

	now := store.NowUTC()
	owner := t.defaultOwner()

	for _, addr := range seed.Addresses {
		addr = t.normalizeAddress(addr, owner, now, true)
		if err := t.repo.Put(ctx, kindAddress, addr.ObjectID, addr); err != nil {
			return err
		}
	}

	for _, parcel := range seed.Parcels {
		parcel = t.normalizeParcel(parcel, owner, now, true)
		if err := t.repo.Put(ctx, kindParcel, parcel.ObjectID, parcel); err != nil {
			return err
		}
	}

	for _, rate := range seed.Rates {
		if rate.ObjectID == "" {
			rate.ObjectID = newShippoID()
		}
		if rate.ObjectCreated == "" {
			rate.ObjectCreated = now
		}
		if rate.ObjectOwner == "" {
			rate.ObjectOwner = owner
		}
		if rate.Currency == "" {
			rate.Currency = "USD"
		}
		if rate.AmountLocal == "" {
			rate.AmountLocal = rate.Amount
		}
		if rate.CurrencyLocal == "" {
			rate.CurrencyLocal = rate.Currency
		}
		if rate.Attributes == nil {
			rate.Attributes = []string{}
		}
		if err := t.repo.Put(ctx, kindRate, rate.ObjectID, rate); err != nil {
			return err
		}
	}

	for _, rawShip := range seed.Shipments {
		var req map[string]any
		if err := json.Unmarshal(rawShip, &req); err != nil {
			return fmt.Errorf("decode seeded shipment: %w", err)
		}
		if _, err := t.createShipmentFromMapLocked(ctx, req, owner, true); err != nil {
			return fmt.Errorf("seed shipment: %w", err)
		}
	}

	for _, tx := range seed.Transactions {
		if tx.ObjectID == "" {
			tx.ObjectID = newShippoID()
		}
		if tx.ObjectCreated == "" {
			tx.ObjectCreated = now
		}
		if tx.ObjectUpdated == "" {
			tx.ObjectUpdated = now
		}
		if tx.ObjectOwner == "" {
			tx.ObjectOwner = owner
		}
		if tx.ObjectState == "" {
			tx.ObjectState = "VALID"
		}
		if tx.Status == "" {
			tx.Status = "SUCCESS"
		}
		if tx.LabelFileType == "" {
			tx.LabelFileType = "PDF"
		}
		if tx.LabelURL == "" {
			tx.LabelURL = t.labelURL(tx.ObjectID, tx.LabelFileType)
		}
		if tx.Carrier == "" && tx.Rate != "" {
			if r, err := t.getRateLocked(ctx, tx.Rate); err == nil {
				tx.Carrier = normalizeCarrier(r.Provider)
				if tx.ServiceLevelToken == "" {
					tx.ServiceLevelToken = r.ServiceLevel.Token
				}
				if tx.Shipment == "" {
					tx.Shipment = r.Shipment
				}
			}
		}
		if tx.Carrier == "" {
			tx.Carrier = "usps"
		} else {
			tx.Carrier = normalizeCarrier(tx.Carrier)
		}
		if tx.TrackingNumber == "" {
			tx.TrackingNumber = generateTrackingNumber(tx.Carrier)
		}
		if tx.TrackingStatus == "" {
			tx.TrackingStatus = "PRE_TRANSIT"
		}
		if tx.TrackingURLProvider == "" {
			tx.TrackingURLProvider = t.trackingURL(tx.Carrier, tx.TrackingNumber)
		}
		if tx.Messages == nil {
			tx.Messages = []ResponseMessage{}
		}
		if err := t.repo.Put(ctx, kindTransaction, tx.ObjectID, tx); err != nil {
			return err
		}
		// Ensure a matching tracking record exists for the seeded transaction.
		tKey := trackKey(tx.Carrier, tx.TrackingNumber)
		var existingTrack Track
		if err := t.repo.Get(ctx, kindTrack, tKey, &existingTrack); err != nil {
			st := TrackingStatus{
				ObjectID:      newShippoID(),
				ObjectCreated: now,
				ObjectUpdated: now,
				Status:        tx.TrackingStatus,
				StatusDetails: defaultStatusDetails(tx.TrackingStatus),
				StatusDate:    now,
			}
			trk := Track{
				Carrier:         tx.Carrier,
				TrackingNumber:  tx.TrackingNumber,
				ETA:             tx.ETA,
				OriginalETA:     tx.ETA,
				Metadata:        tx.Metadata,
				TrackingStatus:  &st,
				TrackingHistory: []TrackingStatus{st},
				Transaction:     tx.ObjectID,
				Test:            tx.Test,
			}
			if err := t.repo.Put(ctx, kindTrack, tKey, trk); err != nil {
				return err
			}
		}
	}

	for _, trk := range seed.Tracks {
		trk.Carrier = normalizeCarrier(trk.Carrier)
		if trk.Carrier == "" {
			trk.Carrier = "usps"
		}
		if trk.TrackingNumber == "" {
			trk.TrackingNumber = generateTrackingNumber(trk.Carrier)
		}
		if len(trk.TrackingHistory) == 0 {
			st := TrackingStatus{
				ObjectID:      newShippoID(),
				ObjectCreated: now,
				ObjectUpdated: now,
				Status:        "PRE_TRANSIT",
				StatusDetails: defaultStatusDetails("PRE_TRANSIT"),
				StatusDate:    now,
			}
			if trk.TrackingStatus != nil {
				st = *trk.TrackingStatus
				if st.ObjectID == "" {
					st.ObjectID = newShippoID()
				}
				if st.ObjectCreated == "" {
					st.ObjectCreated = now
				}
				if st.ObjectUpdated == "" {
					st.ObjectUpdated = now
				}
				if st.Status == "" {
					st.Status = "PRE_TRANSIT"
				}
				if st.StatusDetails == "" {
					st.StatusDetails = defaultStatusDetails(st.Status)
				}
				if st.StatusDate == "" {
					st.StatusDate = now
				}
			}
			trk.TrackingStatus = &st
			trk.TrackingHistory = []TrackingStatus{st}
		} else if trk.TrackingStatus == nil {
			last := trk.TrackingHistory[len(trk.TrackingHistory)-1]
			trk.TrackingStatus = &last
		}
		if err := t.repo.Put(ctx, kindTrack, trackKey(trk.Carrier, trk.TrackingNumber), trk); err != nil {
			return err
		}
	}

	for _, swh := range seed.Webhooks {
		active := true
		if swh.Active != nil {
			active = *swh.Active
		}
		isTest := true
		if swh.IsTest != nil {
			isTest = *swh.IsTest
		}
		wh := Webhook{
			ID:            swh.ID,
			URL:           swh.URL,
			Event:         swh.Event,
			IsTest:        isTest,
			Active:        active,
			Secret:        swh.Secret,
			ObjectCreated: swh.ObjectCreated,
			ObjectUpdated: swh.ObjectUpdated,
			ObjectOwner:   swh.ObjectOwner,
		}
		if wh.ID == "" {
			wh.ID = newShippoID()
		}
		if wh.Event == "" {
			wh.Event = "all"
		}
		if wh.ObjectCreated == "" {
			wh.ObjectCreated = now
		}
		if wh.ObjectUpdated == "" {
			wh.ObjectUpdated = now
		}
		if wh.ObjectOwner == "" {
			wh.ObjectOwner = owner
		}
		if err := t.repo.Put(ctx, kindWebhook, wh.ID, wh); err != nil {
			return err
		}
	}

	return nil
}

func (t *Twin) defaultOwner() string {
	return "ops@shippo." + t.tld
}

func newShippoID() string {
	return saasutil.RandomID("", 16)
}

func (t *Twin) labelURL(objectID, fileType string) string {
	ext := "pdf"
	upper := strings.ToUpper(strings.TrimSpace(fileType))
	switch {
	case strings.HasPrefix(upper, "PNG"):
		ext = "png"
	case strings.HasPrefix(upper, "ZPL"):
		ext = "zpl"
	}
	return fmt.Sprintf("https://shippo.%s/labels/%s.%s", t.tld, objectID, ext)
}

func (t *Twin) trackingURL(carrier, trackingNumber string) string {
	return fmt.Sprintf("https://shippo.%s/tracks/%s/%s", t.tld, normalizeCarrier(carrier), trackingNumber)
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	apiVer := strings.TrimSpace(r.Header.Get("Shippo-API-Version"))
	if apiVer == "" {
		apiVer = DefaultAPIVersion
	}
	w.Header().Set("Shippo-API-Version", apiVer)

	path := normalizePath(r.URL.Path)

	// Unauthenticated root/health probes.
	if r.Method == http.MethodGet && (path == "/" || path == "/health") {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":      "ok",
			"service":     "shippo",
			"api_version": apiVer,
		})
		return
	}

	// Shippo OAuth 2.0 token endpoint (documented at /oauth/access_token; /oauth/token also accepted).
	if path == "/oauth/access_token" || path == "/oauth/token" {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
			TokenPrefix:   "shippo_oauth_",
			RefreshPrefix: "shippo_rt_",
			DefaultScope:  "read write",
			ExpiresIn:     3600,
		})
		return
	}

	// All Shippo REST API routes strictly enforce documented authentication schemes.
	cred, ok := t.authenticateRequest(r)
	if !ok {
		writeShippoDetailError(w, http.StatusUnauthorized, invalidTokenDetail)
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	t.routeAPI(w, r, path, cred)
}

// authenticateRequest enforces Shippo's documented authentication schemes:
// 1. Authorization: ShippoToken <shippo_test_... / shippo_live_...>
// 2. Authorization: Bearer <oauth_access_token>
// Any other scheme (e.g., Basic, raw token, missing header) is rejected.
func (t *Twin) authenticateRequest(r *http.Request) (saasutil.Credential, bool) {
	scheme, val := saasutil.ParseAuthHeader(r)
	if scheme == "" || val == "" {
		return saasutil.Credential{}, false
	}
	switch {
	case strings.EqualFold(scheme, "ShippoToken"):
		return t.auth.ValidateToken(r.Context(), val,
			saasutil.AuthKindShippo,
			saasutil.AuthKindAPIKey,
			saasutil.AuthKindToken,
		)
	case strings.EqualFold(scheme, "Bearer"):
		return t.auth.ValidateToken(r.Context(), val,
			saasutil.AuthKindOAuthAccess,
			saasutil.AuthKindBearer,
		)
	default:
		return saasutil.Credential{}, false
	}
}

func isTestCredential(cred saasutil.Credential) bool {
	if strings.HasPrefix(cred.Token, "shippo_live_") {
		return false
	}
	return true
}

func credentialOwner(cred saasutil.Credential, fallback string) string {
	if strings.TrimSpace(cred.Owner) != "" {
		return cred.Owner
	}
	if strings.TrimSpace(cred.Email) != "" {
		return cred.Email
	}
	return fallback
}

func normalizePath(p string) string {
	if p == "" {
		return "/"
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
		if p == "" {
			return "/"
		}
	}
	return p
}

func writeShippoDetailError(w http.ResponseWriter, status int, detail string) {
	saasutil.WriteJSON(w, status, map[string]any{"detail": detail})
}

func (t *Twin) routeAPI(w http.ResponseWriter, r *http.Request, path string, cred saasutil.Credential) {
	segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(segs) == 0 {
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
		return
	}

	switch segs[0] {
	case "addresses":
		t.routeAddresses(w, r, segs, cred)
	case "parcels":
		t.routeParcels(w, r, segs, cred)
	case "shipments":
		t.routeShipments(w, r, segs, cred)
	case "rates":
		t.routeRates(w, r, segs)
	case "transactions":
		t.routeTransactions(w, r, segs, cred)
	case "tracks":
		t.routeTracks(w, r, segs, cred)
	case "webhooks":
		t.routeWebhooks(w, r, segs, cred)
	default:
		writeShippoDetailError(w, http.StatusNotFound, "Not found.")
	}
}

// dispatchWebhookLocked sends signed Shippo webhook payloads to all active subscribers matching event.
func (t *Twin) dispatchWebhookLocked(ctx context.Context, event string, testMode bool, data any) {
	hooks, err := t.listWebhooksLocked(ctx)
	if err != nil || len(hooks) == 0 {
		return
	}
	envelope := map[string]any{
		"event": event,
		"test":  testMode,
		"data":  data,
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return
	}
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	signedPayload := make([]byte, 0, len(ts)+1+len(raw))
	signedPayload = append(signedPayload, ts...)
	signedPayload = append(signedPayload, '.')
	signedPayload = append(signedPayload, raw...)

	for _, wh := range hooks {
		if !wh.Active {
			continue
		}
		if wh.Event != event && wh.Event != "all" && wh.Event != "*" {
			continue
		}
		secret := strings.TrimSpace(wh.Secret)
		if secret == "" {
			secret = DefaultWebhookSecret
		}
		sig := saasutil.HMACSHA256Hex(secret, signedPayload)
		headers := map[string]string{
			"Shippo-Auth-Signature": fmt.Sprintf("t=%s,v1=%s", ts, sig),
			"X-Shippo-Event":        event,
		}
		t.webhooks.DispatchAsync(wh.ID, event, wh.URL, raw, headers)
	}
}

// Persistence helpers (caller must hold t.mu).

func (t *Twin) getAddressLocked(ctx context.Context, id string) (Address, error) {
	var a Address
	err := t.repo.Get(ctx, kindAddress, id, &a)
	return a, err
}

func (t *Twin) listAddressesLocked(ctx context.Context) ([]Address, error) {
	recs, err := t.repo.List(ctx, kindAddress)
	if err != nil {
		return nil, err
	}
	out := make([]Address, 0, len(recs))
	for _, rec := range recs {
		var a Address
		if err := json.Unmarshal(rec.Payload, &a); err == nil {
			out = append(out, a)
		}
	}
	return out, nil
}

func (t *Twin) getParcelLocked(ctx context.Context, id string) (Parcel, error) {
	var p Parcel
	err := t.repo.Get(ctx, kindParcel, id, &p)
	return p, err
}

func (t *Twin) listParcelsLocked(ctx context.Context) ([]Parcel, error) {
	recs, err := t.repo.List(ctx, kindParcel)
	if err != nil {
		return nil, err
	}
	out := make([]Parcel, 0, len(recs))
	for _, rec := range recs {
		var p Parcel
		if err := json.Unmarshal(rec.Payload, &p); err == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

func (t *Twin) getShipmentLocked(ctx context.Context, id string) (Shipment, error) {
	var s Shipment
	err := t.repo.Get(ctx, kindShipment, id, &s)
	return s, err
}

func (t *Twin) listShipmentsLocked(ctx context.Context) ([]Shipment, error) {
	recs, err := t.repo.List(ctx, kindShipment)
	if err != nil {
		return nil, err
	}
	out := make([]Shipment, 0, len(recs))
	for _, rec := range recs {
		var s Shipment
		if err := json.Unmarshal(rec.Payload, &s); err == nil {
			out = append(out, s)
		}
	}
	return out, nil
}

func (t *Twin) getRateLocked(ctx context.Context, id string) (Rate, error) {
	var rt Rate
	err := t.repo.Get(ctx, kindRate, id, &rt)
	return rt, err
}

func (t *Twin) getTransactionLocked(ctx context.Context, id string) (Transaction, error) {
	var tx Transaction
	err := t.repo.Get(ctx, kindTransaction, id, &tx)
	return tx, err
}

func (t *Twin) listTransactionsLocked(ctx context.Context) ([]Transaction, error) {
	recs, err := t.repo.List(ctx, kindTransaction)
	if err != nil {
		return nil, err
	}
	out := make([]Transaction, 0, len(recs))
	for _, rec := range recs {
		var tx Transaction
		if err := json.Unmarshal(rec.Payload, &tx); err == nil {
			out = append(out, tx)
		}
	}
	return out, nil
}

func (t *Twin) getTrackLocked(ctx context.Context, carrier, trackingNumber string) (Track, error) {
	var trk Track
	err := t.repo.Get(ctx, kindTrack, trackKey(carrier, trackingNumber), &trk)
	return trk, err
}

func (t *Twin) listTracksLocked(ctx context.Context) ([]Track, error) {
	recs, err := t.repo.List(ctx, kindTrack)
	if err != nil {
		return nil, err
	}
	out := make([]Track, 0, len(recs))
	for _, rec := range recs {
		var trk Track
		if err := json.Unmarshal(rec.Payload, &trk); err == nil {
			out = append(out, trk)
		}
	}
	return out, nil
}

func (t *Twin) getWebhookLocked(ctx context.Context, id string) (Webhook, error) {
	var wh Webhook
	err := t.repo.Get(ctx, kindWebhook, id, &wh)
	return wh, err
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
	sort.Slice(out, func(i, j int) bool {
		if out[i].ObjectCreated != out[j].ObjectCreated {
			return out[i].ObjectCreated < out[j].ObjectCreated
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

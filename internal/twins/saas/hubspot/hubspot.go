package hubspot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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

// Twin implements the HubSpot CRM API v3, Associations v4, OAuth v1, and Webhooks v3 SaaS twin.
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials(tld string) []saasutil.Credential {
	ownerEmail := "owner@hubspot." + tld
	return []saasutil.Credential{
		{
			ID:     "default-hubspot-pat",
			Kind:   saasutil.AuthKindBearer,
			Token:  DefaultPrivateAppToken,
			Owner:  "Simverse HubSpot Admin",
			Email:  ownerEmail,
			Scopes: strings.Fields(DefaultOAuthScopes),
		},
		{
			ID:           "default-hubspot-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        "Simverse HubSpot App",
			Email:        ownerEmail,
			Scopes:       strings.Fields(DefaultOAuthScopes),
		},
	}
}

// New constructs a new HubSpot SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	if strings.TrimSpace(tld) == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("hubspot")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials(tld)),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin identifier.
func (t *Twin) Name() string { return "hubspot" }

// Hostnames returns the virtual hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"hubspot." + t.tld,
		"api.hubapi." + t.tld,
	}
}

// Handler returns the HTTP handler serving HubSpot OAuth, CRM v3, Associations v4, and Webhooks v3.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted HubSpot domain records, credentials, and webhook history.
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

// nextID allocates a monotonic numeric string ID persisted under kindCounter.
// Caller must hold t.mu.
func (t *Twin) nextID(ctx context.Context, name string, startAt int64) (string, error) {
	var c counterRecord
	err := t.repo.Get(ctx, kindCounter, name, &c)
	if errors.Is(err, store.ErrNotFound) {
		c.Value = startAt
	} else if err != nil {
		return "", err
	} else {
		c.Value++
	}
	if err := t.repo.Put(ctx, kindCounter, name, c); err != nil {
		return "", err
	}
	return strconv.FormatInt(c.Value, 10), nil
}

// bumpCounter ensures a named counter is at least val so seeded numeric IDs never collide with auto IDs.
func (t *Twin) bumpCounter(ctx context.Context, name string, idStr string) {
	n, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || n <= 0 {
		return
	}
	var c counterRecord
	err = t.repo.Get(ctx, kindCounter, name, &c)
	if errors.Is(err, store.ErrNotFound) || (err == nil && n > c.Value) {
		c.Value = n
		_ = t.repo.Put(ctx, kindCounter, name, c)
	}
}

func nowISO() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}

// Seed populates credentials, CRM objects, associations, pipelines, owners, and webhooks
// from scenario YAML/JSON data.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed hubspot auth: %w", err)
	}

	now := nowISO()

	// Seed CRM objects (contacts, companies, deals, tickets).
	seedObjectList := func(objectType string) error {
		rawList, ok := data[objectType]
		if !ok || rawList == nil {
			return nil
		}
		b, err := json.Marshal(rawList)
		if err != nil {
			return err
		}
		var items []map[string]any
		if err := json.Unmarshal(b, &items); err != nil {
			return fmt.Errorf("decode hubspot %s: %w", objectType, err)
		}
		for _, item := range items {
			id := saasutil.StringParam(item, "id")
			if id == "" {
				var err error
				id, err = t.nextID(ctx, "obj_"+objectType, 101)
				if err != nil {
					return err
				}
			} else {
				t.bumpCounter(ctx, "obj_"+objectType, id)
			}

			props := make(map[string]string)
			if rawProps, ok := item["properties"].(map[string]any); ok {
				for k, v := range rawProps {
					if v != nil {
						props[k] = fmt.Sprint(v)
					}
				}
			}
			// Merge shorthand top-level scalar fields into properties.
			reserved := map[string]bool{
				"id": true, "properties": true, "createdAt": true, "created_at": true,
				"updatedAt": true, "updated_at": true, "archived": true, "archivedAt": true,
				"associations": true,
			}
			for k, v := range item {
				if reserved[k] || v == nil {
					continue
				}
				switch v.(type) {
				case string, float64, int, int64, bool:
					if _, exists := props[k]; !exists {
						props[k] = fmt.Sprint(v)
					}
				}
			}

			createdAt := saasutil.StringParam(item, "createdAt")
			if createdAt == "" {
				createdAt = saasutil.StringParam(item, "created_at")
			}
			if createdAt == "" {
				createdAt = now
			}
			updatedAt := saasutil.StringParam(item, "updatedAt")
			if updatedAt == "" {
				updatedAt = saasutil.StringParam(item, "updated_at")
			}
			if updatedAt == "" {
				updatedAt = createdAt
			}
			archived, _ := item["archived"].(bool)

			props["hs_object_id"] = id
			if props["createdate"] == "" {
				props["createdate"] = createdAt
			}
			if props["lastmodifieddate"] == "" {
				props["lastmodifieddate"] = updatedAt
			}

			obj := CRMObject{
				ID:         id,
				Properties: props,
				CreatedAt:  createdAt,
				UpdatedAt:  updatedAt,
				Archived:   archived,
			}
			if err := t.repo.Put(ctx, kindObjectPrefix+objectType, id, obj); err != nil {
				return err
			}
		}
		return nil
	}

	for _, objType := range []string{"contacts", "companies", "deals", "tickets"} {
		if err := seedObjectList(objType); err != nil {
			return err
		}
	}

	// Seed associations.
	if rawAssocs, ok := data["associations"]; ok && rawAssocs != nil {
		b, err := json.Marshal(rawAssocs)
		if err != nil {
			return err
		}
		var list []struct {
			FromType string `json:"from_type"`
			FromID   string `json:"from_id"`
			ToType   string `json:"to_type"`
			ToID     string `json:"to_id"`
			Category string `json:"category"`
			TypeID   int    `json:"type_id"`
			Label    string `json:"label"`
		}
		if err := json.Unmarshal(b, &list); err != nil {
			return fmt.Errorf("decode hubspot associations: %w", err)
		}
		for _, a := range list {
			ft, ok1 := normalizeObjectType(a.FromType)
			tt, ok2 := normalizeObjectType(a.ToType)
			if !ok1 || !ok2 || a.FromID == "" || a.ToID == "" {
				continue
			}
			cat := a.Category
			if cat == "" {
				cat = "HUBSPOT_DEFINED"
			}
			tid := a.TypeID
			if tid == 0 {
				tid = defaultAssociationTypeID(ft, tt)
			}
			var lbl *string
			if a.Label != "" {
				l := a.Label
				lbl = &l
			}
			spec := AssociationTypeSpec{Category: cat, TypeID: tid, Label: lbl}
			if err := t.saveBidirectionalAssociation(ctx, ft, a.FromID, tt, a.ToID, []AssociationTypeSpec{spec}); err != nil {
				return err
			}
		}
	}

	// Seed pipelines.
	if rawPipes, ok := data["pipelines"]; ok && rawPipes != nil {
		b, err := json.Marshal(rawPipes)
		if err != nil {
			return err
		}
		var list []struct {
			ObjectType   string          `json:"object_type"`
			ID           string          `json:"id"`
			Label        string          `json:"label"`
			DisplayOrder int             `json:"displayOrder"`
			Stages       []PipelineStage `json:"stages"`
			Archived     bool            `json:"archived"`
		}
		if err := json.Unmarshal(b, &list); err != nil {
			return fmt.Errorf("decode hubspot pipelines: %w", err)
		}
		for _, p := range list {
			objType, ok := normalizeObjectType(p.ObjectType)
			if !ok {
				objType = "deals"
			}
			id := p.ID
			if id == "" {
				var err error
				id, err = t.nextID(ctx, "pipeline", 100)
				if err != nil {
					return err
				}
			}
			stages := p.Stages
			for i := range stages {
				if stages[i].ID == "" {
					stages[i].ID = fmt.Sprintf("stage_%d", i+1)
				}
				if stages[i].Metadata == nil {
					stages[i].Metadata = map[string]string{}
				}
				if stages[i].CreatedAt == "" {
					stages[i].CreatedAt = now
				}
				if stages[i].UpdatedAt == "" {
					stages[i].UpdatedAt = now
				}
			}
			pipe := Pipeline{
				ID:           id,
				ObjectType:   objType,
				Label:        p.Label,
				DisplayOrder: p.DisplayOrder,
				Stages:       stages,
				CreatedAt:    now,
				UpdatedAt:    now,
				Archived:     p.Archived,
			}
			if err := t.repo.Put(ctx, kindPipeline, pipelineKey(objType, id), pipe); err != nil {
				return err
			}
		}
	}

	// Seed owners.
	if rawOwners, ok := data["owners"]; ok && rawOwners != nil {
		b, err := json.Marshal(rawOwners)
		if err != nil {
			return err
		}
		var list []Owner
		if err := json.Unmarshal(b, &list); err != nil {
			return fmt.Errorf("decode hubspot owners: %w", err)
		}
		for _, o := range list {
			if o.ID == "" {
				var err error
				o.ID, err = t.nextID(ctx, "owner", 200)
				if err != nil {
					return err
				}
			} else {
				t.bumpCounter(ctx, "owner", o.ID)
			}
			if o.UserID == 0 {
				if uid, err := strconv.ParseInt(o.ID, 10, 64); err == nil {
					o.UserID = uid
				}
			}
			if o.CreatedAt == "" {
				o.CreatedAt = now
			}
			if o.UpdatedAt == "" {
				o.UpdatedAt = o.CreatedAt
			}
			if err := t.repo.Put(ctx, kindOwner, o.ID, o); err != nil {
				return err
			}
		}
	}

	// Seed webhook settings.
	if rawSettings, ok := data["webhook_settings"]; ok && rawSettings != nil {
		b, err := json.Marshal(rawSettings)
		if err != nil {
			return err
		}
		var list []struct {
			AppID     string `json:"app_id"`
			TargetURL string `json:"target_url"`
			Secret    string `json:"secret"`
		}
		if err := json.Unmarshal(b, &list); err != nil {
			return fmt.Errorf("decode hubspot webhook_settings: %w", err)
		}
		for _, s := range list {
			appID := s.AppID
			if appID == "" {
				appID = strconv.FormatInt(DefaultAppID, 10)
			}
			ws := WebhookSettings{
				AppID:     appID,
				TargetURL: s.TargetURL,
				Secret:    s.Secret,
				Throttling: WebhookThrottling{
					MaxConcurrentRequests: 10,
					Period:                "SECONDLY",
				},
				CreatedAt: now,
				UpdatedAt: now,
			}
			if err := t.repo.Put(ctx, kindWebhookSettings, appID, ws); err != nil {
				return err
			}
		}
	}

	// Seed webhook subscriptions (support both "webhooks" and "webhook_subscriptions").
	for _, key := range []string{"webhooks", "webhook_subscriptions"} {
		rawSubs, ok := data[key]
		if !ok || rawSubs == nil {
			continue
		}
		b, err := json.Marshal(rawSubs)
		if err != nil {
			return err
		}
		var list []struct {
			ID           string `json:"id"`
			AppID        string `json:"app_id"`
			EventType    string `json:"eventType"`
			EventTypeAlt string `json:"event_type"`
			PropertyName string `json:"propertyName"`
			PropAlt      string `json:"property_name"`
			Active       *bool  `json:"active"`
			TargetURL    string `json:"targetUrl"`
			URLAlt       string `json:"target_url"`
			URLShort     string `json:"url"`
			Secret       string `json:"secret"`
		}
		if err := json.Unmarshal(b, &list); err != nil {
			return fmt.Errorf("decode hubspot %s: %w", key, err)
		}
		for _, s := range list {
			appID := s.AppID
			if appID == "" {
				appID = strconv.FormatInt(DefaultAppID, 10)
			}
			id := s.ID
			if id == "" {
				var err error
				id, err = t.nextID(ctx, "webhook_sub", 1001)
				if err != nil {
					return err
				}
			} else {
				t.bumpCounter(ctx, "webhook_sub", id)
			}
			et := s.EventType
			if et == "" {
				et = s.EventTypeAlt
			}
			pn := s.PropertyName
			if pn == "" {
				pn = s.PropAlt
			}
			target := s.TargetURL
			if target == "" {
				target = s.URLAlt
			}
			if target == "" {
				target = s.URLShort
			}
			active := true
			if s.Active != nil {
				active = *s.Active
			}
			sub := WebhookSubscription{
				ID:           id,
				AppID:        appID,
				EventType:    et,
				PropertyName: pn,
				Active:       active,
				TargetURL:    target,
				Secret:       s.Secret,
				CreatedAt:    now,
				UpdatedAt:    now,
			}
			if err := t.repo.Put(ctx, kindWebhookSub, webhookSubKey(appID, id), sub); err != nil {
				return err
			}
		}
	}

	return nil
}

// authenticate validates HubSpot's Bearer token authentication (Private App token or OAuth2 access token).
func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(
		r.Context(),
		tok,
		saasutil.AuthKindBearer,
		saasutil.AuthKindOAuthAccess,
		saasutil.AuthKindAPIKey,
		saasutil.AuthKindToken,
	)
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path != "/" {
		path = strings.TrimSuffix(path, "/")
	}

	// Unauthenticated health root.
	if path == "/" || path == "" {
		if r.Method != http.MethodGet {
			writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"service":   "simverse-hubspot",
			"status":    "ok",
			"portal_id": DefaultPortalID,
		})
		return
	}

	// OAuth 2.0 endpoints (/oauth/v1/...).
	if strings.HasPrefix(path, "/oauth/v1/") {
		t.handleOAuth(w, r, strings.TrimPrefix(path, "/oauth/v1/"))
		return
	}

	// All CRM v3, Associations v4, and Webhooks v3 endpoints require Bearer authentication.
	if _, ok := t.authenticate(r); !ok {
		writeAuthError(w)
		return
	}

	switch {
	case strings.HasPrefix(path, "/crm/v3/objects/"):
		t.handleCRMObjects(w, r, strings.TrimPrefix(path, "/crm/v3/objects/"))
	case strings.HasPrefix(path, "/crm/v4/objects/"):
		t.handleAssociationsV4(w, r, strings.TrimPrefix(path, "/crm/v4/objects/"))
	case strings.HasPrefix(path, "/crm/v3/pipelines/"):
		t.handlePipelines(w, r, strings.TrimPrefix(path, "/crm/v3/pipelines/"))
	case path == "/crm/v3/owners" || strings.HasPrefix(path, "/crm/v3/owners/"):
		t.handleOwners(w, r, strings.TrimPrefix(path, "/crm/v3/owners"))
	case strings.HasPrefix(path, "/webhooks/v3/"):
		t.handleWebhooks(w, r, strings.TrimPrefix(path, "/webhooks/v3/"))
	default:
		writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "The requested endpoint was not found: "+r.URL.Path)
	}
}

// handleOAuth implements HubSpot OAuth v1 token exchange, access token inspection, and refresh token revocation.
func (t *Twin) handleOAuth(w http.ResponseWriter, r *http.Request, rel string) {
	switch {
	case rel == "token":
		t.mu.Lock()
		defer t.mu.Unlock()
		t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
			TokenPrefix:   "hs-at-",
			RefreshPrefix: "hs-rt-",
			DefaultScope:  DefaultOAuthScopes,
			ExpiresIn:     1800,
			AllowedGrants: []string{"authorization_code", "refresh_token", "client_credentials"},
		})

	case strings.HasPrefix(rel, "access-tokens/"):
		if r.Method != http.MethodGet {
			writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		tok, err := url.PathUnescape(strings.TrimPrefix(rel, "access-tokens/"))
		if err != nil || strings.TrimSpace(tok) == "" {
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "The access token does not exist or is expired.")
			return
		}
		cred, ok := t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindOAuthAccess, saasutil.AuthKindBearer)
		if !ok {
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "The access token does not exist or is expired.")
			return
		}
		expiresIn := 1800
		if cred.ExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339, cred.ExpiresAt); err == nil {
				rem := int(time.Until(exp).Seconds())
				if rem < 0 {
					rem = 0
				}
				expiresIn = rem
			}
		}
		userEmail := cred.Email
		if userEmail == "" {
			userEmail = "owner@hubspot." + t.tld
		}
		scopes := cred.Scopes
		if len(scopes) == 0 {
			scopes = strings.Fields(DefaultOAuthScopes)
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"token":      cred.Token,
			"user":       userEmail,
			"hub_domain": "hubspot." + t.tld,
			"scopes":     scopes,
			"hub_id":     DefaultPortalID,
			"app_id":     DefaultAppID,
			"expires_in": expiresIn,
			"user_id":    101,
			"token_type": "access",
		})

	case strings.HasPrefix(rel, "refresh-tokens/"):
		if r.Method != http.MethodDelete {
			writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		tok, err := url.PathUnescape(strings.TrimPrefix(rel, "refresh-tokens/"))
		if err != nil || strings.TrimSpace(tok) == "" {
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "The refresh token does not exist.")
			return
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		if _, ok := t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindOAuthRefresh); !ok {
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "The refresh token does not exist.")
			return
		}
		if _, err := t.auth.RevokeByToken(r.Context(), tok); err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Unknown OAuth endpoint")
	}
}

// --- Pipelines API v3 (/crm/v3/pipelines/{objectType}[/{pipelineId}]) ---

func defaultPipelines(objectType string) []Pipeline {
	ts := "2026-01-01T00:00:00.000Z"
	switch objectType {
	case "deals":
		return []Pipeline{
			{
				ID:           "default",
				ObjectType:   "deals",
				Label:        "Sales Pipeline",
				DisplayOrder: 0,
				CreatedAt:    ts,
				UpdatedAt:    ts,
				Archived:     false,
				Stages: []PipelineStage{
					{ID: "appointmentscheduled", Label: "Appointment Scheduled", DisplayOrder: 0, Metadata: map[string]string{"probability": "0.2", "isClosed": "false"}, CreatedAt: ts, UpdatedAt: ts},
					{ID: "qualifiedtobuy", Label: "Qualified To Buy", DisplayOrder: 1, Metadata: map[string]string{"probability": "0.4", "isClosed": "false"}, CreatedAt: ts, UpdatedAt: ts},
					{ID: "presentationscheduled", Label: "Presentation Scheduled", DisplayOrder: 2, Metadata: map[string]string{"probability": "0.6", "isClosed": "false"}, CreatedAt: ts, UpdatedAt: ts},
					{ID: "decisionmakerboughtin", Label: "Decision Maker Bought-In", DisplayOrder: 3, Metadata: map[string]string{"probability": "0.8", "isClosed": "false"}, CreatedAt: ts, UpdatedAt: ts},
					{ID: "contractsent", Label: "Contract Sent", DisplayOrder: 4, Metadata: map[string]string{"probability": "0.9", "isClosed": "false"}, CreatedAt: ts, UpdatedAt: ts},
					{ID: "closedwon", Label: "Closed Won", DisplayOrder: 5, Metadata: map[string]string{"probability": "1.0", "isClosed": "true"}, CreatedAt: ts, UpdatedAt: ts},
					{ID: "closedlost", Label: "Closed Lost", DisplayOrder: 6, Metadata: map[string]string{"probability": "0.0", "isClosed": "true"}, CreatedAt: ts, UpdatedAt: ts},
				},
			},
		}
	case "tickets":
		return []Pipeline{
			{
				ID:           "0",
				ObjectType:   "tickets",
				Label:        "Support Pipeline",
				DisplayOrder: 0,
				CreatedAt:    ts,
				UpdatedAt:    ts,
				Archived:     false,
				Stages: []PipelineStage{
					{ID: "1", Label: "New", DisplayOrder: 0, Metadata: map[string]string{"ticketState": "OPEN"}, CreatedAt: ts, UpdatedAt: ts},
					{ID: "2", Label: "Waiting on contact", DisplayOrder: 1, Metadata: map[string]string{"ticketState": "OPEN"}, CreatedAt: ts, UpdatedAt: ts},
					{ID: "3", Label: "Waiting on us", DisplayOrder: 2, Metadata: map[string]string{"ticketState": "OPEN"}, CreatedAt: ts, UpdatedAt: ts},
					{ID: "4", Label: "Closed", DisplayOrder: 3, Metadata: map[string]string{"ticketState": "CLOSED"}, CreatedAt: ts, UpdatedAt: ts},
				},
			},
		}
	default:
		return []Pipeline{}
	}
}

func (t *Twin) listPipelines(ctx context.Context, objectType string) ([]Pipeline, error) {
	recs, err := t.repo.List(ctx, kindPipeline)
	if err != nil {
		return nil, err
	}
	stored := make([]Pipeline, 0)
	seen := make(map[string]bool)
	for _, rec := range recs {
		var p Pipeline
		if err := json.Unmarshal(rec.Payload, &p); err == nil && p.ObjectType == objectType {
			stored = append(stored, p)
			seen[p.ID] = true
		}
	}
	// Merge built-in defaults unless overridden by a stored pipeline of the same ID.
	out := make([]Pipeline, 0, len(stored)+1)
	for _, d := range defaultPipelines(objectType) {
		if !seen[d.ID] {
			out = append(out, d)
		}
	}
	for _, p := range stored {
		if !p.Archived {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].DisplayOrder != out[j].DisplayOrder {
			return out[i].DisplayOrder < out[j].DisplayOrder
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (t *Twin) handlePipelines(w http.ResponseWriter, r *http.Request, rel string) {
	parts := strings.Split(strings.Trim(rel, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Pipeline objectType is required")
		return
	}
	objectType, ok := normalizeObjectType(parts[0])
	if !ok {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Unsupported pipeline objectType: "+parts[0])
		return
	}

	// Collection: /crm/v3/pipelines/{objectType}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			pipes, err := t.listPipelines(r.Context(), objectType)
			if err != nil {
				writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
				return
			}
			results := make([]map[string]any, 0, len(pipes))
			for _, p := range pipes {
				results = append(results, p.toAPI())
			}
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{"results": results})
		case http.MethodPost:
			var req struct {
				Label        string          `json:"label"`
				DisplayOrder int             `json:"displayOrder"`
				Stages       []PipelineStage `json:"stages"`
			}
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid JSON payload")
				return
			}
			if strings.TrimSpace(req.Label) == "" {
				writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Pipeline label is required")
				return
			}
			t.mu.Lock()
			defer t.mu.Unlock()
			id, err := t.nextID(r.Context(), "pipeline", 100)
			if err != nil {
				writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
				return
			}
			now := nowISO()
			stages := make([]PipelineStage, len(req.Stages))
			for i, st := range req.Stages {
				if st.ID == "" {
					st.ID = fmt.Sprintf("%s_stage_%d", id, i+1)
				}
				if st.Metadata == nil {
					st.Metadata = map[string]string{}
				}
				st.CreatedAt = now
				st.UpdatedAt = now
				stages[i] = st
			}
			pipe := Pipeline{
				ID:           id,
				ObjectType:   objectType,
				Label:        strings.TrimSpace(req.Label),
				DisplayOrder: req.DisplayOrder,
				Stages:       stages,
				CreatedAt:    now,
				UpdatedAt:    now,
				Archived:     false,
			}
			if err := t.repo.Put(r.Context(), kindPipeline, pipelineKey(objectType, id), pipe); err != nil {
				writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
				return
			}
			saasutil.WriteJSON(w, http.StatusCreated, pipe.toAPI())
		default:
			writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}

	// Single pipeline: /crm/v3/pipelines/{objectType}/{pipelineId}
	pipelineID := parts[1]
	if len(parts) == 2 {
		switch r.Method {
		case http.MethodGet:
			pipes, err := t.listPipelines(r.Context(), objectType)
			if err != nil {
				writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
				return
			}
			for _, p := range pipes {
				if p.ID == pipelineID {
					saasutil.WriteJSON(w, http.StatusOK, p.toAPI())
					return
				}
			}
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Pipeline not found: "+pipelineID)
		case http.MethodPatch:
			var req struct {
				Label        *string         `json:"label"`
				DisplayOrder *int            `json:"displayOrder"`
				Stages       []PipelineStage `json:"stages"`
			}
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid JSON payload")
				return
			}
			t.mu.Lock()
			defer t.mu.Unlock()
			pipes, err := t.listPipelines(r.Context(), objectType)
			if err != nil {
				writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
				return
			}
			var found *Pipeline
			for i := range pipes {
				if pipes[i].ID == pipelineID {
					cp := pipes[i]
					found = &cp
					break
				}
			}
			if found == nil {
				writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Pipeline not found: "+pipelineID)
				return
			}
			now := nowISO()
			if req.Label != nil {
				found.Label = strings.TrimSpace(*req.Label)
			}
			if req.DisplayOrder != nil {
				found.DisplayOrder = *req.DisplayOrder
			}
			if req.Stages != nil {
				for i := range req.Stages {
					if req.Stages[i].ID == "" {
						req.Stages[i].ID = fmt.Sprintf("%s_stage_%d", pipelineID, i+1)
					}
					if req.Stages[i].Metadata == nil {
						req.Stages[i].Metadata = map[string]string{}
					}
					if req.Stages[i].CreatedAt == "" {
						req.Stages[i].CreatedAt = now
					}
					req.Stages[i].UpdatedAt = now
				}
				found.Stages = req.Stages
			}
			found.UpdatedAt = now
			if err := t.repo.Put(r.Context(), kindPipeline, pipelineKey(objectType, pipelineID), found); err != nil {
				writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, found.toAPI())
		case http.MethodDelete:
			t.mu.Lock()
			defer t.mu.Unlock()
			pipes, err := t.listPipelines(r.Context(), objectType)
			if err != nil {
				writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
				return
			}
			var found *Pipeline
			for i := range pipes {
				if pipes[i].ID == pipelineID {
					cp := pipes[i]
					found = &cp
					break
				}
			}
			if found == nil {
				writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Pipeline not found: "+pipelineID)
				return
			}
			found.Archived = true
			found.UpdatedAt = nowISO()
			if err := t.repo.Put(r.Context(), kindPipeline, pipelineKey(objectType, pipelineID), found); err != nil {
				writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}

	writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Pipeline route not found")
}

// --- Owners API v3 (/crm/v3/owners[/{ownerId}]) ---

func (t *Twin) defaultOwner() Owner {
	return Owner{
		ID:        DefaultOwnerID,
		Email:     "owner@hubspot." + t.tld,
		FirstName: "Simverse",
		LastName:  "Owner",
		UserID:    101,
		CreatedAt: "2026-01-01T00:00:00.000Z",
		UpdatedAt: "2026-01-01T00:00:00.000Z",
		Archived:  false,
	}
}

func (t *Twin) listOwners(ctx context.Context) ([]Owner, error) {
	recs, err := t.repo.List(ctx, kindOwner)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return []Owner{t.defaultOwner()}, nil
	}
	out := make([]Owner, 0, len(recs))
	for _, rec := range recs {
		var o Owner
		if err := json.Unmarshal(rec.Payload, &o); err == nil {
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) handleOwners(w http.ResponseWriter, r *http.Request, rel string) {
	if r.Method != http.MethodGet {
		writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}
	rel = strings.Trim(rel, "/")
	owners, err := t.listOwners(r.Context())
	if err != nil {
		writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if rel != "" {
		for _, o := range owners {
			if o.ID == rel {
				saasutil.WriteJSON(w, http.StatusOK, o)
				return
			}
		}
		writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Owner not found: "+rel)
		return
	}

	emailFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("email")))
	wantArchived := strings.EqualFold(r.URL.Query().Get("archived"), "true")
	filtered := make([]Owner, 0, len(owners))
	for _, o := range owners {
		if o.Archived != wantArchived {
			continue
		}
		if emailFilter != "" && strings.ToLower(o.Email) != emailFilter {
			continue
		}
		filtered = append(filtered, o)
	}

	limit := saasutil.IntQuery(r, "limit", 100, 500)
	offset := parseAfterOffset(r.URL.Query().Get("after"))
	page, hasMore := saasutil.PaginateSlice(filtered, offset, limit)
	resp := map[string]any{"results": page}
	if hasMore {
		nextAfter := strconv.Itoa(offset + len(page))
		resp["paging"] = map[string]any{
			"next": map[string]any{
				"after": nextAfter,
			},
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

// --- Webhooks API v3 (/webhooks/v3/{appId}/subscriptions[/{subId}] & /settings) ---

func (t *Twin) handleWebhooks(w http.ResponseWriter, r *http.Request, rel string) {
	parts := strings.Split(strings.Trim(rel, "/"), "/")
	if len(parts) < 2 {
		writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Webhook route requires appId and resource")
		return
	}
	appID := parts[0]
	resource := parts[1]

	switch resource {
	case "settings":
		t.handleWebhookSettings(w, r, appID)
	case "subscriptions":
		if len(parts) == 2 {
			t.handleWebhookSubscriptionsCollection(w, r, appID)
		} else if len(parts) == 3 {
			t.handleWebhookSubscriptionItem(w, r, appID, parts[2])
		} else {
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Webhook subscription route not found")
		}
	default:
		writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Unknown webhooks resource: "+resource)
	}
}

func (t *Twin) handleWebhookSettings(w http.ResponseWriter, r *http.Request, appID string) {
	switch r.Method {
	case http.MethodGet:
		var ws WebhookSettings
		err := t.repo.Get(r.Context(), kindWebhookSettings, appID, &ws)
		if errors.Is(err, store.ErrNotFound) {
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Webhook settings not configured for app "+appID)
			return
		}
		if err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, ws.toAPI())
	case http.MethodPut:
		var req struct {
			TargetURL  string             `json:"targetUrl"`
			Secret     string             `json:"secret"`
			Throttling *WebhookThrottling `json:"throttling"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil {
			writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid JSON payload")
			return
		}
		if strings.TrimSpace(req.TargetURL) == "" {
			writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "targetUrl is required")
			return
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		now := nowISO()
		var existing WebhookSettings
		createdAt := now
		if err := t.repo.Get(r.Context(), kindWebhookSettings, appID, &existing); err == nil && existing.CreatedAt != "" {
			createdAt = existing.CreatedAt
		}
		throttling := WebhookThrottling{MaxConcurrentRequests: 10, Period: "SECONDLY"}
		if req.Throttling != nil && req.Throttling.MaxConcurrentRequests > 0 {
			throttling = *req.Throttling
		}
		ws := WebhookSettings{
			AppID:      appID,
			TargetURL:  strings.TrimSpace(req.TargetURL),
			Secret:     strings.TrimSpace(req.Secret),
			Throttling: throttling,
			CreatedAt:  createdAt,
			UpdatedAt:  now,
		}
		if err := t.repo.Put(r.Context(), kindWebhookSettings, appID, ws); err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, ws.toAPI())
	case http.MethodDelete:
		t.mu.Lock()
		defer t.mu.Unlock()
		_, _ = t.repo.Delete(r.Context(), kindWebhookSettings, appID)
		w.WriteHeader(http.StatusNoContent)
	default:
		writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

func (t *Twin) handleWebhookSubscriptionsCollection(w http.ResponseWriter, r *http.Request, appID string) {
	switch r.Method {
	case http.MethodGet:
		recs, err := t.repo.List(r.Context(), kindWebhookSub)
		if err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		results := make([]map[string]any, 0)
		for _, rec := range recs {
			var sub WebhookSubscription
			if err := json.Unmarshal(rec.Payload, &sub); err == nil && sub.AppID == appID {
				results = append(results, sub.toAPI())
			}
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"results": results})

	case http.MethodPost:
		var req struct {
			EventType    string `json:"eventType"`
			PropertyName string `json:"propertyName"`
			Active       *bool  `json:"active"`
			TargetURL    string `json:"targetUrl"`
			Secret       string `json:"secret"`
			ClientSecret string `json:"clientSecret"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil {
			writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid JSON payload")
			return
		}
		eventType := strings.TrimSpace(req.EventType)
		if eventType == "" {
			writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "eventType is required")
			return
		}
		active := true
		if req.Active != nil {
			active = *req.Active
		}
		secret := strings.TrimSpace(req.Secret)
		if secret == "" {
			secret = strings.TrimSpace(req.ClientSecret)
		}

		t.mu.Lock()
		defer t.mu.Unlock()
		id, err := t.nextID(r.Context(), "webhook_sub", 1001)
		if err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		now := nowISO()
		sub := WebhookSubscription{
			ID:           id,
			AppID:        appID,
			EventType:    eventType,
			PropertyName: strings.TrimSpace(req.PropertyName),
			Active:       active,
			TargetURL:    strings.TrimSpace(req.TargetURL),
			Secret:       secret,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := t.repo.Put(r.Context(), kindWebhookSub, webhookSubKey(appID, id), sub); err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusCreated, sub.toAPI())

	default:
		writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

func (t *Twin) handleWebhookSubscriptionItem(w http.ResponseWriter, r *http.Request, appID, subID string) {
	key := webhookSubKey(appID, subID)
	switch r.Method {
	case http.MethodGet:
		var sub WebhookSubscription
		err := t.repo.Get(r.Context(), kindWebhookSub, key, &sub)
		if errors.Is(err, store.ErrNotFound) {
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Webhook subscription not found: "+subID)
			return
		}
		if err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, sub.toAPI())

	case http.MethodPatch:
		var req struct {
			Active       *bool   `json:"active"`
			EventType    *string `json:"eventType"`
			PropertyName *string `json:"propertyName"`
			TargetURL    *string `json:"targetUrl"`
			Secret       *string `json:"secret"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil {
			writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid JSON payload")
			return
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		var sub WebhookSubscription
		err := t.repo.Get(r.Context(), kindWebhookSub, key, &sub)
		if errors.Is(err, store.ErrNotFound) {
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Webhook subscription not found: "+subID)
			return
		}
		if err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		if req.Active != nil {
			sub.Active = *req.Active
		}
		if req.EventType != nil && strings.TrimSpace(*req.EventType) != "" {
			sub.EventType = strings.TrimSpace(*req.EventType)
		}
		if req.PropertyName != nil {
			sub.PropertyName = strings.TrimSpace(*req.PropertyName)
		}
		if req.TargetURL != nil {
			sub.TargetURL = strings.TrimSpace(*req.TargetURL)
		}
		if req.Secret != nil {
			sub.Secret = strings.TrimSpace(*req.Secret)
		}
		sub.UpdatedAt = nowISO()
		if err := t.repo.Put(r.Context(), kindWebhookSub, key, sub); err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, sub.toAPI())

	case http.MethodDelete:
		t.mu.Lock()
		defer t.mu.Unlock()
		deleted, err := t.repo.Delete(r.Context(), kindWebhookSub, key)
		if err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		if !deleted {
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Webhook subscription not found: "+subID)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

// dispatchWebhookEvents matches active subscriptions and sends signed HubSpot v3 batch webhook payloads.
// Caller must hold t.mu (or invoke safely before returning).
func (t *Twin) dispatchWebhookEvents(ctx context.Context, eventType string, objectID string, propChanges map[string]string) {
	recs, err := t.repo.List(ctx, kindWebhookSub)
	if err != nil || len(recs) == 0 {
		return
	}

	// Load app settings map for targetUrl / secret fallbacks.
	settingsByApp := make(map[string]WebhookSettings)
	if sRecs, err := t.repo.List(ctx, kindWebhookSettings); err == nil {
		for _, rec := range sRecs {
			var ws WebhookSettings
			if err := json.Unmarshal(rec.Payload, &ws); err == nil {
				settingsByApp[ws.AppID] = ws
			}
		}
	}

	nowMs := time.Now().UTC().UnixMilli()
	tsStr := strconv.FormatInt(nowMs, 10)

	// Group events per (targetURL, secret) so a single batch HTTP POST is sent per destination.
	type deliveryGroup struct {
		hookID    string
		targetURL string
		secret    string
		events    []WebhookEvent
	}
	groups := make(map[string]*deliveryGroup)

	for _, rec := range recs {
		var sub WebhookSubscription
		if err := json.Unmarshal(rec.Payload, &sub); err != nil || !sub.Active {
			continue
		}
		if sub.EventType != "*" && !strings.EqualFold(sub.EventType, eventType) {
			continue
		}

		ws := settingsByApp[sub.AppID]
		targetURL := sub.TargetURL
		if targetURL == "" {
			targetURL = ws.TargetURL
		}
		if targetURL == "" {
			continue
		}
		secret := sub.Secret
		if secret == "" {
			secret = ws.Secret
		}
		if secret == "" {
			secret = DefaultOAuthClientSecret
		}

		subIDNum, _ := strconv.ParseInt(sub.ID, 10, 64)
		appIDNum, _ := strconv.ParseInt(sub.AppID, 10, 64)
		if appIDNum == 0 {
			appIDNum = DefaultAppID
		}

		groupKey := targetURL + "\x00" + secret
		grp := groups[groupKey]
		if grp == nil {
			grp = &deliveryGroup{
				hookID:    sub.ID,
				targetURL: targetURL,
				secret:    secret,
			}
			groups[groupKey] = grp
		}

		if len(propChanges) > 0 && strings.HasSuffix(strings.ToLower(eventType), ".propertychange") {
			// Sort keys for deterministic event batches.
			keys := make([]string, 0, len(propChanges))
			for k := range propChanges {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if sub.PropertyName != "" && !strings.EqualFold(sub.PropertyName, k) {
					continue
				}
				evtIDStr, _ := t.nextID(ctx, "webhook_event", 100001)
				evtID, _ := strconv.ParseInt(evtIDStr, 10, 64)
				grp.events = append(grp.events, WebhookEvent{
					EventID:          evtID,
					SubscriptionID:   subIDNum,
					PortalID:         DefaultPortalID,
					AppID:            appIDNum,
					OccurredAt:       nowMs,
					SubscriptionType: eventType,
					AttemptNumber:    0,
					ObjectID:         parseIDOrString(objectID),
					ChangeSource:     "CRM",
					PropertyName:     k,
					PropertyValue:    propChanges[k],
				})
			}
		} else {
			if sub.PropertyName != "" {
				continue
			}
			evtIDStr, _ := t.nextID(ctx, "webhook_event", 100001)
			evtID, _ := strconv.ParseInt(evtIDStr, 10, 64)
			grp.events = append(grp.events, WebhookEvent{
				EventID:          evtID,
				SubscriptionID:   subIDNum,
				PortalID:         DefaultPortalID,
				AppID:            appIDNum,
				OccurredAt:       nowMs,
				SubscriptionType: eventType,
				AttemptNumber:    0,
				ObjectID:         parseIDOrString(objectID),
				ChangeSource:     "CRM",
			})
		}
	}

	for _, grp := range groups {
		if len(grp.events) == 0 {
			continue
		}
		payload, err := json.Marshal(grp.events)
		if err != nil {
			continue
		}
		// HubSpot Signature v3: Base64(HMAC-SHA256(clientSecret, "POST" + requestUri + requestBody + timestamp))
		sigBase := "POST" + grp.targetURL + string(payload) + tsStr
		sig := saasutil.HMACSHA256Base64(grp.secret, []byte(sigBase))
		headers := map[string]string{
			"X-HubSpot-Request-Timestamp": tsStr,
			"X-HubSpot-Signature-Version": "v3",
			"X-HubSpot-Signature-v3":      sig,
		}
		t.webhooks.DispatchAsync(grp.hookID, eventType, grp.targetURL, payload, headers)
	}
}

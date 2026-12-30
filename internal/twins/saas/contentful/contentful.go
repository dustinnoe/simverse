package contentful

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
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

const accessTokenInvalidMsg = "The access token you sent could not be found or is invalid."

// Twin implements the Contentful SaaS twin across CMA, CDA, and CPA hostnames.
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials(tld string) []saasutil.Credential {
	email := "admin@contentful." + tld
	return []saasutil.Credential{
		{
			ID:     "default-contentful-cma-token",
			Kind:   saasutil.AuthKindCMA,
			Token:  DefaultCMAToken,
			Owner:  "Simverse CMA Admin",
			Email:  email,
			Scopes: []string{"content_management_manage"},
		},
		{
			ID:     "default-contentful-cda-token",
			Kind:   saasutil.AuthKindCDA,
			Token:  DefaultCDAToken,
			Owner:  "Simverse Delivery Client",
			Email:  email,
			Scopes: []string{"content_delivery_read"},
		},
		{
			ID:     "default-contentful-cpa-token",
			Kind:   saasutil.AuthKindCPA,
			Token:  DefaultCPAToken,
			Owner:  "Simverse Preview Client",
			Email:  email,
			Scopes: []string{"content_preview_read"},
		},
	}
}

// New creates a new Contentful SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	if strings.TrimSpace(tld) == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("contentful")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials(tld)),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin identifier.
func (t *Twin) Name() string { return "contentful" }

// Hostnames returns the hostnames routed to the Contentful twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"contentful." + t.tld,
		"api.contentful." + t.tld,
		"cdn.contentful." + t.tld,
		"preview.contentful." + t.tld,
	}
}

// Handler returns the HTTP handler serving CMA, CDA, and CPA requests.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted Contentful records and credentials.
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

// Seed populates credentials, spaces, environments, content types, entries, assets, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindCMA); err != nil {
		return fmt.Errorf("seed contentful auth: %w", err)
	}
	if err := t.seedSurfaceTokens(ctx, data); err != nil {
		return fmt.Errorf("seed contentful surface tokens: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedEnv struct {
		SpaceID string `json:"space_id"`
		ID      string `json:"id"`
		Name    string `json:"name"`
	}
	type seedSpace struct {
		ID            string    `json:"id"`
		Name          string    `json:"name"`
		DefaultLocale string    `json:"default_locale"`
		Environments  []seedEnv `json:"environments"`
	}
	type seedContentType struct {
		SpaceID       string             `json:"space_id"`
		EnvironmentID string             `json:"environment_id"`
		ID            string             `json:"id"`
		Name          string             `json:"name"`
		Description   string             `json:"description"`
		DisplayField  string             `json:"display_field"`
		DisplayFieldC string             `json:"displayField"`
		Fields        []ContentTypeField `json:"fields"`
		Published     bool               `json:"published"`
	}
	type seedEntry struct {
		SpaceID       string         `json:"space_id"`
		EnvironmentID string         `json:"environment_id"`
		ID            string         `json:"id"`
		ContentType   string         `json:"content_type"`
		ContentTypeC  string         `json:"contentType"`
		Fields        map[string]any `json:"fields"`
		Published     bool           `json:"published"`
		Archived      bool           `json:"archived"`
	}
	type seedAsset struct {
		SpaceID       string         `json:"space_id"`
		EnvironmentID string         `json:"environment_id"`
		ID            string         `json:"id"`
		Fields        map[string]any `json:"fields"`
		Published     bool           `json:"published"`
		Archived      bool           `json:"archived"`
	}
	type seedWebhook struct {
		SpaceID           string           `json:"space_id"`
		ID                string           `json:"id"`
		Name              string           `json:"name"`
		URL               string           `json:"url"`
		Topics            []string         `json:"topics"`
		HTTPBasicUsername string           `json:"httpBasicUsername"`
		HTTPBasicPassword string           `json:"httpBasicPassword"`
		Headers           []WebhookHeader  `json:"headers"`
		Filters           []map[string]any `json:"filters"`
		Active            *bool            `json:"active"`
		Secret            string           `json:"secret"`
	}

	var seed struct {
		Spaces             []seedSpace       `json:"spaces"`
		Environments       []seedEnv         `json:"environments"`
		ContentTypes       []seedContentType `json:"content_types"`
		Entries            []seedEntry       `json:"entries"`
		Assets             []seedAsset       `json:"assets"`
		Webhooks           []seedWebhook     `json:"webhooks"`
		WebhookDefinitions []seedWebhook     `json:"webhook_definitions"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode contentful seed: %w", err)
	}

	now := store.NowUTC()
	defaultSpaceID := ""

	for _, sp := range seed.Spaces {
		id := strings.TrimSpace(sp.ID)
		if id == "" {
			id = saasutil.RandomID("spc", 6)
		}
		if defaultSpaceID == "" {
			defaultSpaceID = id
		}
		name := strings.TrimSpace(sp.Name)
		if name == "" {
			name = id
		}
		defLoc := strings.TrimSpace(sp.DefaultLocale)
		if defLoc == "" {
			defLoc = DefaultLocale
		}
		space := newSpaceRecord(id, name, defLoc, now)
		if err := t.repo.Put(ctx, kindSpace, id, space); err != nil {
			return err
		}
		if err := t.ensureEnvironmentLocked(ctx, id, DefaultEnvID, DefaultEnvID, now); err != nil {
			return err
		}
		for _, env := range sp.Environments {
			envID := strings.TrimSpace(env.ID)
			if envID == "" {
				continue
			}
			envName := strings.TrimSpace(env.Name)
			if envName == "" {
				envName = envID
			}
			if err := t.ensureEnvironmentLocked(ctx, id, envID, envName, now); err != nil {
				return err
			}
		}
	}

	if defaultSpaceID == "" {
		defaultSpaceID = "simverse-space"
	}

	ensureSpaceEnv := func(spaceID, envID string) (string, string, error) {
		spaceID = strings.TrimSpace(spaceID)
		if spaceID == "" {
			spaceID = defaultSpaceID
		}
		envID = strings.TrimSpace(envID)
		if envID == "" {
			envID = DefaultEnvID
		}
		var sp Space
		if err := t.repo.Get(ctx, kindSpace, spaceID, &sp); errors.Is(err, store.ErrNotFound) {
			if err := t.repo.Put(ctx, kindSpace, spaceID, newSpaceRecord(spaceID, spaceID, DefaultLocale, now)); err != nil {
				return "", "", err
			}
		} else if err != nil {
			return "", "", err
		}
		if err := t.ensureEnvironmentLocked(ctx, spaceID, envID, envID, now); err != nil {
			return "", "", err
		}
		return spaceID, envID, nil
	}

	for _, env := range seed.Environments {
		spID, envID, err := ensureSpaceEnv(env.SpaceID, env.ID)
		if err != nil {
			return err
		}
		name := strings.TrimSpace(env.Name)
		if name == "" {
			name = envID
		}
		if err := t.repo.Put(ctx, kindEnvironment, envKey(spID, envID), newEnvironmentRecord(spID, envID, name, now)); err != nil {
			return err
		}
	}

	for _, ct := range seed.ContentTypes {
		spID, envID, err := ensureSpaceEnv(ct.SpaceID, ct.EnvironmentID)
		if err != nil {
			return err
		}
		id := strings.TrimSpace(ct.ID)
		if id == "" {
			id = saasutil.RandomID("ct", 6)
		}
		displayField := ct.DisplayField
		if displayField == "" {
			displayField = ct.DisplayFieldC
		}
		fields := ct.Fields
		if fields == nil {
			fields = []ContentTypeField{}
		}
		rec := ContentType{
			Sys: Sys{
				Type:        "ContentType",
				ID:          id,
				Space:       makeLink("Space", spID),
				Environment: makeLink("Environment", envID),
				Version:     1,
				CreatedAt:   now,
				UpdatedAt:   now,
				CreatedBy:   makeLink("User", DefaultUserID),
				UpdatedBy:   makeLink("User", DefaultUserID),
			},
			Name:         ct.Name,
			Description:  ct.Description,
			DisplayField: displayField,
			Fields:       fields,
		}
		if ct.Published {
			rec.Sys.PublishedVersion = 1
			rec.Sys.Version = 2
			rec.Sys.PublishedCounter = 1
			rec.Sys.FirstPublishedAt = now
			rec.Sys.PublishedAt = now
			rec.Sys.PublishedBy = makeLink("User", DefaultUserID)
		}
		if err := t.repo.Put(ctx, kindContentType, scopedKey(spID, envID, id), rec); err != nil {
			return err
		}
	}

	for _, en := range seed.Entries {
		spID, envID, err := ensureSpaceEnv(en.SpaceID, en.EnvironmentID)
		if err != nil {
			return err
		}
		id := strings.TrimSpace(en.ID)
		if id == "" {
			id = saasutil.RandomID("ent", 6)
		}
		ctID := strings.TrimSpace(en.ContentType)
		if ctID == "" {
			ctID = strings.TrimSpace(en.ContentTypeC)
		}
		if ctID == "" {
			ctID = "default"
		}
		fields := en.Fields
		if fields == nil {
			fields = map[string]any{}
		}
		rec := Entry{
			Sys: Sys{
				Type:        "Entry",
				ID:          id,
				Space:       makeLink("Space", spID),
				Environment: makeLink("Environment", envID),
				ContentType: makeLink("ContentType", ctID),
				Version:     1,
				CreatedAt:   now,
				UpdatedAt:   now,
				CreatedBy:   makeLink("User", DefaultUserID),
				UpdatedBy:   makeLink("User", DefaultUserID),
			},
			Fields: fields,
		}
		if en.Archived {
			rec.Sys.ArchivedVersion = 1
			rec.Sys.ArchivedAt = now
			rec.Sys.Version = 2
		} else if en.Published {
			rec.Sys.PublishedVersion = 1
			rec.Sys.Version = 2
			rec.Sys.PublishedCounter = 1
			rec.Sys.FirstPublishedAt = now
			rec.Sys.PublishedAt = now
			rec.Sys.PublishedBy = makeLink("User", DefaultUserID)
			rec.PublishedFields = deepCopyMap(fields)
		}
		if err := t.repo.Put(ctx, kindEntry, scopedKey(spID, envID, id), rec.toStored()); err != nil {
			return err
		}
	}

	for _, as := range seed.Assets {
		spID, envID, err := ensureSpaceEnv(as.SpaceID, as.EnvironmentID)
		if err != nil {
			return err
		}
		id := strings.TrimSpace(as.ID)
		if id == "" {
			id = saasutil.RandomID("ast", 6)
		}
		fields := as.Fields
		if fields == nil {
			fields = map[string]any{}
		}
		rec := Asset{
			Sys: Sys{
				Type:        "Asset",
				ID:          id,
				Space:       makeLink("Space", spID),
				Environment: makeLink("Environment", envID),
				Version:     1,
				CreatedAt:   now,
				UpdatedAt:   now,
				CreatedBy:   makeLink("User", DefaultUserID),
				UpdatedBy:   makeLink("User", DefaultUserID),
			},
			Fields: fields,
		}
		if as.Archived {
			rec.Sys.ArchivedVersion = 1
			rec.Sys.ArchivedAt = now
			rec.Sys.Version = 2
		} else if as.Published {
			rec.Sys.PublishedVersion = 1
			rec.Sys.Version = 2
			rec.Sys.PublishedCounter = 1
			rec.Sys.FirstPublishedAt = now
			rec.Sys.PublishedAt = now
			rec.Sys.PublishedBy = makeLink("User", DefaultUserID)
			rec.PublishedFields = deepCopyMap(fields)
		}
		if err := t.repo.Put(ctx, kindAsset, scopedKey(spID, envID, id), rec.toStored()); err != nil {
			return err
		}
	}

	allHooks := append(seed.Webhooks, seed.WebhookDefinitions...)
	for _, wh := range allHooks {
		spID, _, err := ensureSpaceEnv(wh.SpaceID, DefaultEnvID)
		if err != nil {
			return err
		}
		id := strings.TrimSpace(wh.ID)
		if id == "" {
			id = saasutil.RandomID("wh", 6)
		}
		active := true
		if wh.Active != nil {
			active = *wh.Active
		}
		topics := wh.Topics
		if len(topics) == 0 {
			topics = []string{"*.*"}
		}
		rec := WebhookDefinition{
			Sys: Sys{
				Type:      "WebhookDefinition",
				ID:        id,
				Space:     makeLink("Space", spID),
				Version:   1,
				CreatedAt: now,
				UpdatedAt: now,
				CreatedBy: makeLink("User", DefaultUserID),
				UpdatedBy: makeLink("User", DefaultUserID),
			},
			Name:              wh.Name,
			URL:               wh.URL,
			Topics:            topics,
			HTTPBasicUsername: wh.HTTPBasicUsername,
			HTTPBasicPassword: wh.HTTPBasicPassword,
			Headers:           wh.Headers,
			Filters:           wh.Filters,
			Active:            active,
			Secret:            wh.Secret,
		}
		if err := t.repo.Put(ctx, kindWebhook, hookKey(spID, id), rec); err != nil {
			return err
		}
	}

	return nil
}

func (t *Twin) seedSurfaceTokens(ctx context.Context, data map[string]any) error {
	if authBlock, ok := data["auth"].(map[string]any); ok {
		if err := t.seedSurfaceTokens(ctx, authBlock); err != nil {
			return err
		}
	}
	surfaceKeys := map[string]string{
		"cma_tokens": saasutil.AuthKindCMA,
		"cda_tokens": saasutil.AuthKindCDA,
		"cpa_tokens": saasutil.AuthKindCPA,
	}
	for key, kind := range surfaceKeys {
		raw, ok := data[key]
		if !ok || raw == nil {
			continue
		}
		b, err := json.Marshal(raw)
		if err != nil {
			return err
		}
		var list []saasutil.Credential
		if err := json.Unmarshal(b, &list); err != nil {
			var strList []string
			if err2 := json.Unmarshal(b, &strList); err2 != nil {
				return err
			}
			for _, s := range strList {
				s = strings.TrimSpace(s)
				if s == "" {
					continue
				}
				list = append(list, saasutil.Credential{
					Kind:  kind,
					Token: s,
					Owner: "simverse-user",
				})
			}
		}
		for _, c := range list {
			c.Kind = kind
			if c.Owner == "" {
				c.Owner = "simverse-user"
			}
			if err := t.auth.Put(ctx, c); err != nil {
				return err
			}
		}
	}
	return nil
}

// detectSurface determines whether a request targets CMA, CDA, or CPA from Host.
func detectSurface(r *http.Request) apiSurface {
	host := strings.ToLower(strings.TrimSpace(r.Host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	switch {
	case strings.HasPrefix(host, "cdn."):
		return surfaceCDA
	case strings.HasPrefix(host, "preview."):
		return surfaceCPA
	default:
		return surfaceCMA
	}
}

func writeContentfulError(w http.ResponseWriter, status int, errID, message string, details map[string]any) {
	saasutil.WriteJSON(w, status, ErrorResponse{
		Sys: ErrorSys{
			Type: "Error",
			ID:   errID,
		},
		Message:   message,
		Details:   details,
		RequestID: store.NewUUIDv7(),
	})
}

func writeAccessTokenInvalid(w http.ResponseWriter) {
	writeContentfulError(w, http.StatusUnauthorized, "AccessTokenInvalid", accessTokenInvalidMsg, nil)
}

func writeNotFound(w http.ResponseWriter, resType, id string) {
	var details map[string]any
	if resType != "" || id != "" {
		details = map[string]any{}
		if resType != "" {
			details["type"] = resType
		}
		if id != "" {
			details["id"] = id
		}
	}
	writeContentfulError(w, http.StatusNotFound, "NotFound", "The resource could not be found.", details)
}

func writeVersionMismatch(w http.ResponseWriter) {
	writeContentfulError(w, http.StatusConflict, "VersionMismatch", "The version number you supplied is invalid.", nil)
}

func writeBadRequest(w http.ResponseWriter, msg string) {
	writeContentfulError(w, http.StatusBadRequest, "BadRequest", msg, nil)
}

func writeValidationFailed(w http.ResponseWriter, msg string, details map[string]any) {
	writeContentfulError(w, http.StatusUnprocessableEntity, "ValidationFailed", msg, details)
}

// authenticate enforces Contentful's per-surface token type and passing rules.
func (t *Twin) authenticate(r *http.Request, surface apiSurface) (saasutil.Credential, bool) {
	ctx := r.Context()
	rawAuth := strings.TrimSpace(r.Header.Get("Authorization"))

	var token string
	switch surface {
	case surfaceCMA:
		// CMA requires Authorization: Bearer <cma_token> (no query param).
		tok, ok := saasutil.ExtractBearer(r)
		if !ok {
			return saasutil.Credential{}, false
		}
		token = tok
		return t.auth.ValidateToken(ctx, token, saasutil.AuthKindCMA)

	case surfaceCDA:
		// CDA accepts Authorization: Bearer <cda_token> OR ?access_token=<cda_token>.
		if rawAuth != "" {
			tok, ok := saasutil.ExtractBearer(r)
			if !ok {
				return saasutil.Credential{}, false
			}
			token = tok
		} else {
			token = strings.TrimSpace(r.URL.Query().Get("access_token"))
		}
		if token == "" {
			return saasutil.Credential{}, false
		}
		return t.auth.ValidateToken(ctx, token, saasutil.AuthKindCDA)

	case surfaceCPA:
		// CPA accepts Authorization: Bearer <cpa_token> OR ?access_token=<cpa_token>.
		if rawAuth != "" {
			tok, ok := saasutil.ExtractBearer(r)
			if !ok {
				return saasutil.Credential{}, false
			}
			token = tok
		} else {
			token = strings.TrimSpace(r.URL.Query().Get("access_token"))
		}
		if token == "" {
			return saasutil.Credential{}, false
		}
		return t.auth.ValidateToken(ctx, token, saasutil.AuthKindCPA)
	}
	return saasutil.Credential{}, false
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}

	// Unauthenticated health endpoints.
	if r.Method == http.MethodGet && (path == "/" || path == "/health") {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "contentful",
		})
		return
	}

	surface := detectSurface(r)
	cred, ok := t.authenticate(r, surface)
	if !ok {
		writeAccessTokenInvalid(w)
		return
	}

	// CDA and CPA are strictly read-only.
	if (surface == surfaceCDA || surface == surfaceCPA) && r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "The Delivery and Preview APIs are read-only.", nil)
		return
	}

	// CMA user profile endpoint.
	if path == "/users/me" {
		if surface != surfaceCMA {
			writeNotFound(w, "User", "me")
			return
		}
		if r.Method != http.MethodGet {
			writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"sys": map[string]any{
				"type": "User",
				"id":   DefaultUserID,
			},
			"firstName": cred.Owner,
			"lastName":  "",
			"email":     cred.Email,
			"confirmed": true,
		})
		return
	}

	segs := splitPath(path)
	if len(segs) == 0 || segs[0] != "spaces" {
		writeNotFound(w, "", "")
		return
	}

	// /spaces
	if len(segs) == 1 {
		if surface != surfaceCMA {
			writeNotFound(w, "Space", "")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleListSpaces(w, r)
		case http.MethodPost:
			t.handleCreateSpace(w, r)
		default:
			writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
		}
		return
	}

	spaceID := segs[1]
	// /spaces/{spaceId}
	if len(segs) == 2 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetSpace(w, r, spaceID)
		case http.MethodPut:
			t.handleUpdateSpace(w, r, spaceID)
		case http.MethodDelete:
			t.handleDeleteSpace(w, r, spaceID)
		default:
			writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
		}
		return
	}

	// /spaces/{spaceId}/environments...
	if segs[2] == "environments" {
		if len(segs) == 3 {
			if surface != surfaceCMA {
				writeNotFound(w, "Environment", "")
				return
			}
			switch r.Method {
			case http.MethodGet:
				t.handleListEnvironments(w, r, spaceID)
			case http.MethodPost:
				t.handleCreateEnvironment(w, r, spaceID, "")
			default:
				writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
			}
			return
		}
		envID := segs[3]
		if len(segs) == 4 {
			if surface != surfaceCMA {
				writeNotFound(w, "Environment", envID)
				return
			}
			switch r.Method {
			case http.MethodGet:
				t.handleGetEnvironment(w, r, spaceID, envID)
			case http.MethodPut:
				t.handleCreateEnvironment(w, r, spaceID, envID)
			case http.MethodDelete:
				t.handleDeleteEnvironment(w, r, spaceID, envID)
			default:
				writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
			}
			return
		}
		t.routeEnvResource(w, r, surface, spaceID, envID, segs[4:])
		return
	}

	// /spaces/{spaceId}/webhook_definitions...
	if segs[2] == "webhook_definitions" {
		if surface != surfaceCMA {
			writeNotFound(w, "WebhookDefinition", "")
			return
		}
		t.routeWebhooks(w, r, spaceID, segs[3:])
		return
	}

	// Shorthand without /environments/{env} defaults to master environment (standard CDA/CPA/CMA behavior).
	if segs[2] == "content_types" || segs[2] == "entries" || segs[2] == "assets" {
		t.routeEnvResource(w, r, surface, spaceID, DefaultEnvID, segs[2:])
		return
	}

	writeNotFound(w, "", "")
}

func (t *Twin) routeEnvResource(w http.ResponseWriter, r *http.Request, surface apiSurface, spaceID, envID string, rest []string) {
	if len(rest) == 0 {
		writeNotFound(w, "", "")
		return
	}
	switch rest[0] {
	case "content_types":
		t.routeContentTypes(w, r, surface, spaceID, envID, rest[1:])
	case "entries":
		t.routeEntries(w, r, surface, spaceID, envID, rest[1:])
	case "assets":
		t.routeAssets(w, r, surface, spaceID, envID, rest[1:])
	default:
		writeNotFound(w, "", "")
	}
}

func (t *Twin) routeContentTypes(w http.ResponseWriter, r *http.Request, surface apiSurface, spaceID, envID string, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListContentTypes(w, r, surface, spaceID, envID)
		case http.MethodPost:
			t.handleCreateContentType(w, r, spaceID, envID)
		default:
			writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
		}
	case 1:
		ctID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetContentType(w, r, surface, spaceID, envID, ctID)
		case http.MethodPut:
			t.handleUpsertContentType(w, r, spaceID, envID, ctID)
		case http.MethodDelete:
			t.handleDeleteContentType(w, r, spaceID, envID, ctID)
		default:
			writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
		}
	case 2:
		ctID, action := rest[0], rest[1]
		if action == "published" {
			switch r.Method {
			case http.MethodPut:
				t.handlePublishContentType(w, r, spaceID, envID, ctID)
			case http.MethodDelete:
				t.handleUnpublishContentType(w, r, spaceID, envID, ctID)
			default:
				writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
			}
			return
		}
		writeNotFound(w, "ContentType", ctID)
	default:
		writeNotFound(w, "", "")
	}
}

func (t *Twin) routeEntries(w http.ResponseWriter, r *http.Request, surface apiSurface, spaceID, envID string, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListEntries(w, r, surface, spaceID, envID)
		case http.MethodPost:
			t.handleCreateEntry(w, r, spaceID, envID)
		default:
			writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
		}
	case 1:
		entryID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetEntry(w, r, surface, spaceID, envID, entryID)
		case http.MethodPut:
			t.handleUpsertEntry(w, r, spaceID, envID, entryID)
		case http.MethodDelete:
			t.handleDeleteEntry(w, r, spaceID, envID, entryID)
		default:
			writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
		}
	case 2:
		entryID, action := rest[0], rest[1]
		switch action {
		case "published":
			switch r.Method {
			case http.MethodPut:
				t.handlePublishEntry(w, r, spaceID, envID, entryID)
			case http.MethodDelete:
				t.handleUnpublishEntry(w, r, spaceID, envID, entryID)
			default:
				writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
			}
		case "archived":
			switch r.Method {
			case http.MethodPut:
				t.handleArchiveEntry(w, r, spaceID, envID, entryID)
			case http.MethodDelete:
				t.handleUnarchiveEntry(w, r, spaceID, envID, entryID)
			default:
				writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
			}
		default:
			writeNotFound(w, "Entry", entryID)
		}
	default:
		writeNotFound(w, "", "")
	}
}

func (t *Twin) routeAssets(w http.ResponseWriter, r *http.Request, surface apiSurface, spaceID, envID string, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListAssets(w, r, surface, spaceID, envID)
		case http.MethodPost:
			t.handleCreateAsset(w, r, spaceID, envID)
		default:
			writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
		}
	case 1:
		assetID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetAsset(w, r, surface, spaceID, envID, assetID)
		case http.MethodPut:
			t.handleUpsertAsset(w, r, spaceID, envID, assetID)
		case http.MethodDelete:
			t.handleDeleteAsset(w, r, spaceID, envID, assetID)
		default:
			writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
		}
	case 2:
		assetID, action := rest[0], rest[1]
		switch action {
		case "published":
			switch r.Method {
			case http.MethodPut:
				t.handlePublishAsset(w, r, spaceID, envID, assetID)
			case http.MethodDelete:
				t.handleUnpublishAsset(w, r, spaceID, envID, assetID)
			default:
				writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
			}
		case "archived":
			switch r.Method {
			case http.MethodPut:
				t.handleArchiveAsset(w, r, spaceID, envID, assetID)
			case http.MethodDelete:
				t.handleUnarchiveAsset(w, r, spaceID, envID, assetID)
			default:
				writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
			}
		default:
			writeNotFound(w, "Asset", assetID)
		}
	case 4:
		// PUT /spaces/{s}/environments/{e}/assets/{id}/files/{locale}/process
		if rest[1] == "files" && rest[3] == "process" && r.Method == http.MethodPut {
			t.handleProcessAssetFile(w, r, spaceID, envID, rest[0], rest[2])
			return
		}
		writeNotFound(w, "Asset", rest[0])
	default:
		writeNotFound(w, "", "")
	}
}

func (t *Twin) routeWebhooks(w http.ResponseWriter, r *http.Request, spaceID string, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListWebhooks(w, r, spaceID)
		case http.MethodPost:
			t.handleCreateWebhook(w, r, spaceID)
		default:
			writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
		}
	case 1:
		hookID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetWebhook(w, r, spaceID, hookID)
		case http.MethodPut:
			t.handleUpsertWebhook(w, r, spaceID, hookID)
		case http.MethodDelete:
			t.handleDeleteWebhook(w, r, spaceID, hookID)
		default:
			writeContentfulError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed.", nil)
		}
	case 2:
		if rest[1] == "calls" && r.Method == http.MethodGet {
			t.handleListWebhookCalls(w, r, spaceID, rest[0])
			return
		}
		writeNotFound(w, "WebhookDefinition", rest[0])
	default:
		writeNotFound(w, "", "")
	}
}

// --- Space Handlers ---

func (t *Twin) handleListSpaces(w http.ResponseWriter, r *http.Request) {
	recs, err := t.repo.List(r.Context(), kindSpace)
	if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	spaces := make([]Space, 0, len(recs))
	for _, rec := range recs {
		var sp Space
		if err := json.Unmarshal(rec.Payload, &sp); err == nil {
			spaces = append(spaces, sp)
		}
	}
	skip := saasutil.IntQuery(r, "skip", 0, 10000)
	limit := saasutil.IntQuery(r, "limit", 100, 1000)
	page, _ := saasutil.PaginateSlice(spaces, skip, limit)
	saasutil.WriteJSON(w, http.StatusOK, newCollection(len(spaces), skip, limit, page))
}

func (t *Twin) handleCreateSpace(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var body struct {
		Name          string `json:"name"`
		DefaultLocale string `json:"defaultLocale"`
		ID            string `json:"id"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeBadRequest(w, "Invalid JSON request body.")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeValidationFailed(w, "Space name is required.", map[string]any{"errors": []map[string]any{{"name": "required", "path": []string{"name"}}}})
		return
	}
	id := strings.TrimSpace(body.ID)
	if id == "" {
		id = saasutil.RandomID("spc", 6)
	}
	defLoc := strings.TrimSpace(body.DefaultLocale)
	if defLoc == "" {
		defLoc = DefaultLocale
	}
	now := store.NowUTC()
	sp := newSpaceRecord(id, name, defLoc, now)
	if err := t.repo.Put(r.Context(), kindSpace, id, sp); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	// Contentful always creates a default "master" environment with every space.
	if err := t.ensureEnvironmentLocked(r.Context(), id, DefaultEnvID, DefaultEnvID, now); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, sp)
}

func (t *Twin) handleGetSpace(w http.ResponseWriter, r *http.Request, spaceID string) {
	var sp Space
	if err := t.repo.Get(r.Context(), kindSpace, spaceID, &sp); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Space", spaceID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sp)
}

func (t *Twin) handleUpdateSpace(w http.ResponseWriter, r *http.Request, spaceID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var sp Space
	if err := t.repo.Get(r.Context(), kindSpace, spaceID, &sp); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Space", spaceID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	if !checkVersionHeader(r, sp.Sys.Version, true) {
		writeVersionMismatch(w)
		return
	}
	var body struct {
		Name          string `json:"name"`
		DefaultLocale string `json:"defaultLocale"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeBadRequest(w, "Invalid JSON request body.")
		return
	}
	if strings.TrimSpace(body.Name) != "" {
		sp.Name = strings.TrimSpace(body.Name)
	}
	if strings.TrimSpace(body.DefaultLocale) != "" {
		sp.DefaultLocale = strings.TrimSpace(body.DefaultLocale)
	}
	sp.Sys.Version++
	sp.Sys.UpdatedAt = store.NowUTC()
	if err := t.repo.Put(r.Context(), kindSpace, spaceID, sp); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sp)
}

func (t *Twin) handleDeleteSpace(w http.ResponseWriter, r *http.Request, spaceID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	deleted, err := t.repo.Delete(r.Context(), kindSpace, spaceID)
	if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	if !deleted {
		writeNotFound(w, "Space", spaceID)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Environment Handlers ---

func (t *Twin) handleListEnvironments(w http.ResponseWriter, r *http.Request, spaceID string) {
	if !t.spaceExists(r.Context(), spaceID) {
		writeNotFound(w, "Space", spaceID)
		return
	}
	recs, err := t.repo.List(r.Context(), kindEnvironment)
	if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	prefix := spaceID + "/"
	envs := make([]Environment, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var env Environment
		if err := json.Unmarshal(rec.Payload, &env); err == nil {
			envs = append(envs, env)
		}
	}
	skip := saasutil.IntQuery(r, "skip", 0, 10000)
	limit := saasutil.IntQuery(r, "limit", 100, 1000)
	page, _ := saasutil.PaginateSlice(envs, skip, limit)
	saasutil.WriteJSON(w, http.StatusOK, newCollection(len(envs), skip, limit, page))
}

func (t *Twin) handleGetEnvironment(w http.ResponseWriter, r *http.Request, spaceID, envID string) {
	var env Environment
	if err := t.repo.Get(r.Context(), kindEnvironment, envKey(spaceID, envID), &env); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Environment", envID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, env)
}

func (t *Twin) handleCreateEnvironment(w http.ResponseWriter, r *http.Request, spaceID, pathEnvID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.spaceExists(r.Context(), spaceID) {
		writeNotFound(w, "Space", spaceID)
		return
	}
	var body struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeBadRequest(w, "Invalid JSON request body.")
		return
	}
	envID := strings.TrimSpace(pathEnvID)
	if envID == "" {
		envID = strings.TrimSpace(body.ID)
	}
	name := strings.TrimSpace(body.Name)
	if envID == "" {
		if name != "" {
			envID = slugify(name)
		} else {
			envID = saasutil.RandomID("env", 4)
		}
	}
	if name == "" {
		name = envID
	}

	now := store.NowUTC()
	var existing Environment
	err := t.repo.Get(r.Context(), kindEnvironment, envKey(spaceID, envID), &existing)
	if err == nil {
		if !checkVersionHeader(r, existing.Sys.Version, true) {
			writeVersionMismatch(w)
			return
		}
		existing.Name = name
		existing.Sys.Version++
		existing.Sys.UpdatedAt = now
		if err := t.repo.Put(r.Context(), kindEnvironment, envKey(spaceID, envID), existing); err != nil {
			writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, existing)
		return
	}
	if !errors.Is(err, store.ErrNotFound) {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}

	env := newEnvironmentRecord(spaceID, envID, name, now)
	if err := t.repo.Put(r.Context(), kindEnvironment, envKey(spaceID, envID), env); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, env)
}

func (t *Twin) handleDeleteEnvironment(w http.ResponseWriter, r *http.Request, spaceID, envID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	deleted, err := t.repo.Delete(r.Context(), kindEnvironment, envKey(spaceID, envID))
	if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	if !deleted {
		writeNotFound(w, "Environment", envID)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Content Type Handlers ---

func (t *Twin) handleListContentTypes(w http.ResponseWriter, r *http.Request, surface apiSurface, spaceID, envID string) {
	if !t.envExists(r.Context(), spaceID, envID) {
		writeNotFound(w, "Environment", envID)
		return
	}
	recs, err := t.repo.List(r.Context(), kindContentType)
	if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	prefix := spaceID + "/" + envID + "/"
	cts := make([]ContentType, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var ct ContentType
		if err := json.Unmarshal(rec.Payload, &ct); err != nil {
			continue
		}
		if surface == surfaceCDA && !ct.IsPublished() {
			continue
		}
		cts = append(cts, ct)
	}
	sortContentTypes(cts, r.URL.Query().Get("order"))
	skip := saasutil.IntQuery(r, "skip", 0, 10000)
	limit := saasutil.IntQuery(r, "limit", 100, 1000)
	page, _ := saasutil.PaginateSlice(cts, skip, limit)
	saasutil.WriteJSON(w, http.StatusOK, newCollection(len(cts), skip, limit, page))
}

func (t *Twin) handleGetContentType(w http.ResponseWriter, r *http.Request, surface apiSurface, spaceID, envID, ctID string) {
	var ct ContentType
	if err := t.repo.Get(r.Context(), kindContentType, scopedKey(spaceID, envID, ctID), &ct); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "ContentType", ctID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	if surface == surfaceCDA && !ct.IsPublished() {
		writeNotFound(w, "ContentType", ctID)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ct)
}

func (t *Twin) handleCreateContentType(w http.ResponseWriter, r *http.Request, spaceID, envID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.envExists(r.Context(), spaceID, envID) {
		writeNotFound(w, "Environment", envID)
		return
	}
	var body struct {
		ID           string             `json:"id"`
		Name         string             `json:"name"`
		Description  string             `json:"description"`
		DisplayField string             `json:"displayField"`
		Fields       []ContentTypeField `json:"fields"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeBadRequest(w, "Invalid JSON request body.")
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeValidationFailed(w, "Content type name is required.", map[string]any{"errors": []map[string]any{{"name": "required", "path": []string{"name"}}}})
		return
	}
	id := strings.TrimSpace(body.ID)
	if id == "" {
		id = saasutil.RandomID("ct", 6)
	}
	fields := body.Fields
	if fields == nil {
		fields = []ContentTypeField{}
	}
	now := store.NowUTC()
	ct := ContentType{
		Sys: Sys{
			Type:        "ContentType",
			ID:          id,
			Space:       makeLink("Space", spaceID),
			Environment: makeLink("Environment", envID),
			Version:     1,
			CreatedAt:   now,
			UpdatedAt:   now,
			CreatedBy:   makeLink("User", DefaultUserID),
			UpdatedBy:   makeLink("User", DefaultUserID),
		},
		Name:         strings.TrimSpace(body.Name),
		Description:  body.Description,
		DisplayField: body.DisplayField,
		Fields:       fields,
	}
	if err := t.repo.Put(r.Context(), kindContentType, scopedKey(spaceID, envID, id), ct); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "ContentType", "create", id, ct)
	saasutil.WriteJSON(w, http.StatusCreated, ct)
}

func (t *Twin) handleUpsertContentType(w http.ResponseWriter, r *http.Request, spaceID, envID, ctID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.envExists(r.Context(), spaceID, envID) {
		writeNotFound(w, "Environment", envID)
		return
	}
	var body struct {
		Name         string             `json:"name"`
		Description  string             `json:"description"`
		DisplayField string             `json:"displayField"`
		Fields       []ContentTypeField `json:"fields"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeBadRequest(w, "Invalid JSON request body.")
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeValidationFailed(w, "Content type name is required.", map[string]any{"errors": []map[string]any{{"name": "required", "path": []string{"name"}}}})
		return
	}
	fields := body.Fields
	if fields == nil {
		fields = []ContentTypeField{}
	}
	now := store.NowUTC()

	var existing ContentType
	err := t.repo.Get(r.Context(), kindContentType, scopedKey(spaceID, envID, ctID), &existing)
	if err == nil {
		if !checkVersionHeader(r, existing.Sys.Version, true) {
			writeVersionMismatch(w)
			return
		}
		existing.Name = strings.TrimSpace(body.Name)
		existing.Description = body.Description
		existing.DisplayField = body.DisplayField
		existing.Fields = fields
		existing.Sys.Version++
		existing.Sys.UpdatedAt = now
		existing.Sys.UpdatedBy = makeLink("User", DefaultUserID)
		if err := t.repo.Put(r.Context(), kindContentType, scopedKey(spaceID, envID, ctID), existing); err != nil {
			writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
			return
		}
		t.fireWebhooksLocked(r.Context(), spaceID, envID, "ContentType", "save", ctID, existing)
		saasutil.WriteJSON(w, http.StatusOK, existing)
		return
	}
	if !errors.Is(err, store.ErrNotFound) {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}

	ct := ContentType{
		Sys: Sys{
			Type:        "ContentType",
			ID:          ctID,
			Space:       makeLink("Space", spaceID),
			Environment: makeLink("Environment", envID),
			Version:     1,
			CreatedAt:   now,
			UpdatedAt:   now,
			CreatedBy:   makeLink("User", DefaultUserID),
			UpdatedBy:   makeLink("User", DefaultUserID),
		},
		Name:         strings.TrimSpace(body.Name),
		Description:  body.Description,
		DisplayField: body.DisplayField,
		Fields:       fields,
	}
	if err := t.repo.Put(r.Context(), kindContentType, scopedKey(spaceID, envID, ctID), ct); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "ContentType", "create", ctID, ct)
	saasutil.WriteJSON(w, http.StatusCreated, ct)
}

func (t *Twin) handlePublishContentType(w http.ResponseWriter, r *http.Request, spaceID, envID, ctID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var ct ContentType
	if err := t.repo.Get(r.Context(), kindContentType, scopedKey(spaceID, envID, ctID), &ct); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "ContentType", ctID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	if !checkVersionHeader(r, ct.Sys.Version, true) {
		writeVersionMismatch(w)
		return
	}
	now := store.NowUTC()
	ct.Sys.PublishedVersion = ct.Sys.Version
	ct.Sys.Version++
	ct.Sys.PublishedCounter++
	if ct.Sys.FirstPublishedAt == "" {
		ct.Sys.FirstPublishedAt = now
	}
	ct.Sys.PublishedAt = now
	ct.Sys.UpdatedAt = now
	ct.Sys.PublishedBy = makeLink("User", DefaultUserID)
	ct.Sys.UpdatedBy = makeLink("User", DefaultUserID)

	if err := t.repo.Put(r.Context(), kindContentType, scopedKey(spaceID, envID, ctID), ct); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "ContentType", "publish", ctID, ct)
	saasutil.WriteJSON(w, http.StatusOK, ct)
}

func (t *Twin) handleUnpublishContentType(w http.ResponseWriter, r *http.Request, spaceID, envID, ctID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var ct ContentType
	if err := t.repo.Get(r.Context(), kindContentType, scopedKey(spaceID, envID, ctID), &ct); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "ContentType", ctID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	if !checkVersionHeader(r, ct.Sys.Version, false) {
		writeVersionMismatch(w)
		return
	}
	if !ct.IsPublished() {
		writeBadRequest(w, "Content type is not published.")
		return
	}
	ct.Sys.PublishedVersion = 0
	ct.Sys.PublishedAt = ""
	ct.Sys.Version++
	ct.Sys.UpdatedAt = store.NowUTC()
	if err := t.repo.Put(r.Context(), kindContentType, scopedKey(spaceID, envID, ctID), ct); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "ContentType", "unpublish", ctID, ct)
	saasutil.WriteJSON(w, http.StatusOK, ct)
}

func (t *Twin) handleDeleteContentType(w http.ResponseWriter, r *http.Request, spaceID, envID, ctID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var ct ContentType
	if err := t.repo.Get(r.Context(), kindContentType, scopedKey(spaceID, envID, ctID), &ct); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "ContentType", ctID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	if _, err := t.repo.Delete(r.Context(), kindContentType, scopedKey(spaceID, envID, ctID)); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "ContentType", "delete", ctID, ct)
	w.WriteHeader(http.StatusNoContent)
}

// --- Entry Handlers ---

func (t *Twin) handleListEntries(w http.ResponseWriter, r *http.Request, surface apiSurface, spaceID, envID string) {
	if !t.envExists(r.Context(), spaceID, envID) {
		writeNotFound(w, "Environment", envID)
		return
	}
	recs, err := t.repo.List(r.Context(), kindEntry)
	if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	prefix := spaceID + "/" + envID + "/"
	q := r.URL.Query()
	locale := strings.TrimSpace(q.Get("locale"))

	matched := make([]Entry, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var se storedEntry
		if err := json.Unmarshal(rec.Payload, &se); err != nil {
			continue
		}
		e := se.toEntry()

		// Host-scoped visibility rules:
		// - CDA: published & non-archived ONLY
		// - CPA: draft & published (non-archived)
		// - CMA: all entries
		switch surface {
		case surfaceCDA:
			if !e.IsPublished() {
				continue
			}
		case surfaceCPA:
			if e.IsArchived() {
				continue
			}
		}

		if !matchesEntryQuery(e, q, surface) {
			continue
		}
		matched = append(matched, e)
	}

	sortEntries(matched, q.Get("order"), surface, locale)

	skip := saasutil.IntQuery(r, "skip", 0, 10000)
	limit := saasutil.IntQuery(r, "limit", 100, 1000)
	page, _ := saasutil.PaginateSlice(matched, skip, limit)

	rendered := make([]Entry, len(page))
	for i, e := range page {
		rendered[i] = renderEntryForSurface(e, surface, locale)
	}
	saasutil.WriteJSON(w, http.StatusOK, newCollection(len(matched), skip, limit, rendered))
}

func (t *Twin) handleGetEntry(w http.ResponseWriter, r *http.Request, surface apiSurface, spaceID, envID, entryID string) {
	var se storedEntry
	if err := t.repo.Get(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID), &se); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Entry", entryID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	e := se.toEntry()
	switch surface {
	case surfaceCDA:
		if !e.IsPublished() {
			writeNotFound(w, "Entry", entryID)
			return
		}
	case surfaceCPA:
		if e.IsArchived() {
			writeNotFound(w, "Entry", entryID)
			return
		}
	}
	locale := strings.TrimSpace(r.URL.Query().Get("locale"))
	saasutil.WriteJSON(w, http.StatusOK, renderEntryForSurface(e, surface, locale))
}

func (t *Twin) handleCreateEntry(w http.ResponseWriter, r *http.Request, spaceID, envID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.envExists(r.Context(), spaceID, envID) {
		writeNotFound(w, "Environment", envID)
		return
	}
	ctID := strings.TrimSpace(r.Header.Get("X-Contentful-Content-Type"))
	if ctID == "" {
		writeBadRequest(w, "X-Contentful-Content-Type header is required.")
		return
	}

	var body struct {
		Fields   map[string]any `json:"fields"`
		Metadata *Metadata      `json:"metadata"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeBadRequest(w, "Invalid JSON request body.")
		return
	}
	if body.Fields == nil {
		body.Fields = map[string]any{}
	}

	now := store.NowUTC()
	id := saasutil.RandomID("ent", 8)
	e := Entry{
		Sys: Sys{
			Type:        "Entry",
			ID:          id,
			Space:       makeLink("Space", spaceID),
			Environment: makeLink("Environment", envID),
			ContentType: makeLink("ContentType", ctID),
			Version:     1,
			CreatedAt:   now,
			UpdatedAt:   now,
			CreatedBy:   makeLink("User", DefaultUserID),
			UpdatedBy:   makeLink("User", DefaultUserID),
		},
		Fields:   body.Fields,
		Metadata: body.Metadata,
	}
	if err := t.repo.Put(r.Context(), kindEntry, scopedKey(spaceID, envID, id), e.toStored()); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Entry", "create", id, e)
	saasutil.WriteJSON(w, http.StatusCreated, e)
}

func (t *Twin) handleUpsertEntry(w http.ResponseWriter, r *http.Request, spaceID, envID, entryID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.envExists(r.Context(), spaceID, envID) {
		writeNotFound(w, "Environment", envID)
		return
	}

	var body struct {
		Fields   map[string]any `json:"fields"`
		Metadata *Metadata      `json:"metadata"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeBadRequest(w, "Invalid JSON request body.")
		return
	}
	if body.Fields == nil {
		body.Fields = map[string]any{}
	}
	now := store.NowUTC()

	var se storedEntry
	err := t.repo.Get(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID), &se)
	if err == nil {
		existing := se.toEntry()
		if !checkVersionHeader(r, existing.Sys.Version, true) {
			writeVersionMismatch(w)
			return
		}
		existing.Fields = body.Fields
		if body.Metadata != nil {
			existing.Metadata = body.Metadata
		}
		existing.Sys.Version++
		existing.Sys.UpdatedAt = now
		existing.Sys.UpdatedBy = makeLink("User", DefaultUserID)
		if err := t.repo.Put(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID), existing.toStored()); err != nil {
			writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
			return
		}
		t.fireWebhooksLocked(r.Context(), spaceID, envID, "Entry", "save", entryID, existing)
		saasutil.WriteJSON(w, http.StatusOK, existing)
		return
	}
	if !errors.Is(err, store.ErrNotFound) {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}

	ctID := strings.TrimSpace(r.Header.Get("X-Contentful-Content-Type"))
	if ctID == "" {
		writeBadRequest(w, "X-Contentful-Content-Type header is required.")
		return
	}
	e := Entry{
		Sys: Sys{
			Type:        "Entry",
			ID:          entryID,
			Space:       makeLink("Space", spaceID),
			Environment: makeLink("Environment", envID),
			ContentType: makeLink("ContentType", ctID),
			Version:     1,
			CreatedAt:   now,
			UpdatedAt:   now,
			CreatedBy:   makeLink("User", DefaultUserID),
			UpdatedBy:   makeLink("User", DefaultUserID),
		},
		Fields:   body.Fields,
		Metadata: body.Metadata,
	}
	if err := t.repo.Put(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID), e.toStored()); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Entry", "create", entryID, e)
	saasutil.WriteJSON(w, http.StatusCreated, e)
}

func (t *Twin) handlePublishEntry(w http.ResponseWriter, r *http.Request, spaceID, envID, entryID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var se storedEntry
	if err := t.repo.Get(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID), &se); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Entry", entryID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	e := se.toEntry()
	if e.IsArchived() {
		writeBadRequest(w, "Cannot publish an archived entry.")
		return
	}
	if !checkVersionHeader(r, e.Sys.Version, true) {
		writeVersionMismatch(w)
		return
	}
	now := store.NowUTC()
	e.Sys.PublishedVersion = e.Sys.Version
	e.Sys.Version++
	e.Sys.PublishedCounter++
	if e.Sys.FirstPublishedAt == "" {
		e.Sys.FirstPublishedAt = now
	}
	e.Sys.PublishedAt = now
	e.Sys.UpdatedAt = now
	e.Sys.PublishedBy = makeLink("User", DefaultUserID)
	e.Sys.UpdatedBy = makeLink("User", DefaultUserID)
	e.PublishedFields = deepCopyMap(e.Fields)

	if err := t.repo.Put(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID), e.toStored()); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Entry", "publish", entryID, e)
	saasutil.WriteJSON(w, http.StatusOK, e)
}

func (t *Twin) handleUnpublishEntry(w http.ResponseWriter, r *http.Request, spaceID, envID, entryID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var se storedEntry
	if err := t.repo.Get(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID), &se); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Entry", entryID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	e := se.toEntry()
	if !checkVersionHeader(r, e.Sys.Version, false) {
		writeVersionMismatch(w)
		return
	}
	if !e.IsPublished() {
		writeBadRequest(w, "Entry is not published.")
		return
	}
	e.Sys.PublishedVersion = 0
	e.Sys.PublishedAt = ""
	e.Sys.Version++
	e.Sys.UpdatedAt = store.NowUTC()
	e.Sys.UpdatedBy = makeLink("User", DefaultUserID)
	e.PublishedFields = nil

	if err := t.repo.Put(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID), e.toStored()); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Entry", "unpublish", entryID, e)
	saasutil.WriteJSON(w, http.StatusOK, e)
}

func (t *Twin) handleArchiveEntry(w http.ResponseWriter, r *http.Request, spaceID, envID, entryID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var se storedEntry
	if err := t.repo.Get(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID), &se); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Entry", entryID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	e := se.toEntry()
	if !checkVersionHeader(r, e.Sys.Version, false) {
		writeVersionMismatch(w)
		return
	}
	now := store.NowUTC()
	e.Sys.ArchivedVersion = e.Sys.Version
	e.Sys.ArchivedAt = now
	e.Sys.PublishedVersion = 0
	e.Sys.PublishedAt = ""
	e.PublishedFields = nil
	e.Sys.Version++
	e.Sys.UpdatedAt = now
	e.Sys.UpdatedBy = makeLink("User", DefaultUserID)

	if err := t.repo.Put(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID), e.toStored()); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Entry", "archive", entryID, e)
	saasutil.WriteJSON(w, http.StatusOK, e)
}

func (t *Twin) handleUnarchiveEntry(w http.ResponseWriter, r *http.Request, spaceID, envID, entryID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var se storedEntry
	if err := t.repo.Get(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID), &se); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Entry", entryID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	e := se.toEntry()
	if !checkVersionHeader(r, e.Sys.Version, false) {
		writeVersionMismatch(w)
		return
	}
	e.Sys.ArchivedVersion = 0
	e.Sys.ArchivedAt = ""
	e.Sys.Version++
	e.Sys.UpdatedAt = store.NowUTC()
	e.Sys.UpdatedBy = makeLink("User", DefaultUserID)

	if err := t.repo.Put(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID), e.toStored()); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Entry", "unarchive", entryID, e)
	saasutil.WriteJSON(w, http.StatusOK, e)
}

func (t *Twin) handleDeleteEntry(w http.ResponseWriter, r *http.Request, spaceID, envID, entryID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var se storedEntry
	if err := t.repo.Get(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID), &se); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Entry", entryID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	if _, err := t.repo.Delete(r.Context(), kindEntry, scopedKey(spaceID, envID, entryID)); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Entry", "delete", entryID, se.toEntry())
	w.WriteHeader(http.StatusNoContent)
}

// --- Asset Handlers ---

func (t *Twin) handleListAssets(w http.ResponseWriter, r *http.Request, surface apiSurface, spaceID, envID string) {
	if !t.envExists(r.Context(), spaceID, envID) {
		writeNotFound(w, "Environment", envID)
		return
	}
	recs, err := t.repo.List(r.Context(), kindAsset)
	if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	prefix := spaceID + "/" + envID + "/"
	q := r.URL.Query()
	locale := strings.TrimSpace(q.Get("locale"))

	matched := make([]Asset, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var sa storedAsset
		if err := json.Unmarshal(rec.Payload, &sa); err != nil {
			continue
		}
		a := sa.toAsset()
		switch surface {
		case surfaceCDA:
			if !a.IsPublished() {
				continue
			}
		case surfaceCPA:
			if a.IsArchived() {
				continue
			}
		}
		if !matchesAssetQuery(a, q, surface) {
			continue
		}
		matched = append(matched, a)
	}

	sortAssets(matched, q.Get("order"), surface, locale)

	skip := saasutil.IntQuery(r, "skip", 0, 10000)
	limit := saasutil.IntQuery(r, "limit", 100, 1000)
	page, _ := saasutil.PaginateSlice(matched, skip, limit)

	rendered := make([]Asset, len(page))
	for i, a := range page {
		rendered[i] = renderAssetForSurface(a, surface, locale)
	}
	saasutil.WriteJSON(w, http.StatusOK, newCollection(len(matched), skip, limit, rendered))
}

func (t *Twin) handleGetAsset(w http.ResponseWriter, r *http.Request, surface apiSurface, spaceID, envID, assetID string) {
	var sa storedAsset
	if err := t.repo.Get(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), &sa); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Asset", assetID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	a := sa.toAsset()
	switch surface {
	case surfaceCDA:
		if !a.IsPublished() {
			writeNotFound(w, "Asset", assetID)
			return
		}
	case surfaceCPA:
		if a.IsArchived() {
			writeNotFound(w, "Asset", assetID)
			return
		}
	}
	locale := strings.TrimSpace(r.URL.Query().Get("locale"))
	saasutil.WriteJSON(w, http.StatusOK, renderAssetForSurface(a, surface, locale))
}

func (t *Twin) handleCreateAsset(w http.ResponseWriter, r *http.Request, spaceID, envID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.envExists(r.Context(), spaceID, envID) {
		writeNotFound(w, "Environment", envID)
		return
	}
	var body struct {
		Fields   map[string]any `json:"fields"`
		Metadata *Metadata      `json:"metadata"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeBadRequest(w, "Invalid JSON request body.")
		return
	}
	if body.Fields == nil {
		body.Fields = map[string]any{}
	}
	now := store.NowUTC()
	id := saasutil.RandomID("ast", 8)
	a := Asset{
		Sys: Sys{
			Type:        "Asset",
			ID:          id,
			Space:       makeLink("Space", spaceID),
			Environment: makeLink("Environment", envID),
			Version:     1,
			CreatedAt:   now,
			UpdatedAt:   now,
			CreatedBy:   makeLink("User", DefaultUserID),
			UpdatedBy:   makeLink("User", DefaultUserID),
		},
		Fields:   body.Fields,
		Metadata: body.Metadata,
	}
	if err := t.repo.Put(r.Context(), kindAsset, scopedKey(spaceID, envID, id), a.toStored()); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Asset", "create", id, a)
	saasutil.WriteJSON(w, http.StatusCreated, a)
}

func (t *Twin) handleUpsertAsset(w http.ResponseWriter, r *http.Request, spaceID, envID, assetID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.envExists(r.Context(), spaceID, envID) {
		writeNotFound(w, "Environment", envID)
		return
	}
	var body struct {
		Fields   map[string]any `json:"fields"`
		Metadata *Metadata      `json:"metadata"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeBadRequest(w, "Invalid JSON request body.")
		return
	}
	if body.Fields == nil {
		body.Fields = map[string]any{}
	}
	now := store.NowUTC()

	var sa storedAsset
	err := t.repo.Get(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), &sa)
	if err == nil {
		existing := sa.toAsset()
		if !checkVersionHeader(r, existing.Sys.Version, true) {
			writeVersionMismatch(w)
			return
		}
		existing.Fields = body.Fields
		if body.Metadata != nil {
			existing.Metadata = body.Metadata
		}
		existing.Sys.Version++
		existing.Sys.UpdatedAt = now
		existing.Sys.UpdatedBy = makeLink("User", DefaultUserID)
		if err := t.repo.Put(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), existing.toStored()); err != nil {
			writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
			return
		}
		t.fireWebhooksLocked(r.Context(), spaceID, envID, "Asset", "save", assetID, existing)
		saasutil.WriteJSON(w, http.StatusOK, existing)
		return
	}
	if !errors.Is(err, store.ErrNotFound) {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}

	a := Asset{
		Sys: Sys{
			Type:        "Asset",
			ID:          assetID,
			Space:       makeLink("Space", spaceID),
			Environment: makeLink("Environment", envID),
			Version:     1,
			CreatedAt:   now,
			UpdatedAt:   now,
			CreatedBy:   makeLink("User", DefaultUserID),
			UpdatedBy:   makeLink("User", DefaultUserID),
		},
		Fields:   body.Fields,
		Metadata: body.Metadata,
	}
	if err := t.repo.Put(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), a.toStored()); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Asset", "create", assetID, a)
	saasutil.WriteJSON(w, http.StatusCreated, a)
}

func (t *Twin) handleProcessAssetFile(w http.ResponseWriter, r *http.Request, spaceID, envID, assetID, locale string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var sa storedAsset
	if err := t.repo.Get(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), &sa); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Asset", assetID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	a := sa.toAsset()
	if !checkVersionHeader(r, a.Sys.Version, false) {
		writeVersionMismatch(w)
		return
	}
	if fileMap, ok := a.Fields["file"].(map[string]any); ok {
		if locFile, ok := fileMap[locale].(map[string]any); ok {
			if _, hasURL := locFile["url"]; !hasURL {
				fn, _ := locFile["fileName"].(string)
				if fn == "" {
					fn = "file.bin"
				}
				locFile["url"] = fmt.Sprintf("//images.ctfassets.net/%s/%s/%s", spaceID, assetID, fn)
				delete(locFile, "upload")
			}
		}
	}
	a.Sys.Version++
	a.Sys.UpdatedAt = store.NowUTC()
	if err := t.repo.Put(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), a.toStored()); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handlePublishAsset(w http.ResponseWriter, r *http.Request, spaceID, envID, assetID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var sa storedAsset
	if err := t.repo.Get(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), &sa); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Asset", assetID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	a := sa.toAsset()
	if a.IsArchived() {
		writeBadRequest(w, "Cannot publish an archived asset.")
		return
	}
	if !checkVersionHeader(r, a.Sys.Version, true) {
		writeVersionMismatch(w)
		return
	}
	now := store.NowUTC()
	a.Sys.PublishedVersion = a.Sys.Version
	a.Sys.Version++
	a.Sys.PublishedCounter++
	if a.Sys.FirstPublishedAt == "" {
		a.Sys.FirstPublishedAt = now
	}
	a.Sys.PublishedAt = now
	a.Sys.UpdatedAt = now
	a.Sys.PublishedBy = makeLink("User", DefaultUserID)
	a.Sys.UpdatedBy = makeLink("User", DefaultUserID)
	a.PublishedFields = deepCopyMap(a.Fields)

	if err := t.repo.Put(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), a.toStored()); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Asset", "publish", assetID, a)
	saasutil.WriteJSON(w, http.StatusOK, a)
}

func (t *Twin) handleUnpublishAsset(w http.ResponseWriter, r *http.Request, spaceID, envID, assetID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var sa storedAsset
	if err := t.repo.Get(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), &sa); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Asset", assetID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	a := sa.toAsset()
	if !checkVersionHeader(r, a.Sys.Version, false) {
		writeVersionMismatch(w)
		return
	}
	if !a.IsPublished() {
		writeBadRequest(w, "Asset is not published.")
		return
	}
	a.Sys.PublishedVersion = 0
	a.Sys.PublishedAt = ""
	a.Sys.Version++
	a.Sys.UpdatedAt = store.NowUTC()
	a.Sys.UpdatedBy = makeLink("User", DefaultUserID)
	a.PublishedFields = nil

	if err := t.repo.Put(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), a.toStored()); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Asset", "unpublish", assetID, a)
	saasutil.WriteJSON(w, http.StatusOK, a)
}

func (t *Twin) handleArchiveAsset(w http.ResponseWriter, r *http.Request, spaceID, envID, assetID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var sa storedAsset
	if err := t.repo.Get(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), &sa); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Asset", assetID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	a := sa.toAsset()
	if !checkVersionHeader(r, a.Sys.Version, false) {
		writeVersionMismatch(w)
		return
	}
	now := store.NowUTC()
	a.Sys.ArchivedVersion = a.Sys.Version
	a.Sys.ArchivedAt = now
	a.Sys.PublishedVersion = 0
	a.Sys.PublishedAt = ""
	a.PublishedFields = nil
	a.Sys.Version++
	a.Sys.UpdatedAt = now
	a.Sys.UpdatedBy = makeLink("User", DefaultUserID)

	if err := t.repo.Put(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), a.toStored()); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Asset", "archive", assetID, a)
	saasutil.WriteJSON(w, http.StatusOK, a)
}

func (t *Twin) handleUnarchiveAsset(w http.ResponseWriter, r *http.Request, spaceID, envID, assetID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var sa storedAsset
	if err := t.repo.Get(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), &sa); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Asset", assetID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	a := sa.toAsset()
	if !checkVersionHeader(r, a.Sys.Version, false) {
		writeVersionMismatch(w)
		return
	}
	a.Sys.ArchivedVersion = 0
	a.Sys.ArchivedAt = ""
	a.Sys.Version++
	a.Sys.UpdatedAt = store.NowUTC()
	a.Sys.UpdatedBy = makeLink("User", DefaultUserID)

	if err := t.repo.Put(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), a.toStored()); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Asset", "unarchive", assetID, a)
	saasutil.WriteJSON(w, http.StatusOK, a)
}

func (t *Twin) handleDeleteAsset(w http.ResponseWriter, r *http.Request, spaceID, envID, assetID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var sa storedAsset
	if err := t.repo.Get(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID), &sa); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "Asset", assetID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	if _, err := t.repo.Delete(r.Context(), kindAsset, scopedKey(spaceID, envID, assetID)); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	t.fireWebhooksLocked(r.Context(), spaceID, envID, "Asset", "delete", assetID, sa.toAsset())
	w.WriteHeader(http.StatusNoContent)
}

// --- Webhook Handlers ---

func (t *Twin) handleListWebhooks(w http.ResponseWriter, r *http.Request, spaceID string) {
	if !t.spaceExists(r.Context(), spaceID) {
		writeNotFound(w, "Space", spaceID)
		return
	}
	hooks, err := t.listSpaceWebhooks(r.Context(), spaceID)
	if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	skip := saasutil.IntQuery(r, "skip", 0, 10000)
	limit := saasutil.IntQuery(r, "limit", 100, 1000)
	page, _ := saasutil.PaginateSlice(hooks, skip, limit)
	saasutil.WriteJSON(w, http.StatusOK, newCollection(len(hooks), skip, limit, page))
}

func (t *Twin) handleGetWebhook(w http.ResponseWriter, r *http.Request, spaceID, hookID string) {
	var wh WebhookDefinition
	if err := t.repo.Get(r.Context(), kindWebhook, hookKey(spaceID, hookID), &wh); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "WebhookDefinition", hookID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, wh)
}

func (t *Twin) handleCreateWebhook(w http.ResponseWriter, r *http.Request, spaceID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.spaceExists(r.Context(), spaceID) {
		writeNotFound(w, "Space", spaceID)
		return
	}
	var body struct {
		Name              string           `json:"name"`
		URL               string           `json:"url"`
		Topics            []string         `json:"topics"`
		HTTPBasicUsername string           `json:"httpBasicUsername"`
		HTTPBasicPassword string           `json:"httpBasicPassword"`
		Headers           []WebhookHeader  `json:"headers"`
		Filters           []map[string]any `json:"filters"`
		Active            *bool            `json:"active"`
		Secret            string           `json:"secret"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeBadRequest(w, "Invalid JSON request body.")
		return
	}
	if strings.TrimSpace(body.URL) == "" {
		writeValidationFailed(w, "Webhook url is required.", map[string]any{"errors": []map[string]any{{"name": "required", "path": []string{"url"}}}})
		return
	}
	active := true
	if body.Active != nil {
		active = *body.Active
	}
	topics := body.Topics
	if len(topics) == 0 {
		topics = []string{"*.*"}
	}
	now := store.NowUTC()
	id := saasutil.RandomID("wh", 8)
	wh := WebhookDefinition{
		Sys: Sys{
			Type:      "WebhookDefinition",
			ID:        id,
			Space:     makeLink("Space", spaceID),
			Version:   1,
			CreatedAt: now,
			UpdatedAt: now,
			CreatedBy: makeLink("User", DefaultUserID),
			UpdatedBy: makeLink("User", DefaultUserID),
		},
		Name:              body.Name,
		URL:               strings.TrimSpace(body.URL),
		Topics:            topics,
		HTTPBasicUsername: body.HTTPBasicUsername,
		HTTPBasicPassword: body.HTTPBasicPassword,
		Headers:           body.Headers,
		Filters:           body.Filters,
		Active:            active,
		Secret:            body.Secret,
	}
	if err := t.repo.Put(r.Context(), kindWebhook, hookKey(spaceID, id), wh); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, wh)
}

func (t *Twin) handleUpsertWebhook(w http.ResponseWriter, r *http.Request, spaceID, hookID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.spaceExists(r.Context(), spaceID) {
		writeNotFound(w, "Space", spaceID)
		return
	}
	var body struct {
		Name              string           `json:"name"`
		URL               string           `json:"url"`
		Topics            []string         `json:"topics"`
		HTTPBasicUsername string           `json:"httpBasicUsername"`
		HTTPBasicPassword string           `json:"httpBasicPassword"`
		Headers           []WebhookHeader  `json:"headers"`
		Filters           []map[string]any `json:"filters"`
		Active            *bool            `json:"active"`
		Secret            string           `json:"secret"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeBadRequest(w, "Invalid JSON request body.")
		return
	}
	if strings.TrimSpace(body.URL) == "" {
		writeValidationFailed(w, "Webhook url is required.", map[string]any{"errors": []map[string]any{{"name": "required", "path": []string{"url"}}}})
		return
	}
	now := store.NowUTC()

	var existing WebhookDefinition
	err := t.repo.Get(r.Context(), kindWebhook, hookKey(spaceID, hookID), &existing)
	if err == nil {
		if !checkVersionHeader(r, existing.Sys.Version, true) {
			writeVersionMismatch(w)
			return
		}
		existing.Name = body.Name
		existing.URL = strings.TrimSpace(body.URL)
		if len(body.Topics) > 0 {
			existing.Topics = body.Topics
		}
		existing.HTTPBasicUsername = body.HTTPBasicUsername
		existing.HTTPBasicPassword = body.HTTPBasicPassword
		existing.Headers = body.Headers
		existing.Filters = body.Filters
		if body.Active != nil {
			existing.Active = *body.Active
		}
		if body.Secret != "" {
			existing.Secret = body.Secret
		}
		existing.Sys.Version++
		existing.Sys.UpdatedAt = now
		existing.Sys.UpdatedBy = makeLink("User", DefaultUserID)
		if err := t.repo.Put(r.Context(), kindWebhook, hookKey(spaceID, hookID), existing); err != nil {
			writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, existing)
		return
	}
	if !errors.Is(err, store.ErrNotFound) {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}

	active := true
	if body.Active != nil {
		active = *body.Active
	}
	topics := body.Topics
	if len(topics) == 0 {
		topics = []string{"*.*"}
	}
	wh := WebhookDefinition{
		Sys: Sys{
			Type:      "WebhookDefinition",
			ID:        hookID,
			Space:     makeLink("Space", spaceID),
			Version:   1,
			CreatedAt: now,
			UpdatedAt: now,
			CreatedBy: makeLink("User", DefaultUserID),
			UpdatedBy: makeLink("User", DefaultUserID),
		},
		Name:              body.Name,
		URL:               strings.TrimSpace(body.URL),
		Topics:            topics,
		HTTPBasicUsername: body.HTTPBasicUsername,
		HTTPBasicPassword: body.HTTPBasicPassword,
		Headers:           body.Headers,
		Filters:           body.Filters,
		Active:            active,
		Secret:            body.Secret,
	}
	if err := t.repo.Put(r.Context(), kindWebhook, hookKey(spaceID, hookID), wh); err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, wh)
}

func (t *Twin) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, spaceID, hookID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	deleted, err := t.repo.Delete(r.Context(), kindWebhook, hookKey(spaceID, hookID))
	if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	if !deleted {
		writeNotFound(w, "WebhookDefinition", hookID)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleListWebhookCalls(w http.ResponseWriter, r *http.Request, spaceID, hookID string) {
	var wh WebhookDefinition
	if err := t.repo.Get(r.Context(), kindWebhook, hookKey(spaceID, hookID), &wh); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "WebhookDefinition", hookID)
		return
	} else if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	deliveries, err := t.webhooks.ListDeliveries(r.Context())
	if err != nil {
		writeContentfulError(w, http.StatusInternalServerError, "ServerError", err.Error(), nil)
		return
	}
	calls := make([]map[string]any, 0)
	for _, d := range deliveries {
		if d.HookID != hookID {
			continue
		}
		calls = append(calls, map[string]any{
			"sys": map[string]any{
				"type":      "WebhookCallOverview",
				"id":        d.ID,
				"space":     makeLink("Space", spaceID),
				"createdAt": d.DeliveredAt,
			},
			"statusCode": d.StatusCode,
			"eventType":  d.Event,
			"url":        d.URL,
			"errors":     d.Error,
		})
	}
	saasutil.WriteJSON(w, http.StatusOK, newCollection(len(calls), 0, 100, calls))
}

// --- Outbound Webhook Dispatch ---

func (t *Twin) fireWebhooksLocked(ctx context.Context, spaceID, envID, entity, action, resourceID string, payloadObj any) {
	hooks, err := t.listSpaceWebhooks(ctx, spaceID)
	if err != nil || len(hooks) == 0 {
		return
	}
	payload, err := json.Marshal(payloadObj)
	if err != nil {
		return
	}
	shortTopic := entity + "." + action
	fullTopic := "ContentManagement." + shortTopic
	ts := strconv.FormatInt(time.Now().UTC().UnixMilli(), 10)
	crn := fmt.Sprintf("crn:contentful:::content:spaces/%s/environments/%s/%ss/%s", spaceID, envID, strings.ToLower(entity), resourceID)

	for _, wh := range hooks {
		if !wh.Active || strings.TrimSpace(wh.URL) == "" {
			continue
		}
		if !webhookMatchesTopic(wh.Topics, entity, action) {
			continue
		}
		headers := map[string]string{
			"Content-Type":           "application/vnd.contentful.management.v1+json",
			"X-Contentful-Topic":     fullTopic,
			"X-Contentful-CRN":       crn,
			"X-Contentful-Timestamp": ts,
		}
		if wh.Name != "" {
			headers["X-Contentful-Webhook-Name"] = wh.Name
		}
		if wh.HTTPBasicUsername != "" {
			creds := base64.StdEncoding.EncodeToString([]byte(wh.HTTPBasicUsername + ":" + wh.HTTPBasicPassword))
			headers["Authorization"] = "Basic " + creds
		}
		for _, h := range wh.Headers {
			if strings.TrimSpace(h.Key) != "" {
				headers[h.Key] = h.Value
			}
		}

		// Sign payload with HMAC-SHA256 using Contentful's X-Contentful-Signature convention.
		secret := wh.Secret
		if secret == "" {
			secret = DefaultWebhookSecret
		}
		signedHeaders := []string{"x-contentful-timestamp", "x-contentful-topic"}
		if wh.Name != "" {
			signedHeaders = append(signedHeaders, "x-contentful-webhook-name")
		}
		sort.Strings(signedHeaders)
		headers["X-Contentful-Signed-Headers"] = strings.Join(signedHeaders, ",")
		headers["X-Contentful-Signature"] = saasutil.HMACSHA256Hex(secret, payload)

		t.webhooks.DispatchAsync(wh.Sys.ID, fullTopic, wh.URL, payload, headers)
	}
}

func webhookMatchesTopic(topics []string, entity, action string) bool {
	for _, raw := range topics {
		pattern := strings.TrimSpace(raw)
		pattern = strings.TrimPrefix(pattern, "ContentManagement.")
		if pattern == "*" || pattern == "*.*" {
			return true
		}
		parts := strings.SplitN(pattern, ".", 2)
		if len(parts) != 2 {
			continue
		}
		pEntity, pAction := parts[0], parts[1]
		entityOK := pEntity == "*" || strings.EqualFold(pEntity, entity)
		actionOK := pAction == "*" || strings.EqualFold(pAction, action)
		if entityOK && actionOK {
			return true
		}
	}
	return false
}

// --- Internal Helpers ---

func (t *Twin) listSpaceWebhooks(ctx context.Context, spaceID string) ([]WebhookDefinition, error) {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil {
		return nil, err
	}
	prefix := spaceID + "/"
	out := make([]WebhookDefinition, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var wh WebhookDefinition
		if err := json.Unmarshal(rec.Payload, &wh); err == nil {
			out = append(out, wh)
		}
	}
	return out, nil
}

func (t *Twin) spaceExists(ctx context.Context, spaceID string) bool {
	var sp Space
	return t.repo.Get(ctx, kindSpace, spaceID, &sp) == nil
}

func (t *Twin) envExists(ctx context.Context, spaceID, envID string) bool {
	var env Environment
	return t.repo.Get(ctx, kindEnvironment, envKey(spaceID, envID), &env) == nil
}

func (t *Twin) ensureEnvironmentLocked(ctx context.Context, spaceID, envID, name, now string) error {
	var env Environment
	if err := t.repo.Get(ctx, kindEnvironment, envKey(spaceID, envID), &env); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return t.repo.Put(ctx, kindEnvironment, envKey(spaceID, envID), newEnvironmentRecord(spaceID, envID, name, now))
}

func newSpaceRecord(id, name, defaultLocale, now string) Space {
	return Space{
		Sys: Sys{
			Type:      "Space",
			ID:        id,
			Version:   1,
			CreatedAt: now,
			UpdatedAt: now,
			CreatedBy: makeLink("User", DefaultUserID),
			UpdatedBy: makeLink("User", DefaultUserID),
		},
		Name:          name,
		DefaultLocale: defaultLocale,
	}
}

func newEnvironmentRecord(spaceID, envID, name, now string) Environment {
	return Environment{
		Sys: Sys{
			Type:      "Environment",
			ID:        envID,
			Space:     makeLink("Space", spaceID),
			Status:    makeLink("Status", "ready"),
			Version:   1,
			CreatedAt: now,
			UpdatedAt: now,
			CreatedBy: makeLink("User", DefaultUserID),
			UpdatedBy: makeLink("User", DefaultUserID),
		},
		Name: name,
	}
}

func envKey(spaceID, envID string) string {
	return spaceID + "/" + envID
}

func scopedKey(spaceID, envID, id string) string {
	return spaceID + "/" + envID + "/" + id
}

func hookKey(spaceID, hookID string) string {
	return spaceID + "/" + hookID
}

func splitPath(path string) []string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

// checkVersionHeader verifies X-Contentful-Version optimistic locking.
// When required is true, a missing header fails validation (returns false -> 409 VersionMismatch).
// When required is false, an empty header is permitted, while any provided header must match.
func checkVersionHeader(r *http.Request, currentVersion int, required bool) bool {
	raw := strings.TrimSpace(r.Header.Get("X-Contentful-Version"))
	if raw == "" {
		return !required
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return false
	}
	return v == currentVersion
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		case r == '-' || r == '_' || r == ' ':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return saasutil.RandomID("env", 4)
	}
	return out
}

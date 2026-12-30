package confluence

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

var _ core.SaaSTwin = (*Twin)(nil)

const (
	defaultBasicEmail  = "admin@acme.simverse"
	defaultBasicToken  = "ATATT3xSimverseConfluenceToken"
	defaultBearerToken = "simverse-confluence-token"
	defaultClientID    = "simverse-confluence-client"
	defaultClientSec   = "simverse-confluence-secret"

	kindSpace      = "space"
	kindPage       = "page"
	kindComment    = "footer_comment"
	kindPageLabels = "page_labels"
	kindWebhook    = "webhook"
	kindCounter    = "counter"
)

// ErrorItem represents a single error in the Confluence REST API v2 error envelope.
type ErrorItem struct {
	Status int    `json:"status"`
	Code   string `json:"code"`
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
}

// ErrorResponse is the standard Confluence REST API v2 error JSON envelope.
type ErrorResponse struct {
	Errors []ErrorItem `json:"errors"`
}

// PlainDescription holds plain-text space description content.
type PlainDescription struct {
	Value          string `json:"value"`
	Representation string `json:"representation"`
}

// SpaceDescription represents a Confluence v2 space description object.
type SpaceDescription struct {
	Plain *PlainDescription `json:"plain,omitempty"`
}

// Space represents a Confluence space in REST API v2 format.
type Space struct {
	ID          string            `json:"id" yaml:"id"`
	Key         string            `json:"key" yaml:"key"`
	Name        string            `json:"name" yaml:"name"`
	Type        string            `json:"type" yaml:"type"`
	Status      string            `json:"status" yaml:"status"`
	AuthorID    string            `json:"authorId" yaml:"author_id"`
	CreatedAt   string            `json:"createdAt" yaml:"created_at"`
	HomepageID  *string           `json:"homepageId" yaml:"homepage_id"`
	Description *SpaceDescription `json:"description,omitempty" yaml:"description,omitempty"`
	Links       map[string]string `json:"_links,omitempty" yaml:"-"`
}

// Version tracks optimistic concurrency and edit metadata for pages and comments.
type Version struct {
	CreatedAt string `json:"createdAt" yaml:"created_at"`
	Message   string `json:"message" yaml:"message"`
	Number    int    `json:"number" yaml:"number"`
	MinorEdit bool   `json:"minorEdit" yaml:"minor_edit"`
	AuthorID  string `json:"authorId" yaml:"author_id"`
}

// StorageBody represents Confluence storage-format XHTML content.
type StorageBody struct {
	Representation string `json:"representation" yaml:"representation"`
	Value          string `json:"value" yaml:"value"`
}

// ContentBody wraps the storage representation of a page or comment body.
type ContentBody struct {
	Storage *StorageBody `json:"storage,omitempty" yaml:"storage,omitempty"`
}

// Page represents a Confluence page in REST API v2 format.
type Page struct {
	ID         string            `json:"id" yaml:"id"`
	Status     string            `json:"status" yaml:"status"`
	Title      string            `json:"title" yaml:"title"`
	SpaceID    string            `json:"spaceId" yaml:"space_id"`
	ParentID   *string           `json:"parentId" yaml:"parent_id"`
	ParentType string            `json:"parentType,omitempty" yaml:"parent_type,omitempty"`
	Position   int               `json:"position" yaml:"position"`
	AuthorID   string            `json:"authorId" yaml:"author_id"`
	OwnerID    string            `json:"ownerId" yaml:"owner_id"`
	CreatedAt  string            `json:"createdAt" yaml:"created_at"`
	Version    Version           `json:"version" yaml:"version"`
	Body       ContentBody       `json:"body" yaml:"body"`
	Links      map[string]string `json:"_links,omitempty" yaml:"-"`
}

// FooterComment represents a Confluence footer comment in REST API v2 format.
type FooterComment struct {
	ID              string            `json:"id" yaml:"id"`
	Status          string            `json:"status" yaml:"status"`
	Title           string            `json:"title" yaml:"title"`
	PageID          string            `json:"pageId" yaml:"page_id"`
	ParentCommentID *string           `json:"parentCommentId" yaml:"parent_comment_id"`
	Version         Version           `json:"version" yaml:"version"`
	Body            ContentBody       `json:"body" yaml:"body"`
	Links           map[string]string `json:"_links,omitempty" yaml:"-"`
}

// Label represents a Confluence label attached to a page.
type Label struct {
	ID     string `json:"id" yaml:"id"`
	Name   string `json:"name" yaml:"name"`
	Prefix string `json:"prefix" yaml:"prefix"`
}

type pageLabelsRecord struct {
	PageID string  `json:"pageId"`
	Labels []Label `json:"labels"`
}

// Webhook represents a Confluence outbound webhook subscription.
type Webhook struct {
	ID        string   `json:"id" yaml:"id"`
	Name      string   `json:"name,omitempty" yaml:"name,omitempty"`
	URL       string   `json:"url" yaml:"url"`
	Events    []string `json:"events" yaml:"events"`
	Secret    string   `json:"secret,omitempty" yaml:"secret,omitempty"`
	Active    bool     `json:"active" yaml:"active"`
	CreatedAt string   `json:"createdAt" yaml:"created_at"`
}

type idCounter struct {
	Next int64 `json:"next"`
}

type cursorPayload struct {
	Offset int `json:"offset"`
}

// Twin implements the Confluence Cloud REST API v2 (plus v1 CQL search) SaaS twin.
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

// New creates a Confluence SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("confluence")
	defaults := []saasutil.Credential{
		{
			ID:       "confluence-default-basic",
			Kind:     saasutil.AuthKindBasic,
			Email:    defaultBasicEmail,
			Username: defaultBasicEmail,
			Password: defaultBasicToken,
			Token:    defaultBasicToken,
			Owner:    "admin",
		},
		{
			ID:    "confluence-default-bearer",
			Kind:  saasutil.AuthKindBearer,
			Token: defaultBearerToken,
			Owner: "admin",
			Email: defaultBasicEmail,
		},
		{
			ID:           "confluence-default-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     defaultClientID,
			ClientSecret: defaultClientSec,
			Owner:        "confluence-oauth-app",
			Email:        defaultBasicEmail,
			Scopes: []string{
				"read:confluence-content.all",
				"write:confluence-content",
				"read:confluence-space.summary",
				"write:confluence-space",
				"search:confluence",
			},
		},
	}
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaults),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

func (t *Twin) Name() string { return "confluence" }

func (t *Twin) Hostnames() []string {
	return []string{"confluence." + t.tld}
}

func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

func (t *Twin) baseURL() string {
	return fmt.Sprintf("https://confluence.%s/wiki", t.tld)
}

// Seed populates credentials, spaces, pages, labels, footer comments, and webhooks from scenario config.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed confluence auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var seed struct {
		Spaces         []map[string]any `json:"spaces"`
		Pages          []map[string]any `json:"pages"`
		FooterComments []map[string]any `json:"footer_comments"`
		Comments       []map[string]any `json:"comments"`
		Webhooks       []map[string]any `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode confluence seed: %w", err)
	}

	now := store.NowUTC()
	spaceByKey := make(map[string]Space)

	// Load any already-persisted spaces so incremental Seed calls can resolve keys.
	if existingSpaces, err := t.listSpacesLocked(ctx); err == nil {
		for _, sp := range existingSpaces {
			spaceByKey[strings.ToUpper(sp.Key)] = sp
		}
	}

	for _, item := range seed.Spaces {
		key := strings.ToUpper(saasutil.StringParam(item, "key"))
		if key == "" {
			continue
		}
		name := saasutil.StringParam(item, "name")
		if name == "" {
			name = key
		}
		id := saasutil.StringParam(item, "id")
		if id == "" {
			id = t.nextIDLocked(ctx, "space", 100001)
		} else {
			t.advanceCounterIfNumericLocked(ctx, "space", id)
		}
		spType := strings.ToLower(saasutil.StringParam(item, "type"))
		if spType == "" {
			spType = "global"
		}
		status := strings.ToLower(saasutil.StringParam(item, "status"))
		if status == "" {
			status = "current"
		}
		author := firstNonEmpty(saasutil.StringParam(item, "authorId"), saasutil.StringParam(item, "author_id"), defaultBasicEmail)
		createdAt := firstNonEmpty(saasutil.StringParam(item, "createdAt"), saasutil.StringParam(item, "created_at"), now)
		var homepageID *string
		if hp := firstNonEmpty(saasutil.StringParam(item, "homepageId"), saasutil.StringParam(item, "homepage_id")); hp != "" {
			homepageID = &hp
		}
		desc := parseDescriptionAny(item["description"])
		sp := Space{
			ID:          id,
			Key:         key,
			Name:        name,
			Type:        spType,
			Status:      status,
			AuthorID:    author,
			CreatedAt:   createdAt,
			HomepageID:  homepageID,
			Description: desc,
			Links:       map[string]string{"webui": "/spaces/" + key},
		}
		if err := t.repo.Put(ctx, kindSpace, sp.ID, sp); err != nil {
			return err
		}
		spaceByKey[key] = sp
	}

	for _, item := range seed.Pages {
		spaceID := firstNonEmpty(saasutil.StringParam(item, "spaceId"), saasutil.StringParam(item, "space_id"))
		spaceKey := strings.ToUpper(firstNonEmpty(saasutil.StringParam(item, "spaceKey"), saasutil.StringParam(item, "space_key"), saasutil.StringParam(item, "space")))
		if spaceID == "" && spaceKey != "" {
			if sp, ok := spaceByKey[spaceKey]; ok {
				spaceID = sp.ID
			}
		}
		if spaceID == "" {
			// Ensure a default space exists if a page is seeded without a space reference.
			if sp, ok := spaceByKey["MAIN"]; ok {
				spaceID = sp.ID
			} else {
				sp = Space{
					ID:        t.nextIDLocked(ctx, "space", 100001),
					Key:       "MAIN",
					Name:      "Main Space",
					Type:      "global",
					Status:    "current",
					AuthorID:  defaultBasicEmail,
					CreatedAt: now,
					Links:     map[string]string{"webui": "/spaces/MAIN"},
				}
				if err := t.repo.Put(ctx, kindSpace, sp.ID, sp); err != nil {
					return err
				}
				spaceByKey["MAIN"] = sp
				spaceID = sp.ID
			}
		}

		// Resolve spaceKey for webui links.
		resolvedSpaceKey := spaceKey
		if resolvedSpaceKey == "" {
			if sp, err := t.getSpaceLocked(ctx, spaceID); err == nil {
				resolvedSpaceKey = sp.Key
			}
		}

		id := saasutil.StringParam(item, "id")
		if id == "" {
			id = t.nextIDLocked(ctx, "page", 200001)
		} else {
			t.advanceCounterIfNumericLocked(ctx, "page", id)
		}
		title := saasutil.StringParam(item, "title")
		if title == "" {
			title = "Untitled Page " + id
		}
		status := strings.ToLower(saasutil.StringParam(item, "status"))
		if status == "" {
			status = "current"
		}
		var parentID *string
		parentType := ""
		if pid := firstNonEmpty(saasutil.StringParam(item, "parentId"), saasutil.StringParam(item, "parent_id")); pid != "" {
			parentID = &pid
			parentType = "page"
		}
		author := firstNonEmpty(saasutil.StringParam(item, "authorId"), saasutil.StringParam(item, "author_id"), defaultBasicEmail)
		createdAt := firstNonEmpty(saasutil.StringParam(item, "createdAt"), saasutil.StringParam(item, "created_at"), now)
		bodyVal, bodyRep := parseBodyAny(item["body"])

		verNum := 1
		verMsg := ""
		if vMap, ok := item["version"].(map[string]any); ok {
			if n, err := strconv.Atoi(saasutil.StringParam(vMap, "number")); err == nil && n > 0 {
				verNum = n
			}
			verMsg = saasutil.StringParam(vMap, "message")
		} else if n, err := strconv.Atoi(saasutil.StringParam(item, "version")); err == nil && n > 0 {
			verNum = n
		}

		page := Page{
			ID:         id,
			Status:     status,
			Title:      title,
			SpaceID:    spaceID,
			ParentID:   parentID,
			ParentType: parentType,
			AuthorID:   author,
			OwnerID:    author,
			CreatedAt:  createdAt,
			Version: Version{
				CreatedAt: createdAt,
				Message:   verMsg,
				Number:    verNum,
				MinorEdit: false,
				AuthorID:  author,
			},
			Body: ContentBody{
				Storage: &StorageBody{
					Representation: bodyRep,
					Value:          bodyVal,
				},
			},
			Links: pageLinks(resolvedSpaceKey, id),
		}
		if err := t.repo.Put(ctx, kindPage, page.ID, page); err != nil {
			return err
		}

		if rawLabels, ok := item["labels"]; ok && rawLabels != nil {
			labels := t.parseSeedLabelsLocked(ctx, rawLabels)
			if len(labels) > 0 {
				if err := t.repo.Put(ctx, kindPageLabels, page.ID, pageLabelsRecord{
					PageID: page.ID,
					Labels: labels,
				}); err != nil {
					return err
				}
			}
		}
	}

	allComments := append(seed.FooterComments, seed.Comments...)
	for _, item := range allComments {
		pageID := firstNonEmpty(saasutil.StringParam(item, "pageId"), saasutil.StringParam(item, "page_id"))
		if pageID == "" {
			continue
		}
		id := saasutil.StringParam(item, "id")
		if id == "" {
			id = t.nextIDLocked(ctx, "comment", 300001)
		} else {
			t.advanceCounterIfNumericLocked(ctx, "comment", id)
		}
		status := strings.ToLower(saasutil.StringParam(item, "status"))
		if status == "" {
			status = "current"
		}
		author := firstNonEmpty(saasutil.StringParam(item, "authorId"), saasutil.StringParam(item, "author_id"), defaultBasicEmail)
		createdAt := firstNonEmpty(saasutil.StringParam(item, "createdAt"), saasutil.StringParam(item, "created_at"), now)
		bodyVal, bodyRep := parseBodyAny(item["body"])
		var parentCommentID *string
		if pcid := firstNonEmpty(saasutil.StringParam(item, "parentCommentId"), saasutil.StringParam(item, "parent_comment_id")); pcid != "" {
			parentCommentID = &pcid
		}
		title := saasutil.StringParam(item, "title")
		spaceKey := ""
		if p, err := t.getPageLocked(ctx, pageID); err == nil {
			if title == "" {
				title = "Re: " + p.Title
			}
			if sp, err := t.getSpaceLocked(ctx, p.SpaceID); err == nil {
				spaceKey = sp.Key
			}
		}
		comment := FooterComment{
			ID:              id,
			Status:          status,
			Title:           title,
			PageID:          pageID,
			ParentCommentID: parentCommentID,
			Version: Version{
				CreatedAt: createdAt,
				Number:    1,
				AuthorID:  author,
			},
			Body: ContentBody{
				Storage: &StorageBody{
					Representation: bodyRep,
					Value:          bodyVal,
				},
			},
			Links: commentLinks(spaceKey, pageID, id),
		}
		if err := t.repo.Put(ctx, kindComment, comment.ID, comment); err != nil {
			return err
		}
	}

	for _, item := range seed.Webhooks {
		targetURL := saasutil.StringParam(item, "url")
		if targetURL == "" {
			continue
		}
		id := saasutil.StringParam(item, "id")
		if id == "" {
			id = store.NewUUIDv7()
		}
		events := parseStringSlice(item["events"])
		if len(events) == 0 {
			events = []string{"*"}
		}
		active := true
		if b, ok := item["active"].(bool); ok {
			active = b
		}
		hook := Webhook{
			ID:        id,
			Name:      saasutil.StringParam(item, "name"),
			URL:       targetURL,
			Events:    events,
			Secret:    saasutil.StringParam(item, "secret"),
			Active:    active,
			CreatedAt: firstNonEmpty(saasutil.StringParam(item, "createdAt"), saasutil.StringParam(item, "created_at"), now),
		}
		if err := t.repo.Put(ctx, kindWebhook, hook.ID, hook); err != nil {
			return err
		}
	}

	return nil
}

// serveHTTP routes all Confluence HTTP requests.
func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.Path
	cleanPath := strings.TrimSuffix(rawPath, "/")
	if cleanPath == "" {
		cleanPath = "/"
	}

	// Unauthenticated health/status endpoints (matches Confluence /status health probe).
	if r.Method == http.MethodGet && (cleanPath == "/" || cleanPath == "/status" || cleanPath == "/wiki/status") {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"state":   "RUNNING",
			"service": "confluence",
			"host":    "confluence." + t.tld,
		})
		return
	}

	// OAuth 2.0 3LO token exchange endpoint (validates OAuth client credentials).
	if cleanPath == "/oauth/token" || cleanPath == "/oauth2/token" {
		t.handleOAuthToken(w, r)
		return
	}

	// OAuth 2.0 token revocation endpoint (RFC 7009).
	if cleanPath == "/oauth/revoke" || cleanPath == "/oauth2/revoke" {
		t.handleOAuthRevoke(w, r)
		return
	}

	// All Confluence REST API routes require strict Basic or Bearer authentication.
	actor, ok := t.authenticate(w, r)
	if !ok {
		return
	}

	// Normalize optional /wiki prefix so both /wiki/api/v2/... and /api/v2/... work transparently.
	apiPath := cleanPath
	if apiPath == "/wiki" {
		apiPath = "/"
	} else if strings.HasPrefix(apiPath, "/wiki/") {
		apiPath = strings.TrimPrefix(apiPath, "/wiki")
	}

	switch {
	// v1 CQL Search
	case apiPath == "/rest/api/search" || apiPath == "/rest/api/content/search":
		t.handleSearch(w, r)
		return

	// Current authenticated user helper
	case apiPath == "/rest/api/user/current":
		if r.Method != http.MethodGet {
			writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"type":        "known",
			"accountId":   actor,
			"email":       actor,
			"displayName": actor,
		})
		return

	// Webhooks (Confluence REST webhook API + v2 convenience alias)
	case apiPath == "/rest/webhooks/1.0/webhook" || apiPath == "/api/v2/webhooks":
		t.handleWebhooksCollection(w, r)
		return
	case apiPath == "/rest/webhooks/1.0/webhook/deliveries" || apiPath == "/api/v2/webhooks/deliveries":
		t.handleWebhookDeliveries(w, r)
		return
	case strings.HasPrefix(apiPath, "/rest/webhooks/1.0/webhook/") || strings.HasPrefix(apiPath, "/api/v2/webhooks/"):
		var id string
		if strings.HasPrefix(apiPath, "/rest/webhooks/1.0/webhook/") {
			id = strings.TrimPrefix(apiPath, "/rest/webhooks/1.0/webhook/")
		} else {
			id = strings.TrimPrefix(apiPath, "/api/v2/webhooks/")
		}
		t.handleWebhookItem(w, r, id)
		return

	// Spaces v2
	case apiPath == "/api/v2/spaces":
		t.handleSpacesCollection(w, r, actor)
		return
	case strings.HasPrefix(apiPath, "/api/v2/spaces/"):
		t.routeSpacesSubpath(w, r, strings.TrimPrefix(apiPath, "/api/v2/spaces/"))
		return

	// Pages v2
	case apiPath == "/api/v2/pages":
		t.handlePagesCollection(w, r, actor)
		return
	case strings.HasPrefix(apiPath, "/api/v2/pages/"):
		t.routePagesSubpath(w, r, strings.TrimPrefix(apiPath, "/api/v2/pages/"), actor)
		return

	// Footer Comments v2
	case apiPath == "/api/v2/footer-comments":
		t.handleFooterCommentsCollection(w, r, actor)
		return
	case strings.HasPrefix(apiPath, "/api/v2/footer-comments/"):
		id := strings.TrimPrefix(apiPath, "/api/v2/footer-comments/")
		t.handleFooterCommentItem(w, r, id, actor)
		return
	}

	writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Resource not found", "Unknown endpoint: "+rawPath)
}

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "eyJsim_conf_",
		RefreshPrefix: "sim_conf_rt_",
		DefaultScope:  "read:confluence-content.all write:confluence-content read:confluence-space.summary write:confluence-space search:confluence",
		ExpiresIn:     3600,
	})
}

func (t *Twin) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "POST required")
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid request body", err.Error())
		return
	}
	ctx := r.Context()

	// Authenticate caller via OAuth client Basic/body creds OR an active Basic/Bearer credential.
	authorized := false
	clientID := saasutil.StringParam(params, "client_id")
	clientSecret := saasutil.StringParam(params, "client_secret")
	if u, p, ok := saasutil.ExtractBasic(r); ok {
		if clientID == "" {
			clientID = u
		}
		if clientSecret == "" {
			clientSecret = p
		}
		if _, ok := t.auth.ValidateBasic(ctx, u, p, false, false); ok {
			authorized = true
		}
	}
	if !authorized && clientID != "" {
		if creds, err := t.auth.ListEffective(ctx); err == nil {
			for _, c := range creds {
				if c.Kind == saasutil.AuthKindOAuthClient && !c.Revoked && !c.IsExpired() &&
					c.ClientID == clientID && (c.ClientSecret == "" || c.ClientSecret == clientSecret) {
					authorized = true
					break
				}
			}
		}
	}
	if !authorized {
		if tok, ok := saasutil.ExtractBearer(r); ok {
			if _, valid := t.auth.ValidateToken(ctx, tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess, saasutil.AuthKindToken); valid {
				authorized = true
			}
		}
	}
	if !authorized {
		writeConfluenceError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Unauthorized", "Valid client or user credentials are required to revoke a token")
		return
	}

	token := firstNonEmpty(saasutil.StringParam(params, "token"), saasutil.StringParam(params, "id"))
	if token == "" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Missing token parameter", "Provide 'token' or 'id' to revoke")
		return
	}

	t.mu.Lock()
	revoked, err := t.auth.RevokeByToken(ctx, token)
	t.mu.Unlock()
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to revoke token", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"revoked": revoked,
	})
}

// authenticate validates Atlassian Cloud Basic Auth (email:api_token) or Bearer (OAuth 2.0 3LO / Data Center PAT).
func (t *Twin) authenticate(w http.ResponseWriter, r *http.Request) (string, bool) {
	scheme, val := saasutil.ParseAuthHeader(r)
	if scheme == "" && val == "" {
		writeConfluenceError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", "Provide Authorization: Basic <base64(email:api_token)> or Authorization: Bearer <token>")
		return "", false
	}

	ctx := r.Context()
	switch {
	case strings.EqualFold(scheme, "Basic"):
		user, pass, ok := saasutil.ExtractBasic(r)
		if !ok || user == "" || pass == "" {
			writeConfluenceError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid Basic authorization header", "Expected base64(email:api_token)")
			return "", false
		}
		cred, valid := t.auth.ValidateBasic(ctx, user, pass, false, false)
		if !valid || (cred.Kind != saasutil.AuthKindBasic && cred.Kind != saasutil.AuthKindAPIKey && cred.Password == "") {
			writeConfluenceError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid or revoked credentials", "Basic authentication failed")
			return "", false
		}
		return firstNonEmpty(cred.Email, cred.Username, cred.Owner, user), true

	case strings.EqualFold(scheme, "Bearer"):
		tok, ok := saasutil.ExtractBearer(r)
		if !ok {
			writeConfluenceError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid Bearer authorization header", "Bearer token is empty")
			return "", false
		}
		cred, valid := t.auth.ValidateToken(ctx, tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess, saasutil.AuthKindToken)
		if !valid {
			writeConfluenceError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid or revoked token", "Bearer authentication failed")
			return "", false
		}
		return firstNonEmpty(cred.Email, cred.Owner, "oauth-user"), true

	default:
		writeConfluenceError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Unsupported authentication scheme", "Use Basic or Bearer authentication")
		return "", false
	}
}

// --- Spaces Handlers ---

func (t *Twin) handleSpacesCollection(w http.ResponseWriter, r *http.Request, actor string) {
	switch r.Method {
	case http.MethodGet:
		t.listSpaces(w, r)
	case http.MethodPost:
		t.createSpace(w, r, actor)
	default:
		writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
	}
}

func (t *Twin) routeSpacesSubpath(w http.ResponseWriter, r *http.Request, sub string) {
	parts := strings.Split(sub, "/")
	spaceID, err := url.PathUnescape(parts[0])
	if err != nil || spaceID == "" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid space ID", "")
		return
	}

	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
			return
		}
		sp, err := t.getSpaceLocked(r.Context(), spaceID)
		if errors.Is(err, store.ErrNotFound) {
			writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Space not found", "No space with id "+spaceID)
			return
		}
		if err != nil {
			writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load space", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, sp)
		return
	}

	if len(parts) == 2 && parts[1] == "pages" {
		if r.Method != http.MethodGet {
			writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
			return
		}
		if _, err := t.getSpaceLocked(r.Context(), spaceID); errors.Is(err, store.ErrNotFound) {
			writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Space not found", "No space with id "+spaceID)
			return
		} else if err != nil {
			writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load space", err.Error())
			return
		}
		t.listPagesFiltered(w, r, spaceID)
		return
	}

	writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Resource not found", "")
}

func (t *Twin) listSpaces(w http.ResponseWriter, r *http.Request) {
	offset, ok := parseCursor(w, r)
	if !ok {
		return
	}
	limit := saasutil.IntQuery(r, "limit", 25, 250)
	if limit <= 0 {
		limit = 25
	}

	spaces, err := t.listSpacesLocked(r.Context())
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to list spaces", err.Error())
		return
	}

	q := r.URL.Query()
	keysFilter := csvSet(q.Get("keys"), true)
	idsFilter := csvSet(q.Get("ids"), false)
	typeFilter := strings.ToLower(strings.TrimSpace(q.Get("type")))
	statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))

	filtered := make([]Space, 0, len(spaces))
	for _, sp := range spaces {
		if len(keysFilter) > 0 && !keysFilter[strings.ToUpper(sp.Key)] {
			continue
		}
		if len(idsFilter) > 0 && !idsFilter[sp.ID] {
			continue
		}
		if typeFilter != "" && strings.ToLower(sp.Type) != typeFilter {
			continue
		}
		if statusFilter != "" && strings.ToLower(sp.Status) != statusFilter {
			continue
		}
		filtered = append(filtered, sp)
	}

	pageItems, hasMore := saasutil.PaginateSlice(filtered, offset, limit)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"results": pageItems,
		"_links":  t.buildPaginationLinks(r, offset+len(pageItems), limit, hasMore),
	})
}

func (t *Twin) createSpace(w http.ResponseWriter, r *http.Request, actor string) {
	var req map[string]any
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body", err.Error())
		return
	}

	key := strings.ToUpper(saasutil.StringParam(req, "key"))
	name := saasutil.StringParam(req, "name")
	if key == "" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Space key is required", "Field 'key' must be non-empty")
		return
	}
	if !spaceKeyPattern.MatchString(key) {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid space key", "Space key must contain only letters, digits, underscores, or hyphens")
		return
	}
	if name == "" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Space name is required", "Field 'name' must be non-empty")
		return
	}

	spType := strings.ToLower(saasutil.StringParam(req, "type"))
	if spType == "" {
		spType = "global"
	}
	if spType != "global" && spType != "personal" && spType != "collaboration" && spType != "knowledge_base" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid space type", "Supported types: global, personal, collaboration, knowledge_base")
		return
	}
	status := strings.ToLower(saasutil.StringParam(req, "status"))
	if status == "" {
		status = "current"
	}
	if status != "current" && status != "archived" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid space status", "Supported statuses: current, archived")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	existing, err := t.listSpacesLocked(ctx)
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to check existing spaces", err.Error())
		return
	}
	for _, s := range existing {
		if strings.EqualFold(s.Key, key) {
			writeConfluenceError(w, http.StatusConflict, "CONFLICT", "Space key already exists", "A space with key "+key+" already exists")
			return
		}
	}

	now := store.NowUTC()
	sp := Space{
		ID:          t.nextIDLocked(ctx, "space", 100001),
		Key:         key,
		Name:        name,
		Type:        spType,
		Status:      status,
		AuthorID:    actor,
		CreatedAt:   now,
		Description: parseDescriptionAny(req["description"]),
		Links:       map[string]string{"webui": "/spaces/" + key},
	}
	if err := t.repo.Put(ctx, kindSpace, sp.ID, sp); err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to save space", err.Error())
		return
	}

	t.emitWebhookLocked(ctx, "space_created", actor, map[string]any{"space": sp})
	saasutil.WriteJSON(w, http.StatusCreated, sp)
}

// --- Pages Handlers ---

func (t *Twin) handlePagesCollection(w http.ResponseWriter, r *http.Request, actor string) {
	switch r.Method {
	case http.MethodGet:
		t.listPagesFiltered(w, r, "")
	case http.MethodPost:
		t.createPage(w, r, actor)
	default:
		writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
	}
}

func (t *Twin) routePagesSubpath(w http.ResponseWriter, r *http.Request, sub, actor string) {
	parts := strings.Split(sub, "/")
	pageID, err := url.PathUnescape(parts[0])
	if err != nil || pageID == "" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid page ID", "")
		return
	}

	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.getPage(w, r, pageID)
		case http.MethodPut:
			t.updatePage(w, r, pageID, actor)
		case http.MethodDelete:
			t.deletePage(w, r, pageID, actor)
		default:
			writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
		}
		return
	}

	switch parts[1] {
	case "footer-comments":
		if len(parts) != 2 {
			writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Resource not found", "")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.listPageFooterComments(w, r, pageID)
		case http.MethodPost:
			t.createFooterComment(w, r, pageID, actor)
		default:
			writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
		}
		return

	case "labels":
		if len(parts) == 2 {
			switch r.Method {
			case http.MethodGet:
				t.listPageLabels(w, r, pageID)
			case http.MethodPost:
				t.addPageLabels(w, r, pageID, actor)
			case http.MethodDelete:
				t.deletePageLabel(w, r, pageID, "", actor)
			default:
				writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
			}
			return
		}
		if len(parts) == 3 && r.Method == http.MethodDelete {
			lblName, err := url.PathUnescape(parts[2])
			if err != nil {
				writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid label name", err.Error())
				return
			}
			t.deletePageLabel(w, r, pageID, lblName, actor)
			return
		}
	}

	writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Resource not found", "")
}

func (t *Twin) listPagesFiltered(w http.ResponseWriter, r *http.Request, forcedSpaceID string) {
	offset, ok := parseCursor(w, r)
	if !ok {
		return
	}
	limit := saasutil.IntQuery(r, "limit", 25, 250)
	if limit <= 0 {
		limit = 25
	}

	pages, err := t.listPagesLocked(r.Context())
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to list pages", err.Error())
		return
	}

	q := r.URL.Query()
	spaceIDs := csvSet(q.Get("space-id"), false)
	if forcedSpaceID != "" {
		spaceIDs = map[string]bool{forcedSpaceID: true}
	}
	idsFilter := csvSet(q.Get("id"), false)
	statusFilter := csvSet(q.Get("status"), true)
	titleFilter := strings.TrimSpace(q.Get("title"))

	filtered := make([]Page, 0, len(pages))
	for _, p := range pages {
		if len(spaceIDs) > 0 && !spaceIDs[p.SpaceID] {
			continue
		}
		if len(idsFilter) > 0 && !idsFilter[p.ID] {
			continue
		}
		if len(statusFilter) > 0 && !statusFilter[strings.ToUpper(p.Status)] {
			continue
		}
		if titleFilter != "" && !strings.EqualFold(p.Title, titleFilter) {
			continue
		}
		filtered = append(filtered, p)
	}

	pageItems, hasMore := saasutil.PaginateSlice(filtered, offset, limit)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"results": pageItems,
		"_links":  t.buildPaginationLinks(r, offset+len(pageItems), limit, hasMore),
	})
}

func (t *Twin) getPage(w http.ResponseWriter, r *http.Request, pageID string) {
	page, err := t.getPageLocked(r.Context(), pageID)
	if errors.Is(err, store.ErrNotFound) {
		writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Page not found", "No page with id "+pageID)
		return
	}
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to fetch page", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, page)
}

func (t *Twin) createPage(w http.ResponseWriter, r *http.Request, actor string) {
	var req map[string]any
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body", err.Error())
		return
	}

	spaceID := saasutil.StringParam(req, "spaceId")
	if spaceID == "" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "spaceId is required", "Field 'spaceId' must be provided")
		return
	}
	status := strings.ToLower(saasutil.StringParam(req, "status"))
	if status == "" {
		status = "current"
	}
	if !isValidPageStatus(status) {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid page status", "Supported statuses: current, draft, archived, trashed")
		return
	}
	title := saasutil.StringParam(req, "title")
	if title == "" && status != "draft" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Page title is required", "Field 'title' must be non-empty")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sp, err := t.getSpaceLocked(ctx, spaceID)
	if errors.Is(err, store.ErrNotFound) {
		writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Space not found", "No space with id "+spaceID)
		return
	}
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to verify space", err.Error())
		return
	}

	var parentID *string
	parentType := ""
	if pid := saasutil.StringParam(req, "parentId"); pid != "" {
		if _, err := t.getPageLocked(ctx, pid); errors.Is(err, store.ErrNotFound) {
			writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Parent page not found", "No page with id "+pid)
			return
		} else if err != nil {
			writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to verify parent page", err.Error())
			return
		}
		parentID = &pid
		parentType = "page"
	}

	bodyVal, bodyRep := parseBodyAny(req["body"])
	now := store.NowUTC()
	id := t.nextIDLocked(ctx, "page", 200001)

	page := Page{
		ID:         id,
		Status:     status,
		Title:      title,
		SpaceID:    sp.ID,
		ParentID:   parentID,
		ParentType: parentType,
		AuthorID:   actor,
		OwnerID:    actor,
		CreatedAt:  now,
		Version: Version{
			CreatedAt: now,
			Message:   "",
			Number:    1,
			MinorEdit: false,
			AuthorID:  actor,
		},
		Body: ContentBody{
			Storage: &StorageBody{
				Representation: bodyRep,
				Value:          bodyVal,
			},
		},
		Links: pageLinks(sp.Key, id),
	}

	if err := t.repo.Put(ctx, kindPage, page.ID, page); err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to save page", err.Error())
		return
	}

	t.emitWebhookLocked(ctx, "page_created", actor, map[string]any{"page": page})
	saasutil.WriteJSON(w, http.StatusCreated, page)
}

func (t *Twin) updatePage(w http.ResponseWriter, r *http.Request, pageID, actor string) {
	var req map[string]any
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body", err.Error())
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	existing, err := t.getPageLocked(ctx, pageID)
	if errors.Is(err, store.ErrNotFound) {
		writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Page not found", "No page with id "+pageID)
		return
	}
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load page", err.Error())
		return
	}

	// Enforce Confluence optimistic concurrency control: version.number must equal current + 1.
	rawVer, hasVer := req["version"]
	if !hasVer || rawVer == nil {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Version is required", "Field 'version.number' must be provided and equal to current version + 1")
		return
	}
	verMap, ok := rawVer.(map[string]any)
	if !ok {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid version object", "Field 'version' must be a JSON object with integer 'number'")
		return
	}
	numStr := saasutil.StringParam(verMap, "number")
	if numStr == "" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "version.number is required", "Provide 'version.number'")
		return
	}
	reqVerNum, err := strconv.Atoi(numStr)
	if err != nil {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid version.number", "version.number must be an integer")
		return
	}
	expected := existing.Version.Number + 1
	if reqVerNum != expected {
		writeConfluenceError(
			w,
			http.StatusConflict,
			"CONFLICT",
			"Version conflict",
			fmt.Sprintf("Version must be incremented on update: expected %d, got %d (current version is %d)", expected, reqVerNum, existing.Version.Number),
		)
		return
	}

	if status := strings.ToLower(saasutil.StringParam(req, "status")); status != "" {
		if !isValidPageStatus(status) {
			writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid page status", "Supported statuses: current, draft, archived, trashed")
			return
		}
		existing.Status = status
	}
	if title := saasutil.StringParam(req, "title"); title != "" {
		existing.Title = title
	}
	if newSpaceID := saasutil.StringParam(req, "spaceId"); newSpaceID != "" && newSpaceID != existing.SpaceID {
		sp, err := t.getSpaceLocked(ctx, newSpaceID)
		if errors.Is(err, store.ErrNotFound) {
			writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Space not found", "No space with id "+newSpaceID)
			return
		}
		if err != nil {
			writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to verify space", err.Error())
			return
		}
		existing.SpaceID = sp.ID
		existing.Links = pageLinks(sp.Key, existing.ID)
	}
	if rawParent, exists := req["parentId"]; exists {
		if rawParent == nil || saasutil.StringParam(req, "parentId") == "" {
			existing.ParentID = nil
			existing.ParentType = ""
		} else {
			pid := saasutil.StringParam(req, "parentId")
			if pid == existing.ID {
				writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid parentId", "A page cannot be its own parent")
				return
			}
			if _, err := t.getPageLocked(ctx, pid); errors.Is(err, store.ErrNotFound) {
				writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Parent page not found", "No page with id "+pid)
				return
			} else if err != nil {
				writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to verify parent page", err.Error())
				return
			}
			existing.ParentID = &pid
			existing.ParentType = "page"
		}
	}
	if rawBody, exists := req["body"]; exists && rawBody != nil {
		bodyVal, bodyRep := parseBodyAny(rawBody)
		existing.Body = ContentBody{
			Storage: &StorageBody{
				Representation: bodyRep,
				Value:          bodyVal,
			},
		}
	}

	minorEdit, _ := verMap["minorEdit"].(bool)
	existing.Version = Version{
		CreatedAt: store.NowUTC(),
		Message:   saasutil.StringParam(verMap, "message"),
		Number:    expected,
		MinorEdit: minorEdit,
		AuthorID:  actor,
	}

	if err := t.repo.Put(ctx, kindPage, existing.ID, existing); err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to update page", err.Error())
		return
	}

	t.emitWebhookLocked(ctx, "page_updated", actor, map[string]any{"page": existing})
	saasutil.WriteJSON(w, http.StatusOK, existing)
}

func (t *Twin) deletePage(w http.ResponseWriter, r *http.Request, pageID, actor string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	existing, err := t.getPageLocked(ctx, pageID)
	if errors.Is(err, store.ErrNotFound) {
		writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Page not found", "No page with id "+pageID)
		return
	}
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load page", err.Error())
		return
	}

	if _, err := t.repo.Delete(ctx, kindPage, pageID); err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to delete page", err.Error())
		return
	}
	// Clean up labels and footer comments attached to the deleted page.
	_, _ = t.repo.Delete(ctx, kindPageLabels, pageID)
	if comments, err := t.listCommentsLocked(ctx); err == nil {
		for _, c := range comments {
			if c.PageID == pageID {
				_, _ = t.repo.Delete(ctx, kindComment, c.ID)
			}
		}
	}

	t.emitWebhookLocked(ctx, "page_removed", actor, map[string]any{"page": existing})
	w.WriteHeader(http.StatusNoContent)
}

// --- Footer Comments Handlers ---

func (t *Twin) handleFooterCommentsCollection(w http.ResponseWriter, r *http.Request, actor string) {
	switch r.Method {
	case http.MethodGet:
		t.listFooterComments(w, r, "")
	case http.MethodPost:
		t.createFooterComment(w, r, "", actor)
	default:
		writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
	}
}

func (t *Twin) listPageFooterComments(w http.ResponseWriter, r *http.Request, pageID string) {
	if _, err := t.getPageLocked(r.Context(), pageID); errors.Is(err, store.ErrNotFound) {
		writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Page not found", "No page with id "+pageID)
		return
	} else if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load page", err.Error())
		return
	}
	t.listFooterComments(w, r, pageID)
}

func (t *Twin) listFooterComments(w http.ResponseWriter, r *http.Request, forcedPageID string) {
	offset, ok := parseCursor(w, r)
	if !ok {
		return
	}
	limit := saasutil.IntQuery(r, "limit", 25, 250)
	if limit <= 0 {
		limit = 25
	}

	comments, err := t.listCommentsLocked(r.Context())
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to list footer comments", err.Error())
		return
	}

	q := r.URL.Query()
	pageIDFilter := csvSet(q.Get("page-id"), false)
	if forcedPageID != "" {
		pageIDFilter = map[string]bool{forcedPageID: true}
	}
	statusFilter := csvSet(q.Get("status"), true)

	filtered := make([]FooterComment, 0, len(comments))
	for _, c := range comments {
		if len(pageIDFilter) > 0 && !pageIDFilter[c.PageID] {
			continue
		}
		if len(statusFilter) > 0 && !statusFilter[strings.ToUpper(c.Status)] {
			continue
		}
		filtered = append(filtered, c)
	}

	pageItems, hasMore := saasutil.PaginateSlice(filtered, offset, limit)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"results": pageItems,
		"_links":  t.buildPaginationLinks(r, offset+len(pageItems), limit, hasMore),
	})
}

func (t *Twin) createFooterComment(w http.ResponseWriter, r *http.Request, forcedPageID, actor string) {
	var req map[string]any
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body", err.Error())
		return
	}

	pageID := forcedPageID
	if pageID == "" {
		pageID = saasutil.StringParam(req, "pageId")
	}
	if pageID == "" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "pageId is required", "Field 'pageId' must be provided")
		return
	}

	bodyVal, bodyRep := parseBodyAny(req["body"])
	if strings.TrimSpace(bodyVal) == "" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Comment body is required", "Provide 'body.storage.value' or 'body.value'")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	page, err := t.getPageLocked(ctx, pageID)
	if errors.Is(err, store.ErrNotFound) {
		writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Page not found", "No page with id "+pageID)
		return
	}
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to verify page", err.Error())
		return
	}

	var parentCommentID *string
	if pcid := saasutil.StringParam(req, "parentCommentId"); pcid != "" {
		if _, err := t.getCommentLocked(ctx, pcid); errors.Is(err, store.ErrNotFound) {
			writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Parent comment not found", "No footer comment with id "+pcid)
			return
		} else if err != nil {
			writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to verify parent comment", err.Error())
			return
		}
		parentCommentID = &pcid
	}

	spaceKey := ""
	if sp, err := t.getSpaceLocked(ctx, page.SpaceID); err == nil {
		spaceKey = sp.Key
	}

	status := strings.ToLower(saasutil.StringParam(req, "status"))
	if status == "" {
		status = "current"
	}
	now := store.NowUTC()
	id := t.nextIDLocked(ctx, "comment", 300001)
	comment := FooterComment{
		ID:              id,
		Status:          status,
		Title:           "Re: " + page.Title,
		PageID:          page.ID,
		ParentCommentID: parentCommentID,
		Version: Version{
			CreatedAt: now,
			Message:   "",
			Number:    1,
			MinorEdit: false,
			AuthorID:  actor,
		},
		Body: ContentBody{
			Storage: &StorageBody{
				Representation: bodyRep,
				Value:          bodyVal,
			},
		},
		Links: commentLinks(spaceKey, page.ID, id),
	}

	if err := t.repo.Put(ctx, kindComment, comment.ID, comment); err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to save footer comment", err.Error())
		return
	}

	t.emitWebhookLocked(ctx, "comment_created", actor, map[string]any{"comment": comment})
	saasutil.WriteJSON(w, http.StatusCreated, comment)
}

func (t *Twin) handleFooterCommentItem(w http.ResponseWriter, r *http.Request, commentID, actor string) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		c, err := t.getCommentLocked(ctx, commentID)
		if errors.Is(err, store.ErrNotFound) {
			writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Footer comment not found", "No footer comment with id "+commentID)
			return
		}
		if err != nil {
			writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to fetch footer comment", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, c)

	case http.MethodPut:
		var req map[string]any
		if err := saasutil.DecodeJSON(r, &req); err != nil {
			writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body", err.Error())
			return
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		c, err := t.getCommentLocked(ctx, commentID)
		if errors.Is(err, store.ErrNotFound) {
			writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Footer comment not found", "No footer comment with id "+commentID)
			return
		}
		if err != nil {
			writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load footer comment", err.Error())
			return
		}
		expected := c.Version.Number + 1
		if rawVer, ok := req["version"].(map[string]any); ok {
			if numStr := saasutil.StringParam(rawVer, "number"); numStr != "" {
				n, err := strconv.Atoi(numStr)
				if err != nil {
					writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid version.number", "")
					return
				}
				if n != expected {
					writeConfluenceError(w, http.StatusConflict, "CONFLICT", "Version conflict", fmt.Sprintf("Expected version %d, got %d", expected, n))
					return
				}
			}
			c.Version.Message = saasutil.StringParam(rawVer, "message")
		}
		if rawBody, exists := req["body"]; exists && rawBody != nil {
			bodyVal, bodyRep := parseBodyAny(rawBody)
			c.Body = ContentBody{Storage: &StorageBody{Representation: bodyRep, Value: bodyVal}}
		}
		c.Version.Number = expected
		c.Version.CreatedAt = store.NowUTC()
		c.Version.AuthorID = actor
		if err := t.repo.Put(ctx, kindComment, c.ID, c); err != nil {
			writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to update footer comment", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, c)

	case http.MethodDelete:
		t.mu.Lock()
		defer t.mu.Unlock()
		deleted, err := t.repo.Delete(ctx, kindComment, commentID)
		if err != nil {
			writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to delete footer comment", err.Error())
			return
		}
		if !deleted {
			writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Footer comment not found", "No footer comment with id "+commentID)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
	}
}

// --- Labels Handlers ---

func (t *Twin) listPageLabels(w http.ResponseWriter, r *http.Request, pageID string) {
	offset, ok := parseCursor(w, r)
	if !ok {
		return
	}
	limit := saasutil.IntQuery(r, "limit", 25, 250)
	if limit <= 0 {
		limit = 25
	}

	ctx := r.Context()
	if _, err := t.getPageLocked(ctx, pageID); errors.Is(err, store.ErrNotFound) {
		writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Page not found", "No page with id "+pageID)
		return
	} else if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load page", err.Error())
		return
	}

	labels := t.getPageLabelsLocked(ctx, pageID)
	prefixFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("prefix")))
	filtered := make([]Label, 0, len(labels))
	for _, lbl := range labels {
		if prefixFilter != "" && strings.ToLower(lbl.Prefix) != prefixFilter {
			continue
		}
		filtered = append(filtered, lbl)
	}

	pageItems, hasMore := saasutil.PaginateSlice(filtered, offset, limit)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"results": pageItems,
		"_links":  t.buildPaginationLinks(r, offset+len(pageItems), limit, hasMore),
	})
}

func (t *Twin) addPageLabels(w http.ResponseWriter, r *http.Request, pageID, actor string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Failed to read request body", err.Error())
		return
	}

	type labelInput struct {
		Name   string `json:"name"`
		Prefix string `json:"prefix"`
	}
	var inputs []labelInput
	trimmed := strings.TrimSpace(string(body))
	switch {
	case strings.HasPrefix(trimmed, "["):
		if err := json.Unmarshal(body, &inputs); err != nil {
			writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON label array", err.Error())
			return
		}
	case strings.HasPrefix(trimmed, "{"):
		var wrapper struct {
			Name   string       `json:"name"`
			Prefix string       `json:"prefix"`
			Labels []labelInput `json:"labels"`
		}
		if err := json.Unmarshal(body, &wrapper); err != nil {
			writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON label payload", err.Error())
			return
		}
		if len(wrapper.Labels) > 0 {
			inputs = wrapper.Labels
		} else if wrapper.Name != "" {
			inputs = []labelInput{{Name: wrapper.Name, Prefix: wrapper.Prefix}}
		}
	default:
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body", "Provide a label object or array of label objects")
		return
	}

	if len(inputs) == 0 {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "At least one label with a non-empty name is required", "")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.getPageLocked(ctx, pageID); errors.Is(err, store.ErrNotFound) {
		writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Page not found", "No page with id "+pageID)
		return
	} else if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load page", err.Error())
		return
	}

	existing := t.getPageLabelsLocked(ctx, pageID)
	added := make([]Label, 0, len(inputs))
	for _, in := range inputs {
		name := strings.TrimSpace(in.Name)
		if name == "" {
			writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Label name cannot be empty", "")
			return
		}
		prefix := strings.ToLower(strings.TrimSpace(in.Prefix))
		if prefix == "" {
			prefix = "global"
		}
		duplicate := false
		for _, ex := range existing {
			if strings.EqualFold(ex.Name, name) && strings.EqualFold(ex.Prefix, prefix) {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		lbl := Label{
			ID:     t.nextIDLocked(ctx, "label", 400001),
			Name:   name,
			Prefix: prefix,
		}
		existing = append(existing, lbl)
		added = append(added, lbl)
	}

	if err := t.repo.Put(ctx, kindPageLabels, pageID, pageLabelsRecord{
		PageID: pageID,
		Labels: existing,
	}); err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to save labels", err.Error())
		return
	}

	if len(added) > 0 {
		t.emitWebhookLocked(ctx, "label_added", actor, map[string]any{
			"pageId": pageID,
			"labels": added,
		})
	}
	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
		"results": existing,
		"_links":  map[string]string{"base": t.baseURL()},
	})
}

func (t *Twin) deletePageLabel(w http.ResponseWriter, r *http.Request, pageID, pathLabel, actor string) {
	labelName := strings.TrimSpace(pathLabel)
	if labelName == "" {
		labelName = strings.TrimSpace(firstNonEmpty(r.URL.Query().Get("name"), r.URL.Query().Get("label")))
	}
	if labelName == "" && r.Body != nil {
		var req map[string]any
		if err := saasutil.DecodeJSON(r, &req); err == nil {
			labelName = strings.TrimSpace(firstNonEmpty(saasutil.StringParam(req, "name"), saasutil.StringParam(req, "label")))
		}
	}
	if labelName == "" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Label name is required", "Specify label name in path, '?name=' query parameter, or JSON body")
		return
	}

	prefixFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("prefix")))

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.getPageLocked(ctx, pageID); errors.Is(err, store.ErrNotFound) {
		writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Page not found", "No page with id "+pageID)
		return
	} else if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load page", err.Error())
		return
	}

	existing := t.getPageLabelsLocked(ctx, pageID)
	kept := make([]Label, 0, len(existing))
	var removed []Label
	for _, lbl := range existing {
		matchName := strings.EqualFold(lbl.Name, labelName) || lbl.ID == labelName
		matchPrefix := prefixFilter == "" || strings.EqualFold(lbl.Prefix, prefixFilter)
		if matchName && matchPrefix {
			removed = append(removed, lbl)
			continue
		}
		kept = append(kept, lbl)
	}
	if len(removed) == 0 {
		writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Label not found", fmt.Sprintf("Label %q not found on page %s", labelName, pageID))
		return
	}

	if err := t.repo.Put(ctx, kindPageLabels, pageID, pageLabelsRecord{
		PageID: pageID,
		Labels: kept,
	}); err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to update labels", err.Error())
		return
	}

	t.emitWebhookLocked(ctx, "label_removed", actor, map[string]any{
		"pageId": pageID,
		"labels": removed,
	})
	w.WriteHeader(http.StatusNoContent)
}

// --- Webhooks Handlers ---

func (t *Twin) handleWebhooksCollection(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		hooks, err := t.listWebhooksLocked(ctx)
		if err != nil {
			writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to list webhooks", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"results": hooks})

	case http.MethodPost:
		var req map[string]any
		if err := saasutil.DecodeJSON(r, &req); err != nil {
			writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body", err.Error())
			return
		}
		targetURL := saasutil.StringParam(req, "url")
		if targetURL == "" {
			writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Webhook URL is required", "Field 'url' must be non-empty")
			return
		}
		events := parseStringSlice(req["events"])
		if len(events) == 0 {
			events = []string{"*"}
		}
		active := true
		if b, ok := req["active"].(bool); ok {
			active = b
		}
		hook := Webhook{
			ID:        store.NewUUIDv7(),
			Name:      saasutil.StringParam(req, "name"),
			URL:       targetURL,
			Events:    events,
			Secret:    saasutil.StringParam(req, "secret"),
			Active:    active,
			CreatedAt: store.NowUTC(),
		}
		t.mu.Lock()
		err := t.repo.Put(ctx, kindWebhook, hook.ID, hook)
		t.mu.Unlock()
		if err != nil {
			writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to save webhook", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusCreated, hook)

	default:
		writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
	}
}

func (t *Twin) handleWebhookItem(w http.ResponseWriter, r *http.Request, hookID string) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		var hook Webhook
		if err := t.repo.Get(ctx, kindWebhook, hookID, &hook); errors.Is(err, store.ErrNotFound) {
			writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Webhook not found", "")
			return
		} else if err != nil {
			writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to fetch webhook", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, hook)

	case http.MethodDelete:
		t.mu.Lock()
		deleted, err := t.repo.Delete(ctx, kindWebhook, hookID)
		t.mu.Unlock()
		if err != nil {
			writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to delete webhook", err.Error())
			return
		}
		if !deleted {
			writeConfluenceError(w, http.StatusNotFound, "NOT_FOUND", "Webhook not found", "")
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
	}
}

func (t *Twin) handleWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
		return
	}
	deliveries, err := t.webhooks.ListDeliveries(r.Context())
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to list deliveries", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"results": deliveries})
}

func (t *Twin) emitWebhookLocked(ctx context.Context, event, actor string, data map[string]any) {
	hooks, err := t.listWebhooksLocked(ctx)
	if err != nil || len(hooks) == 0 {
		return
	}
	envelope := map[string]any{
		"timestamp":     time.Now().UTC().UnixMilli(),
		"event":         event,
		"userAccountId": actor,
	}
	for k, v := range data {
		envelope[k] = v
	}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return
	}
	for _, h := range hooks {
		if !h.Active || !webhookMatchesEvent(h.Events, event) {
			continue
		}
		headers := map[string]string{
			"X-Confluence-Event":              event,
			"X-Atlassian-Webhook-Identifier":  store.NewUUIDv7(),
		}
		if h.Secret != "" {
			sig := "sha256=" + saasutil.HMACSHA256Hex(h.Secret, payload)
			headers["X-Hub-Signature"] = sig
			headers["X-Hub-Signature-256"] = sig
		}
		t.webhooks.DispatchAsync(h.ID, event, h.URL, payload, headers)
	}
}

func webhookMatchesEvent(events []string, event string) bool {
	for _, e := range events {
		e = strings.TrimSpace(e)
		if e == "*" || strings.EqualFold(e, event) {
			return true
		}
	}
	return false
}

// --- Persistence & Utility Helpers ---

func (t *Twin) nextIDLocked(ctx context.Context, seq string, start int64) string {
	var c idCounter
	err := t.repo.Get(ctx, kindCounter, seq, &c)
	if errors.Is(err, store.ErrNotFound) || c.Next < start {
		c.Next = start
	}
	val := c.Next
	c.Next = val + 1
	_ = t.repo.Put(ctx, kindCounter, seq, c)
	return strconv.FormatInt(val, 10)
}

func (t *Twin) advanceCounterIfNumericLocked(ctx context.Context, seq, id string) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return
	}
	var c idCounter
	_ = t.repo.Get(ctx, kindCounter, seq, &c)
	if n+1 > c.Next {
		c.Next = n + 1
		_ = t.repo.Put(ctx, kindCounter, seq, c)
	}
}

func (t *Twin) getSpaceLocked(ctx context.Context, id string) (Space, error) {
	var sp Space
	err := t.repo.Get(ctx, kindSpace, id, &sp)
	return sp, err
}

func (t *Twin) listSpacesLocked(ctx context.Context) ([]Space, error) {
	recs, err := t.repo.List(ctx, kindSpace)
	if err != nil {
		return nil, err
	}
	out := make([]Space, 0, len(recs))
	for _, rec := range recs {
		var sp Space
		if err := json.Unmarshal(rec.Payload, &sp); err == nil {
			out = append(out, sp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return compareIDs(out[i].ID, out[j].ID)
	})
	return out, nil
}

func (t *Twin) getPageLocked(ctx context.Context, id string) (Page, error) {
	var p Page
	err := t.repo.Get(ctx, kindPage, id, &p)
	return p, err
}

func (t *Twin) listPagesLocked(ctx context.Context) ([]Page, error) {
	recs, err := t.repo.List(ctx, kindPage)
	if err != nil {
		return nil, err
	}
	out := make([]Page, 0, len(recs))
	for _, rec := range recs {
		var p Page
		if err := json.Unmarshal(rec.Payload, &p); err == nil {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return compareIDs(out[i].ID, out[j].ID)
	})
	return out, nil
}

func (t *Twin) getCommentLocked(ctx context.Context, id string) (FooterComment, error) {
	var c FooterComment
	err := t.repo.Get(ctx, kindComment, id, &c)
	return c, err
}

func (t *Twin) listCommentsLocked(ctx context.Context) ([]FooterComment, error) {
	recs, err := t.repo.List(ctx, kindComment)
	if err != nil {
		return nil, err
	}
	out := make([]FooterComment, 0, len(recs))
	for _, rec := range recs {
		var c FooterComment
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return compareIDs(out[i].ID, out[j].ID)
	})
	return out, nil
}

func (t *Twin) getPageLabelsLocked(ctx context.Context, pageID string) []Label {
	var rec pageLabelsRecord
	if err := t.repo.Get(ctx, kindPageLabels, pageID, &rec); err != nil {
		return []Label{}
	}
	if rec.Labels == nil {
		return []Label{}
	}
	return rec.Labels
}

func (t *Twin) listWebhooksLocked(ctx context.Context) ([]Webhook, error) {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil {
		return nil, err
	}
	out := make([]Webhook, 0, len(recs))
	for _, rec := range recs {
		var h Webhook
		if err := json.Unmarshal(rec.Payload, &h); err == nil {
			out = append(out, h)
		}
	}
	return out, nil
}

func (t *Twin) parseSeedLabelsLocked(ctx context.Context, raw any) []Label {
	var out []Label
	seen := make(map[string]bool)
	add := func(name, prefix, id string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		prefix = strings.ToLower(strings.TrimSpace(prefix))
		if prefix == "" {
			prefix = "global"
		}
		k := prefix + ":" + strings.ToLower(name)
		if seen[k] {
			return
		}
		seen[k] = true
		if id == "" {
			id = t.nextIDLocked(ctx, "label", 400001)
		} else {
			t.advanceCounterIfNumericLocked(ctx, "label", id)
		}
		out = append(out, Label{ID: id, Name: name, Prefix: prefix})
	}
	switch v := raw.(type) {
	case []any:
		for _, elem := range v {
			switch x := elem.(type) {
			case string:
				add(x, "global", "")
			case map[string]any:
				add(saasutil.StringParam(x, "name"), saasutil.StringParam(x, "prefix"), saasutil.StringParam(x, "id"))
			}
		}
	case []string:
		for _, s := range v {
			add(s, "global", "")
		}
	}
	return out
}

func parseDescriptionAny(raw any) *SpaceDescription {
	if raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return &SpaceDescription{Plain: &PlainDescription{Value: v, Representation: "plain"}}
	case map[string]any:
		if plain, ok := v["plain"].(map[string]any); ok {
			val := saasutil.StringParam(plain, "value")
			rep := firstNonEmpty(saasutil.StringParam(plain, "representation"), "plain")
			return &SpaceDescription{Plain: &PlainDescription{Value: val, Representation: rep}}
		}
		val := saasutil.StringParam(v, "value")
		rep := firstNonEmpty(saasutil.StringParam(v, "representation"), "plain")
		return &SpaceDescription{Plain: &PlainDescription{Value: val, Representation: rep}}
	}
	return nil
}

// parseBodyAny accepts Confluence v2 nested body.storage.{value,representation},
// flat PageBodyWrite body.{value,representation}, or plain string shorthand.
func parseBodyAny(raw any) (value, representation string) {
	representation = "storage"
	if raw == nil {
		return "", representation
	}
	switch v := raw.(type) {
	case string:
		return v, representation
	case map[string]any:
		if st, ok := v["storage"].(map[string]any); ok {
			val, _ := st["value"].(string)
			rep := firstNonEmpty(saasutil.StringParam(st, "representation"), "storage")
			return val, rep
		}
		val, _ := v["value"].(string)
		rep := firstNonEmpty(saasutil.StringParam(v, "representation"), "storage")
		return val, rep
	}
	return "", representation
}

func parseStringSlice(raw any) []string {
	if raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			if s, ok := elem.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

func parseCursor(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get("cursor"))
	if raw == "" {
		return 0, true
	}
	if decoded, err := base64.URLEncoding.DecodeString(raw); err == nil {
		var cp cursorPayload
		if json.Unmarshal(decoded, &cp) == nil && cp.Offset >= 0 {
			return cp.Offset, true
		}
	}
	if decoded, err := base64.RawURLEncoding.DecodeString(raw); err == nil {
		var cp cursorPayload
		if json.Unmarshal(decoded, &cp) == nil && cp.Offset >= 0 {
			return cp.Offset, true
		}
	}
	if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
		return n, true
	}
	writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid cursor parameter", "Malformed pagination cursor")
	return 0, false
}

func encodeCursor(offset int) string {
	b, _ := json.Marshal(cursorPayload{Offset: offset})
	return base64.URLEncoding.EncodeToString(b)
}

func (t *Twin) buildPaginationLinks(r *http.Request, nextOffset, limit int, hasMore bool) map[string]string {
	links := map[string]string{
		"base": t.baseURL(),
	}
	if hasMore {
		q := r.URL.Query()
		q.Set("cursor", encodeCursor(nextOffset))
		q.Set("limit", strconv.Itoa(limit))
		links["next"] = r.URL.Path + "?" + q.Encode()
	}
	return links
}

func writeConfluenceError(w http.ResponseWriter, status int, code, title, detail string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="Confluence", Bearer realm="Confluence"`)
	}
	saasutil.WriteJSON(w, status, ErrorResponse{
		Errors: []ErrorItem{{
			Status: status,
			Code:   code,
			Title:  title,
			Detail: detail,
		}},
	})
}

var (
	spaceKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	htmlTagPattern  = regexp.MustCompile(`<[^>]*>`)
)

func stripHTML(s string) string {
	plain := htmlTagPattern.ReplaceAllString(s, " ")
	return strings.Join(strings.Fields(plain), " ")
}

func isValidPageStatus(s string) bool {
	switch s {
	case "current", "draft", "archived", "trashed":
		return true
	default:
		return false
	}
}

func pageLinks(spaceKey, pageID string) map[string]string {
	webui := "/pages/" + pageID
	if spaceKey != "" {
		webui = "/spaces/" + spaceKey + "/pages/" + pageID
	}
	return map[string]string{
		"webui":  webui,
		"editui": "/pages/resumedraft.action?draftId=" + pageID,
		"tinyui": "/x/" + pageID,
	}
}

func commentLinks(spaceKey, pageID, commentID string) map[string]string {
	webui := fmt.Sprintf("/pages/%s?focusedCommentId=%s", pageID, commentID)
	if spaceKey != "" {
		webui = fmt.Sprintf("/spaces/%s/pages/%s?focusedCommentId=%s", spaceKey, pageID, commentID)
	}
	return map[string]string{"webui": webui}
}

func csvSet(raw string, upper bool) map[string]bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if upper {
			part = strings.ToUpper(part)
		}
		out[part] = true
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func compareIDs(a, b string) bool {
	na, erra := strconv.ParseInt(a, 10, 64)
	nb, errb := strconv.ParseInt(b, 10, 64)
	if erra == nil && errb == nil {
		return na < nb
	}
	return a < b
}

package google_workspace

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	// DefaultBearerToken is the built-in OAuth 2.0 Bearer access token for Google Workspace APIs.
	DefaultBearerToken = "ya29.simverse-google-token"
	// DefaultAPIKey is the built-in Google API key accepted via ?key= or X-Goog-Api-Key on read endpoints.
	DefaultAPIKey = "AIzaSySimverseGoogleApiKey"
	// DefaultClientID is the built-in OAuth 2.0 client identifier.
	DefaultClientID = "simverse-google-client"
	// DefaultClientSecret is the built-in OAuth 2.0 client secret.
	DefaultClientSecret = "simverse-google-secret"

	defaultGoogleScopes = "https://www.googleapis.com/auth/gmail.modify " +
		"https://www.googleapis.com/auth/calendar " +
		"https://www.googleapis.com/auth/drive " +
		"https://www.googleapis.com/auth/spreadsheets " +
		"https://www.googleapis.com/auth/documents " +
		"https://www.googleapis.com/auth/chat.messages " +
		"https://www.googleapis.com/auth/forms.body " +
		"https://www.googleapis.com/auth/admin.directory.user " +
		"https://www.googleapis.com/auth/admin.directory.group"
)

var _ core.SaaSTwin = (*Twin)(nil)

// Twin implements the Google Workspace SaaS twin across OAuth2, Gmail, Calendar,
// Sheets, Drive, Docs, Chat, Forms, and Admin Directory APIs.
type Twin struct {
	tld  string
	repo *store.RecordRepository
	auth *saasutil.AuthStore
	mu   sync.Mutex
}

// New creates a new Google Workspace SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	if strings.TrimSpace(tld) == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("google_workspace")
	defaults := []saasutil.Credential{
		{
			ID:     "default-google-bearer",
			Kind:   saasutil.AuthKindBearer,
			Token:  DefaultBearerToken,
			Owner:  "admin@simverse.local",
			Email:  "admin@simverse.local",
			Scopes: strings.Fields(defaultGoogleScopes),
		},
		{
			ID:    "default-google-apikey",
			Kind:  saasutil.AuthKindAPIKey,
			Token: DefaultAPIKey,
			Owner: "simverse-api-key",
		},
		{
			ID:           "default-google-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultClientID,
			ClientSecret: DefaultClientSecret,
			Owner:        "admin@simverse.local",
			Email:        "admin@simverse.local",
			Scopes:       strings.Fields(defaultGoogleScopes),
		},
	}
	return &Twin{
		tld:  tld,
		repo: repo,
		auth: saasutil.NewAuthStore(repo, defaults),
	}
}

// Name returns the unique twin identifier.
func (t *Twin) Name() string { return "google_workspace" }

// Hostnames returns all Google Workspace API hostnames handled by this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"google." + t.tld,
		"oauth2.googleapis." + t.tld,
		"gmail.googleapis." + t.tld,
		"calendar.googleapis." + t.tld,
		"sheets.googleapis." + t.tld,
		"drive.googleapis." + t.tld,
		"docs.googleapis." + t.tld,
		"chat.googleapis." + t.tld,
		"forms.googleapis." + t.tld,
		"admin.googleapis." + t.tld,
	}
}

// Handler returns the HTTP handler that routes across all Google Workspace services.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted state for this twin. Built-in default credentials,
// Gmail system labels, and the default primary calendar remain immediately usable.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// Seed populates credentials and domain records across all Google Workspace services.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	if data == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed google_workspace auth: %w", err)
	}
	if err := t.seedGmail(ctx, data); err != nil {
		return fmt.Errorf("seed google_workspace gmail: %w", err)
	}
	if err := t.seedCalendar(ctx, data); err != nil {
		return fmt.Errorf("seed google_workspace calendar: %w", err)
	}
	if err := t.seedDriveDocsSheets(ctx, data); err != nil {
		return fmt.Errorf("seed google_workspace drive/docs/sheets: %w", err)
	}
	if err := t.seedChatFormsAdmin(ctx, data); err != nil {
		return fmt.Errorf("seed google_workspace chat/forms/admin: %w", err)
	}
	return nil
}

// googleErrorEnvelope matches the standard Google API JSON error payload.
type googleErrorEnvelope struct {
	Error googleErrorBody `json:"error"`
}

type googleErrorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Status  string `json:"status"`
}

func writeGoogleError(w http.ResponseWriter, code int, message, status string) {
	if status == "" {
		switch code {
		case http.StatusBadRequest:
			status = "INVALID_ARGUMENT"
		case http.StatusUnauthorized:
			status = "UNAUTHENTICATED"
		case http.StatusForbidden:
			status = "PERMISSION_DENIED"
		case http.StatusNotFound:
			status = "NOT_FOUND"
		case http.StatusConflict:
			status = "ALREADY_EXISTS"
		case http.StatusMethodNotAllowed:
			status = "UNIMPLEMENTED"
		default:
			status = "INTERNAL"
		}
	}
	saasutil.WriteJSON(w, code, googleErrorEnvelope{
		Error: googleErrorBody{
			Code:    code,
			Message: message,
			Status:  status,
		},
	})
}

func writeUnauthenticated(w http.ResponseWriter) {
	writeGoogleError(w, http.StatusUnauthorized, "Request had invalid authentication credentials.", "UNAUTHENTICATED")
}

// authenticate validates OAuth 2.0 Bearer tokens on all endpoints and optional ?key= / X-Goog-Api-Key
// on read endpoints.
func (t *Twin) authenticate(w http.ResponseWriter, r *http.Request, allowAPIKey bool) (saasutil.Credential, bool) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHeader != "" {
		tok, ok := saasutil.ExtractBearer(r)
		if !ok {
			writeUnauthenticated(w)
			return saasutil.Credential{}, false
		}
		cred, valid := t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
		if !valid {
			writeUnauthenticated(w)
			return saasutil.Credential{}, false
		}
		return cred, true
	}

	apiKey := strings.TrimSpace(r.URL.Query().Get("key"))
	if apiKey == "" {
		apiKey = strings.TrimSpace(r.Header.Get("X-Goog-Api-Key"))
	}
	if apiKey != "" && allowAPIKey {
		cred, valid := t.auth.ValidateToken(r.Context(), apiKey, saasutil.AuthKindAPIKey)
		if !valid {
			writeUnauthenticated(w)
			return saasutil.Credential{}, false
		}
		return cred, true
	}

	writeUnauthenticated(w)
	return saasutil.Credential{}, false
}

func stripHostPort(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return strings.Trim(h, "[]")
	}
	if idx := strings.LastIndex(host, ":"); idx > 0 && !strings.Contains(host[idx+1:], "]") {
		return host[:idx]
	}
	return host
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	host := stripHostPort(r.Host)
	path := r.URL.Path

	// Dispatch by dedicated subdomain prefix first.
	switch {
	case strings.HasPrefix(host, "oauth2."):
		t.handleOAuth2(w, r, path)
		return
	case strings.HasPrefix(host, "gmail."):
		t.handleGmail(w, r, path)
		return
	case strings.HasPrefix(host, "calendar."):
		t.handleCalendar(w, r, path)
		return
	case strings.HasPrefix(host, "sheets."):
		t.handleSheets(w, r, strings.TrimPrefix(path, "/sheets"))
		return
	case strings.HasPrefix(host, "drive."):
		t.handleDrive(w, r, path)
		return
	case strings.HasPrefix(host, "docs."):
		t.handleDocs(w, r, strings.TrimPrefix(path, "/docs"))
		return
	case strings.HasPrefix(host, "chat."):
		t.handleChat(w, r, strings.TrimPrefix(path, "/chat"))
		return
	case strings.HasPrefix(host, "forms."):
		t.handleForms(w, r, strings.TrimPrefix(path, "/forms"))
		return
	case strings.HasPrefix(host, "admin."):
		t.handleAdmin(w, r, path)
		return
	}

	// Fallback / unified routing on google.<tld> (or Host-less requests) by path prefix.
	switch {
	case path == "/" && r.Method == http.MethodGet:
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"service": "google_workspace",
			"status":  "ok",
			"apis":    []string{"oauth2", "gmail", "calendar", "sheets", "drive", "docs", "chat", "forms", "admin"},
		})
		return
	case path == "/token" || path == "/revoke" || path == "/tokeninfo" || strings.HasPrefix(path, "/oauth2/"):
		t.handleOAuth2(w, r, path)
	case strings.HasPrefix(path, "/gmail/"):
		t.handleGmail(w, r, path)
	case strings.HasPrefix(path, "/calendar/"):
		t.handleCalendar(w, r, path)
	case strings.HasPrefix(path, "/v4/spreadsheets") || strings.HasPrefix(path, "/sheets/v4/spreadsheets"):
		t.handleSheets(w, r, strings.TrimPrefix(path, "/sheets"))
	case strings.HasPrefix(path, "/drive/") || strings.HasPrefix(path, "/upload/drive/"):
		t.handleDrive(w, r, path)
	case strings.HasPrefix(path, "/v1/documents") || strings.HasPrefix(path, "/docs/v1/documents"):
		t.handleDocs(w, r, strings.TrimPrefix(path, "/docs"))
	case strings.HasPrefix(path, "/v1/spaces") || strings.HasPrefix(path, "/chat/v1/spaces"):
		t.handleChat(w, r, strings.TrimPrefix(path, "/chat"))
	case strings.HasPrefix(path, "/v1/forms") || strings.HasPrefix(path, "/forms/v1/forms"):
		t.handleForms(w, r, strings.TrimPrefix(path, "/forms"))
	case strings.HasPrefix(path, "/admin/directory/"):
		t.handleAdmin(w, r, path)
	default:
		writeGoogleError(w, http.StatusNotFound, "Requested Google Workspace endpoint was not found.", "NOT_FOUND")
	}
}

// handleOAuth2 serves oauth2.googleapis.<tld> endpoints: /token, /revoke, /tokeninfo.
func (t *Twin) handleOAuth2(w http.ResponseWriter, r *http.Request, path string) {
	trimmed := strings.TrimSuffix(path, "/")
	switch trimmed {
	case "/token", "/oauth2/token", "/oauth2/v4/token":
		t.mu.Lock()
		defer t.mu.Unlock()
		t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
			TokenPrefix:   "ya29.",
			RefreshPrefix: "1//",
			DefaultScope:  defaultGoogleScopes,
			ExpiresIn:     3599,
			AllowedGrants: []string{
				"client_credentials",
				"authorization_code",
				"refresh_token",
				"urn:ietf:params:oauth:grant-type:jwt-bearer",
			},
		})
	case "/revoke", "/oauth2/revoke":
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
				"error":             "invalid_request",
				"error_description": "revoke requires POST or GET",
			})
			return
		}
		tok := strings.TrimSpace(r.URL.Query().Get("token"))
		if tok == "" && r.Method == http.MethodPost {
			params, err := saasutil.ParseFormOrJSON(r)
			if err == nil {
				tok = saasutil.StringParam(params, "token")
			}
		}
		if tok == "" {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_token",
				"error_description": "token parameter is required",
			})
			return
		}
		t.mu.Lock()
		revoked, err := t.auth.RevokeByToken(r.Context(), tok)
		t.mu.Unlock()
		if err != nil {
			saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
			return
		}
		if !revoked {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_token",
				"error_description": "Token is not valid or already revoked",
			})
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
	case "/tokeninfo", "/oauth2/tokeninfo", "/oauth2/v3/tokeninfo":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
				"error":             "invalid_request",
				"error_description": "tokeninfo requires GET or POST",
			})
			return
		}
		tok := strings.TrimSpace(r.URL.Query().Get("access_token"))
		if tok == "" {
			tok = strings.TrimSpace(r.URL.Query().Get("id_token"))
		}
		if tok == "" && r.Method == http.MethodPost {
			if params, err := saasutil.ParseFormOrJSON(r); err == nil {
				tok = saasutil.StringParam(params, "access_token")
				if tok == "" {
					tok = saasutil.StringParam(params, "id_token")
				}
			}
		}
		if tok == "" {
			if bearer, ok := saasutil.ExtractBearer(r); ok {
				tok = bearer
			}
		}
		cred, ok := t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
		if !ok {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_token",
				"error_description": "Invalid Value",
			})
			return
		}
		expUnix := time.Now().UTC().Add(3599 * time.Second).Unix()
		expiresIn := 3599
		if cred.ExpiresAt != "" {
			if parsed, err := time.Parse(time.RFC3339, cred.ExpiresAt); err == nil {
				expUnix = parsed.Unix()
				if rem := int(time.Until(parsed).Seconds()); rem > 0 {
					expiresIn = rem
				}
			}
		}
		email := cred.Email
		if email == "" {
			email = cred.Owner
		}
		scope := strings.Join(cred.Scopes, " ")
		if scope == "" {
			scope = defaultGoogleScopes
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"azp":            DefaultClientID,
			"aud":            DefaultClientID,
			"sub":            cred.ID,
			"scope":          scope,
			"exp":            strconv.FormatInt(expUnix, 10),
			"expires_in":     strconv.Itoa(expiresIn),
			"email":          email,
			"email_verified": "true",
			"access_type":    "offline",
		})
	default:
		writeGoogleError(w, http.StatusNotFound, "OAuth2 endpoint not found.", "NOT_FOUND")
	}
}

// unescapeSegment safely decodes a path segment without blanking it on literal '%' characters.
func unescapeSegment(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// decodeSeedList marshals a generic slice from a seed map into a typed slice.
func decodeSeedList[T any](data map[string]any, keys ...string) ([]T, error) {
	for _, k := range keys {
		raw, ok := data[k]
		if !ok || raw == nil {
			continue
		}
		b, err := json.Marshal(raw)
		if err != nil {
			return nil, err
		}
		var out []T
		if err := json.Unmarshal(b, &out); err != nil {
			return nil, err
		}
		return out, nil
	}
	return nil, nil
}

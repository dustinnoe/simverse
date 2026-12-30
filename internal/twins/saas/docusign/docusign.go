package docusign

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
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

var validEnvelopeStatuses = map[string]bool{
	"created":   true,
	"sent":      true,
	"delivered": true,
	"completed": true,
	"declined":  true,
	"voided":    true,
}

var validSignerStatuses = map[string]bool{
	"created":       true,
	"sent":          true,
	"delivered":     true,
	"completed":     true,
	"declined":      true,
	"autoresponded": true,
}

var defaultConnectEvents = []string{
	"envelope-sent",
	"envelope-delivered",
	"envelope-completed",
	"envelope-declined",
	"envelope-voided",
	"recipient-sent",
	"recipient-delivered",
	"recipient-completed",
	"recipient-declined",
}

// Twin implements the DocuSign eSignature REST API v2.1 and OAuth 2.0 SaaS twin
// across docusign.<tld>, account.docusign.<tld>, and demo.docusign.<tld>.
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
			ID:       "default-docusign-bearer",
			Kind:     saasutil.AuthKindBearer,
			Token:    DefaultBearerToken,
			Owner:    DefaultUserName,
			Email:    DefaultUserEmail,
			TenantID: DefaultAccountID,
			Scopes:   []string{"signature", "impersonation"},
		},
		{
			ID:           "default-docusign-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultUserName,
			Email:        DefaultUserEmail,
			TenantID:     DefaultAccountID,
			Scopes:       []string{"signature", "impersonation"},
		},
	}
}

// New creates a new DocuSign SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	if strings.TrimSpace(tld) == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("docusign")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "docusign" }

// Hostnames returns all DocuSign hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"docusign." + t.tld,
		"account.docusign." + t.tld,
		"demo.docusign." + t.tld,
	}
}

// Handler returns the HTTP handler for the DocuSign twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted DocuSign records, returning the twin to built-in defaults.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// ListWebhookDeliveries returns all recorded Connect webhook delivery attempts.
func (t *Twin) ListWebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

func (t *Twin) demoBaseURI() string {
	return "https://demo.docusign." + t.tld
}

func (t *Twin) defaultAccount() Account {
	return Account{
		AccountID:   DefaultAccountID,
		IsDefault:   true,
		AccountName: DefaultAccountName,
		BaseURI:     t.demoBaseURI(),
	}
}

// Seed populates DocuSign credentials, accounts, templates, envelopes, and Connect webhook configurations.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	if data == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed docusign auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedAccount struct {
		AccountID   string `json:"account_id"`
		AccountIDCC string `json:"accountId"`
		AccountName string `json:"account_name"`
		NameCC      string `json:"accountName"`
		IsDefault   *bool  `json:"is_default"`
		IsDefaultCC *bool  `json:"isDefault"`
		BaseURI     string `json:"base_uri"`
		BaseURICC   string `json:"baseUri"`
	}
	type seedDoc struct {
		DocumentID       string `json:"documentId"`
		DocumentIDSnake  string `json:"document_id"`
		Name             string `json:"name"`
		FileExtension    string `json:"fileExtension"`
		FileExtSnake     string `json:"file_extension"`
		DocumentBase64   string `json:"documentBase64"`
		DocumentB64Snake string `json:"document_base64"`
		Content          string `json:"content"`
	}
	type seedTemplate struct {
		ID           string      `json:"id"`
		TemplateID   string      `json:"templateId"`
		TemplateIDSn string      `json:"template_id"`
		AccountID    string      `json:"account_id"`
		AccountIDCC  string      `json:"accountId"`
		Name         string      `json:"name"`
		Description  string      `json:"description"`
		EmailSubject string      `json:"emailSubject"`
		EmailSubjSn  string      `json:"email_subject"`
		EmailBlurb   string      `json:"emailBlurb"`
		EmailBlurbSn string      `json:"email_blurb"`
		Shared       string      `json:"shared"`
		Documents    []seedDoc   `json:"documents"`
		Recipients   *Recipients `json:"recipients"`
	}
	type seedEnvelope struct {
		ID           string      `json:"id"`
		EnvelopeID   string      `json:"envelopeId"`
		EnvelopeIDSn string      `json:"envelope_id"`
		AccountID    string      `json:"account_id"`
		AccountIDCC  string      `json:"accountId"`
		Status       string      `json:"status"`
		EmailSubject string      `json:"emailSubject"`
		EmailSubjSn  string      `json:"email_subject"`
		EmailBlurb   string      `json:"emailBlurb"`
		EmailBlurbSn string      `json:"email_blurb"`
		VoidedReason string      `json:"voidedReason"`
		VoidedSn     string      `json:"voided_reason"`
		TemplateID   string      `json:"templateId"`
		TemplateIDSn string      `json:"template_id"`
		Documents    []seedDoc   `json:"documents"`
		Recipients   *Recipients `json:"recipients"`
		CreatedAt    string      `json:"created_at"`
	}
	type seedConnect struct {
		ID                   string   `json:"id"`
		ConnectID            string   `json:"connectId"`
		ConnectIDSnake       string   `json:"connect_id"`
		AccountID            string   `json:"account_id"`
		AccountIDCC          string   `json:"accountId"`
		Name                 string   `json:"name"`
		URL                  string   `json:"url"`
		URLToPublishTo       string   `json:"urlToPublishTo"`
		URLToPublishToSnake  string   `json:"url_to_publish_to"`
		Events               []string `json:"events"`
		HMACSecret           string   `json:"hmacSecret"`
		HMACSecretSnake      string   `json:"hmac_secret"`
		SigningKey           string   `json:"signing_key"`
		Secret               string   `json:"secret"`
		AllowEnvelopePublish string   `json:"allowEnvelopePublish"`
		Active               *bool    `json:"active"`
	}

	var seed struct {
		Accounts              []seedAccount  `json:"accounts"`
		Templates             []seedTemplate `json:"templates"`
		Envelopes             []seedEnvelope `json:"envelopes"`
		Connect               []seedConnect  `json:"connect"`
		ConnectConfigurations []seedConnect  `json:"connect_configurations"`
		Webhooks              []seedConnect  `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode docusign seed: %w", err)
	}

	now := store.NowUTC()

	for _, sa := range seed.Accounts {
		aid := firstNonEmpty(sa.AccountID, sa.AccountIDCC)
		if aid == "" {
			continue
		}
		isDef := false
		if sa.IsDefault != nil {
			isDef = *sa.IsDefault
		} else if sa.IsDefaultCC != nil {
			isDef = *sa.IsDefaultCC
		}
		acct := Account{
			AccountID:   aid,
			AccountName: firstNonEmpty(sa.AccountName, sa.NameCC, aid),
			IsDefault:   isDef,
			BaseURI:     firstNonEmpty(sa.BaseURI, sa.BaseURICC, t.demoBaseURI()),
		}
		if err := t.repo.Put(ctx, recordKindAccount, aid, acct); err != nil {
			return err
		}
	}

	convertDocs := func(sdocs []seedDoc) []Document {
		out := make([]Document, 0, len(sdocs))
		for i, sd := range sdocs {
			docID := firstNonEmpty(sd.DocumentID, sd.DocumentIDSnake, strconv.Itoa(i+1))
			b64 := firstNonEmpty(sd.DocumentBase64, sd.DocumentB64Snake)
			if b64 == "" && sd.Content != "" {
				b64 = base64.StdEncoding.EncodeToString([]byte(sd.Content))
			}
			ext := firstNonEmpty(sd.FileExtension, sd.FileExtSnake, inferExtension(sd.Name))
			out = append(out, Document{
				DocumentID:     docID,
				Name:           firstNonEmpty(sd.Name, "document-"+docID+"."+ext),
				FileExtension:  ext,
				DocumentBase64: b64,
			})
		}
		return out
	}

	for _, stpl := range seed.Templates {
		acctID := firstNonEmpty(stpl.AccountID, stpl.AccountIDCC, DefaultAccountID)
		tplID := firstNonEmpty(stpl.TemplateID, stpl.TemplateIDSn, stpl.ID, store.NewUUIDv7())
		docs := convertDocs(stpl.Documents)
		normDocs, err := t.normalizeAndStoreDocsLocked(ctx, acctID, "tpl:"+tplID, docs, "/templates/"+tplID)
		if err != nil {
			return fmt.Errorf("seed docusign template %s docs: %w", tplID, err)
		}
		recips := normalizeRecipients(stpl.Recipients, "created")
		tpl := Template{
			TemplateID:   tplID,
			Name:         firstNonEmpty(stpl.Name, tplID),
			Description:  stpl.Description,
			URI:          "/templates/" + tplID,
			Shared:       firstNonEmpty(stpl.Shared, "true"),
			Created:      now,
			LastModified: now,
			EmailSubject: firstNonEmpty(stpl.EmailSubject, stpl.EmailSubjSn, stpl.Name),
			EmailBlurb:   firstNonEmpty(stpl.EmailBlurb, stpl.EmailBlurbSn),
			Documents:    normDocs,
			Recipients:   recips,
		}
		if err := t.repo.Put(ctx, recordKindTemplate, scopedKey(acctID, tplID), storedTemplate{
			AccountID: acctID,
			Template:  tpl,
		}); err != nil {
			return err
		}
	}

	for _, senv := range seed.Envelopes {
		acctID := firstNonEmpty(senv.AccountID, senv.AccountIDCC, DefaultAccountID)
		envID := firstNonEmpty(senv.EnvelopeID, senv.EnvelopeIDSn, senv.ID, store.NewUUIDv7())
		status := strings.ToLower(strings.TrimSpace(firstNonEmpty(senv.Status, "created")))
		if !validEnvelopeStatuses[status] {
			status = "created"
		}
		ts := firstNonEmpty(senv.CreatedAt, now)
		docs := convertDocs(senv.Documents)
		normDocs, err := t.normalizeAndStoreDocsLocked(ctx, acctID, envID, docs, "/envelopes/"+envID)
		if err != nil {
			return fmt.Errorf("seed docusign envelope %s docs: %w", envID, err)
		}
		recips := normalizeRecipients(senv.Recipients, status)
		env := Envelope{
			AccountID:             acctID,
			EnvelopeID:            envID,
			URI:                   "/envelopes/" + envID,
			Status:                status,
			StatusDateTime:        ts,
			StatusChangedDateTime: ts,
			CreatedDateTime:       ts,
			LastModifiedDateTime:  ts,
			EmailSubject:          firstNonEmpty(senv.EmailSubject, senv.EmailSubjSn, "Please DocuSign"),
			EmailBlurb:            firstNonEmpty(senv.EmailBlurb, senv.EmailBlurbSn),
			VoidedReason:          firstNonEmpty(senv.VoidedReason, senv.VoidedSn),
			TemplateID:            firstNonEmpty(senv.TemplateID, senv.TemplateIDSn),
			DocumentsURI:          "/envelopes/" + envID + "/documents",
			RecipientsURI:         "/envelopes/" + envID + "/recipients",
			EnvelopeDocuments:     normDocs,
			Recipients:            recips,
		}
		applyStatusTimestamp(&env, status, ts)
		if err := t.repo.Put(ctx, recordKindEnvelope, scopedKey(acctID, envID), storedEnvelope{
			AccountID: acctID,
			Envelope:  env,
		}); err != nil {
			return err
		}
	}

	allConnect := make([]seedConnect, 0, len(seed.Connect)+len(seed.ConnectConfigurations)+len(seed.Webhooks))
	allConnect = append(allConnect, seed.Connect...)
	allConnect = append(allConnect, seed.ConnectConfigurations...)
	allConnect = append(allConnect, seed.Webhooks...)
	for _, sc := range allConnect {
		targetURL := firstNonEmpty(sc.URLToPublishTo, sc.URLToPublishToSnake, sc.URL)
		if targetURL == "" {
			continue
		}
		acctID := firstNonEmpty(sc.AccountID, sc.AccountIDCC, DefaultAccountID)
		cid := firstNonEmpty(sc.ConnectID, sc.ConnectIDSnake, sc.ID, store.NewUUIDv7())
		allow := firstNonEmpty(sc.AllowEnvelopePublish, "true")
		if sc.Active != nil && !*sc.Active {
			allow = "false"
		}
		events := sc.Events
		if len(events) == 0 {
			events = append([]string(nil), defaultConnectEvents...)
		}
		secret := firstNonEmpty(sc.HMACSecret, sc.HMACSecretSnake, sc.SigningKey, sc.Secret, DefaultConnectHMACSecret)
		cfg := ConnectConfiguration{
			ConnectID:            cid,
			ConfigurationType:    "custom",
			Name:                 firstNonEmpty(sc.Name, "Simverse Connect "+cid),
			URLToPublishTo:       targetURL,
			AllowEnvelopePublish: allow,
			EnableLog:            "true",
			IncludeHMAC:          "true",
			DeliveryMode:         "SIM",
			AllUsers:             "true",
			Events:               events,
			HMACSecret:           secret,
			CreatedDateTime:      now,
		}
		if err := t.repo.Put(ctx, recordKindConnect, scopedKey(acctID, cid), storedConnect{
			AccountID: acctID,
			Config:    cfg,
		}); err != nil {
			return err
		}
	}

	return nil
}

// -----------------------------------------------------------------------------
// HTTP Routing & Error Helpers
// -----------------------------------------------------------------------------

func writeDocuSignError(w http.ResponseWriter, status int, code, message string) {
	saasutil.WriteJSON(w, status, ErrorResponse{
		ErrorCode: code,
		Message:   message,
	})
}

func writeAuthFailed(w http.ResponseWriter) {
	writeDocuSignError(w, http.StatusUnauthorized, "USER_AUTHENTICATION_FAILED", "One or both of Username and Password are invalid.")
}

func writeNotFound(w http.ResponseWriter, code, message string) {
	if code == "" {
		code = "RESOURCE_NOT_FOUND"
	}
	if message == "" {
		message = "The URL provided does not resolve to a resource."
	}
	writeDocuSignError(w, http.StatusNotFound, code, message)
}

func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path != "/" {
		path = strings.TrimRight(path, "/")
	}

	// Unauthenticated health/root check.
	if (path == "/" || path == "/health") && r.Method == http.MethodGet {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"service":     "simverse-docusign",
			"status":      "ok",
			"api_version": "v2.1",
		})
		return
	}

	// OAuth 2.0 endpoints.
	switch path {
	case "/oauth/token":
		t.handleOAuthToken(w, r)
		return
	case "/oauth/revoke":
		t.handleOAuthRevoke(w, r)
		return
	case "/oauth/userinfo":
		cred, ok := t.authenticate(r)
		if !ok {
			writeAuthFailed(w)
			return
		}
		if r.Method != http.MethodGet {
			writeDocuSignError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "GET is required for /oauth/userinfo.")
			return
		}
		t.handleUserInfo(w, r, cred)
		return
	}

	// All /restapi/v2.1/* endpoints require Bearer authentication.
	if strings.HasPrefix(path, "/restapi/v2.1/") {
		cred, ok := t.authenticate(r)
		if !ok {
			writeAuthFailed(w)
			return
		}
		t.routeRestAPI(w, r, cred, strings.TrimPrefix(path, "/restapi/v2.1/"))
		return
	}

	writeNotFound(w, "RESOURCE_NOT_FOUND", "The URL provided does not resolve to a resource.")
}

func (t *Twin) routeRestAPI(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, relPath string) {
	segs := strings.Split(relPath, "/")
	// Expected: accounts/{accountId}/{resource}...
	if len(segs) < 3 || segs[0] != "accounts" || strings.TrimSpace(segs[1]) == "" {
		writeNotFound(w, "RESOURCE_NOT_FOUND", "The URL provided does not resolve to a resource.")
		return
	}
	accountID := segs[1]
	resource := segs[2]
	rest := segs[3:]

	switch resource {
	case "envelopes":
		t.routeEnvelopes(w, r, cred, accountID, rest)
	case "templates":
		t.routeTemplates(w, r, accountID, rest)
	case "connect":
		t.routeConnect(w, r, accountID, rest)
	default:
		writeNotFound(w, "RESOURCE_NOT_FOUND", "The URL provided does not resolve to a resource.")
	}
}

// -----------------------------------------------------------------------------
// OAuth 2.0 & UserInfo
// -----------------------------------------------------------------------------

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "eyJ0eXAi.sim_ds_",
		RefreshPrefix: "ds_rt_",
		DefaultScope:  "signature impersonation",
		ExpiresIn:     28800,
		AllowedGrants: []string{
			"authorization_code",
			"refresh_token",
			"client_credentials",
			"urn:ietf:params:oauth:grant-type:jwt-bearer",
		},
	})
}

func (t *Twin) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":             "invalid_request",
			"error_description": "revoke endpoint requires POST",
		})
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "malformed revoke request body",
		})
		return
	}
	token := saasutil.StringParam(params, "token")
	if token == "" {
		if bearer, ok := saasutil.ExtractBearer(r); ok {
			token = bearer
		}
	}
	if token == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "token parameter is required",
		})
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := t.auth.RevokeByToken(r.Context(), token); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"revoked": true})
}

func (t *Twin) handleUserInfo(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	accounts := t.listAccounts(r.Context())
	name := firstNonEmpty(cred.Owner, DefaultUserName)
	given, family := splitName(name)
	email := firstNonEmpty(cred.Email, DefaultUserEmail)
	sub := DefaultUserID
	if cred.ID != "" && cred.ID != "default-docusign-bearer" {
		sub = cred.ID
	}
	saasutil.WriteJSON(w, http.StatusOK, UserInfo{
		Sub:        sub,
		Name:       name,
		GivenName:  given,
		FamilyName: family,
		Created:    "2026-01-01T00:00:00.000Z",
		Email:      email,
		Accounts:   accounts,
	})
}

func (t *Twin) listAccounts(ctx context.Context) []Account {
	recs, err := t.repo.List(ctx, recordKindAccount)
	if err != nil || len(recs) == 0 {
		return []Account{t.defaultAccount()}
	}
	accounts := make([]Account, 0, len(recs)+1)
	hasDefault := false
	hasDefaultID := false
	for _, rec := range recs {
		var a Account
		if err := json.Unmarshal(rec.Payload, &a); err == nil {
			if a.BaseURI == "" {
				a.BaseURI = t.demoBaseURI()
			}
			if a.IsDefault {
				hasDefault = true
			}
			if a.AccountID == DefaultAccountID {
				hasDefaultID = true
			}
			accounts = append(accounts, a)
		}
	}
	if !hasDefaultID {
		def := t.defaultAccount()
		if hasDefault {
			def.IsDefault = false
		}
		accounts = append([]Account{def}, accounts...)
	} else if !hasDefault && len(accounts) > 0 {
		accounts[0].IsDefault = true
	}
	return accounts
}

// -----------------------------------------------------------------------------
// Envelopes
// -----------------------------------------------------------------------------

func (t *Twin) routeEnvelopes(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, accountID string, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodPost:
			t.handleCreateEnvelope(w, r, accountID)
		case http.MethodGet:
			t.handleListEnvelopes(w, r, accountID)
		default:
			writeDocuSignError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		}
	case 1:
		envID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetEnvelope(w, r, accountID, envID)
		case http.MethodPut:
			t.handleUpdateEnvelope(w, r, accountID, envID)
		default:
			writeDocuSignError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		}
	case 2:
		envID, sub := rest[0], rest[1]
		switch sub {
		case "recipients":
			switch r.Method {
			case http.MethodGet:
				t.handleGetRecipients(w, r, accountID, envID)
			case http.MethodPut:
				t.handleUpdateRecipients(w, r, accountID, envID)
			default:
				writeDocuSignError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
			}
		case "documents":
			if r.Method == http.MethodGet {
				t.handleListDocuments(w, r, accountID, envID)
				return
			}
			writeDocuSignError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		default:
			writeNotFound(w, "RESOURCE_NOT_FOUND", "The URL provided does not resolve to a resource.")
		}
	case 3:
		envID, sub, arg := rest[0], rest[1], rest[2]
		switch sub {
		case "documents":
			if r.Method == http.MethodGet {
				t.handleGetDocument(w, r, accountID, envID, arg)
				return
			}
			writeDocuSignError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		case "views":
			if arg == "recipient" && r.Method == http.MethodPost {
				t.handleCreateRecipientView(w, r, accountID, envID)
				return
			}
			writeNotFound(w, "RESOURCE_NOT_FOUND", "The URL provided does not resolve to a resource.")
		default:
			writeNotFound(w, "RESOURCE_NOT_FOUND", "The URL provided does not resolve to a resource.")
		}
	default:
		writeNotFound(w, "RESOURCE_NOT_FOUND", "The URL provided does not resolve to a resource.")
	}
}

func (t *Twin) handleCreateEnvelope(w http.ResponseWriter, r *http.Request, accountID string) {
	var req struct {
		EmailSubject  string         `json:"emailSubject"`
		EmailBlurb    string         `json:"emailBlurb"`
		Status        string         `json:"status"`
		TemplateID    string         `json:"templateId"`
		TemplateRoles []TemplateRole `json:"templateRoles"`
		Documents     []Document     `json:"documents"`
		Recipients    *Recipients    `json:"recipients"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeDocuSignError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "The request body is missing or improperly formatted.")
		return
	}

	status := strings.ToLower(strings.TrimSpace(req.Status))
	if status == "" {
		status = "created"
	}
	if status != "created" && status != "sent" {
		writeDocuSignError(w, http.StatusBadRequest, "INVALID_ENVELOPE_STATUS", fmt.Sprintf("Initial envelope status must be 'created' or 'sent', got %q.", req.Status))
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	envID := store.NewUUIDv7()
	now := store.NowUTC()

	emailSubject := strings.TrimSpace(req.EmailSubject)
	emailBlurb := strings.TrimSpace(req.EmailBlurb)
	docs := req.Documents
	recips := req.Recipients

	// If templateId is provided, merge defaults from the stored template.
	var tplDocSourceID string
	if tplID := strings.TrimSpace(req.TemplateID); tplID != "" {
		var stpl storedTemplate
		if err := t.repo.Get(ctx, recordKindTemplate, scopedKey(accountID, tplID), &stpl); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeNotFound(w, "TEMPLATE_NOT_FOUND", "The specified template was not found.")
				return
			}
			writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load template.")
			return
		}
		tpl := stpl.Template
		if emailSubject == "" {
			emailSubject = tpl.EmailSubject
		}
		if emailBlurb == "" {
			emailBlurb = tpl.EmailBlurb
		}
		if len(docs) == 0 && len(tpl.Documents) > 0 {
			tplDocSourceID = "tpl:" + tplID
			docs = make([]Document, len(tpl.Documents))
			copy(docs, tpl.Documents)
		}
		recips = mergeTemplateRecipients(tpl.Recipients, req.TemplateRoles, recips)
	}

	if emailSubject == "" {
		writeDocuSignError(w, http.StatusBadRequest, "ENVELOPE_IS_INCOMPLETE", "emailSubject is required.")
		return
	}

	normDocs, err := t.normalizeAndStoreEnvelopeDocsLocked(ctx, accountID, envID, tplDocSourceID, docs)
	if err != nil {
		writeDocuSignError(w, http.StatusBadRequest, "INVALID_DOCUMENT", err.Error())
		return
	}
	normRecips := normalizeRecipients(recips, status)

	env := Envelope{
		AccountID:             accountID,
		EnvelopeID:            envID,
		URI:                   "/envelopes/" + envID,
		Status:                status,
		StatusDateTime:        now,
		StatusChangedDateTime: now,
		CreatedDateTime:       now,
		LastModifiedDateTime:  now,
		EmailSubject:          emailSubject,
		EmailBlurb:            emailBlurb,
		TemplateID:            strings.TrimSpace(req.TemplateID),
		DocumentsURI:          "/envelopes/" + envID + "/documents",
		RecipientsURI:         "/envelopes/" + envID + "/recipients",
		EnvelopeDocuments:     normDocs,
		Recipients:            normRecips,
	}
	applyStatusTimestamp(&env, status, now)

	if err := t.repo.Put(ctx, recordKindEnvelope, scopedKey(accountID, envID), storedEnvelope{
		AccountID: accountID,
		Envelope:  env,
	}); err != nil {
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to persist envelope.")
		return
	}

	if status == "sent" {
		t.dispatchConnectEventLocked(ctx, accountID, "envelope-sent", env, "")
	}

	saasutil.WriteJSON(w, http.StatusCreated, EnvelopeSummary{
		EnvelopeID:     env.EnvelopeID,
		URI:            env.URI,
		StatusDateTime: env.StatusDateTime,
		Status:         env.Status,
	})
}

func (t *Twin) handleListEnvelopes(w http.ResponseWriter, r *http.Request, accountID string) {
	ctx := r.Context()
	q := r.URL.Query()

	statusFilter := make(map[string]bool)
	if rawStatus := strings.TrimSpace(q.Get("status")); rawStatus != "" {
		for _, part := range strings.Split(rawStatus, ",") {
			if s := strings.ToLower(strings.TrimSpace(part)); s != "" {
				statusFilter[s] = true
			}
		}
	}

	var fromTime *time.Time
	if rawFrom := strings.TrimSpace(q.Get("from_date")); rawFrom != "" {
		parsed, err := parseDocuSignTime(rawFrom)
		if err != nil {
			writeDocuSignError(w, http.StatusBadRequest, "INVALID_REQUEST_PARAMETER", "Invalid from_date timestamp.")
			return
		}
		fromTime = &parsed
	}

	var toTime *time.Time
	if rawTo := strings.TrimSpace(q.Get("to_date")); rawTo != "" {
		parsed, err := parseDocuSignTime(rawTo)
		if err != nil {
			writeDocuSignError(w, http.StatusBadRequest, "INVALID_REQUEST_PARAMETER", "Invalid to_date timestamp.")
			return
		}
		toTime = &parsed
	}

	envIDFilter := make(map[string]bool)
	if rawIDs := strings.TrimSpace(q.Get("envelope_ids")); rawIDs != "" {
		for _, id := range strings.Split(rawIDs, ",") {
			if id = strings.TrimSpace(id); id != "" {
				envIDFilter[id] = true
			}
		}
	}

	searchText := strings.ToLower(strings.TrimSpace(q.Get("search_text")))

	recs, err := t.repo.List(ctx, recordKindEnvelope)
	if err != nil {
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to list envelopes.")
		return
	}

	matched := make([]Envelope, 0, len(recs))
	for _, rec := range recs {
		var se storedEnvelope
		if err := json.Unmarshal(rec.Payload, &se); err != nil {
			continue
		}
		if se.AccountID != accountID {
			continue
		}
		env := se.Envelope
		if len(statusFilter) > 0 && !statusFilter[strings.ToLower(env.Status)] {
			continue
		}
		if len(envIDFilter) > 0 && !envIDFilter[env.EnvelopeID] {
			continue
		}
		if fromTime != nil {
			envTS, err := parseDocuSignTime(firstNonEmpty(env.LastModifiedDateTime, env.CreatedDateTime))
			if err == nil && envTS.Before(*fromTime) {
				continue
			}
		}
		if toTime != nil {
			envTS, err := parseDocuSignTime(firstNonEmpty(env.LastModifiedDateTime, env.CreatedDateTime))
			if err == nil && envTS.After(*toTime) {
				continue
			}
		}
		if searchText != "" && !envelopeMatchesSearch(env, searchText) {
			continue
		}
		matched = append(matched, env)
	}

	sort.Slice(matched, func(i, j int) bool {
		return matched[i].CreatedDateTime < matched[j].CreatedDateTime
	})

	startPos := saasutil.IntQuery(r, "start_position", 0, 100000)
	count := saasutil.IntQuery(r, "count", 100, 1000)
	page, _ := saasutil.PaginateSlice(matched, startPos, count)

	endPos := 0
	if len(page) > 0 {
		endPos = startPos + len(page) - 1
	}
	saasutil.WriteJSON(w, http.StatusOK, EnvelopesInformation{
		ResultSetSize: strconv.Itoa(len(page)),
		StartPosition: strconv.Itoa(startPos),
		EndPosition:   strconv.Itoa(endPos),
		TotalSetSize:  strconv.Itoa(len(matched)),
		Envelopes:     page,
	})
}

func (t *Twin) handleGetEnvelope(w http.ResponseWriter, r *http.Request, accountID, envID string) {
	var se storedEnvelope
	if err := t.repo.Get(r.Context(), recordKindEnvelope, scopedKey(accountID, envID), &se); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "ENVELOPE_DOES_NOT_EXIST", "The envelope specified either does not exist or you have no rights to it.")
			return
		}
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load envelope.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, se.Envelope)
}

func (t *Twin) handleUpdateEnvelope(w http.ResponseWriter, r *http.Request, accountID, envID string) {
	var req struct {
		Status       string `json:"status"`
		VoidedReason string `json:"voidedReason"`
		EmailSubject string `json:"emailSubject"`
		EmailBlurb   string `json:"emailBlurb"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeDocuSignError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "The request body is missing or improperly formatted.")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var se storedEnvelope
	if err := t.repo.Get(ctx, recordKindEnvelope, scopedKey(accountID, envID), &se); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "ENVELOPE_DOES_NOT_EXIST", "The envelope specified either does not exist or you have no rights to it.")
			return
		}
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load envelope.")
		return
	}

	env := se.Envelope
	now := store.NowUTC()

	if subj := strings.TrimSpace(req.EmailSubject); subj != "" {
		env.EmailSubject = subj
	}
	if req.EmailBlurb != "" {
		env.EmailBlurb = req.EmailBlurb
	}

	newStatus := strings.ToLower(strings.TrimSpace(req.Status))
	var webhookEvent string

	if newStatus != "" {
		if !validEnvelopeStatuses[newStatus] {
			writeDocuSignError(w, http.StatusBadRequest, "INVALID_ENVELOPE_STATUS", fmt.Sprintf("Unsupported envelope status %q.", req.Status))
			return
		}

		switch newStatus {
		case "voided":
			if env.Status == "completed" || env.Status == "voided" {
				writeDocuSignError(w, http.StatusBadRequest, "ENVELOPE_CANNOT_VOID_INVALID_STATE", fmt.Sprintf("Envelope in status %q cannot be voided.", env.Status))
				return
			}
			reason := strings.TrimSpace(req.VoidedReason)
			if reason == "" {
				writeDocuSignError(w, http.StatusBadRequest, "VOID_REASON_REQUIRED", "Voided reason is required when voiding an envelope.")
				return
			}
			env.VoidedReason = reason
			env.Status = "voided"
			applyStatusTimestamp(&env, "voided", now)
			webhookEvent = "envelope-voided"

		case "sent":
			if env.Status == "voided" || env.Status == "completed" || env.Status == "declined" {
				writeDocuSignError(w, http.StatusBadRequest, "ENVELOPE_INVALID_STATUS", fmt.Sprintf("Cannot transition envelope from %q to 'sent'.", env.Status))
				return
			}
			env.Status = "sent"
			applyStatusTimestamp(&env, "sent", now)
			if env.Recipients != nil {
				for i := range env.Recipients.Signers {
					if env.Recipients.Signers[i].Status == "" || env.Recipients.Signers[i].Status == "created" {
						env.Recipients.Signers[i].Status = "sent"
					}
				}
			}
			webhookEvent = "envelope-sent"

		case "delivered":
			env.Status = "delivered"
			applyStatusTimestamp(&env, "delivered", now)
			if env.Recipients != nil {
				for i := range env.Recipients.Signers {
					if env.Recipients.Signers[i].Status == "sent" || env.Recipients.Signers[i].Status == "created" {
						env.Recipients.Signers[i].Status = "delivered"
						env.Recipients.Signers[i].DeliveredDateTime = now
					}
				}
			}
			webhookEvent = "envelope-delivered"

		case "completed":
			env.Status = "completed"
			applyStatusTimestamp(&env, "completed", now)
			if env.Recipients != nil {
				for i := range env.Recipients.Signers {
					if env.Recipients.Signers[i].Status != "completed" {
						env.Recipients.Signers[i].Status = "completed"
						env.Recipients.Signers[i].SignedDateTime = now
					}
				}
			}
			webhookEvent = "envelope-completed"

		case "declined":
			env.Status = "declined"
			applyStatusTimestamp(&env, "declined", now)
			webhookEvent = "envelope-declined"

		case "created":
			env.Status = "created"
		}

		env.StatusDateTime = now
		env.StatusChangedDateTime = now
	}

	env.LastModifiedDateTime = now
	se.Envelope = env

	if err := t.repo.Put(ctx, recordKindEnvelope, scopedKey(accountID, envID), se); err != nil {
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to update envelope.")
		return
	}

	if webhookEvent != "" {
		t.dispatchConnectEventLocked(ctx, accountID, webhookEvent, env, "")
	}

	saasutil.WriteJSON(w, http.StatusOK, EnvelopeUpdateSummary{
		EnvelopeID:     env.EnvelopeID,
		Status:         env.Status,
		StatusDateTime: env.StatusDateTime,
		VoidedReason:   env.VoidedReason,
	})
}

func (t *Twin) handleGetRecipients(w http.ResponseWriter, r *http.Request, accountID, envID string) {
	var se storedEnvelope
	if err := t.repo.Get(r.Context(), recordKindEnvelope, scopedKey(accountID, envID), &se); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "ENVELOPE_DOES_NOT_EXIST", "The envelope specified either does not exist or you have no rights to it.")
			return
		}
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load envelope.")
		return
	}
	recips := se.Envelope.Recipients
	if recips == nil {
		recips = &Recipients{Signers: []Signer{}, RecipientCount: "0", CurrentRoutingOrder: "1"}
	}
	saasutil.WriteJSON(w, http.StatusOK, recips)
}

func (t *Twin) handleUpdateRecipients(w http.ResponseWriter, r *http.Request, accountID, envID string) {
	var req Recipients
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeDocuSignError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "The request body is missing or improperly formatted.")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var se storedEnvelope
	if err := t.repo.Get(ctx, recordKindEnvelope, scopedKey(accountID, envID), &se); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "ENVELOPE_DOES_NOT_EXIST", "The envelope specified either does not exist or you have no rights to it.")
			return
		}
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load envelope.")
		return
	}

	env := se.Envelope
	if env.Recipients == nil {
		env.Recipients = &Recipients{Signers: []Signer{}}
	}
	now := store.NowUTC()

	type pendingEvent struct {
		name        string
		recipientID string
	}
	eventsToFire := make([]pendingEvent, 0)
	updateResults := make([]RecipientUpdateResult, 0, len(req.Signers)+len(req.CarbonCopies))

	for _, upd := range req.Signers {
		if upd.Status != "" {
			st := strings.ToLower(strings.TrimSpace(upd.Status))
			if !validSignerStatuses[st] {
				writeDocuSignError(w, http.StatusBadRequest, "INVALID_REQUEST_PARAMETER", fmt.Sprintf("Unsupported recipient status %q.", upd.Status))
				return
			}
			upd.Status = st
		}

		idx := findSignerIndex(env.Recipients.Signers, upd.RecipientID, upd.Email)
		if idx < 0 {
			// Append new signer.
			newID := firstNonEmpty(upd.RecipientID, strconv.Itoa(len(env.Recipients.Signers)+1))
			s := Signer{
				RecipientID:     newID,
				RecipientIDGuid: firstNonEmpty(upd.RecipientIDGuid, store.NewUUIDv7()),
				Name:            upd.Name,
				Email:           upd.Email,
				RoutingOrder:    firstNonEmpty(upd.RoutingOrder, "1"),
				RoleName:        upd.RoleName,
				ClientUserID:    upd.ClientUserID,
				Status:          firstNonEmpty(upd.Status, env.Status),
				DeclinedReason:  upd.DeclinedReason,
				Tabs:            upd.Tabs,
			}
			applySignerStatusTimestamp(&s, s.Status, now)
			env.Recipients.Signers = append(env.Recipients.Signers, s)
			idx = len(env.Recipients.Signers) - 1
		} else {
			cur := &env.Recipients.Signers[idx]
			prevStatus := cur.Status
			if upd.Name != "" {
				cur.Name = upd.Name
			}
			if upd.Email != "" {
				cur.Email = upd.Email
			}
			if upd.RoutingOrder != "" {
				cur.RoutingOrder = upd.RoutingOrder
			}
			if upd.RoleName != "" {
				cur.RoleName = upd.RoleName
			}
			if upd.ClientUserID != "" {
				cur.ClientUserID = upd.ClientUserID
			}
			if upd.DeclinedReason != "" {
				cur.DeclinedReason = upd.DeclinedReason
			}
			if upd.Tabs != nil {
				cur.Tabs = upd.Tabs
			}
			if upd.Status != "" && upd.Status != prevStatus {
				cur.Status = upd.Status
				applySignerStatusTimestamp(cur, upd.Status, now)
				switch upd.Status {
				case "sent":
					eventsToFire = append(eventsToFire, pendingEvent{name: "recipient-sent", recipientID: cur.RecipientID})
				case "delivered":
					eventsToFire = append(eventsToFire, pendingEvent{name: "recipient-delivered", recipientID: cur.RecipientID})
				case "completed":
					eventsToFire = append(eventsToFire, pendingEvent{name: "recipient-completed", recipientID: cur.RecipientID})
				case "declined":
					eventsToFire = append(eventsToFire, pendingEvent{name: "recipient-declined", recipientID: cur.RecipientID})
				}
			}
		}
		s := env.Recipients.Signers[idx]
		updateResults = append(updateResults, RecipientUpdateResult{
			RecipientID:     s.RecipientID,
			RecipientIDGuid: s.RecipientIDGuid,
			Status:          s.Status,
		})
	}

	for _, upd := range req.CarbonCopies {
		idx := findCCIndex(env.Recipients.CarbonCopies, upd.RecipientID, upd.Email)
		if idx < 0 {
			newID := firstNonEmpty(upd.RecipientID, strconv.Itoa(len(env.Recipients.Signers)+len(env.Recipients.CarbonCopies)+1))
			cc := CarbonCopy{
				RecipientID:     newID,
				RecipientIDGuid: firstNonEmpty(upd.RecipientIDGuid, store.NewUUIDv7()),
				Name:            upd.Name,
				Email:           upd.Email,
				RoutingOrder:    firstNonEmpty(upd.RoutingOrder, "1"),
				RoleName:        upd.RoleName,
				Status:          firstNonEmpty(upd.Status, env.Status),
			}
			env.Recipients.CarbonCopies = append(env.Recipients.CarbonCopies, cc)
			idx = len(env.Recipients.CarbonCopies) - 1
		} else {
			cur := &env.Recipients.CarbonCopies[idx]
			if upd.Name != "" {
				cur.Name = upd.Name
			}
			if upd.Email != "" {
				cur.Email = upd.Email
			}
			if upd.RoutingOrder != "" {
				cur.RoutingOrder = upd.RoutingOrder
			}
			if upd.Status != "" {
				cur.Status = strings.ToLower(strings.TrimSpace(upd.Status))
			}
		}
		cc := env.Recipients.CarbonCopies[idx]
		updateResults = append(updateResults, RecipientUpdateResult{
			RecipientID:     cc.RecipientID,
			RecipientIDGuid: cc.RecipientIDGuid,
			Status:          cc.Status,
		})
	}

	env.Recipients.RecipientCount = strconv.Itoa(len(env.Recipients.Signers) + len(env.Recipients.CarbonCopies))

	// Auto-transition envelope when all signers complete or any signer declines.
	if len(env.Recipients.Signers) > 0 && env.Status != "voided" {
		allCompleted := true
		anyDeclined := false
		for _, s := range env.Recipients.Signers {
			if s.Status == "declined" {
				anyDeclined = true
			}
			if s.Status != "completed" {
				allCompleted = false
			}
		}
		if anyDeclined && env.Status != "declined" {
			env.Status = "declined"
			env.StatusDateTime = now
			env.StatusChangedDateTime = now
			applyStatusTimestamp(&env, "declined", now)
			eventsToFire = append(eventsToFire, pendingEvent{name: "envelope-declined"})
		} else if allCompleted && env.Status != "completed" {
			env.Status = "completed"
			env.StatusDateTime = now
			env.StatusChangedDateTime = now
			applyStatusTimestamp(&env, "completed", now)
			eventsToFire = append(eventsToFire, pendingEvent{name: "envelope-completed"})
		}
	}

	env.LastModifiedDateTime = now
	se.Envelope = env
	if err := t.repo.Put(ctx, recordKindEnvelope, scopedKey(accountID, envID), se); err != nil {
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to update recipients.")
		return
	}

	for _, ev := range eventsToFire {
		t.dispatchConnectEventLocked(ctx, accountID, ev.name, env, ev.recipientID)
	}

	saasutil.WriteJSON(w, http.StatusOK, RecipientsUpdateSummary{
		EnvelopeID:             env.EnvelopeID,
		EnvelopeStatus:         env.Status,
		RecipientUpdateResults: updateResults,
	})
}

func (t *Twin) handleListDocuments(w http.ResponseWriter, r *http.Request, accountID, envID string) {
	var se storedEnvelope
	if err := t.repo.Get(r.Context(), recordKindEnvelope, scopedKey(accountID, envID), &se); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "ENVELOPE_DOES_NOT_EXIST", "The envelope specified either does not exist or you have no rights to it.")
			return
		}
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load envelope.")
		return
	}
	docs := se.Envelope.EnvelopeDocuments
	if docs == nil {
		docs = []Document{}
	}
	saasutil.WriteJSON(w, http.StatusOK, EnvelopeDocumentsResult{
		EnvelopeID:        envID,
		EnvelopeDocuments: docs,
	})
}

func (t *Twin) handleGetDocument(w http.ResponseWriter, r *http.Request, accountID, envID, docID string) {
	ctx := r.Context()
	var se storedEnvelope
	if err := t.repo.Get(ctx, recordKindEnvelope, scopedKey(accountID, envID), &se); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "ENVELOPE_DOES_NOT_EXIST", "The envelope specified either does not exist or you have no rights to it.")
			return
		}
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load envelope.")
		return
	}

	// Support DocuSign special virtual document IDs: "combined" and "certificate".
	if strings.EqualFold(docID, "certificate") {
		certText := fmt.Sprintf("DocuSign Certificate of Completion\nEnvelope ID: %s\nSubject: %s\nStatus: %s\n", se.Envelope.EnvelopeID, se.Envelope.EmailSubject, se.Envelope.Status)
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=\"certificate-%s.pdf\"", envID))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(certText))
		return
	}

	if strings.EqualFold(docID, "combined") {
		var combined []byte
		for _, doc := range se.Envelope.EnvelopeDocuments {
			var blob documentBlob
			if err := t.repo.Get(ctx, recordKindDocBlob, docBlobKey(accountID, envID, doc.DocumentID), &blob); err == nil && blob.ContentBase64 != "" {
				if decoded, err := base64.StdEncoding.DecodeString(blob.ContentBase64); err == nil {
					combined = append(combined, decoded...)
				}
			}
		}
		if len(combined) == 0 {
			combined = []byte("%PDF-1.4\n% Simverse DocuSign Combined Envelope " + envID + "\n")
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=\"%s-combined.pdf\"", envID))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(combined)
		return
	}

	var matchedDoc *Document
	for i := range se.Envelope.EnvelopeDocuments {
		if se.Envelope.EnvelopeDocuments[i].DocumentID == docID {
			matchedDoc = &se.Envelope.EnvelopeDocuments[i]
			break
		}
	}
	if matchedDoc == nil {
		writeNotFound(w, "RESOURCE_NOT_FOUND", "The specified document was not found.")
		return
	}

	var content []byte
	var blob documentBlob
	if err := t.repo.Get(ctx, recordKindDocBlob, docBlobKey(accountID, envID, docID), &blob); err == nil && blob.ContentBase64 != "" {
		if decoded, err := base64.StdEncoding.DecodeString(blob.ContentBase64); err == nil {
			content = decoded
		}
	}
	if len(content) == 0 {
		content = []byte("%PDF-1.4\n% Simverse DocuSign Document " + matchedDoc.Name + "\n")
	}

	w.Header().Set("Content-Type", contentTypeForExtension(matchedDoc.FileExtension))
	w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=%q", matchedDoc.Name))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}

func (t *Twin) handleCreateRecipientView(w http.ResponseWriter, r *http.Request, accountID, envID string) {
	var req struct {
		ReturnURL            string `json:"returnUrl"`
		AuthenticationMethod string `json:"authenticationMethod"`
		Email                string `json:"email"`
		UserName             string `json:"userName"`
		ClientUserID         string `json:"clientUserId"`
		RecipientID          string `json:"recipientId"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeDocuSignError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "The request body is missing or improperly formatted.")
		return
	}
	if strings.TrimSpace(req.ReturnURL) == "" {
		writeDocuSignError(w, http.StatusBadRequest, "INVALID_REQUEST_PARAMETER", "returnUrl is required.")
		return
	}

	var se storedEnvelope
	if err := t.repo.Get(r.Context(), recordKindEnvelope, scopedKey(accountID, envID), &se); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "ENVELOPE_DOES_NOT_EXIST", "The envelope specified either does not exist or you have no rights to it.")
			return
		}
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load envelope.")
		return
	}
	env := se.Envelope
	if env.Status == "voided" || env.Status == "created" {
		writeDocuSignError(w, http.StatusBadRequest, "ENVELOPE_INVALID_STATUS", fmt.Sprintf("Cannot create recipient view for envelope in status %q.", env.Status))
		return
	}

	if env.Recipients == nil || len(env.Recipients.Signers) == 0 {
		writeDocuSignError(w, http.StatusBadRequest, "UNKNOWN_ENVELOPE_RECIPIENT", "The recipient you have identified is not a valid recipient of the specified envelope.")
		return
	}

	var matched *Signer
	for i := range env.Recipients.Signers {
		s := &env.Recipients.Signers[i]
		if req.RecipientID != "" && s.RecipientID != req.RecipientID {
			continue
		}
		if req.Email != "" && !strings.EqualFold(s.Email, req.Email) {
			continue
		}
		if req.ClientUserID != "" && s.ClientUserID != "" && s.ClientUserID != req.ClientUserID {
			continue
		}
		matched = s
		break
	}
	if matched == nil {
		writeDocuSignError(w, http.StatusBadRequest, "UNKNOWN_ENVELOPE_RECIPIENT", "The recipient you have identified is not a valid recipient of the specified envelope.")
		return
	}

	token := saasutil.RandomID("svsign_", 16)
	q := url.Values{}
	q.Set("envelopeId", envID)
	q.Set("recipientId", matched.RecipientID)
	q.Set("returnUrl", req.ReturnURL)
	viewURL := fmt.Sprintf("%s/Signing/MTRedeem/v1/%s?%s", t.demoBaseURI(), token, q.Encode())

	saasutil.WriteJSON(w, http.StatusCreated, ViewURL{URL: viewURL})
}

// -----------------------------------------------------------------------------
// Templates
// -----------------------------------------------------------------------------

func (t *Twin) routeTemplates(w http.ResponseWriter, r *http.Request, accountID string, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListTemplates(w, r, accountID)
		case http.MethodPost:
			t.handleCreateTemplate(w, r, accountID)
		default:
			writeDocuSignError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		}
	case 1:
		tplID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetTemplate(w, r, accountID, tplID)
		case http.MethodDelete:
			t.handleDeleteTemplate(w, r, accountID, tplID)
		default:
			writeDocuSignError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		}
	default:
		writeNotFound(w, "RESOURCE_NOT_FOUND", "The URL provided does not resolve to a resource.")
	}
}

func (t *Twin) handleCreateTemplate(w http.ResponseWriter, r *http.Request, accountID string) {
	var req struct {
		Name         string      `json:"name"`
		Description  string      `json:"description"`
		Shared       string      `json:"shared"`
		EmailSubject string      `json:"emailSubject"`
		EmailBlurb   string      `json:"emailBlurb"`
		Documents    []Document  `json:"documents"`
		Recipients   *Recipients `json:"recipients"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeDocuSignError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "The request body is missing or improperly formatted.")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeDocuSignError(w, http.StatusBadRequest, "INVALID_REQUEST_PARAMETER", "Template name is required.")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	tplID := store.NewUUIDv7()
	now := store.NowUTC()

	normDocs, err := t.normalizeAndStoreDocsLocked(ctx, accountID, "tpl:"+tplID, req.Documents, "/templates/"+tplID)
	if err != nil {
		writeDocuSignError(w, http.StatusBadRequest, "INVALID_DOCUMENT", err.Error())
		return
	}
	recips := normalizeRecipients(req.Recipients, "created")

	tpl := Template{
		TemplateID:   tplID,
		Name:         strings.TrimSpace(req.Name),
		Description:  strings.TrimSpace(req.Description),
		URI:          "/templates/" + tplID,
		Shared:       firstNonEmpty(req.Shared, "true"),
		Created:      now,
		LastModified: now,
		EmailSubject: firstNonEmpty(strings.TrimSpace(req.EmailSubject), strings.TrimSpace(req.Name)),
		EmailBlurb:   strings.TrimSpace(req.EmailBlurb),
		Documents:    normDocs,
		Recipients:   recips,
	}

	if err := t.repo.Put(ctx, recordKindTemplate, scopedKey(accountID, tplID), storedTemplate{
		AccountID: accountID,
		Template:  tpl,
	}); err != nil {
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to create template.")
		return
	}

	saasutil.WriteJSON(w, http.StatusCreated, TemplateSummary{
		TemplateID: tpl.TemplateID,
		Name:       tpl.Name,
		URI:        tpl.URI,
	})
}

func (t *Twin) handleListTemplates(w http.ResponseWriter, r *http.Request, accountID string) {
	recs, err := t.repo.List(r.Context(), recordKindTemplate)
	if err != nil {
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to list templates.")
		return
	}
	searchText := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("search_text")))

	matched := make([]Template, 0, len(recs))
	for _, rec := range recs {
		var stpl storedTemplate
		if err := json.Unmarshal(rec.Payload, &stpl); err != nil {
			continue
		}
		if stpl.AccountID != accountID {
			continue
		}
		tpl := stpl.Template
		if searchText != "" {
			hay := strings.ToLower(tpl.Name + " " + tpl.Description + " " + tpl.EmailSubject + " " + tpl.TemplateID)
			if !strings.Contains(hay, searchText) {
				continue
			}
		}
		matched = append(matched, tpl)
	}

	startPos := saasutil.IntQuery(r, "start_position", 0, 100000)
	count := saasutil.IntQuery(r, "count", 100, 1000)
	page, _ := saasutil.PaginateSlice(matched, startPos, count)

	endPos := 0
	if len(page) > 0 {
		endPos = startPos + len(page) - 1
	}
	saasutil.WriteJSON(w, http.StatusOK, EnvelopeTemplateResults{
		ResultSetSize:     strconv.Itoa(len(page)),
		StartPosition:     strconv.Itoa(startPos),
		EndPosition:       strconv.Itoa(endPos),
		TotalSetSize:      strconv.Itoa(len(matched)),
		EnvelopeTemplates: page,
	})
}

func (t *Twin) handleGetTemplate(w http.ResponseWriter, r *http.Request, accountID, tplID string) {
	var stpl storedTemplate
	if err := t.repo.Get(r.Context(), recordKindTemplate, scopedKey(accountID, tplID), &stpl); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "TEMPLATE_NOT_FOUND", "The specified template was not found.")
			return
		}
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load template.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, stpl.Template)
}

func (t *Twin) handleDeleteTemplate(w http.ResponseWriter, r *http.Request, accountID, tplID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	deleted, err := t.repo.Delete(r.Context(), recordKindTemplate, scopedKey(accountID, tplID))
	if err != nil {
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to delete template.")
		return
	}
	if !deleted {
		writeNotFound(w, "TEMPLATE_NOT_FOUND", "The specified template was not found.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"templateId": tplID, "deleted": true})
}

// -----------------------------------------------------------------------------
// Connect Webhooks
// -----------------------------------------------------------------------------

func (t *Twin) routeConnect(w http.ResponseWriter, r *http.Request, accountID string, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListConnect(w, r, accountID)
		case http.MethodPost:
			t.handleCreateConnect(w, r, accountID)
		case http.MethodDelete:
			// Support optional DELETE /connect?connectId=... or JSON body {"connectId": "..."}
			cid := strings.TrimSpace(r.URL.Query().Get("connectId"))
			if cid == "" {
				var body struct {
					ConnectID string `json:"connectId"`
				}
				_ = saasutil.DecodeJSON(r, &body)
				cid = strings.TrimSpace(body.ConnectID)
			}
			if cid == "" {
				writeDocuSignError(w, http.StatusBadRequest, "INVALID_REQUEST_PARAMETER", "connectId is required.")
				return
			}
			t.handleDeleteConnect(w, r, accountID, cid)
		default:
			writeDocuSignError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		}
	case 1:
		cid := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetConnect(w, r, accountID, cid)
		case http.MethodDelete:
			t.handleDeleteConnect(w, r, accountID, cid)
		default:
			writeDocuSignError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		}
	default:
		writeNotFound(w, "RESOURCE_NOT_FOUND", "The URL provided does not resolve to a resource.")
	}
}

func (t *Twin) handleListConnect(w http.ResponseWriter, r *http.Request, accountID string) {
	recs, err := t.repo.List(r.Context(), recordKindConnect)
	if err != nil {
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to list Connect configurations.")
		return
	}
	configs := make([]ConnectConfiguration, 0, len(recs))
	for _, rec := range recs {
		var sc storedConnect
		if err := json.Unmarshal(rec.Payload, &sc); err != nil {
			continue
		}
		if sc.AccountID != accountID {
			continue
		}
		configs = append(configs, sc.Config)
	}
	saasutil.WriteJSON(w, http.StatusOK, ConnectConfigResults{
		TotalRecords:   strconv.Itoa(len(configs)),
		Configurations: configs,
	})
}

func (t *Twin) handleCreateConnect(w http.ResponseWriter, r *http.Request, accountID string) {
	var req struct {
		Name                 string   `json:"name"`
		ConfigurationType    string   `json:"configurationType"`
		URLToPublishTo       string   `json:"urlToPublishTo"`
		URL                  string   `json:"url"`
		AllowEnvelopePublish string   `json:"allowEnvelopePublish"`
		EnableLog            string   `json:"enableLog"`
		IncludeHMAC          string   `json:"includeHMAC"`
		DeliveryMode         string   `json:"deliveryMode"`
		AllUsers             string   `json:"allUsers"`
		Events               []string `json:"events"`
		EnvelopeEvents       []string `json:"envelopeEvents"`
		RecipientEvents      []string `json:"recipientEvents"`
		HMACSecret           string   `json:"hmacSecret"`
		SigningKey           string   `json:"signingKey"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeDocuSignError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "The request body is missing or improperly formatted.")
		return
	}

	targetURL := firstNonEmpty(req.URLToPublishTo, req.URL)
	if targetURL == "" {
		writeDocuSignError(w, http.StatusBadRequest, "INVALID_REQUEST_PARAMETER", "urlToPublishTo is required.")
		return
	}

	events := make([]string, 0, len(req.Events)+len(req.EnvelopeEvents)+len(req.RecipientEvents))
	for _, ev := range req.Events {
		if s := strings.ToLower(strings.TrimSpace(ev)); s != "" {
			events = append(events, s)
		}
	}
	for _, ev := range req.EnvelopeEvents {
		if s := strings.ToLower(strings.TrimSpace(ev)); s != "" {
			if !strings.HasPrefix(s, "envelope-") && s != "*" {
				s = "envelope-" + s
			}
			events = append(events, s)
		}
	}
	for _, ev := range req.RecipientEvents {
		if s := strings.ToLower(strings.TrimSpace(ev)); s != "" {
			if !strings.HasPrefix(s, "recipient-") && s != "*" {
				s = "recipient-" + s
			}
			events = append(events, s)
		}
	}
	if len(events) == 0 {
		events = append([]string(nil), defaultConnectEvents...)
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	cid := store.NewUUIDv7()
	cfg := ConnectConfiguration{
		ConnectID:            cid,
		ConfigurationType:    firstNonEmpty(req.ConfigurationType, "custom"),
		Name:                 firstNonEmpty(req.Name, "Connect "+cid),
		URLToPublishTo:       targetURL,
		AllowEnvelopePublish: firstNonEmpty(req.AllowEnvelopePublish, "true"),
		EnableLog:            firstNonEmpty(req.EnableLog, "true"),
		IncludeHMAC:          firstNonEmpty(req.IncludeHMAC, "true"),
		DeliveryMode:         firstNonEmpty(req.DeliveryMode, "SIM"),
		AllUsers:             firstNonEmpty(req.AllUsers, "true"),
		Events:               events,
		HMACSecret:           firstNonEmpty(req.HMACSecret, req.SigningKey, DefaultConnectHMACSecret),
		CreatedDateTime:      store.NowUTC(),
	}

	if err := t.repo.Put(ctx, recordKindConnect, scopedKey(accountID, cid), storedConnect{
		AccountID: accountID,
		Config:    cfg,
	}); err != nil {
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to create Connect configuration.")
		return
	}

	saasutil.WriteJSON(w, http.StatusCreated, cfg)
}

func (t *Twin) handleGetConnect(w http.ResponseWriter, r *http.Request, accountID, cid string) {
	var sc storedConnect
	if err := t.repo.Get(r.Context(), recordKindConnect, scopedKey(accountID, cid), &sc); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "CONNECT_CONFIGURATION_NOT_FOUND", "The specified Connect configuration was not found.")
			return
		}
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load Connect configuration.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sc.Config)
}

func (t *Twin) handleDeleteConnect(w http.ResponseWriter, r *http.Request, accountID, cid string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	deleted, err := t.repo.Delete(r.Context(), recordKindConnect, scopedKey(accountID, cid))
	if err != nil {
		writeDocuSignError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to delete Connect configuration.")
		return
	}
	if !deleted {
		writeNotFound(w, "CONNECT_CONFIGURATION_NOT_FOUND", "The specified Connect configuration was not found.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"connectId": cid, "deleted": true})
}

func (t *Twin) dispatchConnectEventLocked(ctx context.Context, accountID, eventName string, env Envelope, recipientID string) {
	recs, err := t.repo.List(ctx, recordKindConnect)
	if err != nil || len(recs) == 0 {
		return
	}
	now := store.NowUTC()
	for _, rec := range recs {
		var sc storedConnect
		if err := json.Unmarshal(rec.Payload, &sc); err != nil {
			continue
		}
		if sc.AccountID != accountID {
			continue
		}
		cfg := sc.Config
		if strings.EqualFold(cfg.AllowEnvelopePublish, "false") || strings.TrimSpace(cfg.URLToPublishTo) == "" {
			continue
		}
		if !connectMatchesEvent(cfg.Events, eventName) {
			continue
		}

		payloadObj := ConnectWebhookPayload{
			Event:             eventName,
			APIVersion:        "v2.1",
			URI:               fmt.Sprintf("/restapi/v2.1/accounts/%s/envelopes/%s", accountID, env.EnvelopeID),
			RetryCount:        0,
			ConfigurationID:   cfg.ConnectID,
			GeneratedDateTime: now,
			Data: ConnectWebhookData{
				AccountID:       accountID,
				UserID:          DefaultUserID,
				EnvelopeID:      env.EnvelopeID,
				RecipientID:     recipientID,
				EnvelopeSummary: env,
			},
		}
		payloadBytes, err := json.Marshal(payloadObj)
		if err != nil {
			continue
		}

		headers := map[string]string{
			"X-DocuSign-Event":      eventName,
			"X-DocuSign-Account-Id": accountID,
		}
		if !strings.EqualFold(cfg.IncludeHMAC, "false") {
			secret := firstNonEmpty(cfg.HMACSecret, DefaultConnectHMACSecret)
			headers["X-DocuSign-Signature-1"] = saasutil.HMACSHA256Base64(secret, payloadBytes)
		}
		t.webhooks.DispatchAsync(cfg.ConnectID, eventName, cfg.URLToPublishTo, payloadBytes, headers)
	}
}

// -----------------------------------------------------------------------------
// Internal Helpers
// -----------------------------------------------------------------------------

func scopedKey(accountID, id string) string {
	return accountID + ":" + id
}

func docBlobKey(accountID, ownerID, docID string) string {
	return accountID + ":" + ownerID + ":" + docID
}

func (t *Twin) normalizeAndStoreEnvelopeDocsLocked(ctx context.Context, accountID, envID, tplDocSourceID string, docs []Document) ([]Document, error) {
	if len(docs) == 0 {
		return []Document{}, nil
	}
	out := make([]Document, 0, len(docs))
	for i, d := range docs {
		docID := firstNonEmpty(strings.TrimSpace(d.DocumentID), strconv.Itoa(i+1))
		ext := firstNonEmpty(strings.TrimSpace(d.FileExtension), inferExtension(d.Name))
		name := firstNonEmpty(strings.TrimSpace(d.Name), "document-"+docID+"."+ext)

		b64 := strings.TrimSpace(d.DocumentBase64)
		if b64 != "" {
			if _, err := base64.StdEncoding.DecodeString(b64); err != nil {
				return nil, fmt.Errorf("document %q has invalid base64 content", docID)
			}
		} else if tplDocSourceID != "" {
			// Copy content from template document blob if available.
			var tplBlob documentBlob
			if err := t.repo.Get(ctx, recordKindDocBlob, docBlobKey(accountID, tplDocSourceID, docID), &tplBlob); err == nil {
				b64 = tplBlob.ContentBase64
			}
		}
		if b64 == "" {
			b64 = base64.StdEncoding.EncodeToString([]byte("%PDF-1.4\n% Simverse DocuSign Document: " + name + "\n"))
		}

		blob := documentBlob{
			DocumentID:    docID,
			Name:          name,
			FileExtension: ext,
			ContentBase64: b64,
		}
		if err := t.repo.Put(ctx, recordKindDocBlob, docBlobKey(accountID, envID, docID), blob); err != nil {
			return nil, err
		}

		out = append(out, Document{
			DocumentID:    docID,
			Name:          name,
			FileExtension: ext,
			URI:           "/envelopes/" + envID + "/documents/" + docID,
			Order:         firstNonEmpty(d.Order, strconv.Itoa(i+1)),
			Pages:         firstNonEmpty(d.Pages, "1"),
			Type:          firstNonEmpty(d.Type, "content"),
		})
	}
	return out, nil
}

func (t *Twin) normalizeAndStoreDocsLocked(ctx context.Context, accountID, ownerID string, docs []Document, uriPrefix string) ([]Document, error) {
	if len(docs) == 0 {
		return []Document{}, nil
	}
	out := make([]Document, 0, len(docs))
	for i, d := range docs {
		docID := firstNonEmpty(strings.TrimSpace(d.DocumentID), strconv.Itoa(i+1))
		ext := firstNonEmpty(strings.TrimSpace(d.FileExtension), inferExtension(d.Name))
		name := firstNonEmpty(strings.TrimSpace(d.Name), "document-"+docID+"."+ext)

		b64 := strings.TrimSpace(d.DocumentBase64)
		if b64 != "" {
			if _, err := base64.StdEncoding.DecodeString(b64); err != nil {
				return nil, fmt.Errorf("document %q has invalid base64 content", docID)
			}
		} else {
			b64 = base64.StdEncoding.EncodeToString([]byte("%PDF-1.4\n% Simverse DocuSign Document: " + name + "\n"))
		}
		blob := documentBlob{
			DocumentID:    docID,
			Name:          name,
			FileExtension: ext,
			ContentBase64: b64,
		}
		if err := t.repo.Put(ctx, recordKindDocBlob, docBlobKey(accountID, ownerID, docID), blob); err != nil {
			return nil, err
		}
		out = append(out, Document{
			DocumentID:    docID,
			Name:          name,
			FileExtension: ext,
			URI:           uriPrefix + "/documents/" + docID,
			Order:         firstNonEmpty(d.Order, strconv.Itoa(i+1)),
			Pages:         firstNonEmpty(d.Pages, "1"),
			Type:          firstNonEmpty(d.Type, "content"),
		})
	}
	return out, nil
}

func mergeTemplateRecipients(tplRecips *Recipients, roles []TemplateRole, explicit *Recipients) *Recipients {
	if explicit != nil && (len(explicit.Signers) > 0 || len(explicit.CarbonCopies) > 0) {
		return explicit
	}
	out := &Recipients{Signers: []Signer{}}
	roleMap := make(map[string]TemplateRole, len(roles))
	for _, role := range roles {
		if key := strings.ToLower(strings.TrimSpace(role.RoleName)); key != "" {
			roleMap[key] = role
		}
	}
	usedRoles := make(map[string]bool)

	if tplRecips != nil {
		for _, s := range tplRecips.Signers {
			copied := s
			if key := strings.ToLower(strings.TrimSpace(s.RoleName)); key != "" {
				if tr, ok := roleMap[key]; ok {
					copied.Name = firstNonEmpty(tr.Name, copied.Name)
					copied.Email = firstNonEmpty(tr.Email, copied.Email)
					copied.ClientUserID = firstNonEmpty(tr.ClientUserID, copied.ClientUserID)
					copied.RoutingOrder = firstNonEmpty(tr.RoutingOrder, copied.RoutingOrder)
					if tr.Tabs != nil {
						copied.Tabs = tr.Tabs
					}
					usedRoles[key] = true
				}
			}
			out.Signers = append(out.Signers, copied)
		}
		for _, cc := range tplRecips.CarbonCopies {
			copied := cc
			if key := strings.ToLower(strings.TrimSpace(cc.RoleName)); key != "" {
				if tr, ok := roleMap[key]; ok {
					copied.Name = firstNonEmpty(tr.Name, copied.Name)
					copied.Email = firstNonEmpty(tr.Email, copied.Email)
					copied.RoutingOrder = firstNonEmpty(tr.RoutingOrder, copied.RoutingOrder)
					usedRoles[key] = true
				}
			}
			out.CarbonCopies = append(out.CarbonCopies, copied)
		}
	}
	for _, tr := range roles {
		key := strings.ToLower(strings.TrimSpace(tr.RoleName))
		if usedRoles[key] {
			continue
		}
		out.Signers = append(out.Signers, Signer{
			Name:         tr.Name,
			Email:        tr.Email,
			RoleName:     tr.RoleName,
			ClientUserID: tr.ClientUserID,
			RoutingOrder: firstNonEmpty(tr.RoutingOrder, "1"),
			Tabs:         tr.Tabs,
		})
	}
	return out
}

func normalizeRecipients(in *Recipients, envStatus string) *Recipients {
	out := &Recipients{
		Signers:             []Signer{},
		CurrentRoutingOrder: "1",
	}
	if in == nil {
		out.RecipientCount = "0"
		return out
	}
	defaultStatus := "created"
	if envStatus == "sent" || envStatus == "delivered" || envStatus == "completed" {
		defaultStatus = envStatus
	}
	for i, s := range in.Signers {
		s.RecipientID = firstNonEmpty(strings.TrimSpace(s.RecipientID), strconv.Itoa(i+1))
		s.RecipientIDGuid = firstNonEmpty(strings.TrimSpace(s.RecipientIDGuid), store.NewUUIDv7())
		s.RoutingOrder = firstNonEmpty(strings.TrimSpace(s.RoutingOrder), "1")
		s.Status = firstNonEmpty(strings.ToLower(strings.TrimSpace(s.Status)), defaultStatus)
		out.Signers = append(out.Signers, s)
	}
	for i, cc := range in.CarbonCopies {
		cc.RecipientID = firstNonEmpty(strings.TrimSpace(cc.RecipientID), strconv.Itoa(len(out.Signers)+i+1))
		cc.RecipientIDGuid = firstNonEmpty(strings.TrimSpace(cc.RecipientIDGuid), store.NewUUIDv7())
		cc.RoutingOrder = firstNonEmpty(strings.TrimSpace(cc.RoutingOrder), "1")
		cc.Status = firstNonEmpty(strings.ToLower(strings.TrimSpace(cc.Status)), defaultStatus)
		out.CarbonCopies = append(out.CarbonCopies, cc)
	}
	out.RecipientCount = strconv.Itoa(len(out.Signers) + len(out.CarbonCopies))
	return out
}

func applyStatusTimestamp(env *Envelope, status, now string) {
	switch status {
	case "sent":
		if env.SentDateTime == "" {
			env.SentDateTime = now
		}
	case "delivered":
		if env.SentDateTime == "" {
			env.SentDateTime = now
		}
		env.DeliveredDateTime = now
	case "completed":
		if env.SentDateTime == "" {
			env.SentDateTime = now
		}
		env.CompletedDateTime = now
	case "declined":
		env.DeclinedDateTime = now
	case "voided":
		env.VoidedDateTime = now
	}
}

func applySignerStatusTimestamp(s *Signer, status, now string) {
	switch status {
	case "delivered":
		s.DeliveredDateTime = now
	case "completed":
		s.SignedDateTime = now
	case "declined":
		s.DeclinedDateTime = now
	}
}

func findSignerIndex(signers []Signer, recipientID, email string) int {
	if recipientID != "" {
		for i, s := range signers {
			if s.RecipientID == recipientID {
				return i
			}
		}
	}
	if email != "" {
		for i, s := range signers {
			if strings.EqualFold(s.Email, email) {
				return i
			}
		}
	}
	return -1
}

func findCCIndex(ccs []CarbonCopy, recipientID, email string) int {
	if recipientID != "" {
		for i, c := range ccs {
			if c.RecipientID == recipientID {
				return i
			}
		}
	}
	if email != "" {
		for i, c := range ccs {
			if strings.EqualFold(c.Email, email) {
				return i
			}
		}
	}
	return -1
}

func connectMatchesEvent(subscribed []string, eventName string) bool {
	if len(subscribed) == 0 {
		return true
	}
	want := strings.ToLower(strings.TrimSpace(eventName))
	for _, ev := range subscribed {
		s := strings.ToLower(strings.TrimSpace(ev))
		if s == "*" || s == "all" || s == want {
			return true
		}
	}
	return false
}

func envelopeMatchesSearch(env Envelope, needle string) bool {
	if strings.Contains(strings.ToLower(env.EmailSubject), needle) ||
		strings.Contains(strings.ToLower(env.EmailBlurb), needle) ||
		strings.Contains(strings.ToLower(env.EnvelopeID), needle) {
		return true
	}
	for _, doc := range env.EnvelopeDocuments {
		if strings.Contains(strings.ToLower(doc.Name), needle) {
			return true
		}
	}
	if env.Recipients != nil {
		for _, s := range env.Recipients.Signers {
			if strings.Contains(strings.ToLower(s.Name), needle) || strings.Contains(strings.ToLower(s.Email), needle) {
				return true
			}
		}
		for _, cc := range env.Recipients.CarbonCopies {
			if strings.Contains(strings.ToLower(cc.Name), needle) || strings.Contains(strings.ToLower(cc.Email), needle) {
				return true
			}
		}
	}
	return false
}

func parseDocuSignTime(raw string) (time.Time, error) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if ts, err := time.Parse(layout, raw); err == nil {
			return ts.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q", raw)
}

func inferExtension(name string) string {
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(strings.TrimSpace(name))), ".")
	if ext == "" {
		return "pdf"
	}
	return ext
}

func contentTypeForExtension(ext string) string {
	switch strings.ToLower(strings.TrimSpace(ext)) {
	case "pdf":
		return "application/pdf"
	case "txt":
		return "text/plain; charset=utf-8"
	case "html", "htm":
		return "text/html; charset=utf-8"
	case "docx":
		return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	case "png":
		return "image/png"
	case "jpg", "jpeg":
		return "image/jpeg"
	default:
		return "application/octet-stream"
	}
}

func splitName(full string) (string, string) {
	parts := strings.Fields(strings.TrimSpace(full))
	if len(parts) == 0 {
		return "Simverse", "Admin"
	}
	if len(parts) == 1 {
		return parts[0], ""
	}
	return parts[0], strings.Join(parts[1:], " ")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

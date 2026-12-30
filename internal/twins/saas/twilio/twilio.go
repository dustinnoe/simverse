package twilio

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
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

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

const (
	// DefaultAccountSID is the built-in default Twilio Account SID.
	DefaultAccountSID = "AC00000000000000000000000000000001"
	// DefaultAuthToken is the built-in default Twilio Account Auth Token.
	DefaultAuthToken = "simverse_twilio_auth_token"
	// DefaultAPIKeySID is the built-in default Twilio API Key SID.
	DefaultAPIKeySID = "SK00000000000000000000000000000001"
	// DefaultAPIKeySecret is the built-in default Twilio API Key Secret.
	DefaultAPIKeySecret = "simverse_twilio_api_secret"

	// APIVersion is the Twilio REST API version for Programmable Messaging, Voice, and Numbers.
	APIVersion = "2010-04-01"

	kindAccount       = "account"
	kindMessage       = "message"
	kindCall          = "call"
	kindPhoneNumber   = "incoming_phone_number"
	kindVerifyService = "verify_service"
	kindVerification  = "verification"
)

// Twin implements the high-fidelity Twilio SaaS twin covering Programmable Messaging,
// Programmable Voice, Incoming Phone Numbers, Accounts, and Verify v2 APIs
// across twilio.<tld>, api.twilio.<tld>, and verify.twilio.<tld>.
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
			ID:       "default-twilio-account-token",
			Kind:     saasutil.AuthKindBasic,
			Username: DefaultAccountSID,
			Password: DefaultAuthToken,
			Token:    DefaultAuthToken,
			Owner:    DefaultAccountSID,
			TenantID: DefaultAccountSID,
		},
		{
			ID:       "default-twilio-api-key",
			Kind:     saasutil.AuthKindAPIKey,
			Username: DefaultAPIKeySID,
			Password: DefaultAPIKeySecret,
			Key:      DefaultAPIKeySID,
			Token:    DefaultAPIKeySecret,
			Owner:    DefaultAccountSID,
			TenantID: DefaultAccountSID,
		},
	}
}

// New creates a new Twilio SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("twilio")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "twilio" }

// Hostnames returns the virtual hostnames routed to the Twilio twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"twilio." + t.tld,
		"api.twilio." + t.tld,
		"verify.twilio." + t.tld,
	}
}

// Handler returns the HTTP handler for the Twilio twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Twilio records, returning the twin to built-in defaults.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// AuthStore exposes the twin's credential store for testing and administration.
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth
}

func (t *Twin) defaultAccount() Account {
	ts := "Mon, 01 Jan 2024 00:00:00 +0000"
	return Account{
		SID:             DefaultAccountSID,
		FriendlyName:    "Simverse Twilio Account",
		Status:          "active",
		Type:            "Full",
		OwnerAccountSID: DefaultAccountSID,
		AuthToken:       DefaultAuthToken,
		DateCreated:     ts,
		DateUpdated:     ts,
		URI:             accountURI(DefaultAccountSID),
		SubresourceURIs: accountSubresourceURIs(DefaultAccountSID),
	}
}

func accountURI(sid string) string {
	return fmt.Sprintf("/%s/Accounts/%s.json", APIVersion, sid)
}

func accountSubresourceURIs(sid string) map[string]string {
	base := fmt.Sprintf("/%s/Accounts/%s", APIVersion, sid)
	return map[string]string{
		"messages":               base + "/Messages.json",
		"calls":                  base + "/Calls.json",
		"incoming_phone_numbers": base + "/IncomingPhoneNumbers.json",
	}
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Twilio-Request-Id", saasutil.RandomID("RQ", 16))

	// Unauthenticated root health probe only.
	if r.URL.Path == "/" && r.Method == http.MethodGet {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"service":     "simverse-twilio",
			"status":      "ok",
			"api_version": APIVersion,
		})
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	cred, ok := t.authenticate(r)
	if !ok {
		writeTwilioAuthError(w)
		return
	}

	t.route(w, r, cred)
}

// authenticate enforces Twilio's documented HTTP Basic Auth ONLY:
// 1. AccountSid:AuthToken
// 2. ApiKeySid:ApiKeySecret
// Bearer tokens and other schemes are rejected with HTTP 401.
func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	scheme, _ := saasutil.ParseAuthHeader(r)
	if !strings.EqualFold(scheme, "Basic") {
		return saasutil.Credential{}, false
	}
	user, pass, ok := saasutil.ExtractBasic(r)
	if !ok || strings.TrimSpace(user) == "" || strings.TrimSpace(pass) == "" {
		return saasutil.Credential{}, false
	}
	cred, valid := t.auth.ValidateBasic(r.Context(), user, pass, false, false)
	if valid {
		return cred, true
	}
	// If ValidateBasic matched a revoked or expired credential, do not fall through.
	if cred.ID != "" {
		return cred, false
	}
	return t.auth.ValidateKeyPair(r.Context(), user, pass)
}

func writeTwilioAuthError(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="Twilio API"`)
	saasutil.WriteJSON(w, http.StatusUnauthorized, TwilioError{
		Code:     20003,
		Message:  "Authenticate",
		MoreInfo: "https://www.twilio.com/docs/errors/20003",
		Status:   http.StatusUnauthorized,
	})
}

func writeTwilioError(w http.ResponseWriter, status, code int, message string) {
	saasutil.WriteJSON(w, status, TwilioError{
		Code:     code,
		Message:  message,
		MoreInfo: fmt.Sprintf("https://www.twilio.com/docs/errors/%d", code),
		Status:   status,
	})
}

func (t *Twin) route(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	path := strings.TrimSuffix(r.URL.Path, "/")

	if strings.HasPrefix(path, "/2010-04-01/") {
		rel := strings.TrimPrefix(path, "/2010-04-01/")
		parts := strings.Split(rel, "/")
		// Strip optional .json suffix on the final segment (Twilio standard).
		if len(parts) > 0 {
			parts[len(parts)-1] = strings.TrimSuffix(parts[len(parts)-1], ".json")
		}
		if len(parts) >= 1 && parts[0] == "Accounts" {
			t.routeAccounts(w, r, parts[1:], cred)
			return
		}
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}

	if strings.HasPrefix(path, "/v2/") {
		rel := strings.TrimPrefix(path, "/v2/")
		parts := strings.Split(rel, "/")
		if len(parts) >= 1 && parts[0] == "Services" {
			t.routeVerifyServices(w, r, parts[1:], cred)
			return
		}
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}

	writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
}

// ComputeTwilioSignature computes Twilio's documented X-Twilio-Signature value:
// Base64(HMAC-SHA1(authToken, targetURL + sorted(key + value)...)).
func ComputeTwilioSignature(targetURL string, params url.Values, authToken string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	b.WriteString(targetURL)
	for _, k := range keys {
		vals := params[k]
		if len(vals) == 0 {
			b.WriteString(k)
			continue
		}
		sortedVals := append([]string(nil), vals...)
		sort.Strings(sortedVals)
		for _, v := range sortedVals {
			b.WriteString(k)
			b.WriteString(v)
		}
	}

	mac := hmac.New(sha1.New, []byte(authToken))
	_, _ = mac.Write([]byte(b.String()))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func (t *Twin) dispatchStatusCallback(ctx context.Context, hookID, event, accountSID, callbackURL string, params url.Values) {
	if strings.TrimSpace(callbackURL) == "" {
		return
	}
	authToken := DefaultAuthToken
	if acc, ok := t.getAccount(ctx, accountSID); ok && acc.AuthToken != "" {
		authToken = acc.AuthToken
	}
	sig := ComputeTwilioSignature(callbackURL, params, authToken)
	headers := map[string]string{
		"Content-Type":       "application/x-www-form-urlencoded",
		"X-Twilio-Signature": sig,
		"User-Agent":         "TwilioProxy/1.1",
	}
	t.webhooks.DispatchAsync(hookID, event, callbackURL, []byte(params.Encode()), headers)
}

func (t *Twin) getAccount(ctx context.Context, sid string) (Account, bool) {
	var acc Account
	if err := t.repo.Get(ctx, kindAccount, sid, &acc); err == nil {
		return acc, true
	}
	if sid == DefaultAccountSID {
		return t.defaultAccount(), true
	}
	return Account{}, false
}

func (t *Twin) listAccounts(ctx context.Context) ([]Account, error) {
	recs, err := t.repo.List(ctx, kindAccount)
	if err != nil {
		return nil, err
	}
	seenDefault := false
	out := make([]Account, 0, len(recs)+1)
	for _, rec := range recs {
		var acc Account
		if err := json.Unmarshal(rec.Payload, &acc); err != nil {
			continue
		}
		if acc.SID == DefaultAccountSID {
			seenDefault = true
		}
		out = append(out, acc)
	}
	if !seenDefault {
		out = append([]Account{t.defaultAccount()}, out...)
	}
	return out, nil
}

func (t *Twin) resolveAccountSID(cred saasutil.Credential) string {
	if strings.HasPrefix(cred.TenantID, "AC") {
		return cred.TenantID
	}
	if strings.HasPrefix(cred.Owner, "AC") {
		return cred.Owner
	}
	if strings.HasPrefix(cred.Username, "AC") {
		return cred.Username
	}
	return DefaultAccountSID
}

func nowRFC1123Z() string {
	return time.Now().UTC().Format(time.RFC1123Z)
}

func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func generateOTPCode(length int) string {
	if length < 4 || length > 10 {
		length = 6
	}
	var b strings.Builder
	b.Grow(length)
	ten := big.NewInt(10)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, ten)
		if err != nil {
			b.WriteByte('0')
		} else {
			b.WriteByte(byte('0' + n.Int64()))
		}
	}
	return b.String()
}

func strPtr(s string) *string {
	return &s
}

func paginate2010[T any](r *http.Request, basePath, key string, items []T) map[string]any {
	pageSize := saasutil.IntQuery(r, "PageSize", 50, 1000)
	if pageSize <= 0 {
		pageSize = 50
	}
	page := saasutil.IntQuery(r, "Page", 0, 100000)
	offset := page * pageSize

	slice, hasMore := saasutil.PaginateSlice(items, offset, pageSize)
	if slice == nil {
		slice = []T{}
	}

	buildURI := func(p int) string {
		q := r.URL.Query()
		q.Set("PageSize", strconv.Itoa(pageSize))
		q.Set("Page", strconv.Itoa(p))
		return basePath + "?" + q.Encode()
	}

	var nextURI any
	if hasMore {
		nextURI = buildURI(page + 1)
	}
	var prevURI any
	if page > 0 {
		prevURI = buildURI(page - 1)
	}

	end := offset
	if len(slice) > 0 {
		end = offset + len(slice) - 1
	}

	return map[string]any{
		key:                 slice,
		"first_page_uri":    buildURI(0),
		"next_page_uri":     nextURI,
		"previous_page_uri": prevURI,
		"page":              page,
		"page_size":         pageSize,
		"start":             offset,
		"end":               end,
		"uri":               buildURI(page),
	}
}

func (t *Twin) paginateVerifyV2(r *http.Request, path, key string, total, page, pageSize int, hasMore bool) VerifyListMeta {
	baseURL := fmt.Sprintf("https://verify.twilio.%s%s", t.tld, path)
	buildURL := func(p int) string {
		q := r.URL.Query()
		q.Set("PageSize", strconv.Itoa(pageSize))
		q.Set("Page", strconv.Itoa(p))
		return baseURL + "?" + q.Encode()
	}
	var nextURL *string
	if hasMore {
		u := buildURL(page + 1)
		nextURL = &u
	}
	var prevURL *string
	if page > 0 {
		u := buildURL(page - 1)
		prevURL = &u
	}
	_ = total
	return VerifyListMeta{
		Page:            page,
		PageSize:        pageSize,
		FirstPageURL:    buildURL(0),
		PreviousPageURL: prevURL,
		URL:             buildURL(page),
		NextPageURL:     nextURL,
		Key:             key,
	}
}

// Seed populates initial Twilio credentials and domain records from scenario YAML data.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBasic); err != nil {
		return err
	}

	now2010 := nowRFC1123Z()
	nowV2 := nowRFC3339()
	nowUnix := time.Now().Unix()

	if err := seedSlice(data, "accounts", func(acc Account) error {
		if acc.SID == "" {
			acc.SID = saasutil.RandomID("AC", 16)
		}
		if acc.FriendlyName == "" {
			acc.FriendlyName = "Twilio Account " + acc.SID[len(acc.SID)-4:]
		}
		if acc.Status == "" {
			acc.Status = "active"
		}
		if acc.Type == "" {
			acc.Type = "Full"
		}
		if acc.OwnerAccountSID == "" {
			acc.OwnerAccountSID = DefaultAccountSID
		}
		if acc.AuthToken == "" {
			acc.AuthToken = saasutil.RandomID("sim_twilio_tok_", 12)
		}
		if acc.DateCreated == "" {
			acc.DateCreated = now2010
		}
		if acc.DateUpdated == "" {
			acc.DateUpdated = acc.DateCreated
		}
		acc.URI = accountURI(acc.SID)
		acc.SubresourceURIs = accountSubresourceURIs(acc.SID)
		if err := t.repo.Put(ctx, kindAccount, acc.SID, acc); err != nil {
			return err
		}
		return t.auth.Put(ctx, saasutil.Credential{
			ID:       "acct-cred-" + acc.SID,
			Kind:     saasutil.AuthKindBasic,
			Username: acc.SID,
			Password: acc.AuthToken,
			Token:    acc.AuthToken,
			Owner:    acc.SID,
			TenantID: acc.SID,
		})
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "incoming_phone_numbers", func(pn IncomingPhoneNumber) error {
		if pn.SID == "" {
			pn.SID = saasutil.RandomID("PN", 16)
		}
		if pn.AccountSID == "" {
			pn.AccountSID = DefaultAccountSID
		}
		if pn.FriendlyName == "" {
			pn.FriendlyName = pn.PhoneNumber
		}
		if pn.APIVersion == "" {
			pn.APIVersion = APIVersion
		}
		if pn.Status == "" {
			pn.Status = "in-use"
		}
		if pn.SMSMethod == "" {
			pn.SMSMethod = http.MethodPost
		}
		if pn.VoiceMethod == "" {
			pn.VoiceMethod = http.MethodPost
		}
		if pn.StatusCallbackMethod == "" {
			pn.StatusCallbackMethod = http.MethodPost
		}
		if !pn.Capabilities.Voice && !pn.Capabilities.SMS && !pn.Capabilities.MMS {
			pn.Capabilities = PhoneCapabilities{Voice: true, SMS: true, MMS: true}
		}
		if pn.DateCreated == "" {
			pn.DateCreated = now2010
		}
		if pn.DateUpdated == "" {
			pn.DateUpdated = pn.DateCreated
		}
		if pn.CreatedUnix == 0 {
			pn.CreatedUnix = nowUnix
		}
		pn.URI = fmt.Sprintf("/%s/Accounts/%s/IncomingPhoneNumbers/%s.json", APIVersion, pn.AccountSID, pn.SID)
		return t.repo.Put(ctx, kindPhoneNumber, pn.SID, pn)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "messages", func(msg Message) error {
		if msg.SID == "" {
			msg.SID = saasutil.RandomID("SM", 16)
		}
		if msg.AccountSID == "" {
			msg.AccountSID = DefaultAccountSID
		}
		if msg.Status == "" {
			msg.Status = "delivered"
		}
		if msg.Direction == "" {
			msg.Direction = "outbound-api"
		}
		if msg.APIVersion == "" {
			msg.APIVersion = APIVersion
		}
		if msg.NumSegments == "" {
			msg.NumSegments = computeNumSegments(msg.Body)
		}
		if msg.NumMedia == "" {
			msg.NumMedia = strconv.Itoa(len(msg.MediaURLs))
		}
		if msg.PriceUnit == "" {
			msg.PriceUnit = "USD"
		}
		if msg.Price == nil {
			msg.Price = strPtr("-0.00790")
		}
		if msg.DateCreated == "" {
			msg.DateCreated = now2010
		}
		if msg.DateUpdated == "" {
			msg.DateUpdated = msg.DateCreated
		}
		if msg.DateSent == nil {
			msg.DateSent = strPtr(msg.DateCreated)
		}
		if msg.DateSentDay == "" {
			msg.DateSentDay = extractDay(*msg.DateSent)
		}
		if msg.CreatedUnix == 0 {
			msg.CreatedUnix = nowUnix
		}
		msg.URI = fmt.Sprintf("/%s/Accounts/%s/Messages/%s.json", APIVersion, msg.AccountSID, msg.SID)
		msg.SubresourceURIs = map[string]string{
			"media": fmt.Sprintf("/%s/Accounts/%s/Messages/%s/Media.json", APIVersion, msg.AccountSID, msg.SID),
		}
		return t.repo.Put(ctx, kindMessage, msg.SID, msg)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "calls", func(call Call) error {
		if call.SID == "" {
			call.SID = saasutil.RandomID("CA", 16)
		}
		if call.AccountSID == "" {
			call.AccountSID = DefaultAccountSID
		}
		if call.ToFormatted == "" {
			call.ToFormatted = call.To
		}
		if call.FromFormatted == "" {
			call.FromFormatted = call.From
		}
		if call.Status == "" {
			call.Status = "queued"
		}
		if call.Direction == "" {
			call.Direction = "outbound-api"
		}
		if call.APIVersion == "" {
			call.APIVersion = APIVersion
		}
		if call.PriceUnit == "" {
			call.PriceUnit = "USD"
		}
		if call.DateCreated == "" {
			call.DateCreated = now2010
		}
		if call.DateUpdated == "" {
			call.DateUpdated = call.DateCreated
		}
		if call.StartDay == "" {
			call.StartDay = time.Now().UTC().Format("2006-01-02")
		}
		if call.CreatedUnix == 0 {
			call.CreatedUnix = nowUnix
		}
		call.URI = fmt.Sprintf("/%s/Accounts/%s/Calls/%s.json", APIVersion, call.AccountSID, call.SID)
		call.SubresourceURIs = map[string]string{
			"recordings": fmt.Sprintf("/%s/Accounts/%s/Calls/%s/Recordings.json", APIVersion, call.AccountSID, call.SID),
		}
		return t.repo.Put(ctx, kindCall, call.SID, call)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "verify_services", func(svc VerifyService) error {
		if svc.SID == "" {
			svc.SID = saasutil.RandomID("VA", 16)
		}
		if svc.AccountSID == "" {
			svc.AccountSID = DefaultAccountSID
		}
		if svc.FriendlyName == "" {
			svc.FriendlyName = "Simverse Verify Service"
		}
		if svc.CodeLength < 4 || svc.CodeLength > 10 {
			svc.CodeLength = 6
		}
		if svc.DateCreated == "" {
			svc.DateCreated = nowV2
		}
		if svc.DateUpdated == "" {
			svc.DateUpdated = svc.DateCreated
		}
		if svc.CreatedUnix == 0 {
			svc.CreatedUnix = nowUnix
		}
		svc.URL = fmt.Sprintf("https://verify.twilio.%s/v2/Services/%s", t.tld, svc.SID)
		svc.Links = map[string]string{
			"verifications":       svc.URL + "/Verifications",
			"verification_checks": svc.URL + "/VerificationCheck",
		}
		return t.repo.Put(ctx, kindVerifyService, svc.SID, svc)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "verifications", func(ver Verification) error {
		if ver.SID == "" {
			ver.SID = saasutil.RandomID("VE", 16)
		}
		if ver.AccountSID == "" {
			ver.AccountSID = DefaultAccountSID
		}
		if ver.Channel == "" {
			ver.Channel = "sms"
		}
		if ver.Status == "" {
			ver.Status = "pending"
		}
		if ver.Code == "" {
			ver.Code = generateOTPCode(6)
		}
		if ver.Lookup == nil {
			ver.Lookup = map[string]any{}
		}
		if ver.DateCreated == "" {
			ver.DateCreated = nowV2
		}
		if ver.DateUpdated == "" {
			ver.DateUpdated = ver.DateCreated
		}
		if len(ver.SendCodeAttempts) == 0 {
			ver.SendCodeAttempts = []SendCodeAttempt{
				{
					Time:       ver.DateCreated,
					Channel:    ver.Channel,
					AttemptSID: saasutil.RandomID("VL", 16),
				},
			}
		}
		if ver.CreatedUnix == 0 {
			ver.CreatedUnix = nowUnix
		}
		ver.URL = fmt.Sprintf("https://verify.twilio.%s/v2/Services/%s/Verifications/%s", t.tld, ver.ServiceSID, ver.SID)
		return t.repo.Put(ctx, kindVerification, ver.SID, ver)
	}); err != nil {
		return err
	}

	return nil
}

func seedSlice[T any](data map[string]any, key string, fn func(T) error) error {
	raw, ok := data[key]
	if !ok || raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	var items []T
	if err := json.Unmarshal(b, &items); err != nil {
		return err
	}
	for _, item := range items {
		if err := fn(item); err != nil {
			return err
		}
	}
	return nil
}

func computeNumSegments(body string) string {
	n := len([]rune(body))
	if n == 0 {
		return "1"
	}
	segs := (n + 159) / 160
	return strconv.Itoa(segs)
}

func extractDay(ts string) string {
	ts = strings.TrimSpace(ts)
	if len(ts) >= 10 && ts[4] == '-' && ts[7] == '-' {
		return ts[:10]
	}
	for _, layout := range []string{time.RFC1123Z, time.RFC1123, time.RFC3339} {
		if parsed, err := time.Parse(layout, ts); err == nil {
			return parsed.UTC().Format("2006-01-02")
		}
	}
	return time.Now().UTC().Format("2006-01-02")
}

// normalizePhoneQuery handles both properly percent-encoded "+1555..." and
// unencoded query strings where '+' was decoded as a leading space.
func normalizePhoneQuery(raw string) string {
	if strings.HasPrefix(raw, " ") && len(raw) > 1 && raw[1] >= '0' && raw[1] <= '9' {
		return "+" + strings.TrimSpace(raw)
	}
	return strings.TrimSpace(raw)
}

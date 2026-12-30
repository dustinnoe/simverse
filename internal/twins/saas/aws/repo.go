package aws

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// recordStore persists records into *store.RecordRepository when st != nil,
// or falls back cleanly to an in-memory map when st == nil.
type recordStore struct {
	repo *store.RecordRepository
	mem  map[string]map[string]memRecord
}

type memRecord struct {
	Key       string
	Payload   json.RawMessage
	CreatedAt string
	UpdatedAt string
}

func newRecordStore(st *store.Store) *recordStore {
	if st != nil {
		return &recordStore{
			repo: st.NewRepository("aws"),
		}
	}
	return &recordStore{
		mem: make(map[string]map[string]memRecord),
	}
}

func (rs *recordStore) Put(ctx context.Context, kind, key string, value any) error {
	if rs.repo != nil {
		return rs.repo.Put(ctx, kind, key, value)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if rs.mem[kind] == nil {
		rs.mem[kind] = make(map[string]memRecord)
	}
	now := store.NowUTC()
	created := now
	if prev, ok := rs.mem[kind][key]; ok && prev.CreatedAt != "" {
		created = prev.CreatedAt
	}
	rs.mem[kind][key] = memRecord{
		Key:       key,
		Payload:   raw,
		CreatedAt: created,
		UpdatedAt: now,
	}
	return nil
}

func (rs *recordStore) Get(ctx context.Context, kind, key string, dest any) error {
	if rs.repo != nil {
		return rs.repo.Get(ctx, kind, key, dest)
	}
	bucket := rs.mem[kind]
	if bucket == nil {
		return store.ErrNotFound
	}
	rec, ok := bucket[key]
	if !ok {
		return store.ErrNotFound
	}
	return json.Unmarshal(rec.Payload, dest)
}

func (rs *recordStore) List(ctx context.Context, kind string) ([]store.Record, error) {
	if rs.repo != nil {
		return rs.repo.List(ctx, kind)
	}
	bucket := rs.mem[kind]
	if len(bucket) == 0 {
		return []store.Record{}, nil
	}
	out := make([]store.Record, 0, len(bucket))
	for _, rec := range bucket {
		out = append(out, store.Record{
			Twin:      "aws",
			Kind:      kind,
			Key:       rec.Key,
			Payload:   rec.Payload,
			CreatedAt: rec.CreatedAt,
			UpdatedAt: rec.UpdatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}

func (rs *recordStore) Delete(ctx context.Context, kind, key string) (bool, error) {
	if rs.repo != nil {
		return rs.repo.Delete(ctx, kind, key)
	}
	bucket := rs.mem[kind]
	if bucket == nil {
		return false, nil
	}
	if _, ok := bucket[key]; !ok {
		return false, nil
	}
	delete(bucket, key)
	return true, nil
}

func (rs *recordStore) ClearTwin(ctx context.Context) error {
	if rs.repo != nil {
		return rs.repo.ClearTwin(ctx)
	}
	rs.mem = make(map[string]map[string]memRecord)
	return nil
}

// ---------- Credential Storage & AWS Auth Resolution ----------

func defaultAuthCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:    "default-aws-bearer",
			Kind:  saasutil.AuthKindBearer,
			Token: DefaultBearerToken,
			Owner: DefaultUserName,
		},
		{
			ID:    "default-aws-apikey",
			Kind:  saasutil.AuthKindAPIKey,
			Token: DefaultBearerToken,
			Owner: DefaultUserName,
		},
	}
}

func (t *Twin) listEffectiveCredsLocked(ctx context.Context) ([]saasutil.Credential, error) {
	recs, err := t.rs.List(ctx, kindAuthCred)
	if err != nil {
		return nil, err
	}
	stored := make([]saasutil.Credential, 0, len(recs))
	seenID := make(map[string]bool, len(recs))
	seenToken := make(map[string]bool, len(recs))
	for _, rec := range recs {
		var c saasutil.Credential
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			stored = append(stored, c)
			if c.ID != "" {
				seenID[c.ID] = true
			}
			if c.Token != "" {
				seenToken[c.Token] = true
			}
		}
	}
	out := append([]saasutil.Credential(nil), stored...)
	for _, d := range defaultAuthCredentials() {
		if (d.ID != "" && seenID[d.ID]) || (d.Token != "" && seenToken[d.Token]) {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

func (t *Twin) putAuthCredLocked(ctx context.Context, c saasutil.Credential) error {
	if c.ID == "" {
		c.ID = store.NewUUIDv7()
	}
	if c.CreatedAt == "" {
		c.CreatedAt = store.NowUTC()
	}
	return t.rs.Put(ctx, kindAuthCred, c.ID, c)
}

func (t *Twin) seedAuthLocked(ctx context.Context, data map[string]any) error {
	if data == nil {
		return nil
	}
	if authBlock, ok := data["auth"].(map[string]any); ok {
		if err := t.seedAuthLocked(ctx, authBlock); err != nil {
			return err
		}
	}
	ingest := func(key, fallbackKind string) error {
		raw, ok := data[key]
		if !ok || raw == nil {
			return nil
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
					Kind:  fallbackKind,
					Token: s,
					Owner: DefaultUserName,
				})
			}
		}
		for _, c := range list {
			if c.Kind == "" {
				c.Kind = fallbackKind
			}
			if c.Owner == "" {
				c.Owner = DefaultUserName
			}
			if c.Token == "" && c.Key != "" {
				c.Token = c.Key
			}
			if err := t.putAuthCredLocked(ctx, c); err != nil {
				return err
			}
		}
		return nil
	}
	if err := ingest("credentials", saasutil.AuthKindBearer); err != nil {
		return err
	}
	if err := ingest("tokens", saasutil.AuthKindBearer); err != nil {
		return err
	}
	if err := ingest("api_keys", saasutil.AuthKindAPIKey); err != nil {
		return err
	}
	return nil
}

// extractSigV4AccessKey parses the AWS access key ID from either an
// "Authorization: AWS4-HMAC-SHA256 Credential=<ak>/<date>/<region>/<svc>/aws4_request, ..." header
// or an X-Amz-Credential query parameter.
func extractSigV4AccessKey(r *http.Request) (string, bool) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if raw != "" {
		upper := strings.ToUpper(raw)
		if strings.HasPrefix(upper, "AWS4-HMAC-SHA256") {
			rest := strings.TrimSpace(raw[len("AWS4-HMAC-SHA256"):])
			for _, part := range strings.Split(rest, ",") {
				part = strings.TrimSpace(part)
				if strings.HasPrefix(part, "Credential=") {
					credVal := strings.TrimPrefix(part, "Credential=")
					ak := strings.SplitN(credVal, "/", 2)[0]
					ak = strings.TrimSpace(ak)
					return ak, ak != ""
				}
			}
			return "", false
		}
	}
	if qCred := strings.TrimSpace(r.URL.Query().Get("X-Amz-Credential")); qCred != "" {
		ak := strings.SplitN(qCred, "/", 2)[0]
		ak = strings.TrimSpace(ak)
		return ak, ak != ""
	}
	return "", false
}

// authenticate validates AWS SigV4, Bearer token, or X-API-Key authentication.
// Returns (identity, authCode, authMessage, httpStatus, ok).
func (t *Twin) authenticate(r *http.Request) (authIdentity, string, string, int, bool) {
	ctx := r.Context()

	t.mu.Lock()
	defer t.mu.Unlock()

	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		return authIdentity{}, "InternalError", "failed to load state", http.StatusInternalServerError, false
	}

	// 1. AWS SigV4 Authorization header or X-Amz-Credential query param.
	rawAuth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToUpper(rawAuth), "AWS4-HMAC-SHA256") || r.URL.Query().Get("X-Amz-Credential") != "" {
		ak, ok := extractSigV4AccessKey(r)
		if !ok {
			return authIdentity{}, "IncompleteSignature", "Authorization header requires 'Credential' parameter.", http.StatusForbidden, false
		}
		secToken := strings.TrimSpace(r.Header.Get("X-Amz-Security-Token"))
		if secToken == "" {
			secToken = strings.TrimSpace(r.URL.Query().Get("X-Amz-Security-Token"))
		}
		return t.validateAccessKeyLocked(ctx, meta, ak, secToken, "sigv4")
	}

	// 2. Authorization: Bearer <token>
	if tok, ok := saasutil.ExtractBearer(r); ok {
		return t.validateBearerOrAPIKeyLocked(ctx, meta, tok, "bearer")
	}

	// 3. X-API-Key: <key>
	if apiKey := strings.TrimSpace(r.Header.Get("X-API-Key")); apiKey != "" {
		// Accept active IAM access keys, STS session access keys, or seeded/default API/bearer tokens.
		if id, _, _, _, ok := t.validateAccessKeyLocked(ctx, meta, apiKey, strings.TrimSpace(r.Header.Get("X-Amz-Security-Token")), "api_key"); ok {
			return id, "", "", http.StatusOK, true
		}
		return t.validateBearerOrAPIKeyLocked(ctx, meta, apiKey, "api_key")
	}

	// Unsupported non-empty Authorization header -> 403 InvalidClientTokenId
	if rawAuth != "" {
		return authIdentity{}, "InvalidClientTokenId", "The security token included in the request is invalid.", http.StatusForbidden, false
	}

	// Missing authentication credentials altogether.
	return authIdentity{}, "MissingAuthenticationToken", "Missing Authentication Token", http.StatusForbidden, false
}

func (t *Twin) validateAccessKeyLocked(ctx context.Context, meta twinMeta, accessKeyID, sessionToken, method string) (authIdentity, string, string, int, bool) {
	// Check permanent IAM access keys first.
	var key AccessKey
	if err := t.rs.Get(ctx, kindAccessKey, accessKeyID, &key); err == nil {
		if !strings.EqualFold(key.Status, "Active") {
			return authIdentity{}, "InvalidClientTokenId", "The security token included in the request is invalid (access key inactive).", http.StatusForbidden, false
		}
		var user IAMUser
		userID := DefaultUserID
		arn := "arn:aws:iam::" + meta.AccountID + ":user/" + key.UserName
		if uErr := t.rs.Get(ctx, kindIAMUser, key.UserName, &user); uErr == nil {
			userID = user.UserID
			arn = user.Arn
		}
		return authIdentity{
			AccountID:   meta.AccountID,
			Arn:         arn,
			UserID:      userID,
			UserName:    key.UserName,
			AccessKeyID: key.AccessKeyID,
			AuthMethod:  method,
		}, "", "", http.StatusOK, true
	} else if !errors.Is(err, store.ErrNotFound) {
		return authIdentity{}, "InternalError", "credential lookup failed", http.StatusInternalServerError, false
	}

	// Check temporary STS/IMDS sessions (ASIA...).
	var sess STSSession
	if err := t.rs.Get(ctx, kindSTSSession, accessKeyID, &sess); err == nil {
		if sess.Expiration != "" {
			if exp, pErr := time.Parse(time.RFC3339, sess.Expiration); pErr == nil && time.Now().UTC().After(exp) {
				return authIdentity{}, "ExpiredToken", "The security token included in the request is expired.", http.StatusForbidden, false
			}
		}
		if sessionToken != "" && sess.SessionToken != "" && sessionToken != sess.SessionToken {
			return authIdentity{}, "InvalidClientTokenId", "The security token included in the request is invalid.", http.StatusForbidden, false
		}
		return authIdentity{
			AccountID:   firstNonEmpty(sess.AccountID, meta.AccountID),
			Arn:         sess.AssumedRoleArn,
			UserID:      sess.AssumedRoleID,
			UserName:    sess.RoleName,
			AccessKeyID: sess.AccessKeyID,
			AuthMethod:  "sts_session",
		}, "", "", http.StatusOK, true
	}

	// Also allow seeded custom credentials stored under auth_cred with Token == accessKeyID or Key == accessKeyID.
	creds, err := t.listEffectiveCredsLocked(ctx)
	if err == nil {
		for _, c := range creds {
			if (c.Key != "" && c.Key == accessKeyID) || (c.Kind == saasutil.AuthKindAPIKey && c.Token == accessKeyID) {
				if c.Revoked || c.IsExpired() {
					return authIdentity{}, "InvalidClientTokenId", "The security token included in the request is invalid.", http.StatusForbidden, false
				}
				owner := firstNonEmpty(c.Owner, DefaultUserName)
				return t.identityForOwnerLocked(ctx, meta, owner, accessKeyID, method), "", "", http.StatusOK, true
			}
		}
	}

	return authIdentity{}, "InvalidClientTokenId", "The security token included in the request is invalid.", http.StatusForbidden, false
}

func (t *Twin) validateBearerOrAPIKeyLocked(ctx context.Context, meta twinMeta, token, method string) (authIdentity, string, string, int, bool) {
	creds, err := t.listEffectiveCredsLocked(ctx)
	if err != nil {
		return authIdentity{}, "InternalError", "credential lookup failed", http.StatusInternalServerError, false
	}
	for _, c := range creds {
		if c.Token == token || (c.Key != "" && c.Key == token) {
			if c.Revoked || c.IsExpired() {
				return authIdentity{}, "InvalidClientTokenId", "The security token included in the request is invalid.", http.StatusForbidden, false
			}
			owner := firstNonEmpty(c.Owner, DefaultUserName)
			return t.identityForOwnerLocked(ctx, meta, owner, token, method), "", "", http.StatusOK, true
		}
	}
	return authIdentity{}, "InvalidClientTokenId", "The security token included in the request is invalid.", http.StatusForbidden, false
}

func (t *Twin) identityForOwnerLocked(ctx context.Context, meta twinMeta, owner, credID, method string) authIdentity {
	var user IAMUser
	if err := t.rs.Get(ctx, kindIAMUser, owner, &user); err == nil {
		return authIdentity{
			AccountID:   meta.AccountID,
			Arn:         user.Arn,
			UserID:      user.UserID,
			UserName:    user.UserName,
			AccessKeyID: credID,
			AuthMethod:  method,
		}
	}
	return authIdentity{
		AccountID:   meta.AccountID,
		Arn:         "arn:aws:iam::" + meta.AccountID + ":user/" + owner,
		UserID:      DefaultUserID,
		UserName:    owner,
		AccessKeyID: credID,
		AuthMethod:  method,
	}
}

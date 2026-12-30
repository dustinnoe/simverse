package threatintel

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// recordBackend wraps store.RecordRepository when a persistent store is provided,
// and falls back to an in-memory map when New(tld, nil) is called.
type recordBackend struct {
	repo *store.RecordRepository

	mu  sync.RWMutex
	mem map[string]map[string]store.Record
	seq uint64
}

func newRecordBackend(st *store.Store, twinName string) *recordBackend {
	b := &recordBackend{
		mem: make(map[string]map[string]store.Record),
	}
	if st != nil {
		b.repo = st.NewRepository(twinName)
	}
	return b
}

func (b *recordBackend) Put(ctx context.Context, kind, key string, value any) error {
	if b.repo != nil {
		return b.repo.Put(ctx, kind, key, value)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	now := store.NowUTC()
	b.mu.Lock()
	defer b.mu.Unlock()
	bucket := b.mem[kind]
	if bucket == nil {
		bucket = make(map[string]store.Record)
		b.mem[kind] = bucket
	}
	if existing, ok := bucket[key]; ok {
		existing.Payload = raw
		existing.UpdatedAt = now
		bucket[key] = existing
		return nil
	}
	b.seq++
	bucket[key] = store.Record{
		ID:        fmt.Sprintf("mem-%08d", b.seq),
		Twin:      "threatintel",
		Kind:      kind,
		Key:       key,
		Payload:   raw,
		CreatedAt: fmt.Sprintf("%s#%08d", now, b.seq),
		UpdatedAt: now,
	}
	return nil
}

func (b *recordBackend) Get(ctx context.Context, kind, key string, dest any) error {
	if b.repo != nil {
		return b.repo.Get(ctx, kind, key, dest)
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	bucket := b.mem[kind]
	if bucket == nil {
		return store.ErrNotFound
	}
	rec, ok := bucket[key]
	if !ok {
		return store.ErrNotFound
	}
	return json.Unmarshal(rec.Payload, dest)
}

func (b *recordBackend) List(ctx context.Context, kind string) ([]store.Record, error) {
	if b.repo != nil {
		return b.repo.List(ctx, kind)
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	bucket := b.mem[kind]
	if len(bucket) == 0 {
		return []store.Record{}, nil
	}
	out := make([]store.Record, 0, len(bucket))
	for _, rec := range bucket {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt == out[j].CreatedAt {
			return out[i].Key < out[j].Key
		}
		return out[i].CreatedAt < out[j].CreatedAt
	})
	return out, nil
}

func (b *recordBackend) Delete(ctx context.Context, kind, key string) (bool, error) {
	if b.repo != nil {
		return b.repo.Delete(ctx, kind, key)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	bucket := b.mem[kind]
	if bucket == nil {
		return false, nil
	}
	if _, ok := bucket[key]; !ok {
		return false, nil
	}
	delete(bucket, key)
	return true, nil
}

func (b *recordBackend) ClearTwin(ctx context.Context) error {
	if b.repo != nil {
		return b.repo.ClearTwin(ctx)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mem = make(map[string]map[string]store.Record)
	b.seq = 0
	return nil
}

// authManager delegates to saasutil.AuthStore when backed by a persistent store,
// and provides identical behavior over recordBackend when st == nil.
type authManager struct {
	store    *saasutil.AuthStore
	backend  *recordBackend
	defaults []saasutil.Credential
}

const memAuthKind = "auth_cred"

func newAuthManager(backend *recordBackend, defaults []saasutil.Credential) *authManager {
	cp := make([]saasutil.Credential, len(defaults))
	copy(cp, defaults)
	am := &authManager{
		backend:  backend,
		defaults: cp,
	}
	if backend.repo != nil {
		am.store = saasutil.NewAuthStore(backend.repo, cp)
	}
	return am
}

func (a *authManager) Put(ctx context.Context, cred saasutil.Credential) error {
	if a.store != nil {
		return a.store.Put(ctx, cred)
	}
	if cred.ID == "" {
		cred.ID = store.NewUUIDv7()
	}
	if cred.CreatedAt == "" {
		cred.CreatedAt = store.NowUTC()
	}
	return a.backend.Put(ctx, memAuthKind, cred.ID, cred)
}

func (a *authManager) ListEffective(ctx context.Context) ([]saasutil.Credential, error) {
	if a.store != nil {
		return a.store.ListEffective(ctx)
	}
	recs, err := a.backend.List(ctx, memAuthKind)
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
	for _, d := range a.defaults {
		if (d.ID != "" && seenID[d.ID]) || (d.Token != "" && seenToken[d.Token]) {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

func (a *authManager) ValidateToken(ctx context.Context, token string, allowedKinds ...string) (saasutil.Credential, bool) {
	if a.store != nil {
		return a.store.ValidateToken(ctx, token, allowedKinds...)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return saasutil.Credential{}, false
	}
	creds, err := a.ListEffective(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	kindOK := func(k string) bool {
		if len(allowedKinds) == 0 {
			return k != saasutil.AuthKindOAuthClient && k != saasutil.AuthKindOAuthRefresh
		}
		for _, want := range allowedKinds {
			if strings.EqualFold(k, want) {
				return true
			}
		}
		return false
	}
	for _, c := range creds {
		if !kindOK(c.Kind) {
			continue
		}
		if c.Token == token {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

func (a *authManager) SeedFromMap(ctx context.Context, data map[string]any) error {
	if data == nil {
		return nil
	}
	if a.store != nil {
		if err := a.store.SeedFromMap(ctx, data, saasutil.AuthKindAPIKey); err != nil {
			return err
		}
	} else {
		if err := a.seedStandardMem(ctx, data); err != nil {
			return err
		}
	}
	// Also ingest provider-specific key arrays at top level or under auth block.
	if err := a.ingestProviderKeys(ctx, data); err != nil {
		return err
	}
	if authBlock, ok := data["auth"].(map[string]any); ok {
		if err := a.ingestProviderKeys(ctx, authBlock); err != nil {
			return err
		}
	}
	return nil
}

func (a *authManager) seedStandardMem(ctx context.Context, data map[string]any) error {
	if authBlock, ok := data["auth"].(map[string]any); ok {
		if err := a.seedStandardMem(ctx, authBlock); err != nil {
			return err
		}
	}
	for _, pair := range []struct {
		key  string
		kind string
	}{
		{"credentials", saasutil.AuthKindAPIKey},
		{"tokens", saasutil.AuthKindAPIKey},
		{"api_keys", saasutil.AuthKindAPIKey},
		{"oauth_clients", saasutil.AuthKindOAuthClient},
	} {
		if err := a.ingestKeyList(ctx, data, pair.key, pair.kind); err != nil {
			return err
		}
	}
	return nil
}

func (a *authManager) ingestProviderKeys(ctx context.Context, data map[string]any) error {
	for _, pair := range []struct {
		key  string
		kind string
	}{
		{"vt_api_keys", authKindVT},
		{"virustotal_api_keys", authKindVT},
		{"abuseipdb_api_keys", authKindAbuseIPDB},
		{"abuseipdb_keys", authKindAbuseIPDB},
	} {
		if err := a.ingestKeyList(ctx, data, pair.key, pair.kind); err != nil {
			return err
		}
	}
	return nil
}

func (a *authManager) ingestKeyList(ctx context.Context, data map[string]any, key, fallbackKind string) error {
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
				Owner: "simverse-analyst",
			})
		}
	}
	for _, c := range list {
		if c.Token == "" && c.Key != "" {
			c.Token = c.Key
		}
		if c.Kind == "" {
			c.Kind = fallbackKind
		}
		if c.Owner == "" {
			c.Owner = "simverse-analyst"
		}
		if err := a.Put(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

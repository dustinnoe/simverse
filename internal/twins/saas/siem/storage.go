package siem

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const memAuthKind = "auth_cred"

type memEntry struct {
	Key       string
	Payload   []byte
	CreatedAt string
	UpdatedAt string
}

// recordStore provides uniform typed persistence backed by store.RecordRepository
// when a store is supplied, and an isolated in-memory fallback when st == nil.
type recordStore struct {
	repo *store.RecordRepository

	memMu sync.RWMutex
	mem   map[string]map[string]memEntry
}

func newRecordStore(repo *store.RecordRepository) *recordStore {
	return &recordStore{
		repo: repo,
		mem:  make(map[string]map[string]memEntry),
	}
}

func (s *recordStore) Put(ctx context.Context, kind, key string, value any) error {
	if s.repo != nil {
		return s.repo.Put(ctx, kind, key, value)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	now := store.NowUTC()
	s.memMu.Lock()
	defer s.memMu.Unlock()
	if s.mem[kind] == nil {
		s.mem[kind] = make(map[string]memEntry)
	}
	created := now
	if prev, ok := s.mem[kind][key]; ok && prev.CreatedAt != "" {
		created = prev.CreatedAt
	}
	s.mem[kind][key] = memEntry{
		Key:       key,
		Payload:   raw,
		CreatedAt: created,
		UpdatedAt: now,
	}
	return nil
}

func (s *recordStore) Get(ctx context.Context, kind, key string, dest any) error {
	if s.repo != nil {
		return s.repo.Get(ctx, kind, key, dest)
	}
	s.memMu.RLock()
	defer s.memMu.RUnlock()
	bucket := s.mem[kind]
	if bucket == nil {
		return store.ErrNotFound
	}
	entry, ok := bucket[key]
	if !ok {
		return store.ErrNotFound
	}
	return json.Unmarshal(entry.Payload, dest)
}

func (s *recordStore) List(ctx context.Context, kind string) ([]store.Record, error) {
	if s.repo != nil {
		return s.repo.List(ctx, kind)
	}
	s.memMu.RLock()
	defer s.memMu.RUnlock()
	bucket := s.mem[kind]
	if len(bucket) == 0 {
		return []store.Record{}, nil
	}
	out := make([]store.Record, 0, len(bucket))
	for _, entry := range bucket {
		cp := make([]byte, len(entry.Payload))
		copy(cp, entry.Payload)
		out = append(out, store.Record{
			ID:        entry.Key,
			Twin:      "siem",
			Kind:      kind,
			Key:       entry.Key,
			Payload:   json.RawMessage(cp),
			CreatedAt: entry.CreatedAt,
			UpdatedAt: entry.UpdatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt == out[j].CreatedAt {
			return out[i].Key < out[j].Key
		}
		return out[i].CreatedAt < out[j].CreatedAt
	})
	return out, nil
}

func (s *recordStore) Delete(ctx context.Context, kind, key string) (bool, error) {
	if s.repo != nil {
		return s.repo.Delete(ctx, kind, key)
	}
	s.memMu.Lock()
	defer s.memMu.Unlock()
	bucket := s.mem[kind]
	if bucket == nil {
		return false, nil
	}
	if _, ok := bucket[key]; !ok {
		return false, nil
	}
	delete(bucket, key)
	return true, nil
}

func (s *recordStore) ClearTwin(ctx context.Context) error {
	if s.repo != nil {
		return s.repo.ClearTwin(ctx)
	}
	s.memMu.Lock()
	defer s.memMu.Unlock()
	s.mem = make(map[string]map[string]memEntry)
	return nil
}

// authBackend delegates to saasutil.AuthStore when a persistent store is configured,
// and implements identical semantics over recordStore when st == nil.
type authBackend struct {
	auth     *saasutil.AuthStore
	rs       *recordStore
	defaults []saasutil.Credential
}

func newAuthBackend(repo *store.RecordRepository, rs *recordStore, defaults []saasutil.Credential) *authBackend {
	cp := make([]saasutil.Credential, len(defaults))
	copy(cp, defaults)
	var as *saasutil.AuthStore
	if repo != nil {
		as = saasutil.NewAuthStore(repo, cp)
	}
	return &authBackend{
		auth:     as,
		rs:       rs,
		defaults: cp,
	}
}

func (a *authBackend) Put(ctx context.Context, cred saasutil.Credential) error {
	if a.auth != nil {
		return a.auth.Put(ctx, cred)
	}
	if cred.ID == "" {
		cred.ID = store.NewUUIDv7()
	}
	if cred.CreatedAt == "" {
		cred.CreatedAt = store.NowUTC()
	}
	return a.rs.Put(ctx, memAuthKind, cred.ID, cred)
}

func (a *authBackend) ListEffective(ctx context.Context) ([]saasutil.Credential, error) {
	if a.auth != nil {
		return a.auth.ListEffective(ctx)
	}
	recs, err := a.rs.List(ctx, memAuthKind)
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

func (a *authBackend) ValidateToken(ctx context.Context, token string, allowedKinds ...string) (saasutil.Credential, bool) {
	if a.auth != nil {
		return a.auth.ValidateToken(ctx, token, allowedKinds...)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return saasutil.Credential{}, false
	}
	creds, err := a.ListEffective(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if len(allowedKinds) > 0 {
			ok := false
			for _, w := range allowedKinds {
				if strings.EqualFold(c.Kind, w) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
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

func (a *authBackend) ValidateBasic(ctx context.Context, user, pass string) (saasutil.Credential, bool) {
	if a.auth != nil {
		return a.auth.ValidateBasic(ctx, user, pass, false, false)
	}
	creds, err := a.ListEffective(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if c.Username != "" && c.Password != "" && c.Username == user && c.Password == pass {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

func (a *authBackend) SeedFromMap(ctx context.Context, data map[string]any) error {
	if data == nil {
		return nil
	}
	if a.auth != nil {
		if err := a.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
			return err
		}
	} else {
		if err := a.seedStandardMem(ctx, data, saasutil.AuthKindBearer); err != nil {
			return err
		}
	}
	return a.seedSIEMSpecific(ctx, data)
}

func (a *authBackend) seedStandardMem(ctx context.Context, data map[string]any, defaultKind string) error {
	if authBlock, ok := data["auth"].(map[string]any); ok {
		if err := a.seedStandardMem(ctx, authBlock, defaultKind); err != nil {
			return err
		}
	}
	for _, entry := range []struct {
		key  string
		kind string
	}{
		{"credentials", defaultKind},
		{"tokens", defaultKind},
		{"api_keys", saasutil.AuthKindAPIKey},
		{"oauth_clients", saasutil.AuthKindOAuthClient},
	} {
		if err := a.ingestCredList(ctx, data[entry.key], entry.kind); err != nil {
			return err
		}
	}
	return nil
}

func (a *authBackend) seedSIEMSpecific(ctx context.Context, data map[string]any) error {
	if authBlock, ok := data["auth"].(map[string]any); ok {
		if err := a.seedSIEMSpecific(ctx, authBlock); err != nil {
			return err
		}
	}

	if tok, ok := data["hec_token"].(string); ok && strings.TrimSpace(tok) != "" {
		if err := a.Put(ctx, saasutil.Credential{
			Kind:  AuthKindHEC,
			Token: strings.TrimSpace(tok),
			Owner: "hec-seeded",
		}); err != nil {
			return err
		}
	}
	if err := a.ingestCredList(ctx, data["hec_tokens"], AuthKindHEC); err != nil {
		return err
	}
	if tok, ok := data["bearer_token"].(string); ok && strings.TrimSpace(tok) != "" {
		if err := a.Put(ctx, saasutil.Credential{
			Kind:  saasutil.AuthKindBearer,
			Token: strings.TrimSpace(tok),
			Owner: "siem-seeded",
		}); err != nil {
			return err
		}
	}
	if err := a.ingestCredList(ctx, data["bearer_tokens"], saasutil.AuthKindBearer); err != nil {
		return err
	}
	if err := a.ingestCredList(ctx, data["basic_auth"], saasutil.AuthKindBasic); err != nil {
		return err
	}
	if err := a.ingestCredList(ctx, data["users"], saasutil.AuthKindBasic); err != nil {
		return err
	}
	return nil
}

func (a *authBackend) ingestCredList(ctx context.Context, raw any, fallbackKind string) error {
	if raw == nil {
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
				Owner: "simverse-siem",
			})
		}
	}
	for _, c := range list {
		if c.Kind == "" {
			c.Kind = fallbackKind
		}
		if c.Owner == "" {
			if c.Username != "" {
				c.Owner = c.Username
			} else {
				c.Owner = "simverse-siem"
			}
		}
		if err := a.Put(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

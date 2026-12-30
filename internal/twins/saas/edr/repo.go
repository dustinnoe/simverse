package edr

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

// recordRepo abstracts store.RecordRepository so the twin persists seamlessly to
// SQLite/PostgreSQL when st != nil and operates cleanly in memory when st == nil.
type recordRepo interface {
	Put(ctx context.Context, kind, key string, value any) error
	Get(ctx context.Context, kind, key string, dest any) error
	List(ctx context.Context, kind string) ([]store.Record, error)
	Delete(ctx context.Context, kind, key string) (bool, error)
	ClearTwin(ctx context.Context) error
}

// Compile-time check that *store.RecordRepository satisfies recordRepo.
var _ recordRepo = (*store.RecordRepository)(nil)

type memRepo struct {
	twin    string
	mu      sync.RWMutex
	records map[string]map[string]store.Record // kind -> key -> Record
}

func newMemRepo(twin string) *memRepo {
	return &memRepo{
		twin:    twin,
		records: make(map[string]map[string]store.Record),
	}
}

func (m *memRepo) Put(_ context.Context, kind, key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("marshal %s/%s/%s: %w", m.twin, kind, key, err)
	}
	now := store.NowUTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.records[kind] == nil {
		m.records[kind] = make(map[string]store.Record)
	}
	if prev, ok := m.records[kind][key]; ok {
		prev.Payload = raw
		prev.UpdatedAt = now
		m.records[kind][key] = prev
		return nil
	}
	m.records[kind][key] = store.Record{
		ID:        store.NewUUIDv7(),
		Twin:      m.twin,
		Kind:      kind,
		Key:       key,
		Payload:   raw,
		CreatedAt: now,
		UpdatedAt: now,
	}
	return nil
}

func (m *memRepo) Get(_ context.Context, kind, key string, dest any) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	bucket := m.records[kind]
	if bucket == nil {
		return store.ErrNotFound
	}
	rec, ok := bucket[key]
	if !ok {
		return store.ErrNotFound
	}
	return json.Unmarshal(rec.Payload, dest)
}

func (m *memRepo) List(_ context.Context, kind string) ([]store.Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	bucket := m.records[kind]
	out := make([]store.Record, 0, len(bucket))
	for _, rec := range bucket {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}

func (m *memRepo) Delete(_ context.Context, kind, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	bucket := m.records[kind]
	if bucket == nil {
		return false, nil
	}
	if _, ok := bucket[key]; !ok {
		return false, nil
	}
	delete(bucket, key)
	return true, nil
}

func (m *memRepo) ClearTwin(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records = make(map[string]map[string]store.Record)
	return nil
}

// authManager stores and validates OAuth2 clients and Bearer tokens using recordRepo
// with the same "auth_cred" schema as saasutil.AuthStore.
type authManager struct {
	repo     recordRepo
	defaults []saasutil.Credential
}

func newAuthManager(repo recordRepo, defaults []saasutil.Credential) *authManager {
	cp := make([]saasutil.Credential, len(defaults))
	copy(cp, defaults)
	return &authManager{
		repo:     repo,
		defaults: cp,
	}
}

func (a *authManager) Put(ctx context.Context, cred saasutil.Credential) error {
	if cred.ID == "" {
		cred.ID = store.NewUUIDv7()
	}
	if cred.CreatedAt == "" {
		cred.CreatedAt = store.NowUTC()
	}
	return a.repo.Put(ctx, kindAuthCred, cred.ID, cred)
}

func (a *authManager) ListStored(ctx context.Context) ([]saasutil.Credential, error) {
	recs, err := a.repo.List(ctx, kindAuthCred)
	if err != nil {
		return nil, err
	}
	out := make([]saasutil.Credential, 0, len(recs))
	for _, rec := range recs {
		var c saasutil.Credential
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			out = append(out, c)
		}
	}
	return out, nil
}

func (a *authManager) ListEffective(ctx context.Context) ([]saasutil.Credential, error) {
	stored, err := a.ListStored(ctx)
	if err != nil {
		return nil, err
	}
	seenID := make(map[string]bool, len(stored))
	seenToken := make(map[string]bool, len(stored))
	seenClient := make(map[string]bool, len(stored))
	for _, c := range stored {
		if c.ID != "" {
			seenID[c.ID] = true
		}
		if c.Token != "" {
			seenToken[c.Token] = true
		}
		if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID != "" {
			seenClient[c.ClientID] = true
		}
	}
	out := append([]saasutil.Credential(nil), stored...)
	for _, d := range a.defaults {
		if (d.ID != "" && seenID[d.ID]) || (d.Token != "" && seenToken[d.Token]) || (d.Kind == saasutil.AuthKindOAuthClient && d.ClientID != "" && seenClient[d.ClientID]) {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

func (a *authManager) SeedFromMap(ctx context.Context, data map[string]any) error {
	if data == nil {
		return nil
	}
	if authBlock, ok := data["auth"].(map[string]any); ok {
		if err := a.SeedFromMap(ctx, authBlock); err != nil {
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
					Owner: "simverse-edr-user",
				})
			}
		}
		for _, c := range list {
			if c.Kind == "" {
				if c.ClientID != "" && c.Token == "" {
					c.Kind = saasutil.AuthKindOAuthClient
				} else {
					c.Kind = fallbackKind
				}
			}
			if c.Owner == "" {
				c.Owner = "simverse-edr-user"
			}
			if err := a.Put(ctx, c); err != nil {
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
	if err := ingest("api_keys", saasutil.AuthKindBearer); err != nil {
		return err
	}
	if err := ingest("oauth_clients", saasutil.AuthKindOAuthClient); err != nil {
		return err
	}
	return nil
}

func (a *authManager) ValidateBearer(ctx context.Context, token string) (saasutil.Credential, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return saasutil.Credential{}, false
	}
	creds, err := a.ListEffective(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if c.Kind != saasutil.AuthKindBearer && c.Kind != saasutil.AuthKindOAuthAccess {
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

func (a *authManager) ValidateClient(ctx context.Context, clientID, clientSecret string) (saasutil.Credential, bool) {
	clientID = strings.TrimSpace(clientID)
	clientSecret = strings.TrimSpace(clientSecret)
	if clientID == "" || clientSecret == "" {
		return saasutil.Credential{}, false
	}
	creds, err := a.ListEffective(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if c.Kind != saasutil.AuthKindOAuthClient {
			continue
		}
		if c.ClientID == clientID && c.ClientSecret == clientSecret {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

func (a *authManager) RevokeToken(ctx context.Context, token string) (bool, error) {
	creds, err := a.ListEffective(ctx)
	if err != nil {
		return false, err
	}
	revoked := false
	for _, c := range creds {
		if c.Token == token || c.ID == token {
			c.Revoked = true
			c.RevokedAt = store.NowUTC()
			if err := a.Put(ctx, c); err != nil {
				return false, err
			}
			revoked = true
		}
	}
	return revoked, nil
}

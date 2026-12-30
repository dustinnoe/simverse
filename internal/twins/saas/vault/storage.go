package vault

import (
	"context"
	"encoding/json"
	"sort"

	"github.com/dustinnoe/simverse/internal/store"
)

// recordBackend abstracts store.RecordRepository with an in-memory fallback when st == nil.
type recordBackend struct {
	repo *store.RecordRepository
	mem  map[string]map[string]memEntry // kind -> key -> entry
}

type memEntry struct {
	id        string
	payload   json.RawMessage
	createdAt string
	updatedAt string
}

func newRecordBackend(st *store.Store, twinName string) *recordBackend {
	if st != nil {
		return &recordBackend{repo: st.NewRepository(twinName)}
	}
	return &recordBackend{
		mem: make(map[string]map[string]memEntry),
	}
}

func (b *recordBackend) Put(ctx context.Context, kind, key string, value any) error {
	if b.repo != nil {
		return b.repo.Put(ctx, kind, key, value)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if b.mem[kind] == nil {
		b.mem[kind] = make(map[string]memEntry)
	}
	now := store.NowUTC()
	existing, ok := b.mem[kind][key]
	if ok {
		existing.payload = raw
		existing.updatedAt = now
		b.mem[kind][key] = existing
		return nil
	}
	b.mem[kind][key] = memEntry{
		id:        store.NewUUIDv7(),
		payload:   raw,
		createdAt: now,
		updatedAt: now,
	}
	return nil
}

func (b *recordBackend) Get(ctx context.Context, kind, key string, dest any) error {
	if b.repo != nil {
		return b.repo.Get(ctx, kind, key, dest)
	}
	byKind := b.mem[kind]
	if byKind == nil {
		return store.ErrNotFound
	}
	ent, ok := byKind[key]
	if !ok {
		return store.ErrNotFound
	}
	return json.Unmarshal(ent.payload, dest)
}

func (b *recordBackend) List(ctx context.Context, kind string) ([]store.Record, error) {
	if b.repo != nil {
		return b.repo.List(ctx, kind)
	}
	byKind := b.mem[kind]
	if len(byKind) == 0 {
		return []store.Record{}, nil
	}
	out := make([]store.Record, 0, len(byKind))
	for k, ent := range byKind {
		out = append(out, store.Record{
			ID:        ent.id,
			Twin:      "vault",
			Kind:      kind,
			Key:       k,
			Payload:   append(json.RawMessage(nil), ent.payload...),
			CreatedAt: ent.createdAt,
			UpdatedAt: ent.updatedAt,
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

func (b *recordBackend) Delete(ctx context.Context, kind, key string) (bool, error) {
	if b.repo != nil {
		return b.repo.Delete(ctx, kind, key)
	}
	byKind := b.mem[kind]
	if byKind == nil {
		return false, nil
	}
	if _, ok := byKind[key]; !ok {
		return false, nil
	}
	delete(byKind, key)
	return true, nil
}

func (b *recordBackend) ClearTwin(ctx context.Context) error {
	if b.repo != nil {
		return b.repo.ClearTwin(ctx)
	}
	b.mem = make(map[string]map[string]memEntry)
	return nil
}

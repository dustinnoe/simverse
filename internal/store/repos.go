package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrNotFound is returned when a record or snapshot does not exist.
var ErrNotFound = errors.New("not found")

// Record represents a typed persistent document belonging to a twin.
type Record struct {
	ID        string          `json:"id"`
	Twin      string          `json:"twin"`
	Kind      string          `json:"kind"`
	Key       string          `json:"key"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt string          `json:"created_at"`
	UpdatedAt string          `json:"updated_at"`
}

// RecordRepository provides domain-scoped persistence over twin_records so twins
// never touch raw SQL or dialect specifics.
type RecordRepository struct {
	store *Store
	twin  string
}

// NewRepository creates a repository scoped to a single twin namespace.
func (s *Store) NewRepository(twin string) *RecordRepository {
	return &RecordRepository{store: s, twin: twin}
}

// Put upserts a JSON-serializable object under (twin, kind, key).
func (r *RecordRepository) Put(ctx context.Context, kind, key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("marshal %s/%s/%s: %w", r.twin, kind, key, err)
	}
	now := NowUTC()

	// Cross-dialect upsert: update first, insert if zero rows affected.
	res, err := r.store.Exec(ctx, `
		UPDATE twin_records SET payload = ?, updated_at = ?
		WHERE twin = ? AND kind = ? AND record_key = ?`,
		string(raw), now, r.twin, kind, key,
	)
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected > 0 {
		return nil
	}

	_, err = r.store.Exec(ctx, `
		INSERT INTO twin_records (id, twin, kind, record_key, payload, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		NewUUIDv7(), r.twin, kind, key, string(raw), now, now,
	)
	return err
}

// Get fetches a single record into dest. Returns ErrNotFound if absent.
func (r *RecordRepository) Get(ctx context.Context, kind, key string, dest any) error {
	var raw string
	err := r.store.QueryRow(ctx, `
		SELECT payload FROM twin_records
		WHERE twin = ? AND kind = ? AND record_key = ?`,
		r.twin, kind, key,
	).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(raw), dest)
}

// List returns all raw JSON payloads for a given kind ordered by created_at ASC.
func (r *RecordRepository) List(ctx context.Context, kind string) ([]Record, error) {
	rows, err := r.store.Query(ctx, `
		SELECT id, twin, kind, record_key, payload, created_at, updated_at
		FROM twin_records
		WHERE twin = ? AND kind = ?
		ORDER BY created_at ASC, record_key ASC`,
		r.twin, kind,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Record, 0)
	for rows.Next() {
		var rec Record
		var payload string
		if err := rows.Scan(&rec.ID, &rec.Twin, &rec.Kind, &rec.Key, &payload, &rec.CreatedAt, &rec.UpdatedAt); err != nil {
			return nil, err
		}
		rec.Payload = json.RawMessage(payload)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// Delete removes a single record.
func (r *RecordRepository) Delete(ctx context.Context, kind, key string) (bool, error) {
	res, err := r.store.Exec(ctx, `
		DELETE FROM twin_records
		WHERE twin = ? AND kind = ? AND record_key = ?`,
		r.twin, kind, key,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ClearTwin removes all records owned by this twin.
func (r *RecordRepository) ClearTwin(ctx context.Context) error {
	_, err := r.store.Exec(ctx, `DELETE FROM twin_records WHERE twin = ?`, r.twin)
	return err
}

// ClearAllTwinRecords wipes all twin_records across every twin.
func (s *Store) ClearAllTwinRecords(ctx context.Context) error {
	_, err := s.Exec(ctx, `DELETE FROM twin_records`)
	return err
}

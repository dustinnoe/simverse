package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// SnapshotMeta summarizes a stored state snapshot.
type SnapshotMeta struct {
	Name        string `json:"name"`
	RecordCount int    `json:"record_count"`
	CreatedAt   string `json:"created_at"`
}

type snapshotPayload struct {
	Records []Record `json:"records"`
}

// SaveSnapshot captures all current twin_records under a named snapshot.
func (s *Store) SaveSnapshot(ctx context.Context, name string) (SnapshotMeta, error) {
	if name == "" {
		return SnapshotMeta{}, fmt.Errorf("snapshot name must not be empty")
	}

	rows, err := s.Query(ctx, `
		SELECT id, twin, kind, record_key, payload, created_at, updated_at
		FROM twin_records
		ORDER BY twin ASC, kind ASC, record_key ASC`)
	if err != nil {
		return SnapshotMeta{}, err
	}
	defer rows.Close()

	records := make([]Record, 0)
	for rows.Next() {
		var rec Record
		var payload string
		if err := rows.Scan(&rec.ID, &rec.Twin, &rec.Kind, &rec.Key, &payload, &rec.CreatedAt, &rec.UpdatedAt); err != nil {
			return SnapshotMeta{}, err
		}
		rec.Payload = json.RawMessage(payload)
		records = append(records, rec)
	}
	if err := rows.Err(); err != nil {
		return SnapshotMeta{}, err
	}

	raw, err := json.Marshal(snapshotPayload{Records: records})
	if err != nil {
		return SnapshotMeta{}, err
	}
	now := NowUTC()

	res, err := s.Exec(ctx, `UPDATE snapshots SET payload = ?, created_at = ? WHERE name = ?`, string(raw), now, name)
	if err != nil {
		return SnapshotMeta{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := s.Exec(ctx, `INSERT INTO snapshots (name, payload, created_at) VALUES (?, ?, ?)`, name, string(raw), now); err != nil {
			return SnapshotMeta{}, err
		}
	}

	return SnapshotMeta{
		Name:        name,
		RecordCount: len(records),
		CreatedAt:   now,
	}, nil
}

// RestoreSnapshot replaces all twin_records with the named snapshot atomically.
func (s *Store) RestoreSnapshot(ctx context.Context, name string) (SnapshotMeta, error) {
	var raw string
	var createdAt string
	err := s.QueryRow(ctx, `SELECT payload, created_at FROM snapshots WHERE name = ?`, name).Scan(&raw, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SnapshotMeta{}, ErrNotFound
	}
	if err != nil {
		return SnapshotMeta{}, err
	}

	var sp snapshotPayload
	if err := json.Unmarshal([]byte(raw), &sp); err != nil {
		return SnapshotMeta{}, fmt.Errorf("decode snapshot %q: %w", name, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SnapshotMeta{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM twin_records`); err != nil {
		_ = tx.Rollback()
		return SnapshotMeta{}, err
	}
	insertQ := s.Rebind(`INSERT INTO twin_records (id, twin, kind, record_key, payload, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`)
	for _, rec := range sp.Records {
		if _, err := tx.ExecContext(ctx, insertQ, rec.ID, rec.Twin, rec.Kind, rec.Key, string(rec.Payload), rec.CreatedAt, rec.UpdatedAt); err != nil {
			_ = tx.Rollback()
			return SnapshotMeta{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return SnapshotMeta{}, err
	}

	return SnapshotMeta{
		Name:        name,
		RecordCount: len(sp.Records),
		CreatedAt:   createdAt,
	}, nil
}

// ListSnapshots returns metadata for all stored snapshots.
func (s *Store) ListSnapshots(ctx context.Context) ([]SnapshotMeta, error) {
	rows, err := s.Query(ctx, `SELECT name, payload, created_at FROM snapshots ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]SnapshotMeta, 0)
	for rows.Next() {
		var name, raw, createdAt string
		if err := rows.Scan(&name, &raw, &createdAt); err != nil {
			return nil, err
		}
		var sp snapshotPayload
		_ = json.Unmarshal([]byte(raw), &sp)
		out = append(out, SnapshotMeta{
			Name:        name,
			RecordCount: len(sp.Records),
			CreatedAt:   createdAt,
		})
	}
	return out, rows.Err()
}

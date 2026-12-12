package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestRebindQuery(t *testing.T) {
	q := `SELECT * FROM audit_logs WHERE twin = ? AND path LIKE '?' AND status = ?`
	gotSQLite := RebindQuery(DialectSQLite, q)
	if gotSQLite != q {
		t.Fatalf("sqlite query mutated: %q", gotSQLite)
	}
	wantPG := `SELECT * FROM audit_logs WHERE twin = $1 AND path LIKE '?' AND status = $2`
	gotPG := RebindQuery(DialectPostgres, q)
	if gotPG != wantPG {
		t.Fatalf("postgres rebind mismatch:\ngot:  %s\nwant: %s", gotPG, wantPG)
	}
}

func TestStoreReposAuditAndSnapshots(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state.db")
	st, err := Open(ctx, "sqlite://"+dbPath)
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	defer st.Close()

	// UUIDv7 monotonicity
	u1, u2 := NewUUIDv7(), NewUUIDv7()
	if u1 == u2 || len(u1) != 36 {
		t.Fatalf("invalid UUIDv7 values: %q, %q", u1, u2)
	}

	// Repository CRUD
	repo := st.NewRepository("github")
	type doc struct {
		Title string `json:"title"`
		Count int    `json:"count"`
	}
	if err := repo.Put(ctx, "issue", "acme/app#1", doc{Title: "initial", Count: 1}); err != nil {
		t.Fatalf("put record: %v", err)
	}

	// Save snapshot "baseline"
	meta, err := st.SaveSnapshot(ctx, "baseline")
	if err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	if meta.RecordCount != 1 {
		t.Fatalf("expected 1 record in snapshot, got %d", meta.RecordCount)
	}

	// Mutate record & add another
	if err := repo.Put(ctx, "issue", "acme/app#1", doc{Title: "mutated", Count: 2}); err != nil {
		t.Fatalf("update record: %v", err)
	}
	if err := repo.Put(ctx, "issue", "acme/app#2", doc{Title: "second", Count: 3}); err != nil {
		t.Fatalf("put second record: %v", err)
	}

	// Rollback to "baseline"
	restored, err := st.RestoreSnapshot(ctx, "baseline")
	if err != nil {
		t.Fatalf("restore snapshot: %v", err)
	}
	if restored.RecordCount != 1 {
		t.Fatalf("expected 1 restored record, got %d", restored.RecordCount)
	}

	var got doc
	if err := repo.Get(ctx, "issue", "acme/app#1", &got); err != nil {
		t.Fatalf("get restored record: %v", err)
	}
	if got.Title != "initial" || got.Count != 1 {
		t.Fatalf("unexpected restored record: %+v", got)
	}
	if err := repo.Get(ctx, "issue", "acme/app#2", &got); err != ErrNotFound {
		t.Fatalf("expected second record to be absent after rollback, got %v", err)
	}

	// Audit recording and filtering
	if err := st.RecordAudit(ctx, AuditEntry{
		Protocol:   "https",
		Twin:       "github",
		Method:     "POST",
		Host:       "github.simverse",
		Path:       "/repos/acme/app/issues",
		StatusCode: 201,
		DurationMs: 4,
	}); err != nil {
		t.Fatalf("record audit: %v", err)
	}
	entries, err := st.ListAudit(ctx, AuditFilter{Twin: "github", Method: "post"})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(entries) != 1 || entries[0].StatusCode != 201 {
		t.Fatalf("unexpected audit entries: %+v", entries)
	}
}

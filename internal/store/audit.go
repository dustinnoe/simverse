package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// AuditEntry records a single inbound request handled by a Simverse twin or device.
type AuditEntry struct {
	ID             string            `json:"id"`
	Protocol       string            `json:"protocol"`
	Twin           string            `json:"twin"`
	Method         string            `json:"method"`
	Host           string            `json:"host"`
	Path           string            `json:"path"`
	Query          string            `json:"query,omitempty"`
	RemoteAddr     string            `json:"remote_addr,omitempty"`
	RequestHeaders map[string]string `json:"request_headers,omitempty"`
	RequestBody    string            `json:"request_body,omitempty"`
	StatusCode     int               `json:"status_code"`
	DurationMs     int64             `json:"duration_ms"`
	FaultApplied   string            `json:"fault_applied,omitempty"`
	CreatedAt      string            `json:"created_at"`
}

// AuditFilter controls filtering for GET /_admin/audit.
type AuditFilter struct {
	Twin     string
	Method   string
	Protocol string
	PathLike string
	Limit    int
}

// RecordAudit persists an inbound request into the audit_logs table.
func (s *Store) RecordAudit(ctx context.Context, entry AuditEntry) error {
	if entry.ID == "" {
		entry.ID = NewUUIDv7()
	}
	if entry.CreatedAt == "" {
		entry.CreatedAt = NowUTC()
	}
	hdrJSON := "{}"
	if len(entry.RequestHeaders) > 0 {
		if raw, err := json.Marshal(entry.RequestHeaders); err == nil {
			hdrJSON = string(raw)
		}
	}
	_, err := s.Exec(ctx, `
		INSERT INTO audit_logs (
			id, protocol, twin, method, host, path, query, remote_addr,
			request_headers, request_body, status_code, duration_ms, fault_applied, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ID, entry.Protocol, entry.Twin, entry.Method, entry.Host, entry.Path,
		entry.Query, entry.RemoteAddr, hdrJSON, entry.RequestBody, entry.StatusCode,
		entry.DurationMs, entry.FaultApplied, entry.CreatedAt,
	)
	return err
}

// ListAudit returns audit entries newest-first matching the supplied filter.
func (s *Store) ListAudit(ctx context.Context, filter AuditFilter) ([]AuditEntry, error) {
	var clauses []string
	var args []any

	if filter.Twin != "" {
		clauses = append(clauses, "twin = ?")
		args = append(args, filter.Twin)
	}
	if filter.Method != "" {
		clauses = append(clauses, "method = ?")
		args = append(args, strings.ToUpper(filter.Method))
	}
	if filter.Protocol != "" {
		clauses = append(clauses, "protocol = ?")
		args = append(args, filter.Protocol)
	}
	if filter.PathLike != "" {
		clauses = append(clauses, "path LIKE ?")
		args = append(args, "%"+filter.PathLike+"%")
	}

	limit := filter.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}

	query := `SELECT id, protocol, twin, method, host, path, query, remote_addr,
		request_headers, request_body, status_code, duration_ms, fault_applied, created_at
		FROM audit_logs`
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += fmt.Sprintf(" ORDER BY created_at DESC LIMIT %d", limit)

	rows, err := s.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	entries := make([]AuditEntry, 0)
	for rows.Next() {
		var e AuditEntry
		var hdrRaw string
		if err := rows.Scan(
			&e.ID, &e.Protocol, &e.Twin, &e.Method, &e.Host, &e.Path, &e.Query,
			&e.RemoteAddr, &hdrRaw, &e.RequestBody, &e.StatusCode, &e.DurationMs,
			&e.FaultApplied, &e.CreatedAt,
		); err != nil {
			return nil, err
		}
		if hdrRaw != "" && hdrRaw != "{}" {
			var hdrs map[string]string
			if err := json.Unmarshal([]byte(hdrRaw), &hdrs); err == nil {
				e.RequestHeaders = hdrs
			}
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// ClearAudit deletes all recorded audit entries.
func (s *Store) ClearAudit(ctx context.Context) error {
	_, err := s.Exec(ctx, `DELETE FROM audit_logs`)
	return err
}

// ClearAuditForTwin deletes all recorded audit entries belonging to a specific twin.
func (s *Store) ClearAuditForTwin(ctx context.Context, twin string) error {
	_, err := s.Exec(ctx, `DELETE FROM audit_logs WHERE twin = ?`, strings.ToLower(strings.TrimSpace(twin)))
	return err
}

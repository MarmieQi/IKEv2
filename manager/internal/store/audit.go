package store

import (
	"context"
	"strings"
	"time"
)

const maxAuditLogs = 2000

type AuditEntry struct {
	ID        int64
	CreatedAt time.Time
	Level     string
	Module    string
	Actor     string
	Message   string
}

func (s *Store) AddAuditLog(ctx context.Context, entry AuditEntry) error {
	if s == nil {
		return nil
	}
	ts := entry.CreatedAt
	if ts.IsZero() {
		ts = time.Now()
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_logs (created_at, level, module, actor, message) VALUES (?, ?, ?, ?, ?)`,
		ts.Unix(), entry.Level, entry.Module, entry.Actor, entry.Message,
	); err != nil {
		return err
	}
	// Keep only the latest maxAuditLogs rows so brute-force or long uptime never bloats disk.
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM audit_logs WHERE id <= (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 1 OFFSET ?)`,
		maxAuditLogs-1,
	)
	return err
}

func (s *Store) ListAuditLogs(ctx context.Context, level, module string, limit, offset int) ([]AuditEntry, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	if offset < 0 {
		offset = 0
	}
	var clauses []string
	var args []any
	if level = strings.TrimSpace(level); level != "" {
		clauses = append(clauses, "level = ?")
		args = append(args, level)
	}
	if module = strings.TrimSpace(module); module != "" {
		clauses = append(clauses, "module = ?")
		args = append(args, module)
	}
	where := ""
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_logs"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	queryArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, created_at, level, module, actor, message FROM audit_logs"+where+" ORDER BY id DESC LIMIT ? OFFSET ?",
		queryArgs...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var items []AuditEntry
	for rows.Next() {
		var item AuditEntry
		var ts int64
		if err := rows.Scan(&item.ID, &ts, &item.Level, &item.Module, &item.Actor, &item.Message); err != nil {
			return nil, 0, err
		}
		item.CreatedAt = time.Unix(ts, 0)
		items = append(items, item)
	}
	return items, total, rows.Err()
}

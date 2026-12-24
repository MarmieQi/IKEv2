package store

import (
	"context"
	"strings"
	"sync"
	"time"
)

const (
	maxAuditLogs        = 2000
	auditPruneInterval  = 100
	auditKeyCooldown    = 1 * time.Minute
	auditGlobalWindow   = 1 * time.Minute
	auditGlobalMaxBurst = 30
	auditThrottleMaxKey = 1024
)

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
	// Prune periodically (every 100 writes) to avoid doubling SQLite write IOPS.
	if s.auditWrites.Add(1)%auditPruneInterval != 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM audit_logs WHERE id <= (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 1 OFFSET ?)`,
		maxAuditLogs-1,
	)
	return err
}

// AuditThrottle bounds noisy failure audit writes per (module, ip, reason) key
// and globally per minute so high-rate scans cannot thrash disk I/O.
type AuditThrottle struct {
	mu      sync.Mutex
	seen    map[string]time.Time
	global  []time.Time
	now     func() time.Time
}

func NewAuditThrottle() *AuditThrottle {
	return &AuditThrottle{
		seen: make(map[string]time.Time),
		now:  time.Now,
	}
}

func (t *AuditThrottle) Allow(key string) bool {
	if t == nil {
		return true
	}
	now := t.now()
	cutoff := now.Add(-auditGlobalWindow)

	t.mu.Lock()
	defer t.mu.Unlock()

	if last, ok := t.seen[key]; ok && now.Sub(last) < auditKeyCooldown {
		return false
	}
	n := 0
	for _, ts := range t.global {
		if ts.After(cutoff) {
			t.global[n] = ts
			n++
		}
	}
	t.global = t.global[:n]
	if len(t.global) >= auditGlobalMaxBurst {
		return false
	}
	if len(t.seen) >= auditThrottleMaxKey {
		for k, ts := range t.seen {
			if now.Sub(ts) >= auditKeyCooldown {
				delete(t.seen, k)
			}
		}
		if len(t.seen) >= auditThrottleMaxKey {
			t.seen = make(map[string]time.Time)
		}
	}
	t.seen[key] = now
	t.global = append(t.global, now)
	return true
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

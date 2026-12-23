package store

import (
	"context"
	"time"
)

type AdminSession struct {
	TokenHash      string
	Admin          string
	PasswordDigest []byte
	ExpiresAt      time.Time
}

func (s *Store) AdminSessions(ctx context.Context) ([]AdminSession, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT token_hash, admin, password_digest, expires_at FROM admin_sessions ORDER BY expires_at ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []AdminSession
	for rows.Next() {
		var item AdminSession
		var expiresUnix int64
		if err := rows.Scan(&item.TokenHash, &item.Admin, &item.PasswordDigest, &expiresUnix); err != nil {
			return nil, err
		}
		item.ExpiresAt = time.Unix(expiresUnix, 0)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) SaveAdminSession(ctx context.Context, session AdminSession) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO admin_sessions (token_hash, admin, password_digest, expires_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(token_hash) DO UPDATE SET admin = excluded.admin, password_digest = excluded.password_digest, expires_at = excluded.expires_at`,
		session.TokenHash, session.Admin, session.PasswordDigest, session.ExpiresAt.Unix())
	return err
}

func (s *Store) DeleteAdminSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM admin_sessions WHERE token_hash = ?", tokenHash)
	return err
}

func (s *Store) PruneAdminSessions(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM admin_sessions WHERE expires_at <= ?", now.Unix())
	return err
}

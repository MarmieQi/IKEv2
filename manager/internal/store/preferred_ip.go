package store

import (
	"context"
	"database/sql"
)

func (s *Store) PreferredIPs(ctx context.Context) (map[string]string, error) {
	return s.readPreferredIPs(ctx, "preferred_ips")
}

func (s *Store) PPTPPreferredIPs(ctx context.Context) (map[string]string, error) {
	return s.readPreferredIPs(ctx, "pptp_preferred_ips")
}

func (s *Store) readPreferredIPs(ctx context.Context, tableName string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT name, address FROM "+tableName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]string)
	for rows.Next() {
		var name, address string
		if err := rows.Scan(&name, &address); err != nil {
			return nil, err
		}
		result[name] = address
	}
	return result, rows.Err()
}

func (s *Store) SaveConnectionSettings(ctx context.Context, account Account, limitsChanged, ipChanged, pptpIPChanged bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if limitsChanged {
		_, err = tx.ExecContext(ctx, `UPDATE accounts SET pending = 1, max_sessions = ?, upload_mbps = ?, download_mbps = ? WHERE name = ?`,
			account.MaxSessions, account.UploadMbps, account.DownloadMbps, account.Name)
		if err != nil {
			return err
		}
	}
	if ipChanged {
		if err := upsertPreferredIP(ctx, tx, "preferred_ips", account.Name, account.PreferredIP); err != nil {
			return err
		}
	}
	if pptpIPChanged {
		if err := upsertPreferredIP(ctx, tx, "pptp_preferred_ips", account.Name, account.PPTPPreferredIP); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func upsertPreferredIP(ctx context.Context, tx *sql.Tx, tableName, name, address string) error {
	var err error
	if address == "" {
		_, err = tx.ExecContext(ctx, "DELETE FROM "+tableName+" WHERE name = ?", name)
	} else {
		_, err = tx.ExecContext(ctx, "INSERT INTO "+tableName+" (name, address) VALUES (?, ?)\nON CONFLICT(name) DO UPDATE SET address = excluded.address", name, address)
	}
	return err
}

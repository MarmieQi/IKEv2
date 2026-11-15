package store

import "context"

func (s *Store) PreferredIPs(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT name, address FROM preferred_ips")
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

func (s *Store) SaveConnectionSettings(ctx context.Context, account Account, limitsChanged, ipChanged bool) error {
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
		if account.PreferredIP == "" {
			_, err = tx.ExecContext(ctx, "DELETE FROM preferred_ips WHERE name = ?", account.Name)
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO preferred_ips (name, address) VALUES (?, ?)
ON CONFLICT(name) DO UPDATE SET address = excluded.address`, account.Name, account.PreferredIP)
		}
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

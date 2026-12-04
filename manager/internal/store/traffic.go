package store

import (
	"context"
	"database/sql"
)

type TrafficDay struct {
	Account  string
	Day      string
	Upload   uint64
	Download uint64
}

func (s *Store) AddTrafficDaily(ctx context.Context, entries []TrafficDay) error {
	if len(entries) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO traffic_daily (account, day, upload_bytes, download_bytes)
VALUES (?, ?, ?, ?)
ON CONFLICT(account, day) DO UPDATE SET
    upload_bytes = upload_bytes + excluded.upload_bytes,
    download_bytes = download_bytes + excluded.download_bytes`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, entry := range entries {
		if entry.Account == "" || entry.Day == "" || (entry.Upload == 0 && entry.Download == 0) {
			continue
		}
		if _, err := stmt.ExecContext(ctx, entry.Account, entry.Day, int64(entry.Upload), int64(entry.Download)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) TrafficDaily(ctx context.Context, fromDay, toDay string) ([]TrafficDay, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if fromDay == "" && toDay == "" {
		rows, err = s.db.QueryContext(ctx, `SELECT account, day, upload_bytes, download_bytes
FROM traffic_daily ORDER BY day, account`)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT account, day, upload_bytes, download_bytes
FROM traffic_daily WHERE day >= ? AND day <= ? ORDER BY day, account`, fromDay, toDay)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []TrafficDay
	for rows.Next() {
		var (
			item           TrafficDay
			upload, downld int64
		)
		if err := rows.Scan(&item.Account, &item.Day, &upload, &downld); err != nil {
			return nil, err
		}
		if upload > 0 {
			item.Upload = uint64(upload)
		}
		if downld > 0 {
			item.Download = uint64(downld)
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

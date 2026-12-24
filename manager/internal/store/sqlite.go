package store

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"sync/atomic"

	_ "modernc.org/sqlite"
)

type Account struct {
	Limits
	Name            string
	Hash            []byte
	Enabled         bool
	Pending         bool
	PreferredIP     string
	PPTPPreferredIP string
}

type Limits struct {
	MaxSessions  int
	UploadMbps   int
	DownloadMbps int
}

type Store struct {
	db          *sql.DB
	auditWrites atomic.Uint64
}

const schema = `
CREATE TABLE IF NOT EXISTS accounts (
    name TEXT PRIMARY KEY COLLATE NOCASE,
    nt_hash BLOB NOT NULL CHECK (length(nt_hash) = 16),
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    pending INTEGER NOT NULL CHECK (pending IN (0, 1)),
    max_sessions INTEGER NOT NULL DEFAULT 0 CHECK (max_sessions BETWEEN 0 AND 65535),
    upload_mbps INTEGER NOT NULL DEFAULT 0 CHECK (upload_mbps BETWEEN 0 AND 10000),
    download_mbps INTEGER NOT NULL DEFAULT 0 CHECK (download_mbps BETWEEN 0 AND 10000)
);
CREATE TABLE IF NOT EXISTS preferred_ips (
    name TEXT PRIMARY KEY COLLATE NOCASE REFERENCES accounts(name),
    address TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS pptp_preferred_ips (
    name TEXT PRIMARY KEY COLLATE NOCASE REFERENCES accounts(name),
    address TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS vpn_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    configuration TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic_daily (
    account TEXT NOT NULL COLLATE NOCASE,
    day TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL DEFAULT 0 CHECK (upload_bytes >= 0),
    download_bytes INTEGER NOT NULL DEFAULT 0 CHECK (download_bytes >= 0),
    PRIMARY KEY (account, day)
);
CREATE INDEX IF NOT EXISTS idx_traffic_daily_day ON traffic_daily(day);
CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash TEXT PRIMARY KEY,
    admin TEXT NOT NULL,
    password_digest BLOB NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at);
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    level TEXT NOT NULL,
    module TEXT NOT NULL,
    actor TEXT NOT NULL,
    message TEXT NOT NULL
);`

const selectAccount = `SELECT accounts.name, nt_hash, enabled, pending, max_sessions, upload_mbps, download_mbps,
    COALESCE(preferred_ips.address, ''), COALESCE(pptp_preferred_ips.address, '')
    FROM accounts
    LEFT JOIN preferred_ips ON preferred_ips.name = accounts.name
    LEFT JOIN pptp_preferred_ips ON pptp_preferred_ips.name = accounts.name`

func Open(path string) (*Store, error) {
	dsn := ":memory:"
	if path != ":memory:" {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		if err := file.Close(); err != nil {
			return nil, err
		}
		location := url.URL{Scheme: "file", Opaque: path, RawQuery: "mode=rw"}
		dsn = location.String()
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	if path != ":memory:" {
		for _, pragma := range []string{
			"PRAGMA journal_mode=WAL",
			"PRAGMA synchronous=NORMAL",
			"PRAGMA busy_timeout=5000",
		} {
			if _, err := db.Exec(pragma); err != nil {
				db.Close()
				return nil, err
			}
		}
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Prepare(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Accounts(ctx context.Context) ([]Account, error) {
	rows, err := s.db.QueryContext(ctx, selectAccount+" ORDER BY accounts.rowid")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var accounts []Account
	for rows.Next() {
		var account Account
		if err := rows.Scan(&account.Name, &account.Hash, &account.Enabled, &account.Pending, &account.MaxSessions, &account.UploadMbps, &account.DownloadMbps, &account.PreferredIP, &account.PPTPPreferredIP); err != nil {
			return nil, err
		}
		accounts = append(accounts, account)
	}
	return accounts, rows.Err()
}

func (s *Store) Account(ctx context.Context, name string) (Account, error) {
	var account Account
	err := s.db.QueryRowContext(ctx, selectAccount+" WHERE accounts.name = ?", name).
		Scan(&account.Name, &account.Hash, &account.Enabled, &account.Pending, &account.MaxSessions, &account.UploadMbps, &account.DownloadMbps, &account.PreferredIP, &account.PPTPPreferredIP)
	return account, err
}

func (s *Store) Add(ctx context.Context, account Account) error {
	result, err := s.db.ExecContext(ctx, `INSERT INTO accounts (name, nt_hash, enabled, pending)
VALUES (?, ?, 1, 1)
ON CONFLICT(name) DO NOTHING`, account.Name, account.Hash)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err == nil && changed == 0 {
		return errors.New("VPN 用户名已存在")
	}
	return err
}

func (s *Store) Update(ctx context.Context, account Account) error {
	_, err := s.db.ExecContext(ctx, "UPDATE accounts SET nt_hash = ?, enabled = ?, pending = 1, max_sessions = ?, upload_mbps = ?, download_mbps = ? WHERE name = ?", account.Hash, account.Enabled, account.MaxSessions, account.UploadMbps, account.DownloadMbps, account.Name)
	return err
}

func (s *Store) Applied(ctx context.Context, name string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE accounts SET pending = 0 WHERE name = ?", name)
	return err
}

func (s *Store) DeleteAccount(ctx context.Context, name string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM preferred_ips WHERE name = ?", name); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM pptp_preferred_ips WHERE name = ?", name); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM accounts WHERE name = ?", name); err != nil {
		return err
	}
	return tx.Commit()
}

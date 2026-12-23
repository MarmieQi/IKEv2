package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"ikev2/manager/internal/accounts"
	"ikev2/manager/internal/store"
	"ikev2/manager/internal/vpn"
)

type noopGateway struct{}

func (noopGateway) Apply(context.Context, store.Account) error        { return nil }
func (noopGateway) Sessions(context.Context, bool) ([]vpn.Session, error) { return nil, nil }

func TestPersistentAdminSessionAndRateLimit(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "manager.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	hash, err := accounts.PasswordHash("secret-pass")
	if err != nil {
		t.Fatal(err)
	}
	newServer := func(pwHash []byte) http.Handler {
		return (&Server{
			Accounts:     &accounts.Service{Store: db, VPN: noopGateway{}},
			Admin:        "admin",
			PasswordHash: pwHash,
		}).Handler()
	}

	h1 := newServer(hash)
	doPost := func(h http.Handler, path string, form url.Values, cookie *http.Cookie, remoteAddr string, https bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://"+req.Host)
		req.RemoteAddr = remoteAddr
		if https {
			req.Header.Set("X-Forwarded-Proto", "https")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Login succeeds and persists hashed token in SQLite with 7-day MaxAge and Secure via X-Forwarded-Proto.
	res := doPost(h1, "/login", url.Values{"username": {"admin"}, "password": {"secret-pass"}}, nil, "192.168.1.10:5555", true)
	if res.Code != http.StatusSeeOther || len(res.Result().Cookies()) != 1 {
		t.Fatalf("login failed: code=%d cookies=%d", res.Code, len(res.Result().Cookies()))
	}
	cookie := res.Result().Cookies()[0]
	if cookie.MaxAge != int(sessionLifetime.Seconds()) || !cookie.Secure || !cookie.HttpOnly {
		t.Fatalf("unexpected cookie flags: %+v", cookie)
	}
	persisted, err := db.AdminSessions(ctx)
	if err != nil || len(persisted) != 1 {
		t.Fatalf("expected 1 persisted session, got %d (%v)", len(persisted), err)
	}
	if persisted[0].TokenHash == cookie.Value || persisted[0].TokenHash != hashSessionToken(cookie.Value) {
		t.Fatalf("persisted token must be SHA-256 hash, not raw token")
	}

	// 2. Simulate container restart: brand new Server with the same SQLite DB still accepts the cookie.
	h2 := newServer(hash)
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("persisted session did not survive server restart: code=%d", rec.Code)
	}

	// 3. Changing admin password invalidates persisted sessions on restart.
	newHash, _ := accounts.PasswordHash("changed-pass")
	h3 := newServer(newHash)
	req = httptest.NewRequest("GET", "/", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h3.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("password change must invalidate old persisted session: code=%d", rec.Code)
	}

	// 4. Re-login on h3, then logout must delete from SQLite so h4 rejects it.
	res = doPost(h3, "/login", url.Values{"username": {"admin"}, "password": {"changed-pass"}}, nil, "192.168.1.10:5556", false)
	cookie2 := res.Result().Cookies()[0]
	doPost(h3, "/logout", nil, cookie2, "192.168.1.10:5556", false)
	h4 := newServer(newHash)
	req = httptest.NewRequest("GET", "/", nil)
	req.AddCookie(cookie2)
	rec = httptest.NewRecorder()
	h4.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("logged-out session remained valid after restart: code=%d", rec.Code)
	}

	// 5. Per-IP sliding-window rate limiter blocks 11th failed attempt with 429, other IP unaffected.
	for i := 0; i < loginMaxAttempts; i++ {
		r := doPost(h4, "/login", url.Values{"username": {"admin"}, "password": {"wrong"}}, nil, "10.0.0.9:1234", false)
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, r.Code)
		}
	}
	blocked := doPost(h4, "/login", url.Values{"username": {"admin"}, "password": {"wrong"}}, nil, "10.0.0.9:1235", false)
	if blocked.Code != http.StatusTooManyRequests {
		t.Fatalf("11th attempt expected 429, got %d", blocked.Code)
	}
	otherIP := doPost(h4, "/login", url.Values{"username": {"admin"}, "password": {"changed-pass"}}, nil, "10.0.0.10:1234", false)
	if otherIP.Code != http.StatusSeeOther {
		t.Fatalf("other IP should not be rate limited, got %d", otherIP.Code)
	}
}

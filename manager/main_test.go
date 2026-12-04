package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"ikev2/manager/internal/accounts"
	"ikev2/manager/internal/settings"
	"ikev2/manager/internal/store"
	"ikev2/manager/internal/traffic"
	"ikev2/manager/internal/vpn"
	"ikev2/manager/internal/web"
)

type failingApplyVPN struct {
	vpn.Gateway
}

func (failingApplyVPN) Apply(context.Context, store.Account) error {
	return errors.New("VPN revoke failed")
}

func TestManagedAccounts(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "manager.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	vpnAccounts := []store.Account{
		{Name: "old", Hash: make([]byte, 16)},
		{Name: "second", Hash: make([]byte, 16)},
	}
	hash, err := accounts.PasswordHash("test-admin-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	for _, item := range vpnAccounts {
		if err := db.Add(ctx, item); err != nil {
			t.Fatal(err)
		}
		if err := db.Applied(ctx, item.Name); err != nil {
			t.Fatal(err)
		}
	}
	gateway := &previewVPN{items: []vpn.Session{
		{ID: "1", Account: "old"}, {ID: "2", Account: "second"},
	}}
	service := &accounts.Service{Store: db, VPN: gateway}
	initial := store.VPNSettings{"VPN_DOMAIN": "vpn.example.com", "VPN_DNS": "1.1.1.1", "VPN_ROUTES": "0.0.0.0/0"}
	active, err := settings.LoadOrSeed(ctx, db, func() (store.VPNSettings, error) { return initial, nil })
	if err != nil {
		t.Fatal(err)
	}
	restarts := 0
	activePreferred := map[string]string{}
	tracker := traffic.New(db, gateway)
	handler := (&web.Server{
		Accounts: service, Traffic: tracker, Admin: "admin", PasswordHash: hash, ActiveSettings: active,
		ActivePreferredIPs: activePreferred,
		RequestRestart:     func() { restarts++ },
	}).Handler()

	send := func(method, path string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if method == "POST" {
			request.Header.Set("Origin", "http://"+request.Host)
		}
		if cookie != nil {
			request.AddCookie(cookie)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}

	for _, endpoint := range []struct{ method, path string }{
		{"GET", "/"}, {"GET", "/settings"}, {"GET", "/sessions"}, {"GET", "/sessions/traffic"},
		{"GET", "/traffic"}, {"GET", "/traffic/data"},
		{"GET", "/accounts/connections"},
		{"POST", "/settings"}, {"POST", "/settings/restart"}, {"POST", "/accounts"}, {"POST", "/logout"},
	} {
		response := send(endpoint.method, endpoint.path, nil, nil)
		if response.Code != 303 || response.Header().Get("Location") != "/login" {
			t.Fatalf("anonymous %s %s was not redirected to login", endpoint.method, endpoint.path)
		}
	}
	loginPage := send("GET", "/login", nil, nil)
	if loginPage.Header().Get("Referrer-Policy") != "same-origin" {
		t.Fatal("login page must preserve Origin for same-origin form submissions")
	}
	login := send("POST", "/login", url.Values{"username": {"admin"}, "password": {"test-admin-password"}}, nil)
	if login.Code != 303 || len(login.Result().Cookies()) != 1 {
		t.Fatalf("login failed: %d", login.Code)
	}
	cookie := login.Result().Cookies()[0]
	if response := send("GET", "/traffic", nil, cookie); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "流量统计") {
		t.Fatalf("traffic page failed: %d", response.Code)
	}
	if response := send("GET", "/traffic/data?range=7d", nil, cookie); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"series"`) {
		t.Fatalf("traffic data failed: %d", response.Code)
	}
	if response := send("POST", "/settings/restart", nil, cookie); response.Code != http.StatusConflict || restarts != 0 {
		t.Fatal("restart must require pending settings")
	}
	preferred := url.Values{
		"action": {"connection-settings"}, "username": {"OLD"}, "preferred_ip": {"10.66.0.10"},
		"max_sessions": {"2"}, "upload_mbps": {"10"}, "download_mbps": {"20"},
	}
	if response := send("POST", "/accounts", preferred, cookie); response.Code != 303 || response.Header().Get("Location") != "/settings" {
		t.Fatal("saving a preferred IP should redirect to VPN settings")
	}
	if response := send("GET", "/settings", nil, cookie); !strings.Contains(response.Body.String(), "重启并应用") {
		t.Fatal("a preferred IP edit should mark settings for restart")
	}
	connection, err := db.Account(ctx, "old")
	if err != nil || connection.Limits != (store.Limits{MaxSessions: 2, UploadMbps: 10, DownloadMbps: 20}) ||
		connection.PreferredIP != "10.66.0.10" || connection.Pending {
		t.Fatalf("connection settings were not saved and applied together: %+v, %v", connection, err)
	}
	preferred.Del("preferred_ip")
	if response := send("POST", "/accounts", preferred, cookie); response.Code != http.StatusBadRequest {
		t.Fatal("an omitted preferred IP field must not clear the reservation")
	}
	preferred.Set("preferred_ip", "10.66.0.10")
	preferred.Set("username", "second")
	send("POST", "/accounts", preferred, cookie)
	preferred.Set("preferred_ip", "10.66.0.255")
	send("POST", "/accounts", preferred, cookie)
	addresses, err := db.PreferredIPs(ctx)
	if err != nil || len(addresses) != 1 || addresses["old"] != "10.66.0.10" {
		t.Fatalf("invalid preferred IP was accepted: %v, %v", addresses, err)
	}
	connection, err = db.Account(ctx, "second")
	if err != nil || connection.Limits != (store.Limits{}) {
		t.Fatalf("invalid preferred IP allowed a partial quota update: %+v, %v", connection, err)
	}
	preferred.Set("username", "old")
	preferred.Set("preferred_ip", "")
	if response := send("POST", "/accounts", preferred, cookie); response.Code != 303 {
		t.Fatal("clearing a preferred IP failed")
	}
	if response := send("POST", "/settings/restart", nil, cookie); response.Code != http.StatusConflict || restarts != 0 {
		t.Fatal("reverting a preferred IP edit should clear the restart notice")
	}
	crossSite := httptest.NewRequest("POST", "/accounts", nil)
	crossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	crossSite.AddCookie(cookie)
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, crossSite)
	if denied.Code != http.StatusForbidden {
		t.Fatal("cross-site account change was not blocked")
	}
	form := url.Values{
		"VPN_DOMAIN": {"vpn2.example.com"}, "VPN_MODE": {"proxyarp"},
		"VPN_DNS": {"9.9.9.9", "8.8.8.8"}, "VPN_ROUTES": {"192.168.0.0/24"},
		"PROXYARP_POOL": {"192.168.0.201-192.168.0.210"}, "PROXYARP_GATEWAY": {"192.168.0.4"},
	}
	if response := send("POST", "/settings", form, cookie); response.Code != 303 {
		t.Fatalf("saving VPN settings failed: %d", response.Code)
	}
	if response := send("GET", "/settings", nil, cookie); !strings.Contains(response.Body.String(), "重启并应用") {
		t.Fatal("saved settings should be pending until restart")
	}
	crossSiteRestart := httptest.NewRequest("POST", "/settings/restart", nil)
	crossSiteRestart.Header.Set("Sec-Fetch-Site", "cross-site")
	crossSiteRestart.AddCookie(cookie)
	restartDenied := httptest.NewRecorder()
	handler.ServeHTTP(restartDenied, crossSiteRestart)
	if restartDenied.Code != http.StatusForbidden || restarts != 0 {
		t.Fatal("cross-site restart was not blocked")
	}
	if response := send("POST", "/settings/restart", nil, cookie); response.Code != http.StatusAccepted || restarts != 1 {
		t.Fatal("authenticated restart with pending settings was not accepted")
	}
	form.Set("VPN_ROUTES", "192.168.0.1/24")
	send("POST", "/settings", form, cookie)
	saved, err := settings.LoadOrSeed(ctx, db, func() (store.VPNSettings, error) {
		t.Fatal("saved settings should not read .env")
		return nil, nil
	})
	if err != nil || saved["VPN_DOMAIN"] != "vpn2.example.com" || saved["VPN_MODE"] != "proxyarp" ||
		saved["VPN_DNS"] != "9.9.9.9,8.8.8.8" || saved["VPN_ROUTES"] != "192.168.0.0/24" ||
		saved["PROXYARP_GATEWAY"] != "192.168.0.4" {
		t.Fatalf("invalid save or stale env changed saved settings: %+v, %v", saved, err)
	}
	for _, change := range []url.Values{
		{"action": {"add"}, "username": {"admin"}, "password": {"password"}},
		{"action": {"reset"}, "username": {"admin"}, "password": {"new-password"}},
		{"action": {"disable"}, "username": {"old"}},
	} {
		if response := send("POST", "/accounts", change, cookie); response.Code != 303 {
			t.Fatalf("account action %s failed: %d", change.Get("action"), response.Code)
		}
	}
	dashboard := send("GET", "/", nil, cookie)
	if dashboard.Code != http.StatusOK {
		t.Fatalf("loading account dashboard failed: %d", dashboard.Code)
	}
	body := dashboard.Body.String()
	previous := -1
	for _, name := range []string{"old", "second", "admin"} {
		position := strings.Index(body, `data-account="`+name+`"`)
		if position <= previous {
			t.Fatalf("account %q is missing or out of insertion order", name)
		}
		previous = position
	}
	old, err := db.Account(ctx, "old")
	if err != nil || old.Enabled || old.Pending {
		t.Fatalf("unexpected persisted disabled state: enabled=%v pending=%v error=%v", old.Enabled, old.Pending, err)
	}
	sessions, err := gateway.Sessions(ctx, false)
	if err != nil || len(sessions) != 1 || sessions[0].ID != "2" {
		t.Fatal("disabling old account should disconnect only its session")
	}
	if response := send("GET", "/accounts/connections", nil, cookie); response.Code != http.StatusOK ||
		strings.TrimSpace(response.Body.String()) != `{"total":1,"counts":{"second":1}}` {
		t.Fatalf("unexpected online counts: %d %s", response.Code, response.Body)
	}
	if response := send("GET", "/sessions/traffic", nil, cookie); response.Code != 200 ||
		!strings.Contains(response.Body.String(), `"account":"second"`) ||
		!strings.Contains(response.Body.String(), `"traffic":`) {
		t.Fatal("session refresh must include account details and traffic")
	}
	preferred.Set("username", "second")
	preferred.Set("preferred_ip", "192.168.0.205")
	if response := send("POST", "/accounts", preferred, cookie); response.Code != 303 {
		t.Fatalf("saving the second account's preferred IP failed: %d", response.Code)
	}
	activePreferred["second"] = "192.168.0.205"
	deleteAccount := url.Values{"action": {"delete"}, "username": {"SECOND"}}
	service.VPN = failingApplyVPN{gateway}
	if response := send("POST", "/accounts", deleteAccount, cookie); !strings.Contains(response.Body.String(), "VPN revoke failed") {
		t.Fatalf("failed account revocation was not reported: %d", response.Code)
	}
	disabled, err := db.Account(ctx, "second")
	if err != nil || disabled.Enabled || !disabled.Pending || disabled.PreferredIP != "192.168.0.205" {
		t.Fatalf("failed revocation must leave a disabled account and its reservation for retry: %+v, %v", disabled, err)
	}
	service.VPN = gateway
	if response := send("POST", "/accounts", deleteAccount, cookie); response.Code != 303 ||
		response.Header().Get("Location") != "/settings" {
		t.Fatalf("deleting an online account failed: %d", response.Code)
	}
	if _, err := db.Account(ctx, "second"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted account remained in the store: %v", err)
	}
	if addresses, err := db.PreferredIPs(ctx); err != nil || len(addresses) != 0 {
		t.Fatalf("deleted account left a reservation: %v, %v", addresses, err)
	}
	recreate := url.Values{"action": {"add"}, "username": {"SECOND"}, "password": {"new-password"}}
	if response := send("POST", "/accounts", recreate, cookie); !strings.Contains(response.Body.String(), "再创建同名账号") {
		t.Fatal("a recreated account could inherit the old reservation before restart")
	}
	if response := send("GET", "/accounts/connections", nil, cookie); response.Code != http.StatusOK ||
		strings.TrimSpace(response.Body.String()) != `{"total":0,"counts":{}}` {
		t.Fatalf("unexpected online counts after disconnect: %d %s", response.Code, response.Body)
	}
	if response := send("GET", "/sessions", nil, cookie); response.Code != 200 || !strings.Contains(response.Body.String(), "当前没有在线连接") {
		t.Fatal("session page did not show empty state")
	}
	if response := send("GET", "/sessions/traffic", nil, cookie); response.Code != 200 || strings.TrimSpace(response.Body.String()) != "[]" {
		t.Fatal("session refresh must return an empty list after all sessions end")
	}
	if response := send("POST", "/logout", nil, cookie); response.Header().Get("Location") != "/login" {
		t.Fatal("logout did not redirect to login")
	}
	if response := send("GET", "/settings", nil, cookie); response.Code != 303 || response.Header().Get("Location") != "/login" {
		t.Fatal("logged-out session could still read settings")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	account, err := db.Account(ctx, "admin")
	expected, _ := accounts.PasswordHash("new-password")
	if err != nil || !account.Enabled || account.Pending || hex.EncodeToString(account.Hash) != hex.EncodeToString(expected) {
		t.Fatal("new credentials did not survive reopening SQLite")
	}
	if err := db.Add(ctx, store.Account{Name: "ADMIN", Hash: expected}); err == nil {
		t.Fatal("duplicate VPN username was accepted")
	}
}

func TestReadAdmin(t *testing.T) {
	for _, contents := range []string{
		"\ufeff# admin\r\nadmin:password\r\n",
		"admin:{NT}8846F7EAEE8FB117AD06BDD830B7586C\n",
	} {
		name, hash, err := readAdmin(strings.NewReader(contents))
		if err != nil || name != "admin" || hex.EncodeToString(hash) != "8846f7eaee8fb117ad06bdd830b7586c" {
			t.Fatalf("failed to read administrator credentials: %v", err)
		}
	}
	if _, _, err := readAdmin(strings.NewReader("admin:password\nvpn-user:password\n")); err == nil {
		t.Fatal("accepted more than one administrator entry")
	}
}

package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"ikev2/manager/internal/accounts"
	"ikev2/manager/internal/diagnostics"
	"ikev2/manager/internal/settings"
	"ikev2/manager/internal/store"
	"ikev2/manager/internal/traffic"
	"ikev2/manager/internal/vpn"
)

//go:embed templates/*.html static/*
var files embed.FS

var pages = template.Must(template.ParseFS(files, "templates/*.html"))

type Server struct {
	Diagnostics        *diagnostics.Monitor
	Accounts           *accounts.Service
	Traffic            *traffic.Tracker
	Admin              string
	PasswordHash       []byte
	Preview            bool
	ActiveSettings     store.VPNSettings
	ActivePreferredIPs map[string]string
	RequestRestart     func()
	UnbanPPTP          func(ip string) error
	sessionMu          sync.Mutex
	authStore          *authSessions
	loginMu            sync.Mutex
	limiter            *loginRateLimiter
}

type row struct {
	store.Account
	Connections        int
	PreferredIPPending bool
}

type logRow struct {
	Level   string
	Module  string
	Time    string
	Actor   string
	Message string
}

type page struct {
	Diagnostics     diagnostics.Snapshot
	Admin           string
	Preview         bool
	Tab             string
	Error           string
	Notice          string
	Rows            []row
	Sessions        []vpn.Session
	SessionError    bool
	Enabled         int
	Settings        store.VPNSettings
	SettingsPending bool
	CanRestart      bool
	DNSRows         []string
	Logs            []logRow
	LogLevel        string
	LogModule       string
	LogPage         int
	LogTotalPages   int
	LogTotal        int
	LogPrevPage     int
	LogNextPage     int
}

func (s *Server) Handler() http.Handler {
	public := http.NewServeMux()
	admin := http.NewServeMux()
	assets, err := fs.Sub(files, "static")
	if err != nil {
		panic(err)
	}
	public.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(assets))))
	public.HandleFunc("GET /login", s.loginPage)
	public.HandleFunc("POST /login", s.login)
	public.Handle("/", s.auth(admin))
	admin.HandleFunc("POST /logout", s.logout)
	admin.HandleFunc("GET /{$}", s.dashboard)
	admin.HandleFunc("GET /sessions", s.dashboard)
	admin.HandleFunc("GET /sessions/traffic", s.traffic)
	admin.HandleFunc("GET /diagnostics", func(w http.ResponseWriter, r *http.Request) {
		data := page{Admin: s.Admin, Preview: s.Preview, Tab: "diagnostics"}
		if s.Diagnostics != nil {
			data.Diagnostics = s.Diagnostics.Snapshot(r.Context())
			data.Diagnostics.Security.CanUnban = s.UnbanPPTP != nil
		}
		render(w, "dashboard.html", data)
	})
	if s.UnbanPPTP != nil {
		admin.HandleFunc("POST /diagnostics/unban", s.unbanPPTP)
	}
	admin.HandleFunc("GET /logs", s.logsPage)
	admin.HandleFunc("GET /traffic", s.trafficPage)
	admin.HandleFunc("GET /traffic/data", s.trafficData)
	admin.HandleFunc("GET /accounts/connections", s.connections)
	admin.HandleFunc("POST /accounts", s.change)
	admin.HandleFunc("GET /settings", s.vpnSettings)
	admin.HandleFunc("POST /settings", s.saveSettings)
	if s.RequestRestart != nil {
		admin.HandleFunc("POST /settings/restart", s.restart)
	}
	guard := http.NewCrossOriginProtection().Handler(public)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// Keep Origin on same-origin form submissions over LAN HTTP.
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		guard.ServeHTTP(w, r)
	})
}

func (s *Server) logAudit(level, module, actor, message string) {
	if s.Accounts == nil || s.Accounts.Store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.Accounts.Store.AddAuditLog(ctx, store.AuditEntry{
		Level: level, Module: module, Actor: actor, Message: message,
	})
}

func (s *Server) logsPage(w http.ResponseWriter, r *http.Request) {
	const pageSize = 30
	level := strings.TrimSpace(r.URL.Query().Get("level"))
	module := strings.TrimSpace(r.URL.Query().Get("module"))
	pageNum, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || pageNum < 1 {
		pageNum = 1
	}
	data := page{
		Admin: s.Admin, Preview: s.Preview, Tab: "logs",
		LogLevel: level, LogModule: module, LogPage: pageNum,
	}
	if s.Accounts != nil && s.Accounts.Store != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		items, total, listErr := s.Accounts.Store.ListAuditLogs(ctx, level, module, pageSize, (pageNum-1)*pageSize)
		if listErr != nil {
			log.Printf("list audit logs: %v", listErr)
			data.Error = "读取日志失败。"
		} else {
			totalPages := (total + pageSize - 1) / pageSize
			if totalPages < 1 {
				totalPages = 1
			}
			data.LogTotal = total
			data.LogTotalPages = totalPages
			if pageNum > 1 {
				data.LogPrevPage = pageNum - 1
			}
			if pageNum < totalPages {
				data.LogNextPage = pageNum + 1
			}
			for _, item := range items {
				data.Logs = append(data.Logs, logRow{
					Level:   item.Level,
					Module:  item.Module,
					Time:    item.CreatedAt.Local().Format("2006-01-02 15:04:05"),
					Actor:   item.Actor,
					Message: item.Message,
				})
			}
		}
	}
	render(w, "dashboard.html", data)
}

func (s *Server) unbanPPTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "读取表单失败", http.StatusBadRequest)
		return
	}
	ip := strings.TrimSpace(r.PostForm.Get("ip"))
	if err := s.UnbanPPTP(ip); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.Diagnostics != nil {
		s.Diagnostics.ClearBan(ip)
	}
	s.logAudit("普通", "PPTP", s.Admin, "手动解封 IP:"+ip)
	http.Redirect(w, r, "/diagnostics", http.StatusSeeOther)
}

func (s *Server) vpnSettings(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	values, err := s.Accounts.Store.VPNSettings(ctx)
	if err != nil {
		log.Printf("读取 VPN 设置: %v", err)
		http.Error(w, "读取 VPN 设置失败", http.StatusInternalServerError)
		return
	}
	preferred, err := s.Accounts.Store.PreferredIPs(ctx)
	if err != nil {
		log.Printf("读取优先 VPN IP: %v", err)
		http.Error(w, "读取优先 VPN IP 失败", http.StatusInternalServerError)
		return
	}
	render(w, "dashboard.html", page{
		Admin: s.Admin, Preview: s.Preview, Tab: "settings",
		Settings: values, SettingsPending: !maps.Equal(values, s.ActiveSettings) || !maps.Equal(preferred, s.ActivePreferredIPs),
		CanRestart: s.RequestRestart != nil,
		DNSRows:    strings.Split(values["VPN_DNS"], ","),
	})
}

func (s *Server) restart(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	values, err := s.Accounts.Store.VPNSettings(ctx)
	if err != nil {
		log.Printf("读取待应用的 VPN 设置: %v", err)
		http.Error(w, "读取 VPN 设置失败", http.StatusInternalServerError)
		return
	}
	preferred, err := s.Accounts.Store.PreferredIPs(ctx)
	if err != nil {
		log.Printf("读取优先 VPN IP: %v", err)
		http.Error(w, "读取优先 VPN IP 失败", http.StatusInternalServerError)
		return
	}
	if maps.Equal(values, s.ActiveSettings) && maps.Equal(preferred, s.ActivePreferredIPs) {
		http.Error(w, "没有待应用的 VPN 设置", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	s.logAudit("普通", "管理后台", s.Admin, "请求重启并应用 VPN 设置")
	s.RequestRestart()
}

func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "读取表单失败", http.StatusBadRequest)
		return
	}
	input := make(store.VPNSettings, len(settings.Keys))
	for _, key := range settings.Keys {
		input[key] = r.PostForm.Get(key)
	}
	dnsRows := r.PostForm["VPN_DNS"]
	if len(dnsRows) == 0 {
		dnsRows = []string{""}
	}
	var dnsAddresses []string
	for i, row := range dnsRows {
		if strings.Contains(row, ",") {
			render(w, "dashboard.html", page{
				Admin: s.Admin, Preview: s.Preview, Tab: "settings", Settings: input, DNSRows: dnsRows,
				Error: fmt.Sprintf("DNS 第 %d 行只能填写一个 IPv4 地址。", i+1),
			})
			return
		}
		if address := strings.TrimSpace(row); address != "" {
			dnsAddresses = append(dnsAddresses, address)
		}
	}
	input["VPN_DNS"] = strings.Join(dnsAddresses, ",")
	values, err := settings.Parse(input)
	if err != nil {
		render(w, "dashboard.html", page{
			Admin: s.Admin, Preview: s.Preview, Tab: "settings", Error: err.Error(),
			Settings: input, DNSRows: dnsRows,
		})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if err := s.Accounts.SaveVPNSettings(ctx, values); err != nil {
		render(w, "dashboard.html", page{
			Admin: s.Admin, Preview: s.Preview, Tab: "settings", Error: err.Error(),
			Settings: input, DNSRows: dnsRows,
		})
		return
	}
	s.logAudit("普通", "管理后台", s.Admin, "保存 VPN 设置")
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

func (s *Server) traffic(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	sessions, err := s.Accounts.VPN.Sessions(ctx, true)
	if err != nil {
		http.Error(w, "读取会话速度失败", http.StatusServiceUnavailable)
		return
	}
	if sessions == nil {
		sessions = []vpn.Session{}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(sessions)
}

func (s *Server) trafficPage(w http.ResponseWriter, r *http.Request) {
	render(w, "dashboard.html", page{Admin: s.Admin, Preview: s.Preview, Tab: "traffic"})
}

func (s *Server) trafficData(w http.ResponseWriter, r *http.Request) {
	if s.Traffic == nil {
		http.Error(w, "流量统计暂不可用", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	report, err := s.Traffic.Report(ctx, r.URL.Query().Get("range"), r.URL.Query().Get("account"))
	if err != nil {
		log.Printf("read traffic report: %v", err)
		http.Error(w, "读取流量统计失败", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(report)
}

func (s *Server) connections(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	sessions, err := s.Accounts.VPN.Sessions(ctx, false)
	if err != nil {
		http.Error(w, "读取连接数失败", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(struct {
		Total  int            `json:"total"`
		Counts map[string]int `json:"counts"`
	}{len(sessions), connectionCounts(sessions)})
}

func connectionCounts(sessions []vpn.Session) map[string]int {
	counts := make(map[string]int)
	for _, session := range sessions {
		counts[strings.ToLower(session.Account)]++
	}
	return counts
}

func render(w http.ResponseWriter, name string, data page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

func (s *Server) auth(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authenticated(r) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	}
}

func (s *Server) authenticated(r *http.Request) bool {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	return s.ensureAuth().valid(cookie.Value)
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.authenticated(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	render(w, "login.html", page{Preview: s.Preview})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "表单无效", 400)
		return
	}
	ip := clientIP(r)
	attemptedUser := strings.TrimSpace(r.PostForm.Get("username"))
	if !s.ensureLimiter().allow(ip, time.Now()) {
		s.logAudit("拦截", "管理后台", attemptedUser, "管理员登录触发限流 IP:"+ip)
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		render(w, "login.html", page{Preview: s.Preview, Error: "登录尝试过于频繁，请稍后再试。"})
		return
	}
	hash, err := accounts.PasswordHash(r.PostForm.Get("password"))
	valid := err == nil && subtle.ConstantTimeCompare(s.PasswordHash, hash) == 1
	if !valid || attemptedUser != s.Admin {
		s.logAudit("警告", "管理后台", attemptedUser, "管理员登录失败 IP:"+ip)
		w.WriteHeader(http.StatusUnauthorized)
		render(w, "login.html", page{Preview: s.Preview, Error: "用户名或密码错误。"})
		return
	}
	s.ensureLimiter().reset(ip)
	s.logAudit("普通", "管理后台", s.Admin, "管理员登录成功 IP:"+ip)
	oldToken := ""
	if old, err := r.Cookie(sessionCookie); err == nil {
		oldToken = old.Value
	}
	token := s.ensureAuth().create(oldToken)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPS(r),
		MaxAge:   int(sessionLifetime.Seconds()),
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		s.ensureAuth().revoke(cookie.Value)
	}
	s.logAudit("普通", "管理后台", s.Admin, "管理员退出登录 IP:"+clientIP(r))
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPS(r),
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	s.show(w, r, "", r.URL.Query().Get("updated") == "1")
}

func (s *Server) show(w http.ResponseWriter, r *http.Request, problem string, updated bool) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	data := page{Admin: s.Admin, Preview: s.Preview, Tab: "accounts", Error: problem}
	if strings.HasPrefix(r.URL.Path, "/sessions") {
		data.Tab = "sessions"
	}
	if updated {
		data.Notice = "更改已生效。"
	}
	items, err := s.Accounts.Store.Accounts(ctx)
	if err != nil {
		log.Printf("list accounts: %v", err)
		http.Error(w, "读取账号失败", 500)
		return
	}
	sessions, err := s.Accounts.VPN.Sessions(ctx, false)
	if err != nil {
		log.Printf("list VPN sessions: %v", err)
		data.SessionError = true
	}
	data.Sessions = sessions
	counts := connectionCounts(sessions)
	for _, item := range items {
		data.Rows = append(data.Rows, row{
			Account: item, Connections: counts[strings.ToLower(item.Name)],
			PreferredIPPending: item.PreferredIP != s.ActivePreferredIPs[item.Name],
		})
		if item.Enabled {
			data.Enabled++
		}
	}
	render(w, "dashboard.html", data)
}

func (s *Server) change(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "表单无效", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	action := r.PostForm.Get("action")
	username := r.PostForm.Get("username")
	activeReservation := false
	if action == "add" || action == "delete" {
		for name := range s.ActivePreferredIPs {
			if strings.EqualFold(name, username) {
				activeReservation = true
				break
			}
		}
	}
	if action == "add" && activeReservation {
		s.show(w, r, "该用户名仍有已生效的优先IP。若原账号已删除，请先重启并应用，再创建同名账号。", false)
		return
	}
	var err error
	if action == "connection-settings" {
		if !r.PostForm.Has("preferred_ip") {
			http.Error(w, "缺少优先IP字段", http.StatusBadRequest)
			return
		}
		values := make([]int, 0, 3)
		for _, key := range []string{"max_sessions", "upload_mbps", "download_mbps"} {
			value, parseErr := strconv.Atoi(r.PostForm.Get(key))
			if parseErr != nil {
				s.show(w, r, "共享数和速率必须填写整数。", false)
				return
			}
			values = append(values, value)
		}
		var ipChanged bool
		pptpPreferred := ""
		if r.PostForm.Has("pptp_preferred_ip") {
			pptpPreferred = r.PostForm.Get("pptp_preferred_ip")
		} else if existing, getErr := s.Accounts.Store.Account(ctx, username); getErr == nil {
			pptpPreferred = existing.PPTPPreferredIP
		}
		ipChanged, err = s.Accounts.SetConnectionSettings(ctx, username, store.Limits{
			MaxSessions: values[0], UploadMbps: values[1], DownloadMbps: values[2],
		}, r.PostForm.Get("preferred_ip"), pptpPreferred)
		if err == nil && ipChanged {
			s.logAudit("普通", "管理后台", s.Admin, "保存 VPN 设置")
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
			return
		}
	} else {
		err = s.Accounts.Change(ctx, action, username, r.PostForm.Get("password"))
	}
	if err != nil {
		s.show(w, r, err.Error(), false)
		return
	}
	if action == "delete" && activeReservation {
		s.logAudit("普通", "管理后台", s.Admin, "保存 VPN 设置")
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/?updated=1", http.StatusSeeOther)
}

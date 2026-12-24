package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"ikev2/manager/internal/accounts"
	"ikev2/manager/internal/diagnostics"
	"ikev2/manager/internal/policy"
	"ikev2/manager/internal/pptp"
	"ikev2/manager/internal/settings"
	"ikev2/manager/internal/store"
	"ikev2/manager/internal/traffic"
	"ikev2/manager/internal/vpn"
	"ikev2/manager/internal/web"
)

const database = "/data/manager.db"

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func run(args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	gateway := vpn.VICI{Socket: "/var/run/charon.vici"}
	if len(args) == 1 && args[0] == "preview" {
		return preview(ctx)
	}
	if len(args) == 2 && args[0] == "hook" {
		return policy.Hook(args[1])
	}
	if len(args) == 5 && args[0] == "pptp-auth" {
		return runPPTPAuth(args[1], args[2], args[3], args[4])
	}
	if len(args) == 3 && args[0] == "pool-config" {
		db, err := store.Open(database)
		if err != nil {
			return err
		}
		defer db.Close()
		preferred, err := db.PreferredIPs(ctx)
		if err != nil {
			return err
		}
		names, config, err := settings.PoolConfig(args[1], args[2], preferred)
		if err != nil {
			return err
		}
		fmt.Printf("%s\n%s", names, config)
		return nil
	}
	check := len(args) == 2 && args[0] == "check"
	if !check && !(len(args) == 3 && args[0] == "serve") {
		return errors.New("用法: ikev2-manager check <.env 路径> | serve <地址池> <启动配置> | preview")
	}
	adminFile := os.Stdin
	if check {
		var err error
		adminFile, err = os.Open("/etc/ikev2/users.txt")
		if err != nil {
			return fmt.Errorf("读取 Web 管理员文件: %w", err)
		}
	}
	admin, password, err := readAdmin(adminFile)
	adminFile.Close()
	if err != nil {
		return err
	}
	db, err := store.Open(database)
	if err != nil {
		return fmt.Errorf("打开账号数据库: %w", err)
	}
	defer db.Close()
	if check {
		if err := db.Prepare(ctx); err != nil {
			return fmt.Errorf("准备 VPN 数据库: %w", err)
		}
		values, err := settings.LoadOrSeed(ctx, db, func() (store.VPNSettings, error) {
			return settings.ReadEnv(ctx, args[1])
		})
		if err != nil {
			return fmt.Errorf("读取 VPN 设置: %w", err)
		}
		fmt.Println(strings.Join(settings.Encode(values), "\n"))
		return nil
	}
	items, err := db.Accounts(ctx)
	if err != nil {
		return err
	}
	activeSettings := settings.Decode(strings.Split(args[2], "\n"))
	pptpEnabled := settings.PPTPEnabled(activeSettings)
	pools := []string{args[1]}
	if pptpEnabled {
		if p := settings.PPTPPool(activeSettings); p != "" {
			pools = append(pools, p)
		}
	}
	controller, err := policy.Start(ctx, gateway, pools, pptpEnabled, items)
	if err != nil {
		return err
	}
	monitorCtx, stopMonitor := context.WithCancel(context.Background())
	defer stopMonitor()
	monitor := diagnostics.Start(monitorCtx, gateway.Socket)
	monitor.SetPPTPEnabled(pptpEnabled)

	auditThrottle := store.NewAuditThrottle()
	writeAudit := func(level, module, actor, message string) {
		aCtx, aCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer aCancel()
		_ = db.AddAuditLog(aCtx, store.AuditEntry{
			Level: level, Module: module, Actor: actor, Message: message,
		})
	}
	monitor.SetOnIKEFailure(func(ip, reason string) {
		if auditThrottle.Allow("ikev2|" + ip + "|" + reason) {
			writeAudit("警告", "IKEv2", "system", reason+" IP:"+ip)
		}
	})
	var pptpGW *pptp.Gateway
	var unbanPPTP func(string) error
	if pptpEnabled {
		secretBytes, err := os.ReadFile("/run/pptp-radius.secret")
		if err != nil {
			return fmt.Errorf("读取 PPTP RADIUS 密钥: %w", err)
		}
		pptpGW, err = pptp.Start(pptp.Options{
			ListenAddr: "127.0.0.1:1812",
			Secret:     strings.TrimSpace(string(secretBytes)),
			Pool:       settings.PPTPPool(activeSettings),
			Mode:       activeSettings["VPN_MODE"],
			Accounts:   items,
			Admit:      controller.Admit,
			OnEvent:    monitor.RecordEvent,
			OnSecurity: func(ip, protocol, reason string, bannedUntil time.Time) {
				monitor.RecordSecurity(ip, protocol, reason, bannedUntil)
				if !bannedUntil.IsZero() {
					writeAudit("拦截", "PPTP", "system", reason+" IP:"+ip)
					return
				}
				if auditThrottle.Allow("pptp|" + ip + "|" + reason) {
					writeAudit("警告", "PPTP", "system", reason+" IP:"+ip)
				}
			},
			EnableGuard: true,
		})
		if err != nil {
			return fmt.Errorf("启动 PPTP 认证服务: %w", err)
		}
		defer pptpGW.Close()
		unbanPPTP = pptpGW.Unban
		controller.SetGateway(&vpn.MultiGateway{Backends: []vpn.Gateway{gateway, pptpGW}})
	}
	controller.SetObserver(func(ev policy.SessionEvent) {
		if pptpGW != nil {
			pptpGW.HandleSessionEvent(ev)
		}
		module := "IKEv2"
		if ev.Protocol == "pptp" {
			module = "PPTP"
		}
		peerInfo := ""
		if ev.Peer != "" {
			peerInfo = " IP:" + ev.Peer
		}
		switch ev.Action {
		case "up":
			writeAudit("普通", module, ev.Account, fmt.Sprintf("%s登录成功 VPN:%s%s", ev.Account, ev.Address, peerInfo))
		case "down":
			writeAudit("普通", module, ev.Account, fmt.Sprintf("%s已断开 VPN:%s%s", ev.Account, ev.Address, peerInfo))
		}
	})
	service := &accounts.Service{Store: db, VPN: controller}
	if err := service.LoadAtStartup(ctx, items); err != nil {
		return err
	}
	preferred, err := db.PreferredIPs(ctx)
	if err != nil {
		return err
	}
	tracker := traffic.New(db, controller)
	tracker.Start()
	defer func() {
		flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer flushCancel()
		if err := tracker.Close(flushCtx); err != nil {
			log.Printf("退出前刷新流量统计失败: %v", err)
		}
	}()
	return serve(&web.Server{
		Diagnostics:        monitor,
		Accounts:           service,
		Traffic:            tracker,
		Admin:              admin,
		PasswordHash:       password,
		ActiveSettings:     activeSettings,
		ActivePreferredIPs: preferred,
		UnbanPPTP:          unbanPPTP,
	})
}

// runPPTPAuth runs a minimal loopback RADIUS authenticator for file account mode.
func runPPTPAuth(pool, mode, secretFile, usersFile string) error {
	secretBytes, err := os.ReadFile(secretFile)
	if err != nil {
		return fmt.Errorf("读取 PPTP RADIUS 密钥: %w", err)
	}
	file, err := os.Open(usersFile)
	if err != nil {
		return fmt.Errorf("读取账号文件: %w", err)
	}
	fileAccounts, err := readFileAccounts(file)
	file.Close()
	if err != nil {
		return err
	}
	gw, err := pptp.Start(pptp.Options{
		ListenAddr:  "127.0.0.1:1812",
		Secret:      strings.TrimSpace(string(secretBytes)),
		Pool:        pool,
		Mode:        mode,
		Accounts:    fileAccounts,
		EnableGuard: true,
	})
	if err != nil {
		return err
	}
	defer gw.Close()
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-sigCtx.Done()
	return nil
}

func readFileAccounts(input io.Reader) ([]store.Account, error) {
	var result []store.Account
	scanner := bufio.NewScanner(input)
	for line := 1; scanner.Scan(); line++ {
		value := scanner.Text()
		if line == 1 {
			value = strings.TrimPrefix(value, "\ufeff")
		}
		if trimmed := strings.TrimSpace(value); trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		username, password, ok := strings.Cut(value, ":")
		if !ok || !accounts.ValidName(username) {
			return nil, fmt.Errorf("users.txt 第 %d 行必须使用 用户名:密码 格式", line)
		}
		var hash []byte
		var err error
		if encoded, ok := strings.CutPrefix(password, "{NT}"); ok {
			hash, err = hex.DecodeString(encoded)
		} else {
			hash, err = accounts.PasswordHash(password)
		}
		if err != nil || len(hash) != 16 {
			return nil, fmt.Errorf("users.txt 第 %d 行密码或 NT 哈希无效", line)
		}
		result = append(result, store.Account{Name: username, Hash: hash, Enabled: true})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func readAdmin(input io.Reader) (string, []byte, error) {
	var name string
	var hash []byte
	scanner := bufio.NewScanner(input)
	for line := 1; scanner.Scan(); line++ {
		value := scanner.Text()
		if line == 1 {
			value = strings.TrimPrefix(value, "\ufeff")
		}
		if trimmed := strings.TrimSpace(value); trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if name != "" {
			return "", nil, errors.New("管理模式的 config/users.txt 只能填写一组 Web 管理员账号")
		}
		username, password, ok := strings.Cut(value, ":")
		if !ok || !accounts.ValidName(username) {
			return "", nil, fmt.Errorf("config/users.txt 第 %d 行必须使用 用户名:密码 格式", line)
		}
		var err error
		if encoded, ok := strings.CutPrefix(password, "{NT}"); ok {
			hash, err = hex.DecodeString(encoded)
		} else {
			hash, err = accounts.PasswordHash(password)
		}
		if err != nil || len(hash) != 16 {
			return "", nil, fmt.Errorf("config/users.txt 第 %d 行密码或 NT 哈希无效", line)
		}
		name = username
	}
	if err := scanner.Err(); err != nil {
		return "", nil, fmt.Errorf("读取 Web 管理员文件: %w", err)
	}
	if name == "" {
		return "", nil, errors.New("请在 config/users.txt 填写 Web 管理员账号")
	}
	return name, hash, nil
}

func serve(webServer *web.Server) error {
	address := "0.0.0.0:8787"
	if webServer.Preview {
		address = "127.0.0.1:8787"
	}
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	restart := make(chan struct{}, 1)
	if !webServer.Preview {
		webServer.RequestRestart = func() {
			select {
			case restart <- struct{}{}:
			default:
			}
		}
	}
	server := &http.Server{
		Handler: webServer.Handler(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	if !webServer.Preview {
		if err := os.WriteFile("/run/ikev2.ready", nil, 0644); err != nil {
			return err
		}
		log.Print("IKEv2 已就绪")
	}
	log.Printf("管理页面 http://%s", address)
	if webServer.Preview {
		return server.Serve(listener)
	}
	sigCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve(listener) }()
	select {
	case err := <-serveResult:
		return err
	case <-sigCtx.Done():
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(ctx)
	case <-restart:
		log.Print("管理员请求重启并应用 VPN 设置")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(ctx)
	}
}

func preview(ctx context.Context) error {
	db, err := store.Open(":memory:")
	if err != nil {
		return err
	}
	defer db.Close()
	items := []store.Account{
		{Name: "home-admin", Hash: make([]byte, 16)}, {Name: "studio", Hash: make([]byte, 16)},
		{Name: "travel", Hash: make([]byte, 16)}, {Name: "guest", Hash: make([]byte, 16)},
	}
	password, err := accounts.PasswordHash("ikev2-preview")
	if err != nil {
		return err
	}
	if err := db.Prepare(ctx); err != nil {
		return err
	}
	for _, item := range items {
		if err := db.Add(ctx, item); err != nil {
			return err
		}
		if err := db.Applied(ctx, item.Name); err != nil {
			return err
		}
	}
	active, err := settings.Parse(store.VPNSettings{
		"VPN_DOMAIN": "vpn.example.com", "VPN_MODE": "nat",
		"VPN_CERT_FILE": "server.crt", "VPN_KEY_FILE": "server.key",
		"VPN_DNS": "1.1.1.1,8.8.8.8", "VPN_ROUTES": "0.0.0.0/0",
		"NAT_POOL": "10.66.0.0/24", "PROXYARP_POOL": "192.168.0.201-192.168.0.210",
		"PPTP_ENABLED": "true", "PPTP_NAT_POOL": "10.67.0.0/24",
	})
	if err != nil {
		return err
	}
	if err := db.SeedVPNSettings(ctx, active); err != nil {
		return err
	}
	items[3].Enabled = false
	if err := db.Update(ctx, items[3]); err != nil {
		return err
	}
	if err := db.Applied(ctx, items[3].Name); err != nil {
		return err
	}
	gateway := &previewVPN{items: []vpn.Session{
		{ID: "1", Protocol: "ikev2", Account: "home-admin", Address: "192.168.0.201", Peer: "203.0.113.24"},
		{ID: "2", Protocol: "ikev2", Account: "studio", Address: "192.168.0.202", Peer: "198.51.100.18"},
		{ID: "ppp0", Protocol: "pptp", Account: "travel", Address: "10.67.0.10", Peer: "198.51.100.42"},
	}}
	now := time.Now()
	const gb = uint64(1 << 30)
	demoTraffic := []store.TrafficDay{
		{Account: "home-admin", Day: now.AddDate(0, 0, -2).Format("2006-01-02"), Upload: 2 * gb, Download: 11 * gb},
		{Account: "studio", Day: now.AddDate(0, 0, -2).Format("2006-01-02"), Upload: 1 * gb, Download: 6 * gb},
		{Account: "home-admin", Day: now.AddDate(0, 0, -1).Format("2006-01-02"), Upload: 3 * gb, Download: 14 * gb},
		{Account: "travel", Day: now.AddDate(0, 0, -1).Format("2006-01-02"), Upload: 1 * gb, Download: 4 * gb},
		{Account: "home-admin", Day: now.Format("2006-01-02"), Upload: 1 * gb, Download: 5 * gb},
		{Account: "studio", Day: now.Format("2006-01-02"), Upload: 1 * gb, Download: 3 * gb},
	}
	if err := db.AddTrafficDaily(ctx, demoTraffic); err != nil {
		return err
	}
	previewMonitor := diagnostics.NewPreviewMonitor()
	for i := 0; i < 5; i++ {
		banUntil := time.Time{}
		reason := "PPTP 认证失败"
		if i == 4 {
			banUntil = now.Add(14*time.Minute + 20*time.Second)
			reason = "PPTP 防爆破封禁"
		}
		previewMonitor.RecordSecurity("203.0.113.77", "pptp", reason, banUntil)
	}
	for i := 0; i < 18; i++ {
		previewMonitor.RecordSecurity("79.110.54.78", "ikev2", "IKE 协议/配置不匹配", time.Time{})
	}
	for i := 0; i < 7; i++ {
		previewMonitor.RecordSecurity("167.99.239.171", "ikev2", "IKE 半连接超时", time.Time{})
	}
	for i := 0; i < 3; i++ {
		previewMonitor.RecordSecurity("198.51.100.42", "pptp", "PPTP 认证失败", time.Time{})
	}
	previewMonitor.RecordEvent("PPTP 防爆破拦截", "")
	previewMonitor.RecordEvent("PPTP 认证通过", "10.67.0.10")
	previewMonitor.RecordEvent("IKE 会话建立", "1")
	demoLogs := []store.AuditEntry{
		{CreatedAt: now.Add(-4 * time.Hour), Level: "普通", Module: "管理后台", Actor: "admin", Message: "管理员登录成功 IP:192.168.0.10"},
		{CreatedAt: now.Add(-3*time.Hour - 20*time.Minute), Level: "普通", Module: "IKEv2", Actor: "home-admin", Message: "home-admin登录成功 VPN:192.168.0.201 IP:203.0.113.24"},
		{CreatedAt: now.Add(-2*time.Hour - 50*time.Minute), Level: "警告", Module: "IKEv2", Actor: "system", Message: "IKE 协议/配置不匹配 IP:79.110.54.78"},
		{CreatedAt: now.Add(-2*time.Hour - 10*time.Minute), Level: "普通", Module: "PPTP", Actor: "travel", Message: "travel登录成功 VPN:10.67.0.10 IP:198.51.100.42"},
		{CreatedAt: now.Add(-1*time.Hour - 40*time.Minute), Level: "普通", Module: "IKEv2", Actor: "studio", Message: "studio已断开 VPN:192.168.0.202 IP:198.51.100.18"},
		{CreatedAt: now.Add(-45 * time.Minute), Level: "警告", Module: "PPTP", Actor: "system", Message: "PPTP 认证失败 IP:203.0.113.77"},
		{CreatedAt: now.Add(-30 * time.Minute), Level: "拦截", Module: "PPTP", Actor: "system", Message: "PPTP 防爆破封禁 IP:203.0.113.77"},
		{CreatedAt: now.Add(-15 * time.Minute), Level: "普通", Module: "管理后台", Actor: "admin", Message: "保存 VPN 设置"},
		{CreatedAt: now.Add(-2 * time.Minute), Level: "普通", Module: "IKEv2", Actor: "studio", Message: "studio登录成功 VPN:192.168.0.202 IP:198.51.100.18"},
	}
	for _, entry := range demoLogs {
		_ = db.AddAuditLog(ctx, entry)
	}
	return serve(&web.Server{
		Diagnostics:    previewMonitor,
		Accounts:       &accounts.Service{Store: db, VPN: gateway},
		Traffic:        traffic.New(db, gateway),
		Admin:          "admin",
		PasswordHash:   password,
		Preview:        true,
		ActiveSettings: active,
		UnbanPPTP:      func(string) error { return nil },
	})
}

type previewVPN struct {
	mu    sync.Mutex
	items []vpn.Session
	start time.Time
}

func (v *previewVPN) Apply(_ context.Context, account store.Account) error {
	if account.Enabled {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := len(v.items) - 1; i >= 0; i-- {
		if v.items[i].Account == account.Name {
			v.items = append(v.items[:i], v.items[i+1:]...)
		}
	}
	return nil
}

func (v *previewVPN) Sessions(_ context.Context, includeTraffic bool) ([]vpn.Session, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	items := append([]vpn.Session(nil), v.items...)
	if !includeTraffic {
		return items, nil
	}
	if v.start.IsZero() {
		v.start = time.Now()
	}
	elapsed := time.Since(v.start).Seconds()
	for i := range items {
		items[i].Traffic = map[string]vpn.Traffic{
			"demo": {Upload: uint64(elapsed * 87500), Download: uint64(elapsed * 575000)},
		}
	}
	return items, nil
}

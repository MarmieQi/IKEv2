package pptp

import (
	"context"
	"log"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"ikev2/manager/internal/policy"
	"ikev2/manager/internal/store"
	"ikev2/manager/internal/vpn"
)

type activeSession struct {
	ID        string
	Account   string
	Address   string
	Interface string
	Peer      string
	PID       int
}

type Options struct {
	ListenAddr  string
	Secret      string
	Pool        string
	Mode        string
	Accounts    []store.Account
	Admit       func(name, protocol, sessionID string) error
	OnEvent     func(label, id string)
	OnSecurity  func(ip, protocol, reason string, bannedUntil time.Time)
	EnableGuard bool
}

// Gateway implements vpn.Gateway for PPTP (pptpd + pppd via loopback RADIUS).
type Gateway struct {
	mu          sync.Mutex
	accounts    map[string]store.Account
	sessions    map[string]*activeSession // keyed by IPv4 address
	ipam        *IPAM
	guard       *AuthGuard
	admit       func(name, protocol, sessionID string) error
	onEvent     func(label, id string)
	onSecurity  func(ip, protocol, reason string, bannedUntil time.Time)
	radius      *RadiusServer
	killPID     func(int) error
	readTraffic func(string) (uint64, uint64, bool)
	checkIface  func(string) bool
}

func Start(opts Options) (*Gateway, error) {
	preferred := make(map[string]string)
	accMap := make(map[string]store.Account, len(opts.Accounts))
	for _, acc := range opts.Accounts {
		accMap[strings.ToLower(acc.Name)] = acc
		if acc.PPTPPreferredIP != "" {
			preferred[acc.Name] = acc.PPTPPreferredIP
		}
	}
	ipam, err := NewIPAM(opts.Pool, opts.Mode, preferred)
	if err != nil {
		return nil, err
	}
	g := &Gateway{
		accounts:    accMap,
		sessions:    make(map[string]*activeSession),
		ipam:        ipam,
		admit:       opts.Admit,
		onEvent:     opts.OnEvent,
		onSecurity:  opts.OnSecurity,
		killPID:     terminatePID,
		readTraffic: readInterfaceTraffic,
		checkIface:  interfaceExists,
	}
	if opts.EnableGuard {
		guard := NewAuthGuard()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := guard.InitKernel(ctx); err != nil {
			log.Printf("PPTP 防爆破内核表初始化失败，仅启用内存限流: %v", err)
			guard.program = nil
		}
		cancel()
		g.guard = guard
	}
	radius, err := StartRadius(opts.ListenAddr, opts.Secret, g.authenticate)
	if err != nil {
		return nil, err
	}
	g.radius = radius
	return g, nil
}

func (g *Gateway) Addr() string {
	if g.radius == nil {
		return ""
	}
	return g.radius.Addr()
}

func (g *Gateway) Close() error {
	if g.radius != nil {
		return g.radius.Close()
	}
	return nil
}

func (g *Gateway) emit(label, id string) {
	if g.onEvent != nil {
		g.onEvent(label, id)
	}
}

func (g *Gateway) authenticate(req authRequest) authDecision {
	if g.guard != nil && g.guard.IsBanned(req.Peer) {
		return authDecision{Accepted: false, RejectReason: "E=691 R=0"}
	}
	key := strings.ToLower(req.Username)
	g.mu.Lock()
	account, exists := g.accounts[key]
	g.mu.Unlock()
	if !exists || !account.Enabled {
		g.recordAuthFailure(req.Peer)
		return authDecision{Accepted: false, RejectReason: "E=691 R=0"}
	}
	res, err := VerifyMSCHAPv2(req.Username, account.Hash, req.AuthChallenge, req.PeerChallenge, req.NTResponse)
	if err != nil {
		g.recordAuthFailure(req.Peer)
		return authDecision{Accepted: false, RejectReason: "E=691 R=0"}
	}
	if g.guard != nil {
		g.guard.RecordSuccess(req.Peer)
	}
	ip, err := g.ipam.Allocate(account.Name)
	if err != nil {
		g.emit("PPTP 地址池已满", req.Peer)
		return authDecision{Accepted: false, RejectReason: "E=691 R=0"}
	}
	if g.admit != nil {
		if err := g.admit(account.Name, "pptp", ip.String()); err != nil {
			g.ipam.Release(ip)
			g.emit("PPTP 达到并发上限", req.Peer)
			return authDecision{Accepted: false, RejectReason: "E=691 R=0"}
		}
	}
	g.emit("PPTP 认证通过", ip.String())
	return authDecision{
		Accepted:     true,
		IP:           ip,
		AuthResponse: res.AuthResponse,
		SendKey:      res.SendKey,
		RecvKey:      res.RecvKey,
	}
}

func (g *Gateway) Unban(ip string) error {
	if g == nil || g.guard == nil {
		return nil
	}
	return g.guard.Unban(ip)
}

func (g *Gateway) recordAuthFailure(peer string) {
	if g.guard != nil {
		if duration := g.guard.RecordFailure(peer); duration > 0 {
			log.Printf("PPTP 防爆破: 已临时拦截高频失败来源 %s (%v)", peer, duration)
			g.emit("PPTP 防爆破拦截", "")
			if g.onSecurity != nil {
				g.onSecurity(peer, "pptp", "PPTP 防爆破封禁", time.Now().Add(duration))
			}
			return
		}
	}
	g.emit("PPTP 认证失败", "")
	if g.onSecurity != nil {
		g.onSecurity(peer, "pptp", "PPTP 认证失败", time.Time{})
	}
}

func (g *Gateway) HandleSessionEvent(ev policy.SessionEvent) {
	if ev.Protocol != "pptp" {
		return
	}
	addr, err := netip.ParseAddr(ev.Address)
	if err != nil || !addr.Is4() {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch ev.Action {
	case "up":
		g.ipam.Confirm(addr, ev.Account)
		g.sessions[ev.Address] = &activeSession{
			ID:        ev.Interface,
			Account:   ev.Account,
			Address:   ev.Address,
			Interface: ev.Interface,
			Peer:      ev.Peer,
			PID:       ev.PID,
		}
		g.emit("PPTP 会话建立", ev.Interface)
	case "down":
		delete(g.sessions, ev.Address)
		g.ipam.Release(addr)
	}
}

func (g *Gateway) Apply(_ context.Context, account store.Account) error {
	key := strings.ToLower(account.Name)
	var pids []int
	g.mu.Lock()
	g.accounts[key] = account
	if account.Enabled {
		g.ipam.SetPreferred(account.Name, account.PPTPPreferredIP)
	} else {
		g.ipam.RemoveAccount(account.Name)
		for _, sess := range g.sessions {
			if strings.EqualFold(sess.Account, account.Name) && sess.PID > 0 {
				pids = append(pids, sess.PID)
			}
		}
	}
	g.mu.Unlock()
	for _, pid := range pids {
		if err := g.killPID(pid); err != nil {
			return err
		}
	}
	return nil
}

func (g *Gateway) Sessions(_ context.Context, includeTraffic bool) ([]vpn.Session, error) {
	g.mu.Lock()
	var items []vpn.Session
	for addr, sess := range g.sessions {
		if !g.checkIface(sess.Interface) {
			delete(g.sessions, addr)
			if parsed, err := netip.ParseAddr(addr); err == nil {
				g.ipam.Release(parsed)
			}
			continue
		}
		item := vpn.Session{
			ID:       sess.ID,
			Protocol: "pptp",
			Account:  sess.Account,
			Address:  sess.Address,
			Peer:     sess.Peer,
		}
		if includeTraffic {
			if up, down, ok := g.readTraffic(sess.Interface); ok {
				item.Traffic = map[string]vpn.Traffic{
					sess.Interface: {Upload: up, Download: down},
				}
			}
		}
		items = append(items, item)
	}
	g.mu.Unlock()
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items, nil
}

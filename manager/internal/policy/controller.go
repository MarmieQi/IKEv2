package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"ikev2/manager/internal/store"
	"ikev2/manager/internal/vpn"
)

const socket = "/run/ikev2-policy.sock"

type SessionEvent struct {
	Protocol  string
	Action    string
	Account   string
	SessionID string
	Address   string
	Interface string
	Peer      string
	PID       int
}

type Controller struct {
	vpn.Gateway
	pools       []string
	pptpEnabled bool
	mu          sync.Mutex
	accounts    map[string]store.Account
	pending     map[string]reservation
	active      map[netip.Addr]link
	observer    func(SessionEvent)
}

type reservation struct {
	name    string
	expires time.Time
}

type link struct {
	protocol string
	name     string
	ikeID    string
	reqID    string
}

type request struct {
	Protocol  string
	Action    string
	Name      string
	IKE       string
	Req       string
	Address   string
	Interface string
	Peer      string
	PID       int
}

func Start(ctx context.Context, gateway vpn.Gateway, pools []string, pptpEnabled bool, accounts []store.Account) (*Controller, error) {
	if len(pools) == 0 {
		return nil, errors.New("缺少 VPN IPv4 地址池")
	}
	normalized := make([]string, 0, len(pools))
	for _, raw := range pools {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		pool, err := normalizePool(raw)
		if err != nil {
			return nil, err
		}
		normalized = append(normalized, pool)
	}
	if len(normalized) == 0 {
		return nil, errors.New("无效的 VPN IPv4 地址池")
	}
	p := &Controller{
		Gateway: gateway, pools: normalized, pptpEnabled: pptpEnabled,
		accounts: make(map[string]store.Account),
		pending:  make(map[string]reservation), active: make(map[netip.Addr]link),
	}
	for _, account := range accounts {
		p.accounts[strings.ToLower(account.Name)] = account
	}
	if err := program(ctx, p.baseRules()); err != nil {
		return nil, err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socket, 0600); err != nil {
		listener.Close()
		return nil, err
	}
	go p.listen(listener)
	return p, nil
}

func (p *Controller) SetObserver(fn func(SessionEvent)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.observer = fn
}

func (p *Controller) SetGateway(gateway vpn.Gateway) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Gateway = gateway
}

func (p *Controller) Admit(name, protocol, sessionID string) error {
	return p.handle(context.Background(), request{
		Protocol: protocol, Action: "admit", Name: name, IKE: sessionID,
	})
}

func (p *Controller) ReleasePending(protocol, sessionID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.pending, sessionKey(protocol, sessionID))
}

func sessionKey(protocol, id string) string {
	if protocol == "" {
		protocol = "ikev2"
	}
	return protocol + ":" + id
}

func (p *Controller) Apply(ctx context.Context, account store.Account) error {
	name := strings.ToLower(account.Name)
	p.mu.Lock()
	previous := p.accounts[name]
	if rules := rateRules(name, previous.Limits, account.Limits); rules != "" && p.hasActive(name) {
		if err := program(ctx, rules); err != nil {
			p.mu.Unlock()
			return err
		}
	}
	p.accounts[name] = account
	p.mu.Unlock()
	return p.Gateway.Apply(ctx, account)
}

func (p *Controller) hasActive(name string) bool {
	for _, item := range p.active {
		if item.name == name {
			return true
		}
	}
	return false
}

func (p *Controller) listen(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			var req request
			if err := json.NewDecoder(conn).Decode(&req); err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			message := ""
			if err := p.handle(ctx, req); err != nil {
				message = err.Error()
			}
			json.NewEncoder(conn).Encode(message)
		}()
	}
}

func (p *Controller) handle(ctx context.Context, req request) error {
	p.mu.Lock()
	proto := req.Protocol
	if proto == "" {
		proto = "ikev2"
	}
	key := sessionKey(proto, req.IKE)
	name := strings.ToLower(req.Name)
	if req.Action == "admit" {
		now := time.Now()
		if err := p.checkLimit(name, key, now); err != nil {
			p.mu.Unlock()
			return err
		}
		// Unfinished negotiations expire after 30 seconds.
		p.pending[key] = reservation{name, now.Add(30 * time.Second)}
		p.mu.Unlock()
		return nil
	}

	address, err := netip.ParseAddr(req.Address)
	if err != nil || !address.Is4() {
		p.mu.Unlock()
		return errors.New("VPN 会话未获得 IPv4 地址")
	}
	current, exists := p.active[address]
	var notify *SessionEvent
	switch req.Action {
	case "up":
		if exists {
			if current.protocol == proto && current.name == name && current.reqID == req.Req {
				p.mu.Unlock()
				return nil
			}
			p.mu.Unlock()
			return errors.New("VPN 地址已被另一条会话占用")
		}
		if !p.accounts[name].Enabled {
			p.mu.Unlock()
			return errors.New("账号不可用")
		}
		now := time.Now()
		hold, reserved := p.pending[key]
		if !reserved || hold.name != name || !now.Before(hold.expires) {
			if err := p.checkLimit(name, key, now); err != nil {
				p.mu.Unlock()
				return err
			}
		}
		first := !p.hasActive(name)
		if err := program(ctx, sessionRules(name, address, p.accounts[name].Limits, true, first)); err != nil {
			p.mu.Unlock()
			return err
		}
		p.active[address] = link{proto, name, key, req.Req}
		delete(p.pending, key)
		notify = &SessionEvent{
			Protocol: proto, Action: "up", Account: req.Name, SessionID: req.IKE,
			Address: address.String(), Interface: req.Interface, Peer: req.Peer, PID: req.PID,
		}
	case "down":
		// CHILD rekeys retain the request ID even if the IKE ID changed.
		if !exists || current.protocol != proto || current.reqID != req.Req || current.name != name {
			p.mu.Unlock()
			return nil
		}
		delete(p.active, address)
		last := !p.hasActive(name)
		if err := program(ctx, sessionRules(name, address, store.Limits{}, false, last)); err != nil {
			p.mu.Unlock()
			// A stale IP mapping can transfer a limit to another account.
			log.Fatalf("清理 VPN 地址 %s 的限速规则失败: %v", address, err)
		}
		notify = &SessionEvent{
			Protocol: proto, Action: "down", Account: req.Name, SessionID: req.IKE,
			Address: address.String(), Interface: req.Interface, Peer: req.Peer, PID: req.PID,
		}
	default:
		p.mu.Unlock()
		return errors.New("无效的 VPN 生命周期操作")
	}
	observer := p.observer
	p.mu.Unlock()
	if observer != nil && notify != nil {
		observer(*notify)
	}
	return nil
}

func (p *Controller) checkLimit(name, key string, now time.Time) error {
	account := p.accounts[name]
	if !account.Enabled {
		return errors.New("账号不可用")
	}
	count := 0
	for id, item := range p.pending {
		if !now.Before(item.expires) {
			delete(p.pending, id)
		} else if item.name == name && id != key {
			count++
		}
	}
	for _, item := range p.active {
		if item.name == name && item.ikeID != key {
			count++
		}
	}
	if account.MaxSessions > 0 && count >= account.MaxSessions {
		return errors.New("该账号已达到并发登录上限")
	}
	return nil
}

func Hook(action string) error {
	var req request
	switch action {
	case "admit":
		req = request{Protocol: "ikev2", Action: action, Name: os.Getenv("IKE_REMOTE_EAP_ID"), IKE: os.Getenv("IKE_UNIQUE_ID")}
	case "child":
		verb, _, _ := strings.Cut(os.Getenv("PLUTO_VERB"), "-")
		req = request{Protocol: "ikev2", Action: verb, Name: os.Getenv("PLUTO_XAUTH_ID"), IKE: os.Getenv("PLUTO_UNIQUEID"),
			Req: os.Getenv("PLUTO_REQID"), Address: os.Getenv("PLUTO_PEER_SOURCEIP4_1")}
	case "pptp-up", "pptp-down":
		verb := strings.TrimPrefix(action, "pptp-")
		pid, _ := strconv.Atoi(os.Getenv("PPPD_PID"))
		addr := os.Getenv("IPREMOTE")
		iface := os.Getenv("IFNAME")
		peer := os.Getenv("CALLER_ID")
		if peer == "" {
			peer = os.Getenv("PEER_ADDR")
		}
		req = request{
			Protocol: "pptp", Action: verb, Name: os.Getenv("PEERNAME"),
			IKE: addr, Req: iface, Address: addr, Interface: iface, Peer: peer, PID: pid,
		}
	default:
		return errors.New("未知的 VPN 钩子")
	}
	if req.Name == "" {
		return errors.New("缺少 VPN 账号")
	}
	if req.Protocol == "ikev2" {
		if _, err := strconv.ParseUint(req.IKE, 10, 32); err != nil {
			return errors.New("无效的 IKE 会话 ID")
		}
		if action == "child" {
			if _, err := strconv.ParseUint(req.Req, 10, 32); err != nil {
				return errors.New("无效的 IPsec 请求 ID")
			}
		}
	} else {
		if req.Address == "" || req.Interface == "" {
			return errors.New("缺少 PPTP 会话地址或接口名")
		}
	}
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return err
	}
	var message string
	if err := json.NewDecoder(conn).Decode(&message); err != nil {
		return err
	}
	if message != "" {
		return fmt.Errorf("%s", message)
	}
	return nil
}

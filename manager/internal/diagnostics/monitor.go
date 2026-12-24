// Package diagnostics observes charon without participating in admission decisions.
package diagnostics

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/strongswan/govici/vici"
)

type Event struct{ Time, Stage, ID string }
type Monitor struct {
	socket      string
	pptpEnabled bool
	mu          sync.Mutex
	online      bool
	events      []Event
	counts      map[string]uint64
	ikePeers    map[string]string // ikesa-uniqueid -> peer IP
	security    *SecurityTracker
	onIKEFail   func(ip, reason string)
}
type Snapshot struct {
	Online      bool
	PPTPEnabled bool
	Recent      []Event
	Counts      map[string]uint64
	Packets     map[string]uint64
	Health      *Health
	Protocol    *Protocol
	Security    SecuritySnapshot
}

func Start(ctx context.Context, socket string) *Monitor {
	m := &Monitor{
		socket:   socket,
		counts:   make(map[string]uint64),
		ikePeers: make(map[string]string),
		security: NewSecurityTracker(),
	}
	go func() {
		for ctx.Err() == nil {
			m.listen(ctx, socket)
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
	}()
	return m
}

// NewPreviewMonitor creates an offline monitor suitable for local UI preview.
func NewPreviewMonitor() *Monitor {
	return &Monitor{
		online:      true,
		pptpEnabled: true,
		counts:      make(map[string]uint64),
		ikePeers:    make(map[string]string),
		security:    NewSecurityTracker(),
	}
}
func (m *Monitor) listen(ctx context.Context, socket string) {
	s, err := vici.NewSession(vici.WithSocketPath(socket))
	if err != nil {
		return
	}
	defer s.Close()
	events := make(chan vici.Event, 128)
	s.NotifyEvents(events)
	if s.Subscribe("log") != nil {
		return
	}
	m.setOnline(true)
	defer m.setOnline(false)
	for {
		select {
		case <-ctx.Done():
			return
		case e, ok := <-events:
			if !ok {
				return
			}
			msg, _ := e.Message.Get("msg").(string)
			id, _ := e.Message.Get("ikesa-uniqueid").(string)
			m.record(msg, id)
		}
	}
}
func (m *Monitor) setOnline(v bool) { m.mu.Lock(); defer m.mu.Unlock(); m.online = v }

// Only retain fixed labels. Raw logs can contain account names or addresses.
func (m *Monitor) record(msg, id string) {
	m.trackIKESecurity(msg, id)
	for _, rule := range []struct{ pattern, label string }{
		{"parsed IKE_SA_INIT request", "收到初始请求"},
		{"parsed IKE_AUTH request", "收到认证请求"},
		{"deleting half open IKE_SA", "半连接超时"},
		{"no proposal chosen", "算法协商失败"},
		{"AUTHENTICATION_FAILED", "认证失败通知"},
		{"EAP method failed", "EAP 认证失败"},
		{"per-IP half-open IKE_SA", "同 IP 半连接达到上限"},
		{"generating IKE_SA_INIT response 0 [ N(COOKIE)", "发出 Cookie 验证"},
		{"generating IKE_SA_INIT response", "生成初始响应"},
		{"IKE_SA ", "IKE 会话建立"},
	} {
		if !strings.Contains(msg, rule.pattern) || (rule.pattern == "IKE_SA " && !strings.Contains(msg, " established between ")) {
			continue
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		m.counts[rule.label]++
		if len(m.events) == 50 {
			m.events = m.events[:49]
		}
		m.events = append(m.events, Event{})
		copy(m.events[1:], m.events)
		m.events[0] = Event{time.Now().UTC().Format("15:04:05"), rule.label, id}
		return
	}
}
func (m *Monitor) SetPPTPEnabled(v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pptpEnabled = v
}

func (m *Monitor) SetOnIKEFailure(fn func(ip, reason string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onIKEFail = fn
}

// RecordEvent records a pre-sanitized fixed event label (e.g. from PPTP RADIUS).
func (m *Monitor) RecordEvent(label, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.counts[label]++
	if len(m.events) == 50 {
		m.events = m.events[:49]
	}
	m.events = append(m.events, Event{})
	copy(m.events[1:], m.events)
	m.events[0] = Event{time.Now().UTC().Format("15:04:05"), label, id}
}

func (m *Monitor) RecordSecurity(ip, protocol, reason string, bannedUntil time.Time) {
	if m == nil {
		return
	}
	if m.security == nil {
		m.mu.Lock()
		if m.security == nil {
			m.security = NewSecurityTracker()
		}
		m.mu.Unlock()
	}
	m.security.Record(ip, protocol, reason, bannedUntil)
}

func (m *Monitor) ClearBan(ip string) {
	if m != nil && m.security != nil {
		m.security.ClearBan(ip)
	}
}

func (m *Monitor) trackIKESecurity(msg, id string) {
	if m.security == nil {
		return
	}
	if ip, ok := strings.CutSuffix(msg, " is initiating an IKE_SA"); ok && id != "" {
		m.mu.Lock()
		if len(m.ikePeers) >= 512 {
			m.ikePeers = make(map[string]string)
		}
		m.ikePeers[id] = strings.TrimSpace(ip)
		m.mu.Unlock()
		return
	}
	var peer, reason string
	switch {
	case strings.Contains(msg, "deleting half open IKE_SA with "):
		if _, after, ok := strings.Cut(msg, "deleting half open IKE_SA with "); ok {
			peer, _, _ = strings.Cut(after, " ")
			reason = "IKE 半连接超时"
		}
	case strings.Contains(msg, "no IKE config found for "):
		if _, after, ok := strings.Cut(msg, "..."); ok {
			peer, _, _ = strings.Cut(after, ",")
			reason = "IKE 协议/配置不匹配"
		}
	case strings.Contains(msg, "received proposals unacceptable") || strings.Contains(msg, "no proposal chosen"):
		reason = "IKE 算法协商失败"
	case strings.Contains(msg, "AUTHENTICATION_FAILED") || strings.Contains(msg, "EAP method failed"):
		reason = "IKE 认证失败"
	case strings.Contains(msg, "per-IP half-open IKE_SA"):
		reason = "IKE 同 IP 达到上限"
	default:
		return
	}
	if peer == "" && id != "" {
		m.mu.Lock()
		peer = m.ikePeers[id]
		m.mu.Unlock()
	}
	if peer != "" {
		m.security.Record(peer, "ikev2", reason, time.Time{})
		m.mu.Lock()
		cb := m.onIKEFail
		m.mu.Unlock()
		if cb != nil {
			cb(peer, reason)
		}
	}
}

func (m *Monitor) Snapshot(ctx context.Context) Snapshot {
	var packets map[string]uint64
	var health *Health
	var protocol *Protocol
	if m.socket != "" {
		packets = readCounters(ctx)
		health, protocol = readDaemon(ctx, m.socket)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := Snapshot{
		Online: m.online, PPTPEnabled: m.pptpEnabled,
		Recent: append([]Event(nil), m.events...), Counts: make(map[string]uint64),
		Packets: packets, Health: health, Protocol: protocol,
		Security: m.security.Snapshot(false),
	}
	for k, v := range m.counts {
		out.Counts[k] = v
	}
	return out
}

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
}
type Snapshot struct {
	Online      bool
	PPTPEnabled bool
	Recent      []Event
	Counts      map[string]uint64
	Packets     map[string]uint64
	Health      *Health
	Protocol    *Protocol
}

func Start(ctx context.Context, socket string) *Monitor {
	m := &Monitor{socket: socket, counts: make(map[string]uint64)}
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

func (m *Monitor) Snapshot(ctx context.Context) Snapshot {
	packets := readCounters(ctx)
	health, protocol := readDaemon(ctx, m.socket)
	m.mu.Lock()
	defer m.mu.Unlock()
	out := Snapshot{Online: m.online, PPTPEnabled: m.pptpEnabled, Recent: append([]Event(nil), m.events...), Counts: make(map[string]uint64), Packets: packets, Health: health, Protocol: protocol}
	for k, v := range m.counts {
		out.Counts[k] = v
	}
	return out
}

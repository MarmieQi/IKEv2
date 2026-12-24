package diagnostics

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxSecurityPeers = 200

type PeerStat struct {
	IP           string
	Protocol     string
	Failures     uint64
	LastReason   string
	LastSeen     string
	Banned       bool
	BanRemaining string
}

type SecuritySnapshot struct {
	TotalFailures uint64
	UniqueIPs     int
	ActiveBans    int
	Peers         []PeerStat
	CanUnban      bool
}

type peerEntry struct {
	ip          string
	ikev2       bool
	pptp        bool
	failures    uint64
	lastReason  string
	lastSeen    time.Time
	bannedUntil time.Time
}

// SecurityTracker aggregates per-IP authentication/handshake failures across
// protocols with bounded memory and sanitized fixed reason labels.
type SecurityTracker struct {
	mu    sync.Mutex
	peers map[string]*peerEntry
	total uint64
	now   func() time.Time
}

func NewSecurityTracker() *SecurityTracker {
	return &SecurityTracker{
		peers: make(map[string]*peerEntry),
		now:   time.Now,
	}
}

func (s *SecurityTracker) Record(ip, protocol, reason string, bannedUntil time.Time) {
	if s == nil {
		return
	}
	parsed, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return
	}
	addr := parsed.String()
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.total++
	entry, ok := s.peers[addr]
	if !ok {
		if len(s.peers) >= maxSecurityPeers {
			s.evictOldestLocked(now)
		}
		entry = &peerEntry{ip: addr}
		s.peers[addr] = entry
	}
	switch strings.ToLower(protocol) {
	case "pptp":
		entry.pptp = true
	case "ikev2":
		entry.ikev2 = true
	}
	entry.failures++
	entry.lastReason = reason
	entry.lastSeen = now
	if bannedUntil.After(entry.bannedUntil) {
		entry.bannedUntil = bannedUntil
	}
}

func (s *SecurityTracker) ClearBan(ip string) {
	if s == nil {
		return
	}
	parsed, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return
	}
	s.mu.Lock()
	if entry, ok := s.peers[parsed.String()]; ok {
		entry.bannedUntil = time.Time{}
	}
	s.mu.Unlock()
}

func (s *SecurityTracker) Snapshot(canUnban bool) SecuritySnapshot {
	if s == nil {
		return SecuritySnapshot{}
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()

	out := SecuritySnapshot{
		TotalFailures: s.total,
		UniqueIPs:     len(s.peers),
		CanUnban:      canUnban,
	}
	type sortItem struct {
		stat     PeerStat
		lastSeen time.Time
	}
	items := make([]sortItem, 0, len(s.peers))
	for _, entry := range s.peers {
		banned := entry.bannedUntil.After(now)
		remaining := ""
		if banned {
			out.ActiveBans++
			remaining = formatRemaining(entry.bannedUntil.Sub(now))
		}
		proto := "IKEv2"
		if entry.ikev2 && entry.pptp {
			proto = "IKEv2 / PPTP"
		} else if entry.pptp {
			proto = "PPTP"
		}
		items = append(items, sortItem{
			stat: PeerStat{
				IP:           entry.ip,
				Protocol:     proto,
				Failures:     entry.failures,
				LastReason:   entry.lastReason,
				LastSeen:     entry.lastSeen.UTC().Format("01-02 15:04:05"),
				Banned:       banned,
				BanRemaining: remaining,
			},
			lastSeen: entry.lastSeen,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].stat.Banned != items[j].stat.Banned {
			return items[i].stat.Banned
		}
		if items[i].stat.Failures != items[j].stat.Failures {
			return items[i].stat.Failures > items[j].stat.Failures
		}
		return items[i].lastSeen.After(items[j].lastSeen)
	})
	out.Peers = make([]PeerStat, len(items))
	for i, it := range items {
		out.Peers[i] = it.stat
	}
	return out
}

func (s *SecurityTracker) evictOldestLocked(now time.Time) {
	var victim string
	var oldest time.Time
	for ip, entry := range s.peers {
		if entry.bannedUntil.After(now) {
			continue
		}
		if victim == "" || entry.lastSeen.Before(oldest) {
			victim = ip
			oldest = entry.lastSeen
		}
	}
	if victim == "" {
		for ip, entry := range s.peers {
			if victim == "" || entry.lastSeen.Before(oldest) {
				victim = ip
				oldest = entry.lastSeen
			}
		}
	}
	if victim != "" {
		delete(s.peers, victim)
	}
}

func formatRemaining(d time.Duration) string {
	if d <= 0 {
		return "即将解除"
	}
	secs := int(d.Seconds())
	if secs < 60 {
		return fmt.Sprintf("%d 秒", secs)
	}
	mins := secs / 60
	if mins >= 60 {
		hours := mins / 60
		remMins := mins % 60
		if remMins == 0 {
			return fmt.Sprintf("%d 小时", hours)
		}
		return fmt.Sprintf("%d 小时 %d 分", hours, remMins)
	}
	rem := secs % 60
	if rem == 0 {
		return fmt.Sprintf("%d 分", mins)
	}
	return fmt.Sprintf("%d 分 %d 秒", mins, rem)
}

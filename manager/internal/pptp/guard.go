package pptp

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	guardTable       = "ikev2_pptp_guard"
	guardMaxFailures = 5
	guardFailWindow  = 30 * time.Minute
	guardBanDuration = 15 * time.Minute
	guardMaxTracked  = 1024
)

var guardBanTiers = [...]time.Duration{
	15 * time.Minute,
	1 * time.Hour,
	24 * time.Hour,
}

// AuthGuard tracks per-IP PPTP authentication failures in a sliding window and
// enforces escalating temporary kernel-level bans via a dedicated nftables set.
type AuthGuard struct {
	mu       sync.Mutex
	failures map[netip.Addr][]time.Time
	banned   map[netip.Addr]time.Time
	strikes  map[netip.Addr]int // repeat-offender tier count; cleared on success or manual unban
	now      func() time.Time
	program  func(ctx context.Context, rules string) error
}

func NewAuthGuard() *AuthGuard {
	return &AuthGuard{
		failures: make(map[netip.Addr][]time.Time),
		banned:   make(map[netip.Addr]time.Time),
		strikes:  make(map[netip.Addr]int),
		now:      time.Now,
		program:  programNFT,
	}
}

func (g *AuthGuard) InitKernel(ctx context.Context) error {
	if g == nil || g.program == nil {
		return nil
	}
	return g.program(ctx, guardBaseRules())
}

func guardBaseRules() string {
	return fmt.Sprintf(`add table ip %s
delete table ip %s
table ip %s {
    set banned {
        type ipv4_addr
        flags timeout
        timeout %ds
    }
    chain input {
        type filter hook input priority -5; policy accept;
        ip saddr @banned tcp dport 1723 drop
        ip saddr @banned ip protocol gre drop
    }
}
`, guardTable, guardTable, guardTable, int(guardBanDuration.Seconds()))
}

func guardBanRule(ip netip.Addr, duration time.Duration) string {
	return fmt.Sprintf("add element ip %s banned { %s timeout %ds }\n",
		guardTable, ip.String(), int(duration.Seconds()))
}

func guardUnbanRule(ip netip.Addr) string {
	return fmt.Sprintf("delete element ip %s banned { %s }\n", guardTable, ip.String())
}

func programNFT(ctx context.Context, rules string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("应用 PPTP 防爆破规则: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func parsePeerIP(peer string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(peer))
	if err != nil || !addr.Is4() {
		return netip.Addr{}, false
	}
	return addr, true
}

func (g *AuthGuard) IsBanned(peer string) bool {
	if g == nil {
		return false
	}
	ip, ok := parsePeerIP(peer)
	if !ok {
		return false
	}
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	until, exists := g.banned[ip]
	if !exists {
		return false
	}
	if !until.After(now) {
		delete(g.banned, ip)
		return false
	}
	return true
}

func (g *AuthGuard) RecordSuccess(peer string) {
	if g == nil {
		return
	}
	ip, ok := parsePeerIP(peer)
	if !ok {
		return
	}
	g.mu.Lock()
	delete(g.failures, ip)
	delete(g.banned, ip)
	delete(g.strikes, ip)
	g.mu.Unlock()
}

func (g *AuthGuard) Unban(peer string) error {
	if g == nil {
		return nil
	}
	ip, ok := parsePeerIP(peer)
	if !ok {
		return fmt.Errorf("无效的 IPv4 地址")
	}
	g.mu.Lock()
	delete(g.failures, ip)
	delete(g.banned, ip)
	delete(g.strikes, ip)
	programFn := g.program
	g.mu.Unlock()
	if programFn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = programFn(ctx, guardUnbanRule(ip))
	}
	return nil
}

// RecordFailure records an authentication failure for peer and returns the ban
// duration (> 0) if this failure triggered an escalating ban.
func (g *AuthGuard) RecordFailure(peer string) time.Duration {
	if g == nil {
		return 0
	}
	ip, ok := parsePeerIP(peer)
	if !ok {
		return 0
	}
	now := g.now()
	cutoff := now.Add(-guardFailWindow)

	g.mu.Lock()
	if len(g.failures) > guardMaxTracked {
		for k, times := range g.failures {
			kept := pruneGuardTimes(times, cutoff)
			if len(kept) == 0 {
				delete(g.failures, k)
			} else {
				g.failures[k] = kept
			}
		}
	}
	if len(g.banned) > guardMaxTracked {
		for k, exp := range g.banned {
			if !exp.After(now) {
				delete(g.banned, k)
			}
		}
	}
	if len(g.strikes) > guardMaxTracked {
		for k := range g.strikes {
			if _, active := g.banned[k]; !active {
				if _, recent := g.failures[k]; !recent {
					delete(g.strikes, k)
				}
			}
		}
	}
	recent := append(pruneGuardTimes(g.failures[ip], cutoff), now)
	if len(recent) < guardMaxFailures {
		g.failures[ip] = recent
		g.mu.Unlock()
		return 0
	}
	delete(g.failures, ip)
	tier := g.strikes[ip]
	if tier >= len(guardBanTiers) {
		tier = len(guardBanTiers) - 1
	}
	duration := guardBanTiers[tier]
	g.strikes[ip] = tier + 1
	g.banned[ip] = now.Add(duration)
	programFn := g.program
	g.mu.Unlock()

	if programFn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := programFn(ctx, guardBanRule(ip, duration)); err != nil {
			log.Printf("PPTP 防爆破内核封禁失败: %v", err)
		}
	}
	return duration
}

func pruneGuardTimes(times []time.Time, cutoff time.Time) []time.Time {
	n := 0
	for _, t := range times {
		if t.After(cutoff) {
			times[n] = t
			n++
		}
	}
	return times[:n]
}

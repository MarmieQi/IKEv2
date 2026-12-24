package pptp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestAuthGuardWindowBanAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)
	var applied []string
	g := NewAuthGuard()
	g.now = func() time.Time { return now }
	g.program = func(_ context.Context, rules string) error {
		applied = append(applied, rules)
		return nil
	}

	if err := g.InitKernel(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(applied) != 1 || !strings.Contains(applied[0], "flags timeout") ||
		!strings.Contains(applied[0], "tcp dport 1723 drop") ||
		!strings.Contains(applied[0], "ip protocol gre drop") {
		t.Fatalf("unexpected base guard rules: %v", applied)
	}

	// Legitimate user fails twice then succeeds -> counter resets.
	for i := 0; i < 2; i++ {
		if g.RecordFailure("198.51.100.10") > 0 {
			t.Fatal("should not ban after 2 failures")
		}
	}
	g.RecordSuccess("198.51.100.10")
	for i := 0; i < 4; i++ {
		if g.RecordFailure("198.51.100.10") > 0 {
			t.Fatalf("should not ban on failure %d after reset", i+1)
		}
	}

	// Attacker fails 5 times -> tier 1 ban (15m), then tier 2 (1h), then tier 3 (24h).
	for tier, want := range guardBanTiers {
		applied = nil
		for i := 0; i < guardMaxFailures-1; i++ {
			if d := g.RecordFailure("203.0.113.77"); d > 0 {
				t.Fatalf("tier %d banned too early on attempt %d: %v", tier, i+1, d)
			}
		}
		if got := g.RecordFailure("203.0.113.77"); got != want {
			t.Fatalf("tier %d ban = %v, want %v", tier, got, want)
		}
		if !g.IsBanned("203.0.113.77") {
			t.Fatalf("tier %d attacker should be banned", tier)
		}
		if len(applied) != 1 || !strings.Contains(applied[0], "add element ip ikev2_pptp_guard banned { 203.0.113.77 timeout ") {
			t.Fatalf("tier %d unexpected ban rule: %v", tier, applied)
		}
		now = now.Add(want + time.Second)
		if g.IsBanned("203.0.113.77") {
			t.Fatalf("tier %d ban should expire after %v", tier, want)
		}
	}
	// Manual unban resets strikes back to tier 1.
	if err := g.Unban("203.0.113.77"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < guardMaxFailures-1; i++ {
		g.RecordFailure("203.0.113.77")
	}
	if got := g.RecordFailure("203.0.113.77"); got != 15*time.Minute {
		t.Fatalf("after Unban, expected reset to 15m tier, got %v", got)
	}
}

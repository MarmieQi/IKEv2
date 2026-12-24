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
		if g.RecordFailure("198.51.100.10") {
			t.Fatal("should not ban after 2 failures")
		}
	}
	g.RecordSuccess("198.51.100.10")
	for i := 0; i < 4; i++ {
		if g.RecordFailure("198.51.100.10") {
			t.Fatalf("should not ban on failure %d after reset", i+1)
		}
	}

	// Attacker fails 5 times -> banned on 5th failure and kernel rule emitted.
	applied = nil
	for i := 0; i < guardMaxFailures-1; i++ {
		if g.RecordFailure("203.0.113.77") {
			t.Fatalf("banned too early on attempt %d", i+1)
		}
	}
	if !g.RecordFailure("203.0.113.77") {
		t.Fatal("expected ban on 5th failure")
	}
	if !g.IsBanned("203.0.113.77") {
		t.Fatal("attacker should be banned")
	}
	if len(applied) != 1 || !strings.Contains(applied[0], "add element ip ikev2_pptp_guard banned { 203.0.113.77 timeout 900s }") {
		t.Fatalf("unexpected ban rule: %v", applied)
	}

	// Ban expires automatically after 15 minutes.
	now = now.Add(guardBanDuration + time.Second)
	if g.IsBanned("203.0.113.77") {
		t.Fatal("ban should expire after guardBanDuration")
	}
}

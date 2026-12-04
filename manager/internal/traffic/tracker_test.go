package traffic

import (
	"context"
	"sync"
	"testing"
	"time"

	"ikev2/manager/internal/store"
	"ikev2/manager/internal/vpn"
)

type fakeGateway struct {
	mu       sync.Mutex
	sessions []vpn.Session
}

func (g *fakeGateway) Apply(context.Context, store.Account) error { return nil }

func (g *fakeGateway) Sessions(context.Context, bool) ([]vpn.Session, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]vpn.Session, len(g.sessions))
	copy(out, g.sessions)
	return out, nil
}

func (g *fakeGateway) set(sessions []vpn.Session) {
	g.mu.Lock()
	g.sessions = sessions
	g.mu.Unlock()
}

func TestTrackerSamplingFlushAndReport(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "bob"} {
		if err := db.Add(ctx, store.Account{Name: name, Hash: make([]byte, 16), Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}

	baseTime := time.Date(2026, 12, 4, 10, 0, 0, 0, time.Local)
	// Seed yesterday's traffic in SQLite.
	if err := db.AddTrafficDaily(ctx, []store.TrafficDay{
		{Account: "alice", Day: "2026-12-03", Upload: 100, Download: 500},
		{Account: "bob", Day: "2026-12-03", Upload: 50, Download: 150},
	}); err != nil {
		t.Fatal(err)
	}

	gw := &fakeGateway{}
	tracker := New(db, gw)
	tracker.now = func() time.Time { return baseTime }

	// First sample: alice connects and transfers 200 up / 800 down.
	gw.set([]vpn.Session{{
		ID: "1", Account: "alice",
		Traffic: map[string]vpn.Traffic{"c1": {Upload: 200, Download: 800}},
	}})
	if err := tracker.Sample(ctx); err != nil {
		t.Fatal(err)
	}

	// Second sample: monotonic increase (+50 up / +100 down) + new rekey child c2.
	gw.set([]vpn.Session{{
		ID: "1", Account: "alice",
		Traffic: map[string]vpn.Traffic{
			"c1": {Upload: 250, Download: 900},
			"c2": {Upload: 30, Download: 70},
		},
	}})
	if err := tracker.Sample(ctx); err != nil {
		t.Fatal(err)
	}

	// Report merges unflushed pending deltas with persisted SQLite rows.
	report, err := tracker.Report(ctx, "today", "")
	if err != nil {
		t.Fatal(err)
	}
	if report.TotalUpload != 280 || report.TotalDownload != 970 {
		t.Fatalf("unexpected today totals: up=%d down=%d", report.TotalUpload, report.TotalDownload)
	}
	if report.ActiveAccounts != 1 || report.TotalAccounts != 2 || report.TopAccount != "alice" {
		t.Fatalf("unexpected account summary: %+v", report)
	}

	// Flush to SQLite and verify no double-counting on subsequent report.
	if err := tracker.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	report7d, err := tracker.Report(ctx, "7d", "")
	if err != nil {
		t.Fatal(err)
	}
	// Yesterday (100+50=150 up, 500+150=650 down) + Today (280 up, 970 down)
	if report7d.TotalUpload != 430 || report7d.TotalDownload != 1620 {
		t.Fatalf("unexpected 7d totals after flush: up=%d down=%d", report7d.TotalUpload, report7d.TotalDownload)
	}
	if len(report7d.Series) != 7 {
		t.Fatalf("expected 7 daily points, got %d", len(report7d.Series))
	}

	// Account filter only sums that account in series/totals while keeping accounts table intact.
	bobReport, err := tracker.Report(ctx, "7d", "bob")
	if err != nil {
		t.Fatal(err)
	}
	if bobReport.Account != "bob" || bobReport.TotalUpload != 50 || bobReport.TotalDownload != 150 {
		t.Fatalf("unexpected filtered report: %+v", bobReport)
	}
	if len(bobReport.Accounts) != 2 {
		t.Fatalf("expected full accounts table under filter, got %d", len(bobReport.Accounts))
	}

	// Session disappears -> pruned from last; re-appearing child ID starts fresh.
	gw.set(nil)
	if err := tracker.Sample(ctx); err != nil {
		t.Fatal(err)
	}
	if len(tracker.last) != 0 {
		t.Fatalf("expected stale child counters to be pruned, got %d", len(tracker.last))
	}
}

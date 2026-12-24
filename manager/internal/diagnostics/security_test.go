package diagnostics

import (
	"testing"
	"time"
)

func TestSecurityTrackerAggregationSortingAndUnban(t *testing.T) {
	now := time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)
	tr := NewSecurityTracker()
	tr.now = func() time.Time { return now }

	tr.Record("79.110.54.78", "ikev2", "IKE 协议/配置不匹配", time.Time{})
	tr.Record("79.110.54.78", "ikev2", "IKE 协议/配置不匹配", time.Time{})
	tr.Record("203.0.113.77", "pptp", "PPTP 防爆破封禁", now.Add(15*time.Minute))

	snap := tr.Snapshot(true)
	if snap.TotalFailures != 3 || snap.UniqueIPs != 2 || snap.ActiveBans != 1 {
		t.Fatalf("unexpected summary: %+v", snap)
	}
	// Banned IP must be sorted first even with fewer failures.
	if len(snap.Peers) != 2 || snap.Peers[0].IP != "203.0.113.77" || !snap.Peers[0].Banned {
		t.Fatalf("expected banned peer first, got %+v", snap.Peers)
	}
	tr.ClearBan("203.0.113.77")
	snap = tr.Snapshot(true)
	if snap.ActiveBans != 0 || snap.Peers[0].IP != "79.110.54.78" {
		t.Fatalf("after ClearBan, highest failure peer should be first: %+v", snap)
	}
}

func TestMonitorTracksIKESecurityFromLogs(t *testing.T) {
	m := &Monitor{
		counts:   make(map[string]uint64),
		ikePeers: make(map[string]string),
		security: NewSecurityTracker(),
	}
	m.record("167.99.239.171 is initiating an IKE_SA", "9")
	m.record("received proposals unacceptable", "9")
	m.record("no IKE config found for 192.168.0.2...79.110.54.78, sending NO_PROPOSAL_CHOSEN", "")
	m.record("deleting half open IKE_SA with 167.99.239.171 after timeout", "9")

	snap := m.security.Snapshot(false)
	if snap.TotalFailures != 3 || snap.UniqueIPs != 2 {
		t.Fatalf("unexpected IKE security snapshot: %+v", snap)
	}
}

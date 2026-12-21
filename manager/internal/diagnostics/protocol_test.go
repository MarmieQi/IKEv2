package diagnostics

import (
	"context"
	"github.com/strongswan/govici/vici"
	"os"
	"testing"
)

func TestLiveDaemon(t *testing.T) {
	socket := os.Getenv("IKE_TEST_SOCKET")
	if socket == "" {
		t.Skip("requires isolated charon")
	}
	h, p := readDaemon(context.Background(), socket)
	if h == nil || p == nil || h.Total == 0 {
		t.Fatalf("stats=%+v counters=%+v", h, p)
	}
	t.Logf("stats=%+v counters=%+v", h, p)
}
func TestStructuredCounters(t *testing.T) {
	msg := vici.NewMessage()
	set := func(m *vici.Message, k string, v any) {
		if err := m.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	sub := func(m *vici.Message, k string) *vici.Message { n := vici.NewMessage(); set(m, k, n); return n }
	c := sub(sub(msg, "counters"), "")
	for _, k := range []string{"ike-init-in-req", "ike-init-out-resp", "ike-auth-in-req", "ike-auth-out-resp", "ike-rekey-init", "ike-rekey-resp", "child-rekey", "invalid", "invalid-spi"} {
		set(c, k, "0")
	}
	set(c, "ike-rekey-resp", "42")
	if p := parseProtocol(msg); p == nil || p.RekeyPeer != 42 {
		t.Fatal(p)
	}
	set(c, "invalid", "-1")
	if parseProtocol(msg) != nil || parseHealth(msg) != nil {
		t.Fatal("invalid telemetry accepted")
	}
	for group, keys := range map[string][]string{"queues": {"critical", "high", "medium", "low"}, "workers": {"total", "idle"}, "ikesas": {"total", "half-open"}} {
		s := sub(msg, group)
		for _, key := range keys {
			set(s, key, "2")
		}
	}
	if h := parseHealth(msg); h == nil || h.HalfOpen != 2 || h.Low != 2 {
		t.Fatal(h)
	}
}

package diagnostics

import (
	"fmt"
	"strings"
	"testing"
)

func TestEvents(t *testing.T) {
	m := &Monitor{counts: make(map[string]uint64)}
	for i := range 60 {
		m.record("parsed IKE_SA_INIT request 0", fmt.Sprint(i))
	}
	m.record("ignoring IKE_SA setup from 192.0.2.1, per-IP half-open IKE_SA limit reached", "")
	m.record("private identity", "")
	if len(m.events) != 50 || m.events[1].ID != "59" || m.counts["收到初始请求"] != 60 || m.counts["同 IP 半连接达到上限"] != 1 || strings.Contains(fmt.Sprint(m.events), "192.0.2.1") {
		t.Fatal(m)
	}
}
func TestCounters(t *testing.T) {
	var rows []string
	for _, name := range []string{"rx500", "tx500", "rx4500", "tx4500", "ikeIn", "ikeOut"} {
		rows = append(rows, fmt.Sprintf(`{"counter":{"name":"%s","packets":12345678901}}`, name))
	}
	if parseCounters([]byte(`{"nftables":[` + strings.Join(rows, ",") + `]}`))["ikeIn"] != 12345678901 {
		t.Fatal("incorrect packet count")
	}
	if parseCounters([]byte(`{"nftables":[]}`)) != nil {
		t.Fatal("missing counters shown as zero")
	}
}

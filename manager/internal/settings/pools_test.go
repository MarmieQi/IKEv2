package settings

import (
	"strings"
	"testing"
)

func TestPoolConfig(t *testing.T) {
	names, config, err := PoolConfig("10.66.0.0/29", "1.1.1.1", map[string]string{
		"Alice": "10.66.0.1", "bob": "10.66.0.3", "carol": "10.66.0.6",
	})
	if err != nil || names != "vpn-pool-0, vpn-pool-1" {
		t.Fatalf("unexpected ordinary pools: %s, %v", names, err)
	}
	for _, expected := range []string{
		"ikev2-ip-2bd806c97f0e00af1a1fc3328fa763a9269723c8db8fac4f93af71db186d6e90 {\n        addrs = 10.66.0.1/32",
		"addrs = 10.66.0.3/32",
		"addrs = 10.66.0.6/32",
		"vpn-pool-0 {\n        addrs = 10.66.0.2-10.66.0.2",
		"vpn-pool-1 {\n        addrs = 10.66.0.4-10.66.0.5",
	} {
		if !strings.Contains(config, expected) {
			t.Fatalf("missing %q in generated config:\n%s", expected, config)
		}
	}

	names, config, err = PoolConfig("192.168.0.201-192.168.0.210", "192.168.0.1", map[string]string{
		"alice": "192.168.0.201",
	})
	if err != nil || names != "vpn-pool-0" ||
		!strings.Contains(config, "addrs = 192.168.0.202-192.168.0.210") ||
		!strings.Contains(config, "addrs = 192.168.0.201/32\n        dns = 192.168.0.1") {
		t.Fatalf("unexpected Proxy ARP pools: %s, %s, %v", names, config, err)
	}
}

package settings

import (
	"context"
	"testing"

	"ikev2/manager/internal/store"
)

func TestLoadOrSeedBackfillsLegacyDB(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	legacy := store.VPNSettings{
		"VPN_DOMAIN": "vpn.example.com", "VPN_MODE": "nat",
		"VPN_CERT_FILE": "server.crt", "VPN_KEY_FILE": "server.key",
		"VPN_DNS": "1.1.1.1", "VPN_ROUTES": "0.0.0.0/0",
		"NAT_POOL": "10.66.0.0/24", "PROXYARP_POOL": "",
		"PROXYARP_LAN": "", "PROXYARP_GATEWAY": "",
	}
	if err := db.SeedVPNSettings(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadOrSeed(ctx, db, func() (store.VPNSettings, error) {
		t.Fatal("should not read .env when legacy settings exist")
		return nil, nil
	})
	if err != nil {
		t.Fatalf("legacy DB failed to load: %v", err)
	}
	if loaded["PPTP_ENABLED"] != "false" || loaded["PPTP_NAT_POOL"] != "" || loaded["PPTP_PROXYARP_POOL"] != "" {
		t.Fatalf("missing backfilled PPTP defaults: %+v", loaded)
	}
}

func TestPPTPSettingsValidation(t *testing.T) {
	base := store.VPNSettings{
		"VPN_DOMAIN": "vpn.example.com", "VPN_MODE": "nat",
		"NAT_POOL": "10.66.0.0/24", "PPTP_ENABLED": "true",
		"PPTP_NAT_POOL": "10.67.0.0/24",
	}
	if _, err := Parse(base); err != nil {
		t.Fatalf("valid PPTP NAT settings rejected: %v", err)
	}
	overlap := store.VPNSettings{
		"VPN_DOMAIN": "vpn.example.com", "VPN_MODE": "nat",
		"NAT_POOL": "10.66.0.0/24", "PPTP_ENABLED": "true",
		"PPTP_NAT_POOL": "10.66.0.128/25",
	}
	if _, err := Parse(overlap); err == nil {
		t.Fatal("overlapping PPTP NAT pool was accepted")
	}
	tooSmall := store.VPNSettings{
		"VPN_DOMAIN": "vpn.example.com", "VPN_MODE": "nat",
		"NAT_POOL": "10.66.0.0/24", "PPTP_ENABLED": "true",
		"PPTP_NAT_POOL": "10.67.0.1-10.67.0.1",
	}
	if _, err := Parse(tooSmall); err == nil {
		t.Fatal("single-IP PPTP NAT pool was accepted")
	}
	proxyMissing := store.VPNSettings{
		"VPN_DOMAIN": "vpn.example.com", "VPN_MODE": "proxyarp",
		"PROXYARP_POOL": "192.168.0.201-192.168.0.210", "PPTP_ENABLED": "true",
	}
	if _, err := Parse(proxyMissing); err == nil {
		t.Fatal("missing PPTP_PROXYARP_POOL was accepted in proxyarp mode")
	}
	proxyValid := store.VPNSettings{
		"VPN_DOMAIN": "vpn.example.com", "VPN_MODE": "proxyarp",
		"PROXYARP_POOL": "192.168.0.201-192.168.0.210",
		"PROXYARP_LAN":  "192.168.0.0/24", "PROXYARP_GATEWAY": "192.168.0.4",
		"PPTP_ENABLED": "true", "PPTP_PROXYARP_POOL": "192.168.0.211-192.168.0.220",
	}
	if _, err := Parse(proxyValid); err != nil {
		t.Fatalf("valid PPTP Proxy ARP settings rejected: %v", err)
	}
	if err := ValidatePPTPPreferredIPs("10.67.0.0/24", "nat", map[string]string{"alice": "10.67.0.1"}); err == nil {
		t.Fatal("reserved NAT localip 10.67.0.1 was accepted as client preferred IP")
	}
	if err := ValidatePPTPPreferredIPs("10.67.0.0/24", "nat", map[string]string{"alice": "10.67.0.2"}); err != nil {
		t.Fatalf("valid PPTP preferred IP rejected: %v", err)
	}
}

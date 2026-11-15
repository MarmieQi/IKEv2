package settings

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

func Pool(values map[string]string) string {
	key, defaultPool := "NAT_POOL", "10.66.0.0/24"
	if values["VPN_MODE"] == "proxyarp" {
		key, defaultPool = "PROXYARP_POOL", "192.168.0.201-192.168.0.210"
	}
	if values[key] != "" {
		return values[key]
	}
	return defaultPool
}

type poolRange struct{ first, last uint32 }

func number(address netip.Addr) uint32 {
	bytes := address.As4()
	return binary.BigEndian.Uint32(bytes[:])
}

func address(value uint32) netip.Addr {
	var bytes [4]byte
	binary.BigEndian.PutUint32(bytes[:], value)
	return netip.AddrFrom4(bytes)
}

func usableRange(pool string) (poolRange, error) {
	if prefix := cidr(pool); prefix.IsValid() {
		first := number(prefix.Addr())
		// strongSwan caps subnet pools at 31 host bits.
		bits := max(1, prefix.Bits())
		last := first | (^uint32(0) >> bits)
		if bits < 31 {
			first++
			last--
		}
		return poolRange{first, last}, nil
	}
	first, last, ok := strings.Cut(pool, "-")
	if start, end := ipv4(first), ipv4(last); ok && start.IsValid() && end.IsValid() && start.Compare(end) <= 0 {
		return poolRange{number(start), number(end)}, nil
	}
	return poolRange{}, fmt.Errorf("无效的 VPN IPv4 地址池 %s", pool)
}

// PoolConfig partitions the usable range without enumerating its addresses.
// The reserved pools are loaded by VICI but selected only by the account lookup.
func PoolConfig(pool, dns string, preferred map[string]string) (string, string, error) {
	if len(preferred) == 0 {
		return "vpn-pool", fmt.Sprintf("    vpn-pool {\n        addrs = %s\n        dns = %s\n    }\n", pool, dns), nil
	}
	bounds, err := usableRange(pool)
	if err != nil {
		return "", "", err
	}
	owners := make(map[uint32]string, len(preferred))
	var reserved []uint32
	for name, value := range preferred {
		ip := ipv4(value)
		if !ip.IsValid() || number(ip) < bounds.first || number(ip) > bounds.last {
			return "", "", fmt.Errorf("账号 %s 的优先 IP %s 不在 VPN 可分配地址池内", name, value)
		}
		n := number(ip)
		if owner, exists := owners[n]; exists {
			return "", "", fmt.Errorf("账号 %s 和 %s 不能使用同一个优先 IP %s", owner, name, value)
		}
		owners[n] = name
		reserved = append(reserved, n)
	}
	slices.Sort(reserved)
	var names []string
	var config strings.Builder
	writePool := func(name, addresses string) {
		fmt.Fprintf(&config, "    %s {\n        addrs = %s\n        dns = %s\n    }\n", name, addresses, dns)
	}
	addRange := func(first, last uint32) {
		name := fmt.Sprintf("vpn-pool-%d", len(names))
		names = append(names, name)
		writePool(name, fmt.Sprintf("%s-%s", address(first), address(last)))
	}
	first := uint64(bounds.first)
	for _, ip := range reserved {
		if first < uint64(ip) {
			addRange(uint32(first), ip-1)
		}
		owner := sha256.Sum256([]byte(strings.ToLower(owners[ip])))
		writePool(fmt.Sprintf("ikev2-ip-%x", owner), address(ip).String()+"/32")
		first = uint64(ip) + 1
	}
	if first <= uint64(bounds.last) {
		addRange(uint32(first), bounds.last)
	}
	if len(names) == 0 {
		return "", "", fmt.Errorf("VPN 地址池至少要留一个普通分配地址")
	}
	return strings.Join(names, ", "), config.String(), nil
}

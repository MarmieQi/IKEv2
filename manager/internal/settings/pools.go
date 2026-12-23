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

func PPTPEnabled(values map[string]string) bool {
	return values["PPTP_ENABLED"] == "true"
}

func PPTPPool(values map[string]string) string {
	if values["VPN_MODE"] == "proxyarp" {
		return values["PPTP_PROXYARP_POOL"]
	}
	if values["PPTP_NAT_POOL"] != "" {
		return values["PPTP_NAT_POOL"]
	}
	return "10.67.0.0/24"
}

func PoolsOverlap(a, b string) (bool, error) {
	ra, err := usableRange(a)
	if err != nil {
		return false, err
	}
	rb, err := usableRange(b)
	if err != nil {
		return false, err
	}
	return ra.first <= rb.last && rb.first <= ra.last, nil
}

// PPTPUsableRange returns the client-allocatable range [first, last] and the
// server local IP (in NAT mode, the first usable address of the pool is reserved
// as pptpd localip; in Proxy ARP mode localIP is invalid because the host LAN IP is used).
func PPTPUsableRange(pool, mode string) (first, last, localIP netip.Addr, err error) {
	bounds, err := usableRange(pool)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, netip.Addr{}, err
	}
	if mode != "proxyarp" {
		if bounds.last <= bounds.first {
			return netip.Addr{}, netip.Addr{}, netip.Addr{}, fmt.Errorf("PPTP NAT 地址池 %s 至少需要 2 个可用地址（含服务端本地地址）", pool)
		}
		return address(bounds.first + 1), address(bounds.last), address(bounds.first), nil
	}
	return address(bounds.first), address(bounds.last), netip.Addr{}, nil
}

func ValidatePPTPPreferredIPs(pool, mode string, preferred map[string]string) error {
	if len(preferred) == 0 {
		return nil
	}
	if pool == "" {
		return fmt.Errorf("未配置 PPTP 地址池，无法设置 PPTP 优先 IP")
	}
	firstAddr, lastAddr, _, err := PPTPUsableRange(pool, mode)
	if err != nil {
		return err
	}
	first, last := number(firstAddr), number(lastAddr)
	owners := make(map[uint32]string, len(preferred))
	for name, value := range preferred {
		ip := ipv4(value)
		if !ip.IsValid() || number(ip) < first || number(ip) > last {
			return fmt.Errorf("账号 %s 的 PPTP 优先 IP %s 不在 PPTP 可分配地址池内", name, value)
		}
		n := number(ip)
		if owner, exists := owners[n]; exists {
			return fmt.Errorf("账号 %s 和 %s 不能使用同一个 PPTP 优先 IP %s", owner, name, value)
		}
		owners[n] = name
	}
	if uint64(len(preferred)) > uint64(last)-uint64(first)+1 {
		return fmt.Errorf("PPTP 优先 IP 数量超出地址池容量")
	}
	return nil
}

func validateProxyARPPool(pptpPool, lanSpec, gateway, ikePool string) error {
	bounds, err := usableRange(pptpPool)
	if err != nil {
		return err
	}
	if lanSpec == "" {
		ikeBounds, err := usableRange(ikePool)
		if err != nil {
			return err
		}
		first := address(ikeBounds.first).As4()
		lanSpec = fmt.Sprintf("%d.%d.%d.0/24", first[0], first[1], first[2])
	}
	lanPrefix := cidr(lanSpec)
	if !lanPrefix.IsValid() {
		return fmt.Errorf("局域网网段 %s 无效", lanSpec)
	}
	lanFirst := number(lanPrefix.Addr())
	lanLast := lanFirst | (^uint32(0) >> max(1, lanPrefix.Bits()))
	if bounds.first <= lanFirst || bounds.last >= lanLast {
		return fmt.Errorf("PPTP 地址池必须在局域网网段 %s 内，且不能包含网络地址或广播地址", lanSpec)
	}
	if gateway != "" {
		gw := ipv4(gateway)
		if gw.IsValid() {
			n := number(gw)
			if n >= bounds.first && n <= bounds.last {
				return fmt.Errorf("PPTP 地址池不能包含网关地址 %s", gateway)
			}
		}
	}
	return nil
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

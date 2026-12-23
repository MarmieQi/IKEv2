package pptp

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"ikev2/manager/internal/settings"
)

const leasePendingTTL = 30 * time.Second

type lease struct {
	account   string
	confirmed bool
	expires   time.Time
}

// IPAM manages client IPv4 addresses and per-account preferred IPs for PPTP.
type IPAM struct {
	mu        sync.Mutex
	first     uint32
	last      uint32
	preferred map[string]netip.Addr // lowercase account -> preferred IP
	reserved  map[netip.Addr]string // preferred IP -> lowercase account
	leases    map[netip.Addr]lease
	now       func() time.Time
}

func NewIPAM(pool, mode string, preferred map[string]string) (*IPAM, error) {
	firstAddr, lastAddr, _, err := settings.PPTPUsableRange(pool, mode)
	if err != nil {
		return nil, err
	}
	m := &IPAM{
		first:     addrToUint32(firstAddr),
		last:      addrToUint32(lastAddr),
		preferred: make(map[string]netip.Addr),
		reserved:  make(map[netip.Addr]string),
		leases:    make(map[netip.Addr]lease),
		now:       time.Now,
	}
	for name, raw := range preferred {
		m.SetPreferred(name, raw)
	}
	return m, nil
}

func (m *IPAM) SetPreferred(account, raw string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := strings.ToLower(account)
	if old, ok := m.preferred[key]; ok {
		delete(m.preferred, key)
		delete(m.reserved, old)
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.Is4() {
		return
	}
	n := addrToUint32(addr)
	if n < m.first || n > m.last {
		return
	}
	if owner, exists := m.reserved[addr]; exists && owner != key {
		return
	}
	m.preferred[key] = addr
	m.reserved[addr] = key
}

func (m *IPAM) RemoveAccount(account string) {
	m.SetPreferred(account, "")
}

func (m *IPAM) Allocate(account string) (netip.Addr, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for ip, item := range m.leases {
		if !item.confirmed && !now.Before(item.expires) {
			delete(m.leases, ip)
		}
	}
	key := strings.ToLower(account)
	if pref, ok := m.preferred[key]; ok {
		if _, busy := m.leases[pref]; !busy {
			m.leases[pref] = lease{account: key, expires: now.Add(leasePendingTTL)}
			return pref, nil
		}
	}
	for n := uint64(m.first); n <= uint64(m.last); n++ {
		ip := uint32ToAddr(uint32(n))
		if _, isReserved := m.reserved[ip]; isReserved {
			continue
		}
		if _, busy := m.leases[ip]; !busy {
			m.leases[ip] = lease{account: key, expires: now.Add(leasePendingTTL)}
			return ip, nil
		}
	}
	return netip.Addr{}, errors.New("PPTP 地址池已无可用 IP")
}

func (m *IPAM) Confirm(addr netip.Addr, account string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.leases[addr] = lease{account: strings.ToLower(account), confirmed: true}
}

func (m *IPAM) Release(addr netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.leases, addr)
}

func addrToUint32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToAddr(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

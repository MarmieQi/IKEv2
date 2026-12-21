package diagnostics

import (
	"context"
	"net"
	"strconv"
	"time"

	"github.com/strongswan/govici/vici"
)

type Protocol struct {
	InitIn, InitOut, AuthIn, AuthOut                       uint64
	RekeyLocal, RekeyPeer, RekeyChild, Invalid, InvalidSPI uint64
}

// A missing field must not silently turn into a healthy zero.
func section(m *vici.Message, key string) *vici.Message {
	if m == nil {
		return nil
	}
	sub, _ := m.Get(key).(*vici.Message)
	return sub
}
func numbers(m *vici.Message, fields map[string]*uint64) bool {
	if m == nil {
		return false
	}
	for key, dest := range fields {
		raw, _ := m.Get(key).(string)
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return false
		}
		*dest = n
	}
	return true
}

func parseProtocol(m *vici.Message) *Protocol {
	// VICI places global counters under the empty connection name.
	var p Protocol
	if !numbers(section(section(m, "counters"), ""), map[string]*uint64{
		"ike-init-in-req": &p.InitIn, "ike-init-out-resp": &p.InitOut,
		"ike-auth-in-req": &p.AuthIn, "ike-auth-out-resp": &p.AuthOut,
		"ike-rekey-init": &p.RekeyLocal, "ike-rekey-resp": &p.RekeyPeer,
		"child-rekey": &p.RekeyChild, "invalid": &p.Invalid, "invalid-spi": &p.InvalidSPI,
	}) {
		return nil
	}
	return &p
}

// Query on demand over a separate bounded connection. Never reset counters.
func readDaemon(ctx context.Context, socket string) (*Health, *Protocol) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	s, err := vici.NewSession(vici.WithSocketPath(socket), vici.WithDialContext(func(_ context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}))
	if err != nil {
		return nil, nil
	}
	defer s.Close()
	query := func(name string) *vici.Message {
		reply, err := s.Call(ctx, name, vici.NewMessage())
		if err != nil || reply == nil || reply.Err() != nil {
			return nil
		}
		return reply
	}
	return parseHealth(query("stats")), parseProtocol(query("get-counters"))
}

package pptp

import (
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
	"time"

	"ikev2/manager/internal/accounts"
	"ikev2/manager/internal/policy"
	"ikev2/manager/internal/store"
)

// RFC 2759 Section 9.2 known test vector.
func TestVerifyMSCHAPv2RFC2759(t *testing.T) {
	ntHash, err := accounts.PasswordHash("clientPass")
	if err != nil {
		t.Fatal(err)
	}
	authChallenge := mustHex(t, "5b5d7c7d7b3f2f3e3c2c602132262628")
	peerChallenge := mustHex(t, "21402324255e262a28295f2b3a337c7e")
	ntResponse := mustHex(t, "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df")

	res, err := VerifyMSCHAPv2("User", ntHash, authChallenge, peerChallenge, ntResponse)
	if err != nil {
		t.Fatalf("RFC 2759 verification failed: %v", err)
	}
	wantAuth := "S=407A5589115FD0D6209F510FE9C04566932CDA56"
	if res.AuthResponse != wantAuth {
		t.Fatalf("AuthResponse = %s, want %s", res.AuthResponse, wantAuth)
	}
	if len(res.SendKey) != 16 || len(res.RecvKey) != 16 {
		t.Fatalf("unexpected MPPE key lengths: send=%d recv=%d", len(res.SendKey), len(res.RecvKey))
	}
	// Wrong response must be rejected.
	bad := append([]byte(nil), ntResponse...)
	bad[0] ^= 0xff
	if _, err := VerifyMSCHAPv2("User", ntHash, authChallenge, peerChallenge, bad); err == nil {
		t.Fatal("expected bad NT response to fail")
	}
}

func TestIPAMPreferredAndPool(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	ipam, err := NewIPAM("10.67.0.0/29", "nat", map[string]string{"alice": "10.67.0.3"})
	if err != nil {
		t.Fatal(err)
	}
	ipam.now = func() time.Time { return now }

	// NAT mode reserves 10.67.0.1 as localip, so client range is .2-.6.
	// Alice gets her preferred IP .3.
	a1, err := ipam.Allocate("Alice")
	if err != nil || a1.String() != "10.67.0.3" {
		t.Fatalf("alice got %v (%v), want 10.67.0.3", a1, err)
	}
	ipam.Confirm(a1, "Alice")

	// Bob skips .3 (reserved for alice) and gets .2.
	b1, err := ipam.Allocate("bob")
	if err != nil || b1.String() != "10.67.0.2" {
		t.Fatalf("bob got %v (%v), want 10.67.0.2", b1, err)
	}

	// Second concurrent session for alice falls back to ordinary pool (.4).
	a2, err := ipam.Allocate("alice")
	if err != nil || a2.String() != "10.67.0.4" {
		t.Fatalf("alice second session got %v (%v), want 10.67.0.4", a2, err)
	}

	// Unconfirmed leases (.2 and .4) expire after 30s.
	now = now.Add(31 * time.Second)
	c1, err := ipam.Allocate("carol")
	if err != nil || c1.String() != "10.67.0.2" {
		t.Fatalf("expired unconfirmed lease was not reclaimed: got %v (%v)", c1, err)
	}
	// Confirmed lease (.3) must remain held.
	ipam.Release(a1)
	a3, err := ipam.Allocate("alice")
	if err != nil || a3.String() != "10.67.0.3" {
		t.Fatalf("released preferred IP was not reassigned: got %v (%v)", a3, err)
	}
}

func TestGatewayRadiusAndLifecycle(t *testing.T) {
	ntHash, err := accounts.PasswordHash("clientPass")
	if err != nil {
		t.Fatal(err)
	}
	var killed []int
	admitCount := 0
	gw, err := Start(Options{
		ListenAddr: "127.0.0.1:0",
		Secret:     "test-secret-1234",
		Pool:       "10.67.0.0/24",
		Mode:       "nat",
		Accounts: []store.Account{
			{Name: "User", Hash: ntHash, Enabled: true, PPTPPreferredIP: "10.67.0.10"},
		},
		Admit: func(name, proto, id string) error {
			admitCount++
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	gw.killPID = func(pid int) error {
		killed = append(killed, pid)
		return nil
	}
	gw.checkIface = func(string) bool { return true }
	gw.readTraffic = func(string) (uint64, uint64, bool) { return 1200, 4800, true }

	// Send RFC 2759 Access-Request over UDP.
	authChallenge := mustHex(t, "5b5d7c7d7b3f2f3e3c2c602132262628")
	peerChallenge := mustHex(t, "21402324255e262a28295f2b3a337c7e")
	ntResponse := mustHex(t, "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df")

	msResp := make([]byte, 50)
	msResp[0] = 0x07 // Ident
	copy(msResp[2:18], peerChallenge)
	copy(msResp[26:50], ntResponse)

	var attrs []byte
	attrs = appendAttr(attrs, attrUserName, []byte("User"))
	attrs = appendAttr(attrs, attrCallingStation, []byte("203.0.113.5"))
	attrs = appendMicrosoftVSA(attrs, msAttrCHAPChallenge, authChallenge)
	attrs = appendMicrosoftVSA(attrs, msAttrCHAP2Response, msResp)

	reqAuth := mustHex(t, "00112233445566778899aabbccddeeff")
	reqPkt := make([]byte, 20+len(attrs))
	reqPkt[0] = radiusAccessRequest
	reqPkt[1] = 42
	binary.BigEndian.PutUint16(reqPkt[2:4], uint16(len(reqPkt)))
	copy(reqPkt[4:20], reqAuth)
	copy(reqPkt[20:], attrs)

	conn, err := net.Dial("udp4", gw.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(reqPkt); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	resp := buf[:n]
	if resp[0] != radiusAccessAccept || resp[1] != 42 {
		t.Fatalf("unexpected RADIUS response code=%d ident=%d", resp[0], resp[1])
	}
	// Verify RADIUS Response Authenticator.
	check := append([]byte(nil), resp...)
	copy(check[4:20], reqAuth)
	h := md5.New()
	h.Write(check)
	h.Write([]byte("test-secret-1234"))
	if hex.EncodeToString(h.Sum(nil)) != hex.EncodeToString(resp[4:20]) {
		t.Fatal("invalid RADIUS response authenticator")
	}
	if admitCount != 1 {
		t.Fatalf("expected 1 admission call, got %d", admitCount)
	}
	// Verify Framed-IP-Address == 10.67.0.10.
	foundIP := ""
	for data := resp[20:]; len(data) >= 2; {
		tCode, tLen := data[0], int(data[1])
		if tCode == attrFramedIPAddress && tLen == 6 {
			foundIP = netip.AddrFrom4([4]byte(data[2:6])).String()
		}
		data = data[tLen:]
	}
	if foundIP != "10.67.0.10" {
		t.Fatalf("Framed-IP-Address = %q, want 10.67.0.10", foundIP)
	}

	// Simulate ip-up, verify Sessions + Traffic, then disable account -> kicks PID.
	gw.HandleSessionEvent(policy.SessionEvent{
		Protocol: "pptp", Action: "up", Account: "User",
		Address: "10.67.0.10", Interface: "ppp0", Peer: "203.0.113.5", PID: 9876,
	})
	sessions, err := gw.Sessions(context.Background(), true)
	if err != nil || len(sessions) != 1 || sessions[0].Protocol != "pptp" || sessions[0].Traffic["ppp0"].Upload != 1200 {
		t.Fatalf("unexpected PPTP sessions: %+v, %v", sessions, err)
	}
	if err := gw.Apply(context.Background(), store.Account{Name: "User", Hash: ntHash, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if len(killed) != 1 || killed[0] != 9876 {
		t.Fatalf("expected PID 9876 to be terminated, got %v", killed)
	}
	gw.HandleSessionEvent(policy.SessionEvent{
		Protocol: "pptp", Action: "down", Account: "User",
		Address: "10.67.0.10", Interface: "ppp0", PID: 9876,
	})
	sessions, _ = gw.Sessions(context.Background(), false)
	if len(sessions) != 0 {
		t.Fatalf("expected 0 sessions after down, got %d", len(sessions))
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

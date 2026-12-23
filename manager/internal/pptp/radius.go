package pptp

import (
	"crypto/md5"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"net/netip"
	"sync"
)

const (
	radiusAccessRequest     = 1
	radiusAccessAccept      = 2
	radiusAccessReject      = 3
	radiusAccountingRequest = 4
	radiusAccountingResp    = 5

	attrUserName        = 1
	attrServiceType     = 6
	attrFramedProtocol  = 7
	attrFramedIPAddress = 8
	attrFramedIPNetmask = 9
	attrVendorSpecific  = 26
	attrCallingStation  = 31

	vendorMicrosoft         = 311
	msAttrCHAPError         = 2
	msAttrMPPEEncPolicy     = 7
	msAttrMPPEEncTypes      = 8
	msAttrCHAPChallenge     = 11
	msAttrMPPESendKey       = 16
	msAttrMPPERecvKey       = 17
	msAttrCHAP2Response     = 25
	msAttrCHAP2Success      = 26
)

type authRequest struct {
	Username      string
	Peer          string
	Ident         byte
	AuthChallenge []byte
	PeerChallenge []byte
	NTResponse    []byte
}

type authDecision struct {
	Accepted     bool
	IP           netip.Addr
	AuthResponse string
	SendKey      []byte
	RecvKey      []byte
	RejectReason string
}

// RadiusServer is a minimal loopback-only RFC 2865/2548 RADIUS server for pppd.
type RadiusServer struct {
	conn   *net.UDPConn
	secret []byte
	handle func(authRequest) authDecision
	mu     sync.Mutex
	closed bool
}

func StartRadius(listenAddr, secret string, handler func(authRequest) authDecision) (*RadiusServer, error) {
	if secret == "" {
		return nil, errors.New("RADIUS 共享密钥不能为空")
	}
	udpAddr, err := net.ResolveUDPAddr("udp4", listenAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		return nil, err
	}
	s := &RadiusServer{conn: conn, secret: []byte(secret), handle: handler}
	go s.serve()
	return s, nil
}

func (s *RadiusServer) Addr() string {
	return s.conn.LocalAddr().String()
}

func (s *RadiusServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	return s.conn.Close()
}

func (s *RadiusServer) serve() {
	buf := make([]byte, 4096)
	for {
		n, remote, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		packet := make([]byte, n)
		copy(packet, buf[:n])
		go s.handlePacket(packet, remote)
	}
}

func (s *RadiusServer) handlePacket(packet []byte, remote *net.UDPAddr) {
	if len(packet) < 20 {
		return
	}
	code := packet[0]
	ident := packet[1]
	length := int(binary.BigEndian.Uint16(packet[2:4]))
	if length < 20 || length > len(packet) {
		return
	}
	reqAuth := packet[4:20]
	if code == radiusAccountingRequest {
		reply := finalizePacket(radiusAccountingResp, ident, reqAuth, s.secret, nil)
		_, _ = s.conn.WriteToUDP(reply, remote)
		return
	}
	if code != radiusAccessRequest {
		return
	}
	req, err := parseAttributes(packet[20:length])
	if err != nil {
		reply := buildReject(ident, reqAuth, s.secret, "E=691 R=0")
		_, _ = s.conn.WriteToUDP(reply, remote)
		return
	}
	decision := s.handle(req)
	var reply []byte
	if decision.Accepted {
		reply, err = buildAccept(ident, reqAuth, s.secret, req.Ident, decision)
		if err != nil {
			log.Printf("构造 PPTP RADIUS 响应失败: %v", err)
			reply = buildReject(ident, reqAuth, s.secret, "E=691 R=0")
		}
	} else {
		reason := decision.RejectReason
		if reason == "" {
			reason = "E=691 R=0"
		}
		reply = buildReject(ident, reqAuth, s.secret, reason)
	}
	_, _ = s.conn.WriteToUDP(reply, remote)
}

func parseAttributes(data []byte) (authRequest, error) {
	var req authRequest
	for len(data) >= 2 {
		attrType := data[0]
		attrLen := int(data[1])
		if attrLen < 2 || attrLen > len(data) {
			return req, errors.New("malformed RADIUS attribute")
		}
		val := data[2:attrLen]
		data = data[attrLen:]
		switch attrType {
		case attrUserName:
			req.Username = string(val)
		case attrCallingStation:
			req.Peer = string(val)
		case attrVendorSpecific:
			if len(val) < 6 {
				continue
			}
			vendorID := binary.BigEndian.Uint32(val[:4])
			if vendorID != vendorMicrosoft {
				continue
			}
			vsa := val[4:]
			for len(vsa) >= 2 {
				vType := vsa[0]
				vLen := int(vsa[1])
				if vLen < 2 || vLen > len(vsa) {
					break
				}
				vVal := vsa[2:vLen]
				vsa = vsa[vLen:]
				switch vType {
				case msAttrCHAPChallenge:
					if len(vVal) == 16 {
						req.AuthChallenge = append([]byte(nil), vVal...)
					}
				case msAttrCHAP2Response:
					if len(vVal) == 50 {
						req.Ident = vVal[0]
						req.PeerChallenge = append([]byte(nil), vVal[2:18]...)
						req.NTResponse = append([]byte(nil), vVal[26:50]...)
					}
				}
			}
		}
	}
	if req.Username == "" || len(req.AuthChallenge) != 16 || len(req.PeerChallenge) != 16 || len(req.NTResponse) != 24 {
		return req, errors.New("missing MS-CHAPv2 attributes")
	}
	return req, nil
}

func appendAttr(dst []byte, attrType byte, val []byte) []byte {
	dst = append(dst, attrType, byte(2+len(val)))
	return append(dst, val...)
}

func appendUint32Attr(dst []byte, attrType byte, v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return appendAttr(dst, attrType, b[:])
}

func appendMicrosoftVSA(dst []byte, vType byte, val []byte) []byte {
	innerLen := 2 + len(val)
	totalLen := 2 + 4 + innerLen
	dst = append(dst, attrVendorSpecific, byte(totalLen))
	var vid [4]byte
	binary.BigEndian.PutUint32(vid[:], vendorMicrosoft)
	dst = append(dst, vid[:]...)
	dst = append(dst, vType, byte(innerLen))
	return append(dst, val...)
}

func appendMicrosoftUint32VSA(dst []byte, vType byte, v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return appendMicrosoftVSA(dst, vType, b[:])
}

func finalizePacket(code, ident byte, reqAuth, secret, attrs []byte) []byte {
	total := 20 + len(attrs)
	pkt := make([]byte, total)
	pkt[0] = code
	pkt[1] = ident
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	copy(pkt[4:20], reqAuth)
	copy(pkt[20:], attrs)
	h := md5.New()
	h.Write(pkt)
	h.Write(secret)
	copy(pkt[4:20], h.Sum(nil))
	return pkt
}

func buildAccept(ident byte, reqAuth, secret []byte, msIdent byte, d authDecision) ([]byte, error) {
	var attrs []byte
	attrs = appendUint32Attr(attrs, attrServiceType, 2)    // Framed-User
	attrs = appendUint32Attr(attrs, attrFramedProtocol, 1) // PPP
	if d.IP.IsValid() && d.IP.Is4() {
		ip4 := d.IP.As4()
		attrs = appendAttr(attrs, attrFramedIPAddress, ip4[:])
		attrs = appendAttr(attrs, attrFramedIPNetmask, []byte{255, 255, 255, 255})
	}
	if d.AuthResponse != "" {
		success := make([]byte, 1+len(d.AuthResponse))
		success[0] = msIdent
		copy(success[1:], d.AuthResponse)
		attrs = appendMicrosoftVSA(attrs, msAttrCHAP2Success, success)
	}
	if len(d.SendKey) == 16 && len(d.RecvKey) == 16 {
		// Policy 2 = Encryption Required, Types 4 = 128-bit MPPE RC4.
		attrs = appendMicrosoftUint32VSA(attrs, msAttrMPPEEncPolicy, 2)
		attrs = appendMicrosoftUint32VSA(attrs, msAttrMPPEEncTypes, 4)
		encSend, err := encryptMPPEKey(d.SendKey, secret, reqAuth)
		if err != nil {
			return nil, err
		}
		encRecv, err := encryptMPPEKey(d.RecvKey, secret, reqAuth)
		if err != nil {
			return nil, err
		}
		attrs = appendMicrosoftVSA(attrs, msAttrMPPESendKey, encSend)
		attrs = appendMicrosoftVSA(attrs, msAttrMPPERecvKey, encRecv)
	}
	return finalizePacket(radiusAccessAccept, ident, reqAuth, secret, attrs), nil
}

func buildReject(ident byte, reqAuth, secret []byte, msg string) []byte {
	var attrs []byte
	if msg != "" {
		payload := make([]byte, 1+len(msg))
		payload[0] = 0
		copy(payload[1:], msg)
		attrs = appendMicrosoftVSA(attrs, msAttrCHAPError, payload)
	}
	return finalizePacket(radiusAccessReject, ident, reqAuth, secret, attrs)
}

package main

// EAP passed through to RADIUS servers (RFC 3579): the server speaks the EAP method with
// the client; the router carries the packets and gets the session key at the end
// (MS-MPPE keys, RFC 2548). One conversation stays with the server that answered first.

import (
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

const (
	radState          = 24
	radFramedMTU      = 12
	radSessionTimeout = 27
	radCalledStation  = 30
	radEAPMessage     = 79
	radServiceFramed  = 2
	radVendorMS       = 311
	radMSSendKey      = 16
	radMSRecvKey      = 17
	eapFramedMTU      = 1300 // methods with certificates cut their messages to it
)

type eapRadius struct {
	e       *aaaEngine
	group   AAAGroup
	peer    eapPeer
	user    string
	server  *RadiusServer // the one that answered
	state   []byte
	lastReq byte
}

func (m *eapRadius) step(ctx context.Context, in eapPacket, raw []byte) (eapResult, error) {
	if m.user == "" {
		u, err := eapIdentityOf(in)
		if err != nil {
			return eapResult{}, err
		}
		m.user = u
	} else if in.ID != m.lastReq {
		return eapResult{}, errors.New("eap: a response to another request")
	}
	if m.server != nil {
		return m.ask(ctx, *m.server, in.ID, raw)
	}
	last := error(errAAAUnavailable)
	for _, n := range m.group.Servers {
		s, ok := m.e.radiusServer(n)
		if !ok {
			continue
		}
		r, err := m.ask(ctx, s, in.ID, raw)
		if err == nil || !errors.Is(err, errAAAUnavailable) {
			m.server = &s
			return r, err
		}
		last = err
	}
	return eapResult{}, last
}

func (m *eapRadius) ask(ctx context.Context, s RadiusServer, id byte, raw []byte) (eapResult, error) {
	var auth [16]byte
	resp, err := m.e.radiusExchange(ctx, m.group, s, s.authPort(), func(local netip.Addr) ([]byte, *radiusPacket, error) {
		p, err := newRadiusRequest(radAccessRequest)
		if err != nil {
			return nil, nil, err
		}
		auth = p.Auth
		b, err := m.request(p, local, raw, []byte(s.Key))
		return b, p, err
	})
	if err != nil {
		return eapResult{}, fmt.Errorf("%w: radius %s: %v", errAAAUnavailable, s.Name, err)
	}
	return m.answer(resp, id, auth, []byte(s.Key))
}

func (m *eapRadius) request(p *radiusPacket, local netip.Addr, raw, secret []byte) ([]byte, error) {
	p.add(radMessageAuth, make([]byte, 16))
	p.addString(radUserName, m.user)
	p.addInt(radServiceType, radServiceFramed)
	radiusNAS(p, m.e.nas, local)
	p.addInt(radNASPortType, radPortVirtual)
	p.addInt(radFramedMTU, eapFramedMTU)
	p.addString(radCallingStation, m.peer.Remote.String())
	p.addString(radCalledStation, m.peer.Local.String())
	for b := raw; len(b) > 0; b = b[min(len(b), 253):] {
		p.add(radEAPMessage, b[:min(len(b), 253)])
	}
	if m.state != nil {
		p.add(radState, m.state)
	}
	b, err := p.marshal()
	if err != nil {
		return nil, err
	}
	return b, radiusSetMessageAuth(b, secret, p.Auth[:])
}

// answer reads a response whose authenticators radiusCheckResponse has checked.
func (m *eapRadius) answer(resp *radiusPacket, id byte, auth [16]byte, secret []byte) (eapResult, error) {
	var raw []byte
	for _, a := range resp.Attrs {
		if a.Type == radEAPMessage {
			raw = append(raw, a.Value...)
		}
	}
	var p eapPacket
	if raw != nil || resp.Code == radAccessChallenge {
		var err error
		if p, err = parseEAP(raw); err != nil {
			return eapResult{}, fmt.Errorf("the RADIUS server's answer: %w", err)
		}
	}
	switch resp.Code {
	case radAccessChallenge:
		if p.Code != eapRequest {
			return eapResult{}, errors.New("the RADIUS server's challenge has no EAP request")
		}
		m.state, _ = resp.get(radState)
		m.lastReq = p.ID
		return eapResult{Packet: raw}, nil
	case radAccessAccept:
		if raw == nil || p.Code != eapSuccess {
			return eapResult{}, errors.New("the RADIUS server accepts without EAP success")
		}
		msk, err := radiusMSK(resp, auth, secret)
		if err != nil {
			return eapResult{}, err
		}
		r := eapResult{Packet: raw, Done: true, OK: true, MSK: msk, User: m.user, Limit: time.Duration(radiusAttrUint(resp, radSessionTimeout)) * time.Second}
		g := vpnReadGrant(resp)
		r.Grant = &g
		if u, ok := resp.get(radUserName); ok { // the real name behind an anonymous one
			if n, err := eapIdentityOf(eapPacket{Code: eapResponse, Type: eapIdentity, Data: u}); err == nil {
				r.User = n
			}
		}
		return r, nil
	}
	r := eapFailed(id, fmt.Errorf("user %q: refused by the RADIUS server", m.user))
	if p.Code == eapFailure {
		r.Packet = raw
	}
	return r, nil
}

// radiusMSK is the EAP session key: MS-MPPE-Recv-Key and then MS-MPPE-Send-Key.
func radiusMSK(p *radiusPacket, auth [16]byte, secret []byte) (secretBytes, error) {
	var recv, send []byte
	for _, a := range p.Attrs {
		if a.Type != radVendorSpecific || len(a.Value) < 4 || binary.BigEndian.Uint32(a.Value) != radVendorMS {
			continue
		}
		for v := a.Value[4:]; len(v) >= 2 && int(v[1]) >= 2 && int(v[1]) <= len(v); v = v[v[1]:] {
			switch v[0] {
			case radMSRecvKey:
				recv = radiusMPPEKey(v[2:v[1]], auth, secret)
			case radMSSendKey:
				send = radiusMPPEKey(v[2:v[1]], auth, secret)
			}
		}
	}
	if len(recv) < 16 || len(send) < 16 {
		return nil, errors.New("the RADIUS server sent no session key (MS-MPPE-Recv-Key and MS-MPPE-Send-Key): an EAP method that makes one is needed")
	}
	return append(recv, send...), nil
}

// radiusMPPEKey decrypts a key (RFC 2548 2.4.2), nil if it is malformed.
func radiusMPPEKey(v []byte, auth [16]byte, secret []byte) []byte {
	if len(v) < 2+16 || (len(v)-2)%16 != 0 || v[0]&0x80 == 0 {
		return nil
	}
	plain := make([]byte, len(v)-2)
	prev := append(append([]byte{}, auth[:]...), v[:2]...)
	for i := 2; i < len(v); i += 16 {
		h := md5.New()
		h.Write(secret)
		h.Write(prev)
		for j, x := range h.Sum(nil) {
			plain[i-2+j] = v[i+j] ^ x
		}
		prev = v[i : i+16]
	}
	n := int(plain[0])
	if n == 0 || n > len(plain)-1 {
		return nil
	}
	return plain[1 : 1+n : 1+n]
}

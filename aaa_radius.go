package main

// RADIUS client (RFC 2865, 2866, 3579): one UDP exchange per request, the same packet
// retransmitted after each timeout, every response checked before it counts.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"
)

// radiusExchange sends a request and waits for its response, retransmitting. An error
// means the server could not answer (timeout, unreachable, bad key).
func (e *aaaEngine) radiusExchange(ctx context.Context, g AAAGroup, s RadiusServer, port int,
	build func(local netip.Addr) ([]byte, *radiusPacket, error)) (*radiusPacket, error) {
	addr, _ := netip.ParseAddr(s.Address)
	conn, err := e.dial(ctx, "udp", g, e.cfg.source(g), netip.AddrPortFrom(addr, uint16(port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var local netip.Addr
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		local, _ = netip.AddrFromSlice(ua.IP)
		local = local.Unmap()
	}
	pkt, req, err := build(local)
	if err != nil {
		return nil, err
	}
	key := "radius " + s.Name
	buf := make([]byte, radMaxPacket)
	var last error
	for try := 0; try < s.tries(); try++ {
		start := e.now()
		e.note(key, func(st *aaaServerStats) {
			if req.Code == radAccountingRequest {
				st.AcctRequests++
			} else {
				st.Requests++
			}
		})
		if _, err := conn.Write(pkt); err != nil {
			last = err
			break
		}
		deadline := time.Now().Add(aaaWait(s.timeout()))
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = conn.SetReadDeadline(deadline)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					last = errors.New("timeout")
					e.note(key, func(st *aaaServerStats) { st.Timeouts++ })
				} else {
					last = err
					e.note(key, func(st *aaaServerStats) { st.Errors++; st.LastError = err.Error() })
				}
				break
			}
			resp, err := radiusCheckResponse(buf[:n], req.Code, req.ID, req.Auth, []byte(s.Key))
			if err != nil {
				// a stray or forged packet: keep waiting for the real answer
				last = err
				e.note(key, func(st *aaaServerStats) { st.Errors++; st.LastError = err.Error() })
				slog.Warn("aaa: radius response rejected", "server", s.Name, "err", err)
				continue
			}
			rtt := e.now().Sub(start)
			e.note(key, func(st *aaaServerStats) {
				st.LastRTT, st.LastAnswer = rtt, e.now()
				switch resp.Code {
				case radAccessAccept:
					st.Accepts++
				case radAccessReject, radAccessChallenge:
					st.Rejects++
				case radAccountingResponse:
					st.AcctResponses++
				}
			})
			return resp, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	if last == nil {
		last = errors.New("no answer")
	}
	return nil, last
}

func radiusNAS(p *radiusPacket, nas string, local netip.Addr) {
	p.addString(radNASIdentifier, nas)
	if local.Is4() {
		p.add(radNASIPAddress, local.AsSlice())
	} else if local.Is6() {
		p.add(radNASIPv6Address, local.AsSlice())
	}
}

func newRadiusRequest(code byte) (*radiusPacket, error) {
	p := &radiusPacket{Code: code}
	var b [17]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	p.ID = b[0]
	copy(p.Auth[:], b[1:])
	return p, nil
}

// radiusLogin is an Access-Request with PAP. A Challenge is treated as a reject: the
// router's logins have no way to show a challenge and ask again.
func (e *aaaEngine) radiusLogin(ctx context.Context, g AAAGroup, s RadiusServer, q aaaRequest) (aaaResult, error) {
	resp, err := e.radiusExchange(ctx, g, s, s.authPort(), func(local netip.Addr) ([]byte, *radiusPacket, error) {
		p, err := newRadiusRequest(radAccessRequest)
		if err != nil {
			return nil, nil, err
		}
		p.addString(radUserName, q.User)
		p.addInt(radServiceType, radServiceLogin)
		radiusNAS(p, e.nas, local)
		p.addInt(radNASPortType, radPortVirtual)
		p.addString(radCallingStation, q.Remote)
		b, err := radiusAccessRequest(p, q.Pass, []byte(s.Key))
		return b, p, err
	})
	if err != nil {
		return aaaResult{}, err
	}
	r := aaaResult{OK: resp.Code == radAccessAccept}
	if m, ok := resp.get(radReplyMessage); ok {
		r.Msg = string(m)
	}
	if r.OK {
		r.Priv, r.HasPriv = radiusPrivilege(resp)
		r.View = radiusView(resp)
	}
	return r, nil
}

// radiusAccount sends one Accounting-Request.
func (e *aaaEngine) radiusAccount(ctx context.Context, g AAAGroup, s RadiusServer, q aaaRequest, rec aaaRecord) error {
	_, err := e.radiusExchange(ctx, g, s, s.acctPort(), func(local netip.Addr) ([]byte, *radiusPacket, error) {
		p, err := newRadiusRequest(radAccountingRequest)
		if err != nil {
			return nil, nil, err
		}
		status := uint32(radAcctStop)
		if rec.Start {
			status = radAcctStart
		}
		p.addInt(radAcctStatusType, status)
		p.addString(radAcctSessionID, rec.SessionID)
		p.addString(radUserName, q.User)
		p.addInt(radServiceType, radServiceLogin)
		radiusNAS(p, e.nas, local)
		p.addInt(radNASPortType, radPortVirtual)
		p.addString(radCallingStation, q.Remote)
		if q.Priv > 0 {
			p.add(radVendorSpecific, radiusCiscoAVPair(fmt.Sprintf("shell:priv-lvl=%d", q.Priv)))
		}
		if !rec.Start {
			p.addInt(radAcctSessionTime, uint32(e.now().Sub(rec.Begin)/time.Second))
			p.addInt(radAcctTermCause, uint32(orInt(int(rec.Cause), radTermUserRequest)))
		}
		b, err := radiusAccountingRequest(p, []byte(s.Key))
		return b, p, err
	})
	return err
}

// radiusAttrUint reads a 4-byte integer attribute (0 when absent).
func radiusAttrUint(p *radiusPacket, t byte) uint32 {
	if v, ok := p.get(t); ok && len(v) == 4 {
		return binary.BigEndian.Uint32(v)
	}
	return 0
}

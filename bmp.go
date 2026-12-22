package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"time"
)

// RFC 7854, global instance, pre-policy Adj-RIB-In. Never wait on a
// collector while holding the BGP lock. A backlog forces a fresh snapshot.
type bmpStream struct {
	events chan []byte
	lost   chan struct{}
}
type bmpKey = pathKey

type bmpPeer struct {
	down           []byte
	sent, received []byte
	routes         map[bmpKey]adjInRoute
	up             time.Time
}

func bmpFrame(kind byte, p []byte) []byte {
	out := make([]byte, 6, 6+len(p))
	out[0], out[5] = 3, kind
	binary.BigEndian.PutUint32(out[1:], uint32(6+len(p)))
	return append(out, p...)
}
func bmpInfo(p []byte, kind uint16, s string) []byte {
	p = binary.BigEndian.AppendUint16(p, kind)
	p = binary.BigEndian.AppendUint16(p, uint16(len(s)))
	return append(p, s...)
}
func bmpAddr(a netip.Addr) []byte {
	v := a.As16()
	if a.Is4() {
		v[10], v[11] = 0, 0
	}
	return v[:]
}
func (s *session) bmpHeader(at time.Time) []byte {
	h := make([]byte, 10)
	addr := s.peer.addr
	if s.peer.unnum != nil {
		addr = s.remoteAddr.WithZone("")
	}
	if addr.Is6() {
		h[1] |= 0x80
	}
	if !s.as4 {
		h[1] |= 0x20
	}
	h = append(h, bmpAddr(addr)...)
	h = binary.BigEndian.AppendUint32(h, s.peer.remoteAS())
	h = append(h, s.remoteID.AsSlice()...)
	h = binary.BigEndian.AppendUint32(h, uint32(at.Unix()))
	return binary.BigEndian.AppendUint32(h, uint32(at.Nanosecond()/1000))
}
func (s *session) bmpUp() []byte {
	p := append(s.bmpHeader(s.bmp.up), bmpAddr(s.localAddr)...)
	for _, addr := range []net.Addr{s.conn.LocalAddr(), s.conn.RemoteAddr()} {
		var port uint16
		if a, ok := addr.(*net.TCPAddr); ok {
			port = uint16(a.Port)
		}
		p = binary.BigEndian.AppendUint16(p, port)
	}
	p = append(p, s.bmp.sent...)
	return bmpFrame(3, append(p, s.bmp.received...))
}
func (b *BGP) bmpSend(p []byte) {
	if st := b.bmp; st != nil {
		select {
		case st.events <- p:
		default:
			close(st.lost)
			b.bmp = nil
		}
	}
}

func (b *BGP) bmpUpdate(s *session, u *bgpUpdateMsg, body []byte) {
	if s.bmp == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, active := b.sessions[s]; !active {
		return
	}
	m := s.bmp.routes
	for i, p := range u.Withdrawn {
		delete(m, bmpKey{prefixNLRI(p), idAt(u.WithdrawnIDs, i)})
	}
	if w := u.MPUnreach; w != nil {
		for i, n := range w.NLRI {
			delete(m, bmpKey{n, idAt(w.IDs, i)})
		}
	}
	for i, p := range u.NLRI {
		m[bmpKey{prefixNLRI(p), idAt(u.NLRIIDs, i)}] = adjInRoute{attrs: u.Attrs}
	}
	if r := u.MPReach; r != nil && u.Attrs != nil {
		a := u.Attrs.clone()
		a.NextHop, a.LinkLocal = r.NextHop, r.LinkLocal
		for i, n := range r.NLRI {
			m[bmpKey{n, idAt(r.IDs, i)}] = adjInRoute{attrs: a, extra: r.labels[n]}
		}
	}
	if b.bmp != nil {
		b.bmpSend(bmpFrame(0, append(s.bmpHeader(time.Now()), bgpMessage(bgpUpdate, body)...)))
	}
}

func (s *session) bmpRoute(k bmpKey, r adjInRoute) []byte {
	var ids []uint32
	if s.addRX[k.n.Fam] {
		ids = []uint32{k.id}
	}
	if k.n.Fam == famIPv4 && r.attrs.NextHop.Is4() {
		return encodeUpdate(&bgpUpdateMsg{Attrs: r.attrs, NLRI: []netip.Prefix{k.n.Prefix}, NLRIIDs: ids}, s.as4)
	}
	return encodeMPUpdateAP(k.n.Fam, r.attrs, []nlri{k.n}, ids, nil, nil, s.as4, func(nlri) []byte { return r.extra })
}

func (b *BGP) bmpServe(ctx context.Context, c net.Conn) error {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	st := &bmpStream{events: make(chan []byte, 4096), lost: make(chan struct{})}
	type snapshot struct {
		s      *session
		up     []byte
		routes map[bmpKey]adjInRoute
	}
	var peers []snapshot
	b.mu.Lock()
	b.bmp = st
	for s := range b.sessions {
		if s.bmp != nil {
			peers = append(peers, snapshot{s, s.bmpUp(), maps.Clone(s.bmp.routes)})
		}
	}
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		if b.bmp == st {
			b.bmp = nil
		}
		b.mu.Unlock()
	}()
	w := bufio.NewWriterSize(c, 65536)
	send := func(p []byte) error {
		select {
		case <-st.lost:
			return fmt.Errorf("BMP queue full")
		default:
		}
		c.SetWriteDeadline(time.Now().Add(15 * time.Second))
		_, e := w.Write(p)
		return e
	}
	info := bmpInfo(nil, 1, "bgprouter")
	if e := send(bmpFrame(4, bmpInfo(info, 2, b.routerID.String()))); e != nil {
		return e
	}
	for _, peer := range peers {
		if e := send(peer.up); e != nil {
			return e
		}
		s := peer.s
		for k, r := range peer.routes {
			msg := s.bmpRoute(k, r)
			if e := send(bmpFrame(0, append(s.bmpHeader(time.Now()), msg...))); e != nil {
				return e
			}
		}
		for f := range s.families {
			msg := encodeMPUpdate(f, nil, nil, nil, s.as4, nil)
			if f == famIPv4 {
				msg = encodeUpdate(&bgpUpdateMsg{}, s.as4)
			}
			if e := send(bmpFrame(0, append(s.bmpHeader(time.Now()), msg...))); e != nil {
				return e
			}
		}
	}
	if e := w.Flush(); e != nil {
		return e
	}
	eof := make(chan error, 1)
	go func() { var p [1]byte; _, e := c.Read(p[:]); eof <- e }()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case e := <-eof:
			return e
		case <-st.lost:
			return fmt.Errorf("BMP queue full")
		case p := <-st.events:
			if e := send(p); e != nil {
				return e
			}
			if e := w.Flush(); e != nil {
				return e
			}
		}
	}
}

func (b *BGP) runBMP(ctx context.Context, addr string) error {
	d := net.Dialer{Timeout: 5 * time.Second}
	for ctx.Err() == nil {
		c, e := d.DialContext(ctx, "tcp", addr)
		if e == nil {
			b.log.Info("BMP collector connected", "collector", addr)
			e = b.bmpServe(ctx, c)
		}
		if ctx.Err() != nil {
			break
		}
		b.log.Warn("BMP collector disconnected", "collector", addr, "error", e)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(5 * time.Second):
		}
	}
	return nil
}

package main

// GRE keepalives as IOS sends them ("keepalive PERIOD RETRIES" on a "tunnel mode gre
// ip" interface), and the per-tunnel monitor that also re-resolves a "tunnel
// destination" given as a host name (tunnel_resolve.go).
//
// A keepalive is a GRE packet to the far end that carries another GRE packet addressed
// back to us: outer IPv4 local->remote, GRE (protocol IPv4), inner IPv4 remote->local,
// GRE with protocol 0. The far end decapsulates it and routes the inner packet back as
// ordinary GRE; any IOS router does this, Linux needs accept_local on its tunnel
// (bgprouter sets it on tunnels with a keepalive). We read the replies on a raw GRE
// socket. After RETRIES periods without a reply the tunnel is set down, so its
// connected routes and the routes through it are withdrawn; the first reply brings it
// back up.

import (
	"encoding/binary"
	"log/slog"
	"net/netip"
	"sync"
	"time"
)

// GREKeepalive is "keepalive PERIOD RETRIES" (IOS default 10 3).
type GREKeepalive struct {
	Period  int `json:"period"`
	Retries int `json:"retries"`
}

// greKeepalivePacket builds the outer IPv4 packet of a keepalive.
func greKeepalivePacket(local, remote netip.Addr, key *uint32, id uint16) []byte {
	greHdr := func(proto uint16) []byte {
		h := []byte{0, 0, byte(proto >> 8), byte(proto)}
		if key != nil {
			h[0] = 0x20 // K bit
			h = binary.BigEndian.AppendUint32(h, *key)
		}
		return h
	}
	ip := func(src, dst netip.Addr, payload []byte) []byte {
		h := make([]byte, 20, 20+len(payload))
		h[0], h[8], h[9] = 0x45, 255, 47
		binary.BigEndian.PutUint16(h[2:], uint16(20+len(payload)))
		binary.BigEndian.PutUint16(h[4:], id)
		s, d := src.As4(), dst.As4()
		copy(h[12:], s[:])
		copy(h[16:], d[:])
		binary.BigEndian.PutUint16(h[10:], ipChecksum(h))
		return append(h, payload...)
	}
	inner := ip(remote, local, greHdr(0))
	return ip(local, remote, append(greHdr(0x0800), inner...))
}

// isKeepaliveReply reports whether a packet read from a raw GRE socket (IPv4 header
// included) is our keepalive coming back: GRE protocol 0 from the far end to us.
func isKeepaliveReply(p []byte, local, remote netip.Addr, key *uint32) bool {
	if len(p) < 20 || p[0]>>4 != 4 || p[9] != 47 {
		return false
	}
	hl := int(p[0]&0x0f) * 4
	if hl < 20 || len(p) < hl+4 {
		return false
	}
	src, _ := netip.AddrFromSlice(p[12:16])
	dst, _ := netip.AddrFromSlice(p[16:20])
	if src != remote || dst != local {
		return false
	}
	g := p[hl:]
	flags, proto := g[0], binary.BigEndian.Uint16(g[2:])
	if proto != 0 || g[1]&0x07 != 0 { // version 0
		return false
	}
	off := 4
	if flags&0x80 != 0 { // checksum present
		off += 4
	}
	hasKey := flags&0x20 != 0
	if hasKey != (key != nil) {
		return false
	}
	if hasKey {
		if len(g) < off+4 || binary.BigEndian.Uint32(g[off:]) != *key {
			return false
		}
	}
	return true
}

// kaState counts unanswered keepalives: down after retries periods without a reply,
// up at the first reply.
type kaState struct {
	retries   int
	missed    int
	answered  bool // a reply arrived during this period
	up        bool
	sent, got uint64
}

func newKAState(retries int) kaState { return kaState{retries: retries, up: true} }

func (s *kaState) reply() {
	s.got++
	s.answered = true
	s.missed = 0
	s.up = true
}

// tick ends a period; it reports whether the state changed.
func (s *kaState) tick() bool {
	was := s.up
	if !s.answered {
		s.missed++
		if s.missed >= s.retries {
			s.up = false
		}
	}
	s.answered = false
	return was != s.up
}

// tunnelMonOps is the kernel side of the monitor; tests replace it.
type tunnelMonOps interface {
	setUp(name string, up bool) error
	setRemote(name, kind, remote string) error
	resolve(host string, v6 bool) (netip.Addr, error)
	openKeepalive(vrf string) (kaConn, error)
}

// kaConn sends keepalives and reads GRE packets.
type kaConn interface {
	send(pkt []byte, to netip.Addr) error
	recv(buf []byte) (int, error)
	Close() error
}

// tunnelRuntime is what "show tunnel" and "show interfaces" report of a monitored tunnel.
type tunnelRuntime struct {
	Resolved       string `json:"resolved,omitempty"`         // the address a host name resolved to
	ResolveError   string `json:"resolve_error,omitempty"`    // the last failure
	KeepaliveUp    *bool  `json:"keepalive_up,omitempty"`     // nil without keepalive
	KeepaliveSent  uint64 `json:"keepalive_sent,omitempty"`   // sent
	KeepaliveRcvd  uint64 `json:"keepalive_rcvd,omitempty"`   // replies
	KeepaliveMiss  int    `json:"keepalive_missed,omitempty"` // unanswered in a row
	LineProtocolUp bool   `json:"line_protocol_up"`
	Changed        string `json:"changed,omitempty"` // last line protocol change, RFC 3339
}

var tunnelRuntimes = struct {
	sync.Mutex
	m map[string]tunnelRuntime
}{m: map[string]tunnelRuntime{}}

func tunnelRuntimeOf(name string) (tunnelRuntime, bool) {
	tunnelRuntimes.Lock()
	defer tunnelRuntimes.Unlock()
	rt, ok := tunnelRuntimes.m[name]
	return rt, ok
}

// tunnelMonitor runs a tunnel's keepalives and host name resolution.
type tunnelMonitor struct {
	name     string
	g        GREConfig // Source resolved
	ops      tunnelMonOps
	shut     func() bool // "shutdown": never bring it up
	resolveT time.Duration
	retryT   time.Duration // after a first lookup that failed; doubles up to resolveT
	tick     time.Duration // the keepalive period (tests shorten it)

	mu     sync.Mutex
	remote netip.Addr // current outer destination; invalid while unresolved
	ka     *kaState
	rt     tunnelRuntime
	isUp   bool // what the monitor last set
}

const (
	tunnelResolveEvery = time.Minute
	// at startup the first lookup may come before the router's own forwarder or its uplink
	tunnelResolveFirst = time.Second
)

// unresolvedRemote is the destination of a tunnel whose host name has not resolved
// yet: the device exists (so addresses and bridge ports can be set) but stays down.
func unresolvedRemote(v6 bool) string {
	if v6 {
		return "100::1" // the discard-only prefix (RFC 6666)
	}
	return "0.0.0.1"
}

func newTunnelMonitor(name string, g GREConfig, ops tunnelMonOps, shut func() bool) *tunnelMonitor {
	t := &tunnelMonitor{name: name, g: g, ops: ops, shut: shut, resolveT: tunnelResolveEvery, retryT: tunnelResolveFirst, isUp: true}
	if a, err := netip.ParseAddr(g.Destination); err == nil {
		t.remote = a
	}
	if k := g.Keepalive; k != nil {
		s := newKAState(k.Retries)
		t.ka = &s
		t.tick = time.Duration(k.Period) * time.Second
	}
	return t
}

// wantUp is the line protocol: resolved, and keepalives answered.
func (t *tunnelMonitor) wantUp() bool {
	return t.remote.IsValid() && (t.ka == nil || t.ka.up)
}

// sync sets the device's state to wantUp; t.mu is held.
func (t *tunnelMonitor) sync() {
	up := t.wantUp()
	if t.shut != nil && t.shut() {
		t.publish()
		return
	}
	if up != t.isUp {
		if err := t.ops.setUp(t.name, up); err != nil {
			slog.Warn("tunnel line protocol", "if", t.name, "err", err)
		} else {
			t.isUp = up
			t.rt.Changed = time.Now().UTC().Format(time.RFC3339)
			state := "down"
			if up {
				state = "up"
			}
			slog.Info("tunnel line protocol "+state, "if", t.name)
		}
	}
	t.publish()
}

func (t *tunnelMonitor) publish() {
	t.rt.LineProtocolUp = t.isUp && t.wantUp()
	if t.ka != nil {
		up := t.ka.up
		t.rt.KeepaliveUp, t.rt.KeepaliveSent, t.rt.KeepaliveRcvd, t.rt.KeepaliveMiss = &up, t.ka.sent, t.ka.got, t.ka.missed
	}
	if t.g.hostDestination() && t.remote.IsValid() {
		t.rt.Resolved = t.remote.String()
	}
	tunnelRuntimes.Lock()
	tunnelRuntimes.m[t.name] = t.rt
	tunnelRuntimes.Unlock()
}

// tunnelResolved is the answer to a lookup of the destination.
type tunnelResolved struct {
	a   netip.Addr
	err error
}

func (t *tunnelMonitor) lookup() (r tunnelResolved) {
	r.a, r.err = t.ops.resolve(t.g.Destination, t.g.mode().outer6)
	return r
}

// resolved moves the tunnel to the address its host name has now.
func (t *tunnelMonitor) resolved(a netip.Addr, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		t.rt.ResolveError = err.Error()
		slog.Warn("tunnel destination not resolved", "if", t.name, "host", t.g.Destination, "err", err)
		t.sync() // an old address stays in use
		return
	}
	t.rt.ResolveError = ""
	if a != t.remote {
		if err := t.ops.setRemote(t.name, t.g.mode().kind, a.String()); err != nil {
			t.rt.ResolveError = err.Error()
			slog.Warn("tunnel destination", "if", t.name, "addr", a, "err", err)
		} else {
			slog.Info("tunnel destination resolved", "if", t.name, "host", t.g.Destination, "addr", a)
			t.remote = a
		}
	}
	t.sync()
}

// run drives the monitor until done closes.
func (t *tunnelMonitor) run(done <-chan struct{}) {
	defer func() {
		tunnelRuntimes.Lock()
		delete(tunnelRuntimes.m, t.name)
		tunnelRuntimes.Unlock()
	}()
	var resolveC <-chan time.Time
	var again func()                        // sets the time of the next lookup, once the last one has ended
	answers := make(chan tunnelResolved, 1) // the keepalives do not wait for a name server
	if t.g.hostDestination() {
		r := t.lookup()
		t.resolved(r.a, r.err)
		rt, retry := time.NewTimer(time.Hour), min(t.retryT, t.resolveT)
		defer rt.Stop()
		resolveC = rt.C
		again = func() {
			wait := t.resolveT
			t.mu.Lock()
			if !t.remote.IsValid() { // the tunnel is down until there is an address
				wait, retry = retry, min(2*retry, t.resolveT)
			}
			t.mu.Unlock()
			rt.Reset(wait)
		}
		again()
	}
	var kaC <-chan time.Time
	var conn kaConn
	if t.ka != nil {
		c, err := t.ops.openKeepalive(t.g.VRF)
		if err != nil {
			slog.Warn("tunnel keepalive not running", "if", t.name, "err", err)
		} else {
			conn = c
			defer conn.Close()
			go t.readReplies(conn)
			kt := time.NewTicker(t.tick)
			defer kt.Stop()
			kaC = kt.C
			t.sendKeepalive(conn)
		}
	}
	t.mu.Lock()
	t.sync()
	t.mu.Unlock()
	for {
		select {
		case <-done:
			return
		case <-resolveC:
			go func() { answers <- t.lookup() }()
		case r := <-answers:
			t.resolved(r.a, r.err)
			again()
		case <-kaC:
			t.mu.Lock()
			if t.ka.tick() {
				slog.Info("tunnel keepalive", "if", t.name, "up", t.ka.up, "missed", t.ka.missed)
			}
			t.sync()
			t.mu.Unlock()
			t.sendKeepalive(conn)
		}
	}
}

func (t *tunnelMonitor) sendKeepalive(conn kaConn) {
	t.mu.Lock()
	remote := t.remote
	local, _ := netip.ParseAddr(t.g.Source)
	if remote.IsValid() {
		t.ka.sent++
	}
	t.mu.Unlock()
	if !remote.IsValid() || !local.Is4() {
		return
	}
	if err := conn.send(greKeepalivePacket(local, remote, t.g.Key, uint16(time.Now().UnixNano())), remote); err != nil {
		slog.Debug("tunnel keepalive send", "if", t.name, "err", err)
	}
}

func (t *tunnelMonitor) readReplies(conn kaConn) {
	buf := make([]byte, 2048)
	local, _ := netip.ParseAddr(t.g.Source)
	for {
		n, err := conn.recv(buf)
		if err != nil {
			return
		}
		t.mu.Lock()
		if t.remote.IsValid() && isKeepaliveReply(buf[:n], local, t.remote, t.g.Key) {
			was := t.ka.up
			t.ka.reply()
			if !was {
				t.sync()
			}
		}
		t.mu.Unlock()
	}
}

// needsMonitor reports whether a tunnel runs a monitor.
func (g *GREConfig) needsMonitor() bool { return g.Keepalive != nil || g.hostDestination() }

package main

// The operations of "ip sla N" that measure with TWAMP and STAMP: "twamp-light" sends test
// packets to a reflector that is configured for them (RFC 8762, and the TWAMP Light of RFC
// 5357 appendix I), "twamp" asks a TWAMP server for a session first (RFC 5357). Their
// results are those of the other jitter operations (sla_jitter.go).

import (
	"cmp"
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"
)

func (s IPSLAConfig) isTWAMP() bool { return s.Type == "twamp" || s.Type == "twamp-light" }

// twampStream sends the test packets of an operation and collects the answers.
type twampStream struct {
	mu      sync.Mutex
	light   bool
	ssid    uint16
	ss      []slaSample
	wire    []ntpTime
	order   int
	refused bool
	remote  bool // every answer came from a synchronised clock
	all     chan struct{}
}

func newTWAMPStream(c IPSLAConfig) *twampStream {
	p := &twampStream{light: c.Type == "twamp-light", ss: make([]slaSample, c.packets()), wire: make([]ntpTime, c.packets()),
		remote: true, all: make(chan struct{})}
	if p.light {
		p.ssid = uint16(1 + rand.N(65535))
	}
	return p
}

// packet makes a test packet of n octets, which holds the padding: pseudo-random, so that
// nothing on the way can make it smaller.
func (p *twampStream) packet(n int) []byte {
	b := make([]byte, n)
	at := twampSendMin
	if p.light {
		if at = stampLen; n > stampLen { // more than a base packet: RFC 8972, extra padding
			b[at], b[at+1] = stampU, stampPadding
			binary.BigEndian.PutUint16(b[at+2:], uint16(n-stampLen-stampTLVHead))
			at += stampTLVHead
		}
	}
	_, _ = crand.Read(b[at:])
	return b
}

// run sends the stream over a connected socket.
func (p *twampStream) run(ctx context.Context, c IPSLAConfig, conn net.Conn) slaResult {
	synced, est := slaClock()
	estimate := twampError(synced, est)
	b := p.packet(c.size())
	start := time.Now()
	end := start.Add(c.stream() + c.timeout())
	_ = conn.SetReadDeadline(end)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); p.receive(conn, c, start, end) }()
	slaPace(ctx, start, c, func(i int) {
		p.mu.Lock()
		now := time.Now()
		w := toNTP(now)
		p.ss[i] = slaSample{sent: now.Sub(start), t1: now.UnixMicro()}
		p.wire[i] = w
		p.mu.Unlock()
		packTWAMPTest(b, uint32(i), w, estimate, p.ssid)
		if !p.light { // the padding begins there
			_, _ = crand.Read(b[twampSendMin : twampSendMin+2])
		}
		if _, err := conn.Write(b); err != nil {
			p.note(err)
		}
	})
	select {
	case <-ctx.Done():
	case <-p.all:
	case <-time.After(time.Until(end)):
	}
	_ = conn.SetReadDeadline(time.Unix(1, 0))
	wg.Wait()
	p.mu.Lock()
	defer p.mu.Unlock()
	return slaStreamResult(ctx, c, p.ss, p.number() && !c.Stateless, synced && p.remote, p.refused, false)
}

func (p *twampStream) note(err error) {
	if errors.Is(err, syscall.ECONNREFUSED) {
		p.mu.Lock()
		p.refused = true
		p.mu.Unlock()
	}
}

func (p *twampStream) receive(conn net.Conn, c IPSLAConfig, start, end time.Time) {
	buf, oob := make([]byte, 65535), make([]byte, 256)
	for {
		n, at, err := twampRecv(conn, buf, oob)
		now := time.Now()
		if err != nil {
			var ne net.Error
			if errors.Is(err, net.ErrClosed) || errors.As(err, &ne) && ne.Timeout() || !now.Before(end) {
				return
			}
			p.note(err)
			if c.packets() == 1 && errors.Is(err, syscall.ECONNREFUSED) {
				close(p.all)
				return
			}
			time.Sleep(time.Millisecond) // never spin on a socket that only gives errors
			continue
		}
		if d := now.Sub(at); !at.IsZero() && d > 0 && d < time.Second {
			now = now.Add(-d) // when the kernel got it
		}
		if p.answer(buf[:n], c, now, start) {
			close(p.all)
			return
		}
	}
}

// answer takes one datagram and reports whether every packet has come back.
func (p *twampStream) answer(b []byte, c IPSLAConfig, now, start time.Time) bool {
	r, ok := parseTWAMPReflected(b)
	if !ok {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	i := int64(r.SenderSeq)
	if i >= int64(len(p.ss)) || p.wire[i] == 0 || p.wire[i] != r.SenderSent || p.ss[i].got ||
		p.light && r.SSID != p.ssid && r.SSID != 0 { // 0: a reflector from before RFC 8972
		return false
	}
	s := &p.ss[i]
	s.got, s.back, s.order, s.t4 = true, now.Sub(start), p.order, now.UnixMicro()
	p.order++
	s.late = s.back-s.sent > c.timeout()
	s.respSeq = r.Seq + 1
	if r.Received != 0 && r.Sent != 0 {
		s.stamped = true
		s.t2, s.t3 = twampTime(r.Received, r.Error, now).UnixMicro(), twampTime(r.Sent, r.Error, now).UnixMicro()
	}
	synced, _, _ := twampErrorOf(r.Error)
	p.remote = p.remote && synced
	return p.order == len(p.ss)
}

// number brings the reflector's sequence numbers to a count from 1: a reflector may go on
// from an earlier stream. Caller holds p.mu.
func (p *twampStream) number() bool {
	if p.order == 0 {
		return false
	}
	off := int64(1) << 40
	for i, s := range p.ss {
		if s.got {
			off = min(off, int64(s.respSeq)-int64(i+1))
		}
	}
	if off > 0 { // more than were sent
		for i := range p.ss {
			p.ss[i].respSeq -= uint32(off)
		}
	}
	return true
}

func twampLightProbe(ctx context.Context, c IPSLAConfig) slaResult {
	dst, err := netip.ParseAddr(c.Target)
	if err != nil {
		return slaResult{code: slaError, err: err.Error()}
	}
	conn, err := slaDialUDP(ctx, c, uint16(c.SourcePort), netip.AddrPortFrom(dst.Unmap(), uint16(c.Port)))
	if err != nil {
		return slaFailure(ctx, err)
	}
	defer conn.Close()
	twampPrepare(conn, dst.Unmap().Is6())
	return newTWAMPStream(c).run(ctx, c, conn)
}

// ---------------------------------------------------------------- control client

// twampClient is a control connection to a server.
type twampClient struct{ conn net.Conn }

func (t *twampClient) ask(out []byte, n int) ([]byte, error) {
	if out != nil {
		if _, err := t.conn.Write(out); err != nil {
			return nil, err
		}
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(t.conn, b); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, errSLARefused{"the TWAMP server closed the connection"}
		}
		return nil, err
	}
	return b, nil
}

// hello agrees on unauthenticated mode.
func (t *twampClient) hello() error {
	b, err := t.ask(nil, twampGreetingLen)
	if err != nil {
		return err
	}
	g, err := parseTWAMPGreeting(b)
	switch {
	case err != nil:
		return err
	case g.Modes == 0:
		return errSLARefused{"the TWAMP server takes no connections now"}
	case g.Modes&twampModeOpen == 0:
		return errSLARefused{"the TWAMP server does not offer unauthenticated mode"}
	}
	if b, err = t.ask(packTWAMPSetup(twampModeOpen), twampStartLen); err != nil {
		return err
	}
	if v, _, err := parseTWAMPStart(b); err != nil || v != twampOK {
		return errSLARefused{"the TWAMP server's answer to the connection: " + twampAcceptText(v)}
	}
	return nil
}

// session asks for a test session and returns the port the test packets go to.
func (t *twampClient) session(r twampRequest) (uint16, error) {
	for range 2 {
		b, err := t.ask(r.pack(), twampAcceptLen)
		if err != nil {
			return 0, err
		}
		a, err := parseTWAMPAccept(b)
		if err != nil {
			return 0, err
		}
		if a.Accept == twampOK {
			return cmp.Or(a.Port, r.RecvPort), nil
		}
		if r.RecvPort != twampPort {
			return 0, errSLARefused{"the TWAMP server's answer to the session: " + twampAcceptText(a.Accept)}
		}
		// the well-known port may be what it does not like: take the one it offers, or any
		if r.RecvPort = a.Port; r.RecvPort == 0 {
			r.RecvPort = uint16(49152 + rand.N(16384))
		}
	}
	return 0, errSLARefused{"the TWAMP server refused the session"}
}

func (t *twampClient) start() error {
	b, err := t.ask(packTWAMPStartSessions(), twampShortLen)
	if err != nil {
		return err
	}
	if b[0] != twampOK {
		return errSLARefused{"the TWAMP server's answer to the start: " + twampAcceptText(b[0])}
	}
	return nil
}

// twampProbe runs one session with a TWAMP server.
func twampProbe(ctx context.Context, c IPSLAConfig) slaResult {
	fail := func(err error) slaResult {
		var no errSLARefused
		if errors.As(err, &no) {
			return slaResult{code: slaNoConnection, err: no.why}
		}
		return slaFailure(ctx, err)
	}
	dst, err := netip.ParseAddr(c.Target)
	if err != nil {
		return slaResult{code: slaError, err: err.Error()}
	}
	dst = dst.Unmap()
	deadline := time.Now().Add(c.timeout())
	tc, err := slaDialer(c).DialContext(ctx, "tcp", net.JoinHostPort(dst.String(), strconv.Itoa(orInt(c.Port, twampPort))))
	if err != nil {
		return fail(err)
	}
	defer tc.Close()
	_ = tc.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = tc.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	t := &twampClient{tc}
	if err := t.hello(); err != nil {
		return fail(err)
	}
	// the server expects the test packets from the address it sees here
	cc := c
	if a := addrPortOf(tc.LocalAddr()); cc.SourceIP == "" && a.IsValid() {
		cc.SourceIP = a.Addr().String()
	}
	conn, err := slaDialUDP(ctx, cc, uint16(c.SourcePort), netip.AddrPortFrom(dst, twampPort))
	if err != nil {
		return fail(err)
	}
	defer func() { conn.Close() }()
	var sport uint16
	if a, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		sport = uint16(a.Port)
	}
	port, err := t.session(twampRequest{V6: dst.Is6(), SendPort: sport, RecvPort: twampPort, Padding: uint32(c.size() - twampSendMin),
		Start: toNTP(time.Now()), Timeout: c.timeout(), DSCP: uint8(c.TOS >> 2)})
	if err != nil {
		return fail(err)
	}
	if port != twampPort {
		conn.Close()
		next, err := slaDialUDP(ctx, cc, sport, netip.AddrPortFrom(dst, port))
		if err != nil { // conn stays the closed one: it is closed again on the way out
			return fail(err)
		}
		conn = next
	}
	if err := t.start(); err != nil {
		return fail(err)
	}
	twampPrepare(conn, dst.Is6())
	res := newTWAMPStream(c).run(ctx, c, conn)
	if ctx.Err() == nil {
		_ = tc.SetDeadline(time.Now().Add(time.Second))
	}
	_, _ = tc.Write(packTWAMPStop(twampOK, 1))
	return res
}

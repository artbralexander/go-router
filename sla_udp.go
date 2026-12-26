package main

// The "ip sla" operations that need more than one answer or a responder: UDP echo and UDP
// jitter (sla_msg.go is their protocol, sla_responder.go the other side), ICMP jitter, path
// echo, and DNS.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// slaDialUDP opens a connected UDP socket, which the kernel tells about ICMP errors and
// which takes datagrams from the destination only. Tests replace it.
var slaDialUDP = func(ctx context.Context, c IPSLAConfig, sport uint16, dst netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{Control: slaSockControl(c, dst.Addr().Is6())}
	la := &net.UDPAddr{Port: int(sport)}
	if c.SourceIP != "" {
		la.IP = net.ParseIP(c.SourceIP)
	}
	if la.IP != nil || la.Port != 0 {
		d.LocalAddr = la
	}
	return d.DialContext(ctx, "udp", dst.String())
}

// slaSockControl binds a probe's socket to its device and sets the TOS.
func slaSockControl(c IPSLAConfig, v6 bool) func(network, address string, rc syscall.RawConn) error {
	dev := slaDevice(c)
	switch {
	case c.TOS != 0:
		return diagControl(diagSockOpts{V6: v6, Device: dev, TOS: c.TOS})
	case dev != "":
		return bindToDevice(dev)
	}
	return nil
}

// slaClock reads whether this router's clock is synchronised; tests replace it.
var slaClock = func() (bool, time.Duration) {
	synced, est, ok := kernelClockState()
	return ok && synced, est
}

// slaKeyChainName is "ip sla key-chain NAME": the keys of the control protocol.
var slaKeyChainName atomic.Pointer[string]

func setSLAKeyChain(name string) { slaKeyChainName.Store(&name) }

func slaKeyChain() string {
	if p := slaKeyChainName.Load(); p != nil {
		return *p
	}
	return ""
}

// slaSendKey is the key for a control message; ok is false when no key chain is set.
func slaSendKey(now time.Time) (id uint16, secret string, ok bool, err error) {
	name := slaKeyChain()
	if name == "" {
		return 0, "", false, nil
	}
	ch, _ := lookupKeyChain(name)
	k, found := ch.sendKey(now)
	if !found || k.ID > 65535 {
		return 0, "", true, fmt.Errorf("key chain %s has no valid key (IP SLA needs a key ID up to 65535)", name)
	}
	return uint16(k.ID), k.KeyString, true, nil
}

var slaControlSeq atomic.Uint32

func init() { slaControlSeq.Store(mrand.Uint32()) }

// errSLARefused is a control exchange that did not end well.
type errSLARefused struct{ why string }

func (e errSLARefused) Error() string { return e.why }

// slaRequestPort asks the responder to open the measurement port and returns the one it
// opened, which may be another.
func slaRequestPort(ctx context.Context, c IPSLAConfig, local netip.AddrPort, dst netip.AddrPort) (uint16, error) {
	conn, err := slaDialUDP(ctx, c, 0, netip.AddrPortFrom(dst.Addr(), slaControlPort))
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	key, secret, auth, err := slaSendKey(time.Now())
	if err != nil {
		return 0, errSLARefused{err.Error()}
	}
	m := slaControl{Seq: slaControlSeq.Add(1), Sent: toNTP(time.Now()), Session: uint32(c.ID),
		CtlDst: dst.Addr(), Src: local.Addr(), Dst: dst.Addr(), SrcPort: local.Port(), DstPort: dst.Port(),
		Duration: uint32((c.stream() + c.timeout() + time.Second).Milliseconds())}
	if a, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		m.CtlSrc, m.CtlSrcPort = a.AddrPort().Addr().Unmap(), a.AddrPort().Port()
	}
	if auth {
		m.Mode, m.KeyID = slaAuthHMAC, key
		if _, err := rand.Read(m.Random[:]); err != nil {
			return 0, err
		}
	}
	out := m.pack()
	if auth {
		slaSign(out, m.Mode, secret)
	}
	deadline := time.Now().Add(c.timeout())
	again := max(c.timeout()/4, 50*time.Millisecond)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	buf := make([]byte, 2048)
	var last error = errSLARefused{"no answer from the responder (udp port " + strconv.Itoa(slaControlPort) + ")"}
	for {
		if _, err := conn.Write(out); err != nil {
			last = err
		}
		next := time.Now().Add(again)
		if next.After(deadline) {
			next = deadline
		}
		for {
			if ctx.Err() != nil {
				return 0, last
			}
			_ = conn.SetReadDeadline(next)
			n, err := conn.Read(buf)
			if err != nil {
				if errors.Is(err, syscall.ECONNREFUSED) { // nobody listens there
					last = errSLARefused{"no IP SLA responder at the destination"}
					time.Sleep(min(50*time.Millisecond, max(time.Until(next), 0)))
				}
				if time.Now().Before(next) {
					continue
				}
				break
			}
			r, err := parseSLAControl(buf[:n])
			if err != nil || r.Seq != m.Seq || r.Random != m.Random {
				continue
			}
			if auth && r.AuthStatus != slaStAuth && r.Status != slaStAuth && (r.KeyID != key || !slaVerify(buf[:n], &r, secret)) {
				last = errSLARefused{"the responder's answer is not signed with key " + strconv.Itoa(int(key))}
				continue
			}
			for _, s := range []uint16{r.AuthStatus, r.UDPStatus, r.Status} {
				if s != slaStOK {
					return 0, errSLARefused{slaStatusText(s)}
				}
			}
			if r.DstPort == 0 {
				return dst.Port(), nil
			}
			return r.DstPort, nil
		}
		if !time.Now().Before(deadline) {
			return 0, last
		}
	}
}

// slaPackets sends the packets of a UDP operation and collects the answers.
type slaPackets struct {
	mu      sync.Mutex
	ss      []slaSample
	wire    []ntpTime // what was sent as the time, to recognise the answer
	order   int
	refused bool
	badData bool
	remote  bool // the far end's clock is synchronised
	all     chan struct{}
}

// udpProbe runs udp-echo and udp-jitter.
func udpSLAProbe(ctx context.Context, c IPSLAConfig) slaResult {
	dst, err := netip.ParseAddr(c.Target)
	if err != nil {
		return slaResult{code: slaError, err: err.Error()}
	}
	to := netip.AddrPortFrom(dst.Unmap(), uint16(c.Port))
	conn, err := slaDialUDP(ctx, c, uint16(c.SourcePort), to)
	if err != nil {
		return slaFailure(ctx, err)
	}
	defer func() { conn.Close() }()
	if !c.NoControl {
		var local netip.AddrPort
		if a, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			local = netip.AddrPortFrom(a.AddrPort().Addr().Unmap(), a.AddrPort().Port())
		}
		port, err := slaRequestPort(ctx, c, local, to)
		if err != nil {
			if ctx.Err() != nil {
				return slaFailure(ctx, err)
			}
			return slaResult{code: slaNoConnection, err: err.Error()}
		}
		if port != to.Port() { // the responder chose another port
			conn.Close()
			to = netip.AddrPortFrom(to.Addr(), port)
			next, err := slaDialUDP(ctx, c, local.Port(), to)
			if err != nil { // conn stays the closed one: it is closed again on the way out
				return slaFailure(ctx, err)
			}
			conn = next
		}
	}
	p := &slaPackets{ss: make([]slaSample, c.packets()), wire: make([]ntpTime, c.packets()), all: make(chan struct{})}
	synced, est := slaClock()
	start := time.Now()
	end := start.Add(c.stream() + c.timeout())
	var wg sync.WaitGroup
	wg.Add(1)
	_ = conn.SetReadDeadline(end)
	go func() { defer wg.Done(); p.receive(conn, c, start, end) }()
	off := slaOffset(synced, est)
	slaPace(ctx, start, c, func(i int) {
		now := time.Now()
		w := toNTP(now)
		p.mu.Lock()
		p.ss[i] = slaSample{sent: now.Sub(start), t1: now.UnixMicro()}
		p.wire[i] = w
		p.mu.Unlock()
		if _, err := conn.Write(packSLAMeasure(slaMeasure{Sent: w, SOffset: off, Seq: uint32(i + 1)}, c.size())); err != nil {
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
	return p.result(ctx, c, synced)
}

// slaPace calls send for each packet at its time.
func slaPace(ctx context.Context, start time.Time, c IPSLAConfig, send func(i int)) {
	for i := range c.packets() {
		if d := time.Until(start.Add(time.Duration(i) * c.interval())); d > 0 {
			t := time.NewTimer(d)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
		if ctx.Err() != nil {
			return
		}
		send(i)
	}
}

func (p *slaPackets) note(err error) {
	if errors.Is(err, syscall.ECONNREFUSED) {
		p.mu.Lock()
		p.refused = true
		p.mu.Unlock()
	}
}

func (p *slaPackets) receive(conn net.Conn, c IPSLAConfig, start, end time.Time) {
	buf := make([]byte, slaMaxSize+slaMeasureLen)
	for {
		n, err := conn.Read(buf)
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
		if p.answer(buf[:n], c, now, start) {
			close(p.all)
			return
		}
	}
}

// answer takes one datagram and reports whether every packet has come back.
func (p *slaPackets) answer(b []byte, c IPSLAConfig, now, start time.Time) bool {
	m, ok := parseSLAMeasure(b)
	if !ok {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	i := int64(m.Seq) - 1
	if i < 0 || i >= int64(len(p.ss)) || p.wire[i] == 0 || p.wire[i] != m.Sent || p.ss[i].got {
		return false // not an answer to this operation, or a duplicate
	}
	s := &p.ss[i]
	s.got, s.back, s.order, s.t4 = true, now.Sub(start), p.order, now.UnixMicro()
	p.order++
	s.late = s.back-s.sent > c.timeout()
	if m.RespSent != 0 && m.RespRecv != 0 { // a responder; a plain echo server sends back what it got
		s.stamped, s.respSeq = true, m.RespSeq
		s.t2, s.t3 = fromNTP(m.RespRecv, now).UnixMicro(), fromNTP(m.RespSent, now).UnixMicro()
		p.remote = slaClockKnown(m.ROffset)
	}
	if c.VerifyData && !slaDataOK(b) || c.VerifyData && len(b) != c.size() {
		p.badData = true
	}
	return p.order == len(p.ss)
}

func (p *slaPackets) result(ctx context.Context, c IPSLAConfig, synced bool) slaResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	seqs, base := p.order > 0, uint32(1)
	for _, s := range p.ss {
		if s.got {
			seqs = seqs && s.stamped
			base = min(base, s.respSeq)
		}
	}
	if base == 0 { // a responder that counts from zero
		for i := range p.ss {
			p.ss[i].respSeq++
		}
	}
	return slaStreamResult(ctx, c, p.ss, seqs, synced && p.remote, p.refused, p.badData)
}

// slaStreamResult is the return code and the numbers of a stream.
func slaStreamResult(ctx context.Context, c IPSLAConfig, ss []slaSample, seqs, sync, refused, bad bool) slaResult {
	j := slaStream(ss, seqs, sync)
	var res slaResult
	switch {
	case j.Received == 0 && refused:
		res = slaResult{code: slaNoConnection, err: "nothing listens on the port"}
	case j.Received == 0:
		res = slaResult{code: slaTimeout, err: "no answer"}
	default:
		res = slaResult{code: slaOK, rtt: time.Duration(j.RTT.avg()) * time.Microsecond}
	}
	if bad && j.Received > 0 {
		res.code, res.err = slaVerifyError, "the answer's data differs from what was sent"
	}
	if c.isJitter() {
		if c.Codec != "" {
			slaVoice(j, c.Codec, c.AdvantageFactor)
		}
		res.jitter = j
	}
	return res
}

// ---------------------------------------------------------------- ICMP jitter

const (
	icmpTimestampRequest = 13
	icmpTimestampReply   = 14
)

// icmpTimestamp builds an ICMP timestamp request (RFC 792).
func icmpTimestamp(id, seq uint16, orig uint32) []byte {
	b := make([]byte, 20)
	b[0] = icmpTimestampRequest
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	binary.BigEndian.PutUint32(b[8:], orig)
	binary.BigEndian.PutUint16(b[2:], inetChecksum(b))
	return b
}

// parseICMPTimestamp reads a timestamp reply: milliseconds since midnight UT. Times with
// the high bit set are not in that form and say nothing (std is false).
func parseICMPTimestamp(b []byte) (id, seq uint16, orig, recv, xmit uint32, std, ok bool) {
	if len(b) < 20 || b[0] != icmpTimestampReply || b[1] != 0 {
		return
	}
	be := binary.BigEndian
	id, seq, orig, recv, xmit = be.Uint16(b[4:]), be.Uint16(b[6:]), be.Uint32(b[8:]), be.Uint32(b[12:]), be.Uint32(b[16:])
	const day = 86400000
	return id, seq, orig, recv, xmit, recv < day && xmit < day, true
}

func msOfDay(t time.Time) int64 {
	t = t.UTC()
	return int64(t.Hour())*3600000 + int64(t.Minute())*60000 + int64(t.Second())*1000 + int64(t.Nanosecond())/1e6
}

// nearDay moves a time of day to the day on which it is closest to ref.
func nearDay(v, ref int64) int64 {
	const day = 86400000
	switch {
	case v-ref > day/2:
		return v - day
	case ref-v > day/2:
		return v + day
	}
	return v
}

func slaOpenICMP(ctx context.Context, c IPSLAConfig) (diagICMPConn, netip.Addr, error) {
	dst, err := netip.ParseAddr(c.Target)
	if err != nil {
		return nil, dst, err
	}
	dst = dst.Unmap()
	o := diagSockOpts{V6: dst.Is6(), Device: slaDevice(c), TOS: c.TOS}
	if c.SourceIP != "" {
		o.Src, _ = netip.ParseAddr(c.SourceIP)
	}
	conn, err := openDiagICMP(ctx, o)
	return conn, dst, err
}

// icmpJitterProbe sends timestamp requests, which show the variation of each direction in
// whole milliseconds; ICMPv6 has none, so there echoes show that of the round trip.
func icmpJitterProbe(ctx context.Context, c IPSLAConfig) slaResult {
	conn, dst, err := slaOpenICMP(ctx, c)
	if err != nil {
		return slaResult{code: slaError, err: err.Error()}
	}
	defer conn.Close()
	v6 := dst.Is6()
	id, base := uint16(mrand.N(65536)), uint16(mrand.N(65536))
	var mu sync.Mutex
	ss := make([]slaSample, c.packets())
	order, unreachable := 0, ""
	start := time.Now()
	end := start.Add(c.stream() + c.timeout())
	_ = conn.SetReadDeadline(end)
	all := make(chan struct{})
	var wg sync.WaitGroup
	var stop atomic.Bool
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for time.Now().Before(end) {
			n, from, err := conn.ReadFrom(buf)
			now := time.Now()
			if err != nil {
				if !slaReadAgain(&stop, err) {
					return
				}
				continue
			}
			a, ok := parseICMP(buf[:n], v6)
			if !ok {
				continue
			}
			mu.Lock()
			if a.Kind == icmpUnreachable && a.OrigDst == dst && a.ID == id {
				unreachable = "destination unreachable (from " + from.String() + ")"
			}
			seq := a.Seq
			var recv, xmit uint32
			std := false
			mine := a.Kind == icmpEchoReplyKind && v6 && a.ID == id
			if !v6 && a.Type == icmpTimestampReply {
				var tid uint16
				tid, seq, _, recv, xmit, std, ok = parseICMPTimestamp(buf[:n])
				mine = ok && tid == id
			}
			i := int(seq - base)
			if mine && from.Unmap() == dst && i < len(ss) && ss[i].t1 != 0 && !ss[i].got {
				s := &ss[i]
				s.got, s.back, s.order = true, now.Sub(start), order
				order++
				s.late = s.back-s.sent > c.timeout()
				if std {
					ref := msOfDay(now)
					s.stamped, s.t2, s.t3 = true, nearDay(int64(recv), ref)*1000, nearDay(int64(xmit), ref)*1000
				}
				if order == len(ss) {
					mu.Unlock()
					close(all)
					return
				}
			}
			mu.Unlock()
		}
	}()
	payload := slaPattern(32)
	var werr error
	slaPace(ctx, start, c, func(i int) {
		now := time.Now()
		mu.Lock()
		ss[i] = slaSample{sent: now.Sub(start), t1: now.UnixMicro()}
		mu.Unlock()
		b := icmpEcho(true, id, base+uint16(i), payload)
		if !v6 {
			b = icmpTimestamp(id, base+uint16(i), uint32(msOfDay(now)))
		}
		if err := conn.WriteTo(b, dst); err != nil {
			werr = err
		}
	})
	select {
	case <-ctx.Done():
	case <-all:
	case <-time.After(time.Until(end)):
	}
	stop.Store(true)
	_ = conn.SetReadDeadline(time.Unix(1, 0))
	wg.Wait()
	res := slaStreamResult(ctx, c, ss, false, false, false, false)
	if !v6 {
		res.jitter.Resolution = 1000
	}
	if res.jitter.Received == 0 {
		switch {
		case unreachable != "":
			res.code, res.err = slaNoConnection, unreachable
		case werr != nil:
			f := slaFailure(context.Background(), werr)
			res.code, res.err = f.code, f.err
		case !v6:
			res.err = "no answer to ICMP timestamp requests (many hosts and firewalls ignore them)"
		}
	}
	return res
}

// slaReadAgain reports whether a reader goes on after an error, without spinning.
func slaReadAgain(stop *atomic.Bool, err error) bool {
	if stop.Load() || errors.Is(err, net.ErrClosed) {
		return false
	}
	time.Sleep(time.Millisecond)
	return true
}

func slaPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// ---------------------------------------------------------------- path echo

const (
	slaPathMaxTTL = 30
	slaPathGap    = 20 * time.Millisecond
	slaPathWait   = 500 * time.Millisecond // for routers slower than the destination
)

// pathEchoProbe finds the routers on the way with echo requests of growing TTL and
// measures each; the result is the destination's.
func pathEchoProbe(ctx context.Context, c IPSLAConfig) slaResult {
	conn, dst, err := slaOpenICMP(ctx, c)
	if err != nil {
		return slaResult{code: slaError, err: err.Error()}
	}
	defer conn.Close()
	v6 := dst.Is6()
	id, base := uint16(mrand.N(65536)), uint16(mrand.N(65536))
	type hop struct {
		at   time.Time
		rtt  time.Duration
		from netip.Addr
	}
	var mu sync.Mutex
	hops := make([]hop, slaPathMaxTTL+1)
	last, reached, unreachable := 0, false, ""
	found := make(chan struct{})
	var wg sync.WaitGroup
	var stop atomic.Bool
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFrom(buf)
			now := time.Now()
			if err != nil {
				if !slaReadAgain(&stop, err) {
					return
				}
				continue
			}
			a, ok := parseICMP(buf[:n], v6)
			ttl := int(a.Seq - base)
			if !ok || a.ID != id || ttl < 1 || ttl > slaPathMaxTTL {
				continue
			}
			end := a.Kind == icmpEchoReplyKind && from.Unmap() == dst || a.Kind == icmpUnreachable && a.OrigDst == dst
			if !end && (a.Kind != icmpTimeExceeded || a.OrigDst != dst) {
				continue
			}
			mu.Lock()
			if h := &hops[ttl]; !h.at.IsZero() && !h.from.IsValid() {
				h.rtt, h.from = now.Sub(h.at), from.Unmap()
				if end && (last == 0 || ttl < last) {
					if last == 0 {
						close(found)
					}
					last = ttl
					if reached = a.Kind == icmpEchoReplyKind; !reached {
						unreachable = "destination unreachable (from " + from.String() + ")"
					}
				}
			}
			mu.Unlock()
		}
	}()
	payload := slaPattern(orInt(c.RequestSize, 32))
	var werr error
send:
	for ttl := 1; ttl <= slaPathMaxTTL; ttl++ {
		if err := conn.SetTTL(ttl); err != nil {
			werr = err
			break
		}
		mu.Lock()
		hops[ttl].at = time.Now()
		mu.Unlock()
		if err := conn.WriteTo(icmpEcho(v6, id, base+uint16(ttl), payload), dst); err != nil {
			werr = err
		}
		select {
		case <-found:
			break send
		case <-ctx.Done():
			break send
		case <-time.After(slaPathGap):
		}
	}
	wait := time.After(c.timeout())
	complete := func() bool {
		mu.Lock()
		defer mu.Unlock()
		for i := 1; i < last; i++ {
			if !hops[i].from.IsValid() {
				return false
			}
		}
		return last > 0
	}
	select {
	case <-found:
		for t := time.Now().Add(slaPathWait); !complete() && time.Now().Before(t) && ctx.Err() == nil; {
			time.Sleep(5 * time.Millisecond)
		}
	case <-wait:
	case <-ctx.Done():
	}
	stop.Store(true)
	_ = conn.SetReadDeadline(time.Unix(1, 0))
	_ = conn.Close()
	wg.Wait()
	res := slaResult{code: slaTimeout, err: "the destination did not answer"}
	top := last
	if top == 0 { // show how far it came
		for i := range hops {
			if hops[i].from.IsValid() {
				top = i
			}
		}
	}
	for i := 1; i <= top; i++ {
		h := SLAHop{TTL: i}
		if hops[i].from.IsValid() {
			h.Addr, h.RTT = hops[i].from.String(), hops[i].rtt.Microseconds()
		}
		res.path = append(res.path, h)
	}
	switch {
	case reached:
		res.code, res.err, res.rtt = slaOK, "", hops[last].rtt
	case unreachable != "":
		res.code, res.err = slaNoConnection, unreachable
	case werr != nil && top == 0:
		f := slaFailure(context.Background(), werr)
		res.code, res.err = f.code, f.err
	}
	return res
}

// ---------------------------------------------------------------- DNS

// dnsQuestion is what a dns operation asks: the address of a name, or the name of an
// address.
func (s IPSLAConfig) dnsQuestion() (*dnsMsg, error) {
	q := &dnsMsg{Flags: 0x0100, QType: dnsTypeA, QClass: 1, HasQ: true}
	name := s.Target
	if a, err := netip.ParseAddr(name); err == nil {
		name, q.QType = reverseName(a.Unmap()), dnsTypePTR
	}
	w, err := nameWire(name)
	if err != nil || name == "" || name == "." {
		return nil, fmt.Errorf("bad name %q", s.Target)
	}
	q.QName = w
	return q, nil
}

func dnsProbe(ctx context.Context, c IPSLAConfig) slaResult {
	ns, err := netip.ParseAddr(c.NameServer)
	if err != nil {
		return slaResult{code: slaError, err: err.Error()}
	}
	q, err := c.dnsQuestion()
	if err != nil {
		return slaResult{code: slaError, err: err.Error()}
	}
	q.ID = uint16(mrand.N(65536))
	conn, err := slaDialUDP(ctx, c, uint16(c.SourcePort), netip.AddrPortFrom(ns.Unmap(), 53))
	if err != nil {
		return slaFailure(ctx, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	start := time.Now()
	if _, err := conn.Write(q.pack(0)); err != nil {
		return slaFailure(ctx, err)
	}
	_ = conn.SetReadDeadline(start.Add(c.timeout()))
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return slaFailure(ctx, err)
		}
		r, ok := matchAnswer(q, buf[:n], q.ID)
		if !ok {
			continue
		}
		res := slaResult{code: slaOK, rtt: time.Since(start)}
		if rc := r.rcode(); rc != 0 {
			res.code, res.err = slaDNSError, dnsRcodeString(rc)
		} else if len(r.Answer) == 0 {
			res.code, res.err = slaDNSError, "the name has no "+dnsTypeString(q.QType)+" record"
		}
		return res
	}
}

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const slaIOS = `router-id 1.1.1.1
vrf definition red
!
key chain SLA
 key 7
  key-string s3cret
!
ip sla 1
 udp-echo 192.0.2.1 5000 source-ip 192.0.2.2 source-port 6000 control disable
  frequency 10
  timeout 1000
  threshold 500
  request-data-size 200
  tos 184
  verify-data
  tag Branch office 1
  history hours-of-statistics-kept 5
  history lives-kept 1
  history buckets-kept 20
  history filter overThreshold
!
ip sla 2
 udp-jitter 2001:db8::1 5000 num-packets 50 interval 30
  vrf red
  traffic-class 46
!
ip sla 3
 udp-jitter 192.0.2.1 5002 codec g729a codec-numpackets 100 codec-size 64 codec-interval 30 advantage-factor 5
!
ip sla 4
 icmp-jitter 192.0.2.1 source-ip 192.0.2.2 num-packets 5 interval 100
!
ip sla 5
 path-echo 2001:db8::1
!
ip sla 6
 dns www.example.com name-server 192.0.2.53 source-port 5353
!
ip sla schedule 1 life forever start-time now
ip sla schedule 6 life 600 start-time pending
ip sla reaction-configuration 1 react rtt threshold-value 100 50 threshold-type xOfy 2 3 action-type trapAndTrigger
ip sla reaction-configuration 1 react timeout threshold-type consecutive 3 action-type trapOnly
ip sla reaction-configuration 3 react mos threshold-value 400 350 threshold-type immediate action-type triggerOnly
ip sla reaction-configuration 3 react packetLossSD
ip sla reaction-trigger 1 6
ip sla key-chain SLA
ip sla responder
ip sla responder vrf red
ip sla responder vrf default
ip sla responder udp-echo port 5000
ip sla responder tcp-connect ipaddress 192.0.2.2 port 5001 vrf red
!
`

func TestSLAIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(slaIOS)
	if err != nil {
		t.Fatal(err)
	}
	s := c.IPSLA
	if s[0].Type != "udp-echo" || s[0].Port != 5000 || s[0].SourcePort != 6000 || !s[0].NoControl || s[0].TOS != 184 || !s[0].VerifyData ||
		s[0].Tag != "Branch office 1" || s[0].HoursKept != 5 || s[0].HistoryFilter != "overThreshold" || s[0].RequestSize != 200 {
		t.Errorf("1: %+v", s[0])
	}
	if s[1].packets() != 50 || s[1].interval() != 30*time.Millisecond || s[1].VRF != "red" || s[1].TOS != 46 {
		t.Errorf("2: %+v", s[1])
	}
	if s[2].Codec != "g729a" || s[2].NumPackets != 100 || s[2].size() != slaMeasureMin || s[2].AdvantageFactor != 5 {
		t.Errorf("3: %+v", s[2])
	}
	if s[5].Type != "dns" || s[5].NameServer != "192.0.2.53" || s[5].SourcePort != 5353 {
		t.Errorf("6: %+v", s[5])
	}
	if len(c.SLAReactions) != 4 || *c.SLAReactions[0].Upper != 100 || c.SLAReactions[0].Y != 3 || c.SLAReactions[1].X != 3 {
		t.Errorf("reactions %+v", c.SLAReactions)
	}
	if r := c.SLAResponder; r == nil || !r.Enabled || !slices.Equal(r.bind(), svcVRFs{"red", "default"}) || len(r.Ports) != 2 {
		t.Errorf("responder %+v", c.SLAResponder)
	}
	out := renderIOS(c)
	for _, l := range strings.Split(slaIOS, "\n") {
		if l != "" && !strings.Contains(out, l+"\n") {
			t.Errorf("rendering lacks %q", l)
		}
	}
	c2, err := parseIOS(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if again := renderIOS(c2); again != out {
		t.Errorf("round trip differs:\n%s\n---\n%s", out, again)
	}
	// keywords with capitals are found in lower case
	if c, err := parseIOS("router-id 1.1.1.1\nip sla 1\n icmp-echo 192.0.2.1\nip sla reaction-configuration 1 react connectionloss action-type traponly\n"); err != nil ||
		c.SLAReactions[0].Element != "connectionLoss" || c.SLAReactions[0].Action != "trapOnly" {
		t.Errorf("lower case: %v", err)
	}
}

func TestSLAValidation(t *testing.T) {
	op := "router-id 1.1.1.1\nip sla 1\n icmp-echo 192.0.2.1\n"
	for _, bad := range []string{
		"router-id 1.1.1.1\nip sla 1\n udp-jitter 192.0.2.1 5000 num-packets 1000 interval 100\n",      // longer than the frequency
		"router-id 1.1.1.1\nip sla 1\n udp-jitter 192.0.2.1 5000 source-ip 2001:db8::1\n",              // families
		"router-id 1.1.1.1\nip sla 1\n udp-jitter 192.0.2.1 5000 advantage-factor 3\n",                 // no codec
		"router-id 1.1.1.1\nip sla 1\n dns a..b name-server 192.0.2.1\n",                               // name
		op + "ip sla reaction-configuration 2 react rtt\n",                                             // no such operation
		op + "ip sla reaction-configuration 1 react mos\n",                                             // not measured
		op + "ip sla reaction-configuration 1 react rtt threshold-value 10 20\n",                       // lower above upper
		op + "ip sla reaction-configuration 1 react rtt threshold-type xOfy 3 2\n",                     // X above Y
		op + "ip sla reaction-trigger 1 1\n",                                                           // itself
		op + "ip sla reaction-trigger 1 9\n",                                                           // no such operation
		"router-id 1.1.1.1\nip sla responder udp-echo port 1167\n",                                     // the control port
		"router-id 1.1.1.1\nip sla responder udp-echo ipaddress 224.0.0.1 port 5000\n",                 // multicast
		"router-id 1.1.1.1\nip sla 1\n icmp-echo 224.0.0.1 source-ip 192.0.2.1\n  tos 300\n",           // range
		"router-id 1.1.1.1\nip sla 1\n path-echo 192.0.2.1\n path-echo 192.0.2.1\n",                    // two operations
		"router-id 1.1.1.1\nevent manager applet A\n event ipsla operation-id 1 reaction-type nope\n!", // element
	} {
		if _, err := parseIOS(bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

func TestSLACLILines(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\nip sla 1\n icmp-echo 192.0.2.1\n!\nip sla 2\n icmp-echo 192.0.2.2\n!\nip sla schedule 1 life forever start-time now\n"+
		"ip sla reaction-configuration 1 react rtt\nip sla reaction-trigger 2 1\nip sla reaction-configuration 2 react timeout\n")
	g.mustApply(t, "ip sla reaction-configuration 2 react timeout threshold-type immediate action-type trapOnly", "ip sla responder", "ip sla responder vrf default",
		"ip sla responder udp-echo port 7000")
	run := func() string { return renderIOS(g.r.cfg) }
	if s := run(); strings.Count(s, "react timeout") != 1 || !strings.Contains(s, "react timeout threshold-type immediate action-type trapOnly\n") {
		t.Errorf("a reaction line does not replace the one of its element:\n%s", s)
	}
	g.mustApply(t, "no ip sla responder")
	if s := run(); strings.Contains(s, "\nip sla responder\n") {
		t.Errorf("responder still there:\n%s", s)
	}
	g.mustApply(t, "no ip sla 1") // takes schedule, reactions and triggers along
	if s := run(); strings.Contains(s, "schedule 1") || strings.Contains(s, "reaction-trigger") || !strings.Contains(s, "reaction-configuration 2") {
		t.Errorf("after no ip sla 1:\n%s", s)
	}
}

// ---------------------------------------------------------------- codec

func slaTestRequest() *slaControl {
	return &slaControl{Seq: 9, Sent: 77, Mode: slaAuthHMAC, KeyID: 7, Random: [16]byte{1, 2, 3}, Session: 5, CtlSrc: ip("192.0.2.1"), CtlDst: ip("192.0.2.2"),
		Src: ip("192.0.2.1"), Dst: ip("192.0.2.2"), CtlSrcPort: 1000, SrcPort: 2000, DstPort: 5000, Duration: 6000}
}

// The layout of RFC 6812, sections 3.1 and 3.2, byte by byte.
func TestSLAControlLayout(t *testing.T) {
	b := slaTestRequest().pack()
	if len(b) != 20+60+92 {
		t.Fatalf("length %d", len(b))
	}
	be := binary.BigEndian
	for _, x := range []struct {
		what      string
		got, want uint64
	}{
		{"version", uint64(b[0]), 2}, {"sequence", uint64(be.Uint32(b[4:])), 9}, {"total length", uint64(be.Uint32(b[8:])), 172}, {"sent", be.Uint64(b[12:]), 77},
		{"auth command", uint64(be.Uint16(b[20:])), 1}, {"auth length", uint64(be.Uint32(b[24:])), 60}, {"mode", uint64(b[28]), 2}, {"key", uint64(be.Uint16(b[30:])), 7},
		{"random", uint64(b[32]), 1}, {"udp command", uint64(be.Uint16(b[80:])), 2}, {"udp length", uint64(be.Uint32(b[84:])), 92}, {"address type", uint64(b[88]), 2},
		{"role", uint64(b[89]), 1}, {"session", uint64(be.Uint32(b[92:])), 5}, {"control source", uint64(be.Uint32(b[96:])), 0xc0000201}, {"padding", uint64(be.Uint32(b[100:])), 0},
		{"control destination", uint64(be.Uint32(b[112:])), 0xc0000202}, {"source", uint64(be.Uint32(b[128:])), 0xc0000201}, {"destination", uint64(be.Uint32(b[144:])), 0xc0000202},
		{"control port", uint64(be.Uint16(b[160:])), 1000}, {"source port", uint64(be.Uint16(b[164:])), 2000}, {"port", uint64(be.Uint16(b[166:])), 5000}, {"duration", uint64(be.Uint32(b[168:])), 6000},
	} {
		if x.got != x.want {
			t.Errorf("%s: %d, want %d", x.what, x.got, x.want)
		}
	}
	slaSign(b, slaAuthHMAC, "s3cret")
	m, err := parseSLAControl(b)
	if err != nil {
		t.Fatal(err)
	}
	if !slaVerify(b, &m, "s3cret") || slaVerify(b, &m, "other") {
		t.Error("digest")
	}
	b[170] ^= 1
	if m, _ := parseSLAControl(b); slaVerify(b, &m, "s3cret") {
		t.Error("a changed message passes")
	}
	// IPv6, and the short form of the authentication section
	r := slaTestRequest()
	r.Mode, r.KeyID, r.Random = 0, 0, [16]byte{}
	r.CtlSrc, r.CtlDst, r.Src, r.Dst = ip("2001:db8::1"), ip("2001:db8::2"), ip("2001:db8::1"), ip("2001:db8::2")
	full := r.pack()
	short := append(slices.Clone(full[:32]), full[80:]...)
	be.PutUint32(short[8:], uint32(len(short)))
	be.PutUint32(short[24:], 12)
	for _, b := range [][]byte{full, short} {
		if m, err := parseSLAControl(b); err != nil || m.Dst != r.Dst || m.DstPort != 5000 {
			t.Errorf("%d bytes: %+v %v", len(b), m, err)
		}
	}
	x := packSLAMeasure(slaMeasure{Sent: 1, RespRecv: 2, RespSent: 3, SOffset: 4, ROffset: -5, Seq: 6, RespSeq: 7}, 124)
	if len(x) != 124 || be.Uint16(x) != 3 || be.Uint64(x[4:]) != 1 || be.Uint64(x[12:]) != 2 || be.Uint64(x[20:]) != 3 || be.Uint64(x[28:]) != 0 ||
		be.Uint64(x[36:]) != 4 || be.Uint32(x[52:]) != 6 || be.Uint32(x[56:]) != 7 {
		t.Errorf("measurement % x", x[:60])
	}
}

// slaRespParse gives input to a responder that cannot open ports.
func slaRespParse(b []byte) {
	r := newSLAResponder()
	r.open = func(string, netip.AddrPort) (net.PacketConn, error) { return nil, syscall.EADDRINUSE }
	from := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5000}
	r.control(b, from)
	r.measure(&slaRespSock{static: true, senders: map[netip.AddrPort]*slaSender{}}, slices.Clone(b), from, time.Unix(1e9, 0))
}

// ---------------------------------------------------------------- arithmetic

func TestSLAStream(t *testing.T) {
	ms := time.Millisecond
	at := func(i int, sd, ds int64, resp uint32, ord int) slaSample {
		sent := time.Duration(i) * 20 * ms
		off := int64(1000000) // the far clock is a second ahead
		t2 := sent.Microseconds() + sd + off
		return slaSample{sent: sent, back: sent + time.Duration(sd+ds+500)*time.Microsecond, got: true, order: ord, stamped: true,
			t1: sent.Microseconds(), t2: t2, t3: t2 + 500, t4: sent.Microseconds() + sd + ds + 500, respSeq: resp}
	}
	ss := []slaSample{at(0, 1000, 2000, 1, 0), at(1, 3000, 2000, 2, 1), at(2, 2000, 1000, 3, 2)}
	j := slaStream(ss, true, false)
	if j.RTT.Min != 3000 || j.RTT.Max != 5000 || j.RTT.avg() != 3666 {
		t.Errorf("rtt %+v", j.RTT)
	}
	if j.PosSD.Sum != 2000 || j.NegSD.Sum != 1000 || j.PosDS.N != 1 || j.PosDS.Sum != 0 || j.NegDS.Sum != 1000 || j.OneWaySD.N != 0 {
		t.Errorf("jitter %+v", j)
	}
	// a clock a second off that claims to be right: no one-way delay is believed
	if j := slaStream(ss, true, true); j.OneWaySD.N != 0 {
		t.Errorf("one way %+v", j.OneWaySD)
	}
	for i := range ss {
		ss[i].t2 -= 1000000
		ss[i].t3 -= 1000000
	}
	if j := slaStream(ss, true, true); j.OneWaySD.avg() != 2000 || j.OneWayDS.Max != 2000 {
		t.Errorf("one way %+v %+v", j.OneWaySD, j.OneWayDS)
	}
	// 1 comes back; 2 is lost on the way there; 3 on the way back; 4, 5 back in the wrong
	// order; 6 late; 7, 8 lost, nobody knows where
	lost := slaSample{}
	late := at(5, 1, 1, 5, 9)
	late.late = true
	ss = []slaSample{at(0, 1, 1, 1, 0), lost, lost, at(3, 1, 1, 3, 2), at(4, 1, 1, 4, 1), late, lost, lost}
	j = slaStream(ss, true, false)
	if j.Sent != 8 || j.Received != 3 || j.LossSD != 1 || j.LossDS != 1 || j.MIA != 2 || j.Late != 1 || j.MaxBurst != 3 || j.SeqDS != 1 || j.SeqSD != 0 {
		t.Errorf("loss %+v", j)
	}
	if j := slaStream(make([]slaSample, 4), true, true); j.MIA != 4 || j.RTT.N != 0 {
		t.Errorf("nothing back: %+v", j)
	}
}

// Whatever the network does, the losses add up, and nothing is negative.
func TestSLAStreamRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for range 20000 {
		n := 1 + rng.Intn(12)
		ss := make([]slaSample, n)
		resp, sd, ds, late := uint32(0), int64(0), int64(0), int64(0)
		lastBack := -1
		type p struct{ i, d int }
		var way []p
		for i := range ss {
			ss[i].sent = time.Duration(i) * 20 * time.Millisecond
			if rng.Intn(4) == 0 {
				continue
			}
			way = append(way, p{i, i*20 + rng.Intn(50)})
		}
		slices.SortStableFunc(way, func(a, b p) int { return a.d - b.d })
		for ord, x := range way {
			resp++
			s := &ss[x.i]
			if rng.Intn(4) == 0 {
				continue
			}
			s.got, s.stamped, s.respSeq, s.order = true, true, resp, ord
			s.late = rng.Intn(10) == 0
			s.back = s.sent + time.Duration(rng.Intn(100000))*time.Microsecond
			s.t2 = rng.Int63n(1 << 40)
			s.t3 = s.t2 + rng.Int63n(1000)
			if s.late {
				late++
			}
			lastBack = max(lastBack, x.i)
		}
		_ = sd
		_ = ds
		j := slaStream(ss, true, rng.Intn(2) == 0)
		if j.LossSD < 0 || j.LossDS < 0 || j.MIA < 0 || j.Late != late || j.Received+j.Late+j.LossSD+j.LossDS+j.MIA != j.Sent {
			t.Fatalf("%+v from %+v", j, ss)
		}
		slaVoice(j, "g711ulaw", 0)
		if m := j.MOS.avg(); m < 100 || m > 500 || j.ICPIF.Min < 0 {
			t.Fatalf("mos %d icpif %+v", m, j.ICPIF)
		}
	}
}

func TestSLAVoice(t *testing.T) {
	mos := func(codec string, rtt, loss int64, adv int) (int64, int64) {
		j := &SLAJitter{Sent: 1000, Received: 1000 - loss}
		j.RTT.add(rtt)
		slaVoice(j, codec, adv)
		return j.MOS.avg(), j.ICPIF.avg()
	}
	good, icpif := mos("g711ulaw", 20000, 0, 0)
	if good < 430 || good > 450 || icpif != 0 {
		t.Errorf("G.711 without loss: %d %d", good, icpif)
	}
	g729, i729 := mos("g729a", 20000, 0, 0)
	if g729 >= good || g729 < 390 || i729 != 11 {
		t.Errorf("G.729: %d %d", g729, i729)
	}
	if m, _ := mos("g711ulaw", 800000, 0, 0); m >= good {
		t.Errorf("delay does not count: %d", m)
	}
	if m, i := mos("g711ulaw", 20000, 50, 0); m >= good || i != 17 { // 30 ln(1.75)
		t.Errorf("loss: %d %d", m, i)
	}
	if m, _ := mos("g711ulaw", 0, 1000, 0); m != 100 {
		t.Errorf("all lost: %d", m)
	}
	if _, i := mos("g729a", 20000, 0, 10); i != 1 {
		t.Errorf("advantage: %d", i)
	}
}

// ---------------------------------------------------------------- probe and responder

// slaTestNet runs a responder on 127.0.0.0/8 (or ::1) with real sockets. No two tests may
// use it at once: the control port is fixed.
type slaTestNet struct {
	r    *slaResponder
	addr netip.Addr
}

// lossyConn drops and reorders what goes through a responder's measurement port.
type lossyConn struct {
	net.PacketConn
	in, out func(seq uint32) (drop bool)
	// answer late waits until answer after has left (0: none)
	late, after uint32
	held        []byte
	mangle      func(b []byte)
}

func (l *lossyConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, err := l.PacketConn.ReadFrom(b)
		if err != nil {
			return n, a, err
		}
		if m, ok := parseSLAMeasure(b[:n]); ok && l.in != nil {
			if l.in(m.Seq) {
				continue
			}
		}
		return n, a, nil
	}
}

func (l *lossyConn) WriteTo(b []byte, to net.Addr) (int, error) {
	m, ok := parseSLAMeasure(b)
	if !ok {
		return l.PacketConn.WriteTo(b, to)
	}
	b = slices.Clone(b)
	if l.mangle != nil {
		l.mangle(b)
	}
	if l.out != nil && l.out(m.Seq) {
		return len(b), nil
	}
	if l.late != 0 && m.Seq == l.late {
		l.held = b
		return len(b), nil
	}
	n, err := l.PacketConn.WriteTo(b, to)
	if l.held != nil && m.Seq == l.after {
		_, _ = l.PacketConn.WriteTo(l.held, to)
		l.held = nil
	}
	return n, err
}

var slaTestPort sync.Mutex

// setup changes the responder before it runs.
func newSLATestNet(t *testing.T, addr string, setup ...func(r *slaResponder)) *slaTestNet {
	t.Helper()
	slaTestPort.Lock()
	t.Cleanup(slaTestPort.Unlock)
	n := &slaTestNet{r: newSLAResponder(), addr: ip(addr)}
	pc, err := net.ListenPacket("udp", netip.AddrPortFrom(n.addr, slaControlPort).String())
	if err != nil {
		t.Skip(err)
	}
	for _, f := range setup {
		f(n.r)
	}
	done, resp := make(chan struct{}), n.r
	go func() { defer close(done); _ = resp.serveControl(pc) }()
	t.Cleanup(func() { pc.Close(); <-done; resp.close() })
	return n
}

func (n *slaTestNet) op(typ string) IPSLAConfig {
	return IPSLAConfig{ID: 1, Type: typ, Target: n.addr.String(), Port: 15000, Timeout: 1000}
}

func slaRun(t *testing.T, c IPSLAConfig) slaResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), c.probeTime())
	defer cancel()
	return runSLAProbe(ctx, c)
}

func TestSLAEchoAndJitter(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "::1"} {
		t.Run(a, func(t *testing.T) {
			n := newSLATestNet(t, a)
			c := n.op("udp-echo")
			c.VerifyData = true
			if res := slaRun(t, c); res.code != slaOK || res.rtt <= 0 || res.jitter != nil {
				t.Errorf("echo %+v", res)
			}
			c = n.op("udp-jitter")
			c.NumPackets, c.Interval, c.Codec = 20, 4, "g711ulaw"
			res := slaRun(t, c)
			j := res.jitter
			if res.code != slaOK || j == nil || j.Received != 20 || j.PosSD.N+j.NegSD.N != 19 || j.PosDS.N+j.NegDS.N != 19 || j.MOS.avg() < 400 || j.Sent != 20 {
				t.Fatalf("jitter %+v %+v", res, j)
			}
			st := n.r.status()
			if st.Requests != 2 || st.Packets != 21 || st.Refused != 0 || len(st.Senders) != 2 {
				t.Errorf("responder %+v", st)
			}
		})
	}
}

func TestSLAOneWay(t *testing.T) {
	old := slaClock
	t.Cleanup(func() { slaClock = old }) // after the responder's own cleanup
	var clock atomic.Bool
	slaClock = func() (bool, time.Duration) { return clock.Load(), 0 }
	n := newSLATestNet(t, "127.0.0.1")
	for _, synced := range []bool{false, true} {
		clock.Store(synced)
		if j := slaRun(t, n.op("udp-jitter")).jitter; j == nil || (j.OneWaySD.N == 10) != synced {
			t.Errorf("synchronised %v: %+v", synced, j)
		}
	}
}

func TestSLALossPerDirection(t *testing.T) {
	n := newSLATestNet(t, "127.0.0.1", func(r *slaResponder) {
		r.open = func(dev string, at netip.AddrPort) (net.PacketConn, error) {
			pc, err := slaListenUDP(dev, at)
			return &lossyConn{PacketConn: pc,
				in:   func(seq uint32) bool { return seq == 2 || seq == 3 || seq == 9 },
				out:  func(seq uint32) bool { return seq == 5 },
				late: 6, after: 8}, err // overtaken
		}
	})
	c := n.op("udp-jitter")
	c.Timeout = 300
	// the responder must answer the request, and every packet, within the timeout
	steady(t, 300*time.Millisecond, 100*time.Millisecond, func() error {
		res := slaRun(t, c)
		j := res.jitter
		if res.code != slaOK || j.Received != 6 || j.LossSD != 3 || j.LossDS != 1 || j.MIA != 0 || j.MaxBurst != 2 || j.SeqDS != 1 || j.SeqSD != 0 {
			return fmt.Errorf("%+v %+v", res, j)
		}
		return nil
	})
}

// The responder gives another port than asked for, and the socket for it cannot be opened.
func TestSLAOtherPortFails(t *testing.T) {
	n := newSLATestNet(t, "127.0.0.1")
	old, asked := slaDialUDP, false
	defer func() { slaDialUDP = old }()
	slaDialUDP = func(ctx context.Context, c IPSLAConfig, sport uint16, dst netip.AddrPort) (net.Conn, error) {
		if dst.Port() != 0 && dst.Port() != slaControlPort {
			asked = true
			return nil, syscall.EADDRINUSE
		}
		return old(ctx, c, sport, dst)
	}
	c := n.op("udp-jitter")
	c.Port = 0 // the responder chooses
	if res := slaRun(t, c); !asked || res.code != slaError || !strings.Contains(res.err, "in use") {
		t.Errorf("asked %v: %+v", asked, res)
	}
}

func TestSLAProbeFailures(t *testing.T) {
	n := newSLATestNet(t, "127.0.0.1", func(r *slaResponder) { // a changed answer
		r.open = func(dev string, at netip.AddrPort) (net.PacketConn, error) {
			pc, err := slaListenUDP(dev, at)
			return &lossyConn{PacketConn: pc, mangle: func(b []byte) { b[len(b)-1] ^= 1 }}, err
		}
	})
	c := n.op("udp-echo")
	c.VerifyData = true
	if res := slaRun(t, c); res.code != slaVerifyError {
		t.Errorf("verify %+v", res)
	}
	n.r.close()
	n.r = newSLAResponder()
	// the responder refuses, and the port is somebody else's
	c.Target = "127.0.0.2" // nobody listens there
	if res := slaRun(t, c); res.code != slaNoConnection || !strings.Contains(res.err, "no IP SLA responder") {
		t.Errorf("no responder %+v", res)
	}
	c.NoControl = true
	if res := slaRun(t, c); res.code != slaNoConnection {
		t.Errorf("closed port %+v", res)
	}
	// a plain echo server measures the round trip only
	pc, err := net.ListenPacket("udp", "127.0.0.2:15001")
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			k, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(b[:k], a)
		}
	}()
	c = IPSLAConfig{ID: 1, Type: "udp-jitter", Target: "127.0.0.2", Port: 15001, Timeout: 500}
	c.NoControl = true
	if res := slaRun(t, c); res.code != slaOK || res.jitter.Received != 10 || res.jitter.RTJitter.N != 9 || res.jitter.PosSD.N != 0 {
		t.Errorf("echo server %+v %+v", res, res.jitter)
	}
}

func TestSLAKeyChain(t *testing.T) {
	oldReg := keyChainReg.Load()
	defer func() { keyChainReg.Store(oldReg); setSLAKeyChain("") }()
	n := newSLATestNet(t, "127.0.0.1")
	c := n.op("udp-echo")
	setKeyChains([]KeyChain{{Name: "K", Keys: []KeyChainKey{{ID: 7, KeyString: "s3cret"}}}})
	setSLAKeyChain("K")
	if res := slaRun(t, c); res.code != slaOK {
		t.Errorf("signed: %+v", res)
	}
	from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	req := slaTestRequest()
	req.Dst, req.DstPort = n.addr, 15010
	try := func(b []byte) uint16 {
		r, err := parseSLAControl(n.r.control(b, from))
		if err != nil {
			t.Fatal(err)
		}
		return r.Status
	}
	good := req.pack()
	slaSign(good, slaAuthHMAC, "s3cret")
	wrong := req.pack()
	slaSign(wrong, slaAuthHMAC, "guess")
	unsigned := *req
	unsigned.Mode = 0
	noKey := *req
	noKey.KeyID = 8
	nk := noKey.pack()
	slaSign(nk, slaAuthHMAC, "s3cret")
	for _, x := range []struct {
		what string
		b    []byte
		want uint16
	}{{"signed", good, 0}, {"wrong secret", wrong, slaStAuth}, {"unsigned", unsigned.pack(), slaStAuth}, {"unknown key", nk, slaStAuth}} {
		if got := try(x.b); got != x.want {
			t.Errorf("%s: status %d, want %d", x.what, got, x.want)
		}
	}
	setSLAKeyChain("gone")
	if got := try(good); got != slaStAuth {
		t.Errorf("a missing key chain lets requests in: %d", got)
	}
	if res := slaRun(t, c); res.code != slaNoConnection || !strings.Contains(res.err, "no valid key") {
		t.Errorf("sender without key: %+v", res)
	}
}

// What a host on the network could try against a responder.
func TestSLAResponderAbuse(t *testing.T) {
	n := newSLATestNet(t, "127.0.0.1")
	r := n.r
	opened := map[netip.AddrPort]int{}
	r.open = func(dev string, at netip.AddrPort) (net.PacketConn, error) {
		opened[at]++
		return slaListenUDP(dev, at)
	}
	from := func(a string, p int) *net.UDPAddr { return &net.UDPAddr{IP: net.ParseIP(a), Port: p} }
	req := slaTestRequest()
	req.Mode, req.KeyID, req.Random, req.Dst, req.DstPort, req.SrcPort, req.Duration = 0, 0, [16]byte{}, n.addr, 15020, 30000, 5000
	status := func(m slaControl, a net.Addr) (slaControl, bool) {
		b := r.control(m.pack(), a)
		if b == nil {
			return slaControl{}, false
		}
		if len(b) > len(m.pack()) {
			t.Error("an answer is longer than the question")
		}
		x, err := parseSLAControl(b)
		if err != nil {
			t.Fatal(err)
		}
		return x, true
	}
	if _, ok := status(*req, from("127.0.0.9", slaControlPort)); ok {
		t.Error("another responder's port gets an answer: two of them would talk for ever")
	}
	low := *req
	low.DstPort = 53
	if x, _ := status(low, from("127.0.0.9", 999)); x.Status == 0 || len(opened) != 0 {
		t.Error("a port under 1024 was opened")
	}
	// the address in the message is somebody else's: only the sender itself is admitted
	lie := *req
	lie.Src = ip("127.0.0.66")
	if x, _ := status(lie, from("127.0.0.9", 999)); x.Status != 0 || x.DstPort != 15020 {
		t.Fatalf("%+v", x)
	}
	r.mu.Lock()
	s := r.socks[slaSockKey{"", netip.AddrPortFrom(n.addr, 15020)}]
	r.mu.Unlock()
	now := time.Now()
	pkt := func() []byte { return packSLAMeasure(slaMeasure{Sent: 1, Seq: 1}, 124) }
	if r.measure(s, pkt(), from("127.0.0.66", 30000), now) {
		t.Error("a host that did not ask gets answers")
	}
	b := pkt()
	if !r.measure(s, b, from("127.0.0.9", 30000), now) {
		t.Error("the sender gets no answer")
	}
	if r.measure(s, b, from("127.0.0.9", 30000), now) {
		t.Error("an answer is answered")
	}
	if r.measure(s, pkt(), from("127.0.0.9", 30001), now) {
		t.Error("a second port of the host is served")
	}
	if r.measure(s, pkt(), from("127.0.0.9", 30000), now.Add(6*time.Second)) {
		t.Error("served after the time was over")
	}
	// in use by somebody else
	pc, err := net.ListenPacket("udp", "127.0.0.1:15021")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	busy := *req
	busy.DstPort = 15021
	if x, _ := status(busy, from("127.0.0.9", 999)); x.UDPStatus != slaStPortUsed || x.Status != slaStFail {
		t.Errorf("port in use: %+v", x)
	}
	// port 0: the responder chooses
	zero := *req
	zero.DstPort = 0
	if x, _ := status(zero, from("127.0.0.9", 999)); x.Status != 0 || x.DstPort < slaMinPort {
		t.Errorf("port 0: %+v", x)
	}
	// ports and senders are limited
	r.open = func(string, netip.AddrPort) (net.PacketConn, error) { return net.ListenPacket("udp", "127.0.0.1:0") }
	refused := 0
	for i := range slaMaxSockets + 20 {
		m := *req
		m.DstPort = uint16(20000 + i)
		if x, _ := status(m, from("127.0.0.9", 999)); x.Status != 0 {
			refused++
		}
	}
	if refused < 20 {
		t.Errorf("%d refused", refused)
	}
	r.mu.Lock()
	for i := range slaMaxSenders {
		s.senders[netip.AddrPortFrom(ip("192.0.2.1"), uint16(i))] = &slaSender{until: now.Add(time.Minute)}
	}
	r.mu.Unlock()
	if x, _ := status(*req, from("127.0.0.10", 999)); x.Status == 0 {
		t.Error("no limit on the senders")
	}
	if b := r.control([]byte{2, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0, 0}, from("127.0.0.9", 999)); len(b) != 20 || b[3] != slaStFormat {
		t.Errorf("format error % x", b)
	}
	if b := r.control([]byte("hello"), from("127.0.0.9", 999)); b != nil {
		t.Error("junk is answered")
	}
}

// A port closes when its time is over, a repeated request starts the count again, and NAT
// may have changed the sender's port.
func TestSLAResponderLifetime(t *testing.T) {
	n := newSLATestNet(t, "127.0.0.1")
	req := slaTestRequest()
	req.Mode, req.Dst, req.DstPort, req.SrcPort, req.Duration = 0, n.addr, 15030, 0, 1000
	conn, err := net.Dial("udp", "127.0.0.1:15030")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr)
	req.SrcPort = 1 // not the port that packets come from
	ask := func() {
		if r, err := parseSLAControl(n.r.control(req.pack(), &net.UDPAddr{IP: local.IP, Port: 999})); err != nil || r.Status != 0 {
			t.Fatalf("%+v %v", r, err)
		}
	}
	send := func() (uint32, error) {
		_, _ = conn.Write(packSLAMeasure(slaMeasure{Sent: 1, Seq: 1}, 124))
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		b := make([]byte, 200)
		k, err := conn.Read(b)
		m, _ := parseSLAMeasure(b[:k])
		return m.RespSeq, err
	}
	ask()
	for want := range uint32(3) {
		if got, err := send(); err != nil || got != want+1 {
			t.Fatalf("answer %d: %d %v", want+1, got, err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := send(); errors.Is(err, syscall.ECONNREFUSED) {
			break // closed
		}
		if time.Now().After(deadline) {
			t.Fatal("the port stays open")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st := n.r.status(); len(st.Senders) != 0 {
		t.Errorf("%+v", st)
	}
	ask()
	if got, err := send(); err != nil || got != 1 {
		t.Errorf("after a new request: %d %v", got, err)
	}
}

func TestSLAStaticPorts(t *testing.T) {
	n := newSLATestNet(t, "127.0.0.1")
	for _, p := range []SLAResponderPort{{Type: "udp-echo", Address: "127.0.0.1", Port: 15040}, {Type: "tcp-connect", Port: 15041}} {
		cl, err := n.r.openStatic(p)("", func(err error) { t.Error(err) })
		if err != nil {
			t.Fatal(err)
		}
		defer cl()
	}
	c := n.op("udp-jitter")
	c.Port, c.NoControl = 15040, true
	for range 2 { // the second operation is counted from one again
		if j := slaRun(t, c).jitter; j == nil || j.Received != 10 || j.PosSD.N+j.NegSD.N != 9 || j.LossSD != 0 {
			t.Errorf("%+v", j)
		}
	}
	c.NoControl = false // asking for it works too
	if res := slaRun(t, c); res.code != slaOK {
		t.Errorf("%+v", res)
	}
	if res := slaRun(t, IPSLAConfig{ID: 2, Type: "tcp-connect", Target: "127.0.0.1", Port: 15041, Timeout: 1000}); res.code != slaOK {
		t.Errorf("tcp %+v", res)
	}
}

func TestSLADNS(t *testing.T) {
	old := slaDialUDP
	defer func() { slaDialUDP = old }()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			k, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			q, err := parseDNSMsg(b[:k])
			if err != nil {
				t.Error(err)
				continue
			}
			bad := &dnsMsg{ID: q.ID + 1, Flags: 0x8180, QName: q.QName, QType: q.QType, QClass: q.QClass, HasQ: true}
			_, _ = pc.WriteTo(bad.pack(0), a) // somebody else's answer
			bad.ID = q.ID
			switch n := q.qkey(); {
			case n == "none.example.com":
				bad.Flags |= 3
			case n == "empty.example.com":
			default:
				bad.Answer = []dnsRR{{Name: q.QName, Type: q.QType, Class: 1, TTL: 1, Data: map[uint16][]byte{dnsTypeA: {192, 0, 2, 1}, dnsTypePTR: {1, 'a', 0}}[q.QType]}}
			}
			_, _ = pc.WriteTo(bad.pack(0), a)
		}
	}()
	slaDialUDP = func(ctx context.Context, c IPSLAConfig, _ uint16, dst netip.AddrPort) (net.Conn, error) {
		if dst.String() != "192.0.2.53:53" {
			t.Errorf("asks %s", dst)
		}
		return net.Dial("udp", pc.LocalAddr().String())
	}
	for name, want := range map[string]string{"www.example.com": slaOK, "192.0.2.1": slaOK, "2001:db8::1": slaOK, "none.example.com": slaDNSError, "empty.example.com": slaDNSError} {
		c := IPSLAConfig{ID: 1, Type: "dns", Target: name, Timeout: 1000}
		c.NameServer = "192.0.2.53"
		if err := c.check(); err != nil {
			t.Error(err)
		}
		if res := slaRun(t, c); res.code != want {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

// ---------------------------------------------------------------- ICMP

// stampConn answers ICMP timestamp and echo requests like a host whose clock is an hour off.
type stampConn struct {
	mu   sync.Mutex
	q    [][]byte
	drop map[int]bool
	n    int
	from netip.Addr
	v6   bool
}

func (s *stampConn) WriteTo(b []byte, dst netip.Addr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	if s.drop[s.n] {
		return nil
	}
	r := slices.Clone(b)
	if s.v6 {
		r[0] = icmpEchoReply6
	} else {
		r[0] = icmpTimestampReply
		at := uint32((msOfDay(time.Now()) + 3600000) % 86400000)
		binary.BigEndian.PutUint32(r[12:], at)
		binary.BigEndian.PutUint32(r[16:], at)
	}
	other := slices.Clone(r) // another host's answer, and one to another process
	other[4] ^= 0xff
	s.q = append(s.q, other, r)
	return nil
}

func (s *stampConn) ReadFrom(b []byte) (int, netip.Addr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.q) == 0 {
		return 0, netip.Addr{}, os.ErrDeadlineExceeded
	}
	p := s.q[0]
	s.q = s.q[1:]
	return copy(b, p), s.from, nil
}
func (s *stampConn) SetReadDeadline(time.Time) error { return nil }
func (s *stampConn) SetTTL(int) error                { return nil }
func (s *stampConn) Close() error                    { return nil }

func TestSLAICMPJitter(t *testing.T) {
	old := openDiagICMP
	defer func() { openDiagICMP = old }()
	for _, a := range []string{"192.0.2.1", "2001:db8::1"} {
		openDiagICMP = func(_ context.Context, o diagSockOpts) (diagICMPConn, error) {
			if o.Device != "red" || o.TOS != 46 {
				t.Errorf("socket %+v", o)
			}
			return &stampConn{from: ip(a), v6: o.V6, drop: map[int]bool{3: true}}, nil
		}
		c := IPSLAConfig{ID: 1, Type: "icmp-jitter", Target: a, Timeout: 200, VRF: "red"}
		c.TOS = 46
		res := slaRun(t, c)
		// An answer the machine was too busy to deliver in time counts as late, rightly:
		// that measurement says nothing about this test.
		for i := 0; i < 20 && res.jitter != nil && res.jitter.Late > 0; i++ {
			res = slaRun(t, c)
		}
		j := res.jitter
		if res.code != slaOK || j.Received != 9 || j.MIA != 1 || j.LossSD+j.LossDS != 0 || j.OneWaySD.N != 0 {
			t.Errorf("%s: %+v %+v", a, res, j)
		}
		if v6 := strings.Contains(a, ":"); v6 && (j.RTJitter.N != 7 || j.PosSD.N != 0) || !v6 && (j.PosSD.N+j.NegSD.N != 7 || j.Resolution != 1000) {
			t.Errorf("%s: directions %+v", a, j)
		}
	}
	if nearDay(5, 86399990) != 86400005 || nearDay(86399990, 5) != -10 || nearDay(100, 200) != 100 {
		t.Error("midnight")
	}
}

func TestSLAPathEcho(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		hops := []string{"192.0.2.1", "198.51.100.1", "203.0.113.9"}
		if v6 {
			hops = []string{"2001:db8:1::1", "2001:db8:2::1", "2001:db8:3::9"}
		}
		n := newFakeNet(hops...)
		n.install(t)
		c := IPSLAConfig{ID: 1, Type: "path-echo", Target: hops[2], Timeout: 200}
		res := slaRun(t, c)
		if res.code != slaOK || len(res.path) != 3 || res.path[0].Addr != hops[0] || res.path[1].Addr != hops[1] || res.path[2].Addr != hops[2] {
			t.Errorf("%+v", res)
		}
		n.silent = map[int]bool{2: true}
		if res = slaRun(t, c); res.code != slaOK || len(res.path) != 3 || res.path[1].Addr != "" {
			t.Errorf("silent router: %+v", res)
		}
		c.Target = "192.0.2.200"
		if v6 {
			c.Target = "2001:db8::200"
		}
		if res = slaRun(t, c); res.code != slaTimeout {
			t.Errorf("no answer: %+v", res)
		}
	}
}

// ---------------------------------------------------------------- reactions

func TestSLAReactionTypes(t *testing.T) {
	th := func(u int) *int { return &u }
	for _, x := range []struct {
		what string
		r    SLAReaction
		vals []int
		want string // the state after each value: o(ccurred) or -
	}{
		{"never", SLAReaction{Element: "rtt", Upper: th(10), Lower: 5}, []int{20, 20}, "--"},
		{"immediate with hysteresis", SLAReaction{Element: "rtt", Upper: th(10), Lower: 5, Type: "immediate"}, []int{10, 11, 7, 5, 4, 11}, "-ooo-o"},
		{"any loss", SLAReaction{Element: "packetLossSD", Upper: th(0), Type: "immediate"}, []int{0, 1, 0}, "-o-"},
		{"event", SLAReaction{Element: "timeout", Type: "immediate"}, []int{0, 1, 1, 0}, "-oo-"},
		{"consecutive", SLAReaction{Element: "timeout", Type: "consecutive", X: 3}, []int{1, 1, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0}, "-----oooooo-"},
		{"xOfy", SLAReaction{Element: "rtt", Upper: th(10), Lower: 10, Type: "xOfy", X: 2, Y: 3}, []int{20, 1, 1, 20, 20, 1, 1}, "----oo-"},
		{"average", SLAReaction{Element: "rtt", Upper: th(10), Lower: 10, Type: "average", X: 2}, []int{30, 0, 30, 0, 0}, "-ooo-"},
		{"mos", SLAReaction{Element: "mos", Upper: th(400), Lower: 350, Type: "immediate"}, []int{440, 360, 340, 360, 400}, "--oo-"},
		{"mos default", SLAReaction{Element: "mos", Type: "immediate"}, []int{440, 100}, "--"},
	} {
		s := &slaReactState{cfg: x.r}
		got := ""
		for _, v := range x.vals {
			s.step(v)
			got += map[bool]string{true: "o", false: "-"}[s.occurred]
		}
		if got != x.want {
			t.Errorf("%s: %s, want %s", x.what, got, x.want)
		}
	}
}

func TestSLAReactionsAndTriggers(t *testing.T) {
	tr, env := newFakeTracker(t, nil)
	var mu sync.Mutex
	var evs []string
	tr.react.sink = func(e SLAReactEvent) {
		mu.Lock()
		evs = append(evs, fmt.Sprint(e.Element, " ", e.state(), " ", e.Started))
		mu.Unlock()
	}
	env.mu.Lock()
	env.codes[2] = slaResult{code: slaOK, rtt: time.Millisecond}
	env.mu.Unlock()
	ops := []IPSLAConfig{{ID: 1, Type: "icmp-echo", Target: "192.0.2.1"}, {ID: 2, Type: "icmp-echo", Target: "192.0.2.2"},
		{ID: 3, Type: "icmp-echo", Target: "192.0.2.3", Schedule: &IPSLASchedule{Life: 600, Start: "after", StartAfter: 600}}}
	rs := []SLAReaction{{SLA: 1, Element: "timeout", Type: "immediate", Action: "trapAndTrigger"}, {SLA: 1, Element: "rtt", Type: "immediate", Action: "trapOnly"}}
	trig := []SLATrigger{{1, 2}, {1, 3}}
	tr.ConfigureReactions(rs, trig)
	tr.Configure(ops, nil)
	feed := func(res slaResult) {
		tr.mu.Lock()
		op := tr.slas[1]
		tr.mu.Unlock()
		tr.record(op, tr.now(), res)
	}
	state := func(id int) string { return tr.SLAStatus()[id-1].State }
	feed(slaResult{code: slaOK, rtt: time.Millisecond})
	if state(2) != "pending" {
		t.Fatal("started without a reason")
	}
	feed(slaResult{code: slaTimeout})
	waitUntil(t, "the triggered operation", func() bool { return tr.SLAStatus()[1].Successes > 0 })
	if state(2) != "active" || state(3) != "pending" {
		t.Errorf("states %s %s", state(2), state(3))
	}
	feed(slaResult{code: slaOK, rtt: 6 * time.Second})
	mu.Lock()
	if got := strings.Join(evs, "|"); got != "timeout occurred [2]|timeout cleared []|rtt occurred []" {
		t.Errorf("events %s", got)
	}
	mu.Unlock()
	st := tr.Reactions()
	if len(st) != 2 || st[0].Count != 1 || st[0].Occurred || !st[1].Occurred || st[1].Value != 6000 || st[1].ShownUpper != 5000 {
		t.Errorf("%+v", st)
	}
	// the same reactions keep their state, a changed operation starts them anew
	tr.ConfigureReactions(rs, trig)
	if !tr.Reactions()[1].Occurred {
		t.Error("state lost")
	}
	ops[0].Tag = "x"
	tr.Configure(ops, nil)
	if tr.Reactions()[1].Occurred {
		t.Error("state of another operation kept")
	}
	if state(2) != "active" {
		t.Error("the triggered operation stopped by a change of another")
	}
	tr.Close()
}

// waitUntil polls for something another goroutine does.
func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("waited in vain for ", what)
		}
	}
}

func TestSLAStatistics(t *testing.T) {
	tr, env := newFakeTracker(t, nil)
	c := IPSLAConfig{ID: 1, Type: "udp-jitter", Target: "192.0.2.1", Port: 5000}
	c.LivesKept, c.BucketsKept, c.HistoryFilter = 1, 3, "failures"
	tr.Configure([]IPSLAConfig{c}, nil)
	op := tr.slas[1]
	for h := range 3 {
		for i := range 5 {
			j := &SLAJitter{Sent: 10, Received: 9, LossSD: 1}
			j.RTT.add(int64(1000 * (i + 1)))
			res := slaResult{code: slaOK, rtt: time.Millisecond, jitter: j}
			if i == 4 {
				res = slaResult{code: slaTimeout, err: fmt.Sprint("t", h), jitter: &SLAJitter{Sent: 10, MIA: 10}}
			}
			tr.record(op, tr.now(), res)
			tr.record(op, tr.now(), slaResult{code: slaNoConnection, err: fmt.Sprint("c", h, i)})
		}
		env.advance(time.Hour)
	}
	a := tr.Aggregated()
	if len(a) != 1 || len(a[0].Hours) != 2 { // the default is two hours
		t.Fatalf("%+v", a)
	}
	h := a[0].Hours[0]
	if h.Operations != 10 || h.Successes != 4 || h.Timeouts != 1 || h.NoConnection != 5 || h.RTT.Max != 4000 || h.Jitter.LossSD != 4 || h.Jitter.MIA != 10 || h.Jitter.Sent != 50 {
		t.Errorf("%+v %+v", h, h.Jitter)
	}
	hs := tr.SLAHistories()
	if len(hs) != 1 || len(hs[0].Entries) != 3 || hs[0].Entries[0].Detail != "c2 4" || hs[0].Entries[1].Detail != "t2" {
		t.Errorf("%+v", hs)
	}
}

func TestSLAEventManager(t *testing.T) {
	e, _ := newEEMRig(t, `router-id 1.1.1.1
event manager applet LOSS
 event ipsla operation-id 1 reaction-type packetLossSD
 action 1 syslog msg "loss $_ipsla_measured_value $_ipsla_condition"
event manager applet ANY
 event ipsla operation-id 1 maxrun 30
 action 1 syslog msg "any"
event manager applet OTHER
 event ipsla operation-id 2
 action 1 syslog msg "other"
`)
	e.slaReaction(SLAReactEvent{SLAReaction: SLAReaction{SLA: 1, Element: "timeout"}, Occurred: true})
	e.slaReaction(SLAReactEvent{SLAReaction: SLAReaction{SLA: 1, Element: "packetLossSD"}, Occurred: true, Value: 3})
	waitUntil(t, "the applets", func() bool {
		r := map[string]int{}
		for _, s := range e.status() {
			r[s.Name] = s.Runs + s.Skipped
		}
		return r["LOSS"] == 1 && r["ANY"] == 2 && r["OTHER"] == 0
	})
}

func TestSLATrap(t *testing.T) {
	a := monAgent(t, strings.Replace(monConfig, "\n", "\nsnmp-server enable traps ipsla\n", 1))
	a.slaReaction(SLAReactEvent{SLAReaction: SLAReaction{SLA: 5, Element: "packetLossSD"}, Tag: "T", Target: "192.0.2.1", Occurred: true, Value: 3, Upper: 2, Lower: 1})
	select {
	case tr := <-a.traps:
		if tr.trapOID.String() != "1.3.6.1.4.1.9.9.42.2.0.5" || len(tr.vbs) != 7 || tr.vbs[2].Value.Int != 4 || tr.vbs[4].Value.Int != 3 ||
			tr.vbs[2].Name.String() != "1.3.6.1.4.1.9.9.42.1.2.19.1.2.5.4" {
			t.Errorf("%+v", tr)
		}
	default:
		t.Fatal("no trap")
	}
}

func TestSLAShow(t *testing.T) {
	g := newModelRig(t, slaIOS)
	g.r.ctx = t.Context()
	tr := g.r.tracker()
	tr.ConfigureReactions(g.r.cfg.SLAReactions, g.r.cfg.SLATriggers)
	ops := slices.Clone(g.r.cfg.IPSLA)
	for i := range ops {
		ops[i].Schedule = nil // nothing runs
	}
	tr.Configure(ops, nil)
	j := &SLAJitter{Sent: 100, Received: 98, LossSD: 2}
	for _, v := range []int64{1500, 2500} {
		j.RTT.add(v)
		j.PosSD.add(v)
		j.NegDS.add(v)
		j.OneWaySD.add(v)
		j.OneWayDS.add(v)
	}
	slaVoice(j, "g729a", 5)
	tr.record(tr.slas[3], time.Now(), slaResult{code: slaOK, rtt: 2 * time.Millisecond, jitter: j})
	tr.record(tr.slas[5], time.Now(), slaResult{code: slaOK, rtt: 2 * time.Millisecond, path: []SLAHop{{1, "2001:db8::a", 700}, {2, "", 0}, {3, "2001:db8::1", 2000}}})
	tr.record(tr.slas[1], time.Now(), slaResult{code: slaOK, rtt: 600 * time.Millisecond})
	for cmd, want := range map[string][]string{
		"show ip sla statistics 3 details": {"Type: udp-jitter, target 192.0.2.1, port 5002", "RTT Min/Avg/Max: 1.500/2/2.500", "Source to Destination Latency one way", "Loss Source to Destination: 2",
			"MinPositiveSD/Avg/Max: 1.500/2/2.500", "MOS score: "},
		"show ip sla statistics 5":           {"Hop 1: 2001:db8::a  0.700 ms", "Hop 2: no answer"},
		"show ip sla statistics aggregated":  {"Number of successful operations: 1", "IPSLA operation id: 3 (udp-jitter 192.0.2.1)"},
		"show ip sla history":                {"Over threshold", "600"},
		"show ip sla configuration 2":        {"Packet interval (milliseconds)/Number of packets: 30/50", "Vrf Name: red", "Control packets: enabled"},
		"show ip sla reaction-configuration": {"rtt", "100/50", "xOfy 2 3", "trapAndTrigger", "10000/10000"},
		"show ip sla reaction-trigger":       {"1", "6", "pending"},
		"show ip sla responder":              {"IP SLA responder is: "},
		"show ip sla summary":                {"udp-jitter"},
	} {
		g.out.Reset()
		out := cliRun(t, g.c, g.out, cmd)
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s lacks %q:\n%s", cmd, w, out)
			}
		}
	}
}

func TestSLAFirewall(t *testing.T) {
	c, err := parseIOS(slaIOS + "firewall\n input-policy drop\ninterface eth0\n ip nat outside\n")
	if err != nil {
		t.Fatal(err)
	}
	a := &allowList{c: c, seen: map[string]bool{}}
	a.slaResponderAllow()
	got := strings.Join(a.lines, "\n")
	for _, w := range []string{"udp dport 1167", "udp dport 5000", "ip daddr 192.0.2.2 tcp dport 5001", `iifname { "red" }`} {
		if !strings.Contains(got, w) {
			t.Errorf("lacks %q:\n%s", w, got)
		}
	}
	// a port without a VRF stays in the global table
	if r := strings.Join(svcVRFRules(c), "\n"); !strings.Contains(r, `meta iifkind "vrf" udp dport 5000 counter drop`) || !strings.Contains(r, "udp dport 1167") {
		t.Errorf("rules:\n%s", r)
	}
}

// The options of a codec say nothing without one.
func TestSLACodecOptionsNeedCodec(t *testing.T) {
	for _, l := range []string{"codec-size 60", "codec-numpackets 10", "codec-interval 10"} {
		if _, err := parseIOS("router-id 192.0.2.1\nip sla 1\n udp-jitter 192.0.2.9 5000 " + l + "\n"); err == nil || !strings.Contains(err.Error(), "needs a codec") {
			t.Errorf("%s: %v", l, err)
		}
		if _, err := parseIOS("router-id 192.0.2.1\nip sla 1\n udp-jitter 192.0.2.9 5000 codec g729a " + l + "\n"); err != nil {
			t.Errorf("codec g729a %s: %v", l, err)
		}
	}
}

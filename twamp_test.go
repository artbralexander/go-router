package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const twampIOS = `router-id 1.1.1.1
vrf definition red
!
ip sla 1
 twamp 192.0.2.1 control-port 8620 source-ip 192.0.2.2 source-port 6000 num-packets 20 interval 50
  frequency 10
  timeout 1000
  threshold 500
  request-data-size 200
  tos 184
!
ip sla 2
 twamp-light 2001:db8::1 862 reflector-mode stateless num-packets 5
  vrf red
!
ip sla 3
 twamp 192.0.2.1
!
ip sla 4
 twamp-light 192.0.2.1 5000
!
ip sla reaction-configuration 1 react packetLossSD threshold-value 2 1 threshold-type immediate action-type trapOnly
ip sla server twamp
 port 8620
 timer inactivity 1200
 access-group CLIENTS
 vrf red
 vrf default
ip sla responder twamp
 timeout 2000
ip sla responder twamp-light test-session 1 local-ip 192.0.2.2 local-port 862 remote-ip 192.0.2.1 remote-port 5000
ip sla responder twamp-light test-session 7 local-ip 2001:db8::2 local-port 5001 remote-ip 2001:db8::1 vrf red
!
`

func TestTWAMPIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(twampIOS)
	if err != nil {
		t.Fatal(err)
	}
	s := c.IPSLA
	if s[0].Port != 8620 || s[0].SourcePort != 6000 || s[0].packets() != 20 || s[0].size() != 200 || s[0].probeTime() != 19*50*time.Millisecond+2*time.Second {
		t.Errorf("1: %+v", s[0])
	}
	if !s[1].Stateless || s[1].Port != 862 || s[1].VRF != "red" || s[1].size() != stampLen {
		t.Errorf("2: %+v", s[1])
	}
	tw := c.TWAMP
	if tw == nil || !tw.served() || tw.Server.port() != 8620 || tw.Server.inactivity() != 20*time.Minute || tw.Responder.timeout() != 2000*time.Second || len(tw.Light) != 2 {
		t.Fatalf("%+v", tw)
	}
	out := renderIOS(c)
	for _, l := range strings.Split(twampIOS, "\n") {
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
}

func TestTWAMPValidation(t *testing.T) {
	const h = "router-id 1.1.1.1\n"
	const l = "ip sla responder twamp-light test-session "
	for _, bad := range []string{
		h + l + "1 local-ip 192.0.2.1 local-port 862 remote-ip 2001:db8::1\n",
		h + l + "1 local-ip 0.0.0.0 local-port 862 remote-ip 192.0.2.2\n",
		h + l + "1 local-ip 192.0.2.1 local-port 862 remote-ip 224.0.0.1\n",
		h + l + "1 local-ip 192.0.2.1 local-port 862 remote-ip 192.0.2.2\n" + l + "2 local-ip 192.0.2.1 local-port 862 remote-ip 192.0.2.2\n",
		h + "ip sla 1\n twamp 192.0.2.1\n  verify-data\n",
		h + "ip sla 1\n twamp-light 192.0.2.1 862\nip sla reaction-configuration 1 react mos\n",
	} {
		if _, err := parseIOS(bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
	// half a configuration is accepted and does nothing; it says why
	for text, want := range map[string]string{
		"ip sla server twamp\n":    "responder twamp",
		"ip sla responder twamp\n": "server twamp",
		"ip sla server twamp\n access-group NOPE\n!\nip sla responder twamp\n!\n":    "not defined",
		"ip sla server twamp\n!\nip sla responder twamp\n!\n":                        "",
		"ip sla server twamp\n vrf blue\n!\nip sla responder twamp\n timeout 5\n!\n": "",
	} {
		c, err := parseIOS(h + text)
		if err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		p := newTWAMPPlan(c)
		if want == "" && p.why != "" || !strings.Contains(p.why, want) {
			t.Errorf("%s: %q", text, p.why)
		}
		if strings.Contains(text, "NOPE") && (p.acl == nil || p.acl.permits(ip("192.0.2.1"))) {
			t.Error("a missing access list lets clients in")
		}
	}
}

func TestTWAMPCLILines(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\nip sla responder\n")
	g.mustApply(t, "ip sla server twamp", "port 8620", "exit", "ip sla responder twamp", "exit",
		"ip sla responder twamp-light test-session 1 local-ip 192.0.2.1 local-port 862 remote-ip 192.0.2.2",
		"ip sla responder twamp-light test-session 1 local-ip 192.0.2.1 local-port 862 remote-ip 192.0.2.3")
	run := func() string { return renderIOS(g.r.cfg) }
	if s := run(); strings.Count(s, "test-session") != 1 || !strings.Contains(s, "remote-ip 192.0.2.3") {
		t.Errorf("a session's line does not replace the old one:\n%s", s)
	}
	g.mustApply(t, "no ip sla responder")
	if s := run(); !strings.Contains(s, "ip sla responder twamp\n") || !strings.Contains(s, "test-session 1") || strings.Contains(s, "ip sla responder\n") {
		t.Errorf("no ip sla responder:\n%s", s)
	}
	g.mustApply(t, "no ip sla responder twamp", "no ip sla server twamp", "no ip sla responder twamp-light test-session 1")
	if s := run(); strings.Contains(s, "twamp") || g.r.cfg.TWAMP != nil {
		t.Errorf("still there:\n%s", s)
	}
}

// ---------------------------------------------------------------- formats

// The layouts of RFC 4656 (3.1 to 3.8) and RFC 5357 (3.5, 4.1.2, 4.2.1), octet by octet.
func TestTWAMPLayouts(t *testing.T) {
	g := twampGreeting{Modes: 1, Count: 1024}
	g.Challenge[0], g.Salt[0] = 0xaa, 0xbb
	b := g.pack()
	if len(b) != 64 || !bytes.Equal(b[12:17], []byte{0, 0, 0, 1, 0xaa}) || b[32] != 0xbb || !bytes.Equal(b[48:52], []byte{0, 0, 4, 0}) {
		t.Errorf("greeting %x", b)
	}
	if b = packTWAMPSetup(1); len(b) != 164 || b[3] != 1 {
		t.Errorf("set-up %x", b)
	}
	if b = packTWAMPStart(3, 0x0102030405060708); len(b) != 48 || b[15] != 3 || !bytes.Equal(b[32:40], []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Errorf("server start %x", b)
	}
	r := twampRequest{Sender: ip("192.0.2.1"), Receiver: ip("192.0.2.2"), SendPort: 0x1234, RecvPort: 862, Padding: 27, Start: 7 << 32,
		Timeout: 1500 * time.Millisecond, DSCP: 46}
	b = r.pack()
	want := make([]byte, 112)
	copy(want, []byte{5, 4})
	copy(want[12:], []byte{0x12, 0x34, 3, 0x5e, 192, 0, 2, 1})
	copy(want[32:], []byte{192, 0, 2, 2})
	want[67], want[71] = 27, 7
	copy(want[76:], []byte{0, 0, 0, 1, 0x80, 0, 0, 0})
	want[84] = 46
	if !bytes.Equal(b, want) {
		t.Errorf("request\n%x\n%x", b, want)
	}
	if got, err := parseTWAMPRequest(b); err != nil || got != r {
		t.Errorf("request %+v %v", got, err)
	}
	r6 := twampRequest{V6: true, Sender: ip("2001:db8::1"), SendPort: 1, RecvPort: 2}
	if got, err := parseTWAMPRequest(r6.pack()); err != nil || got != r6 {
		t.Errorf("request %+v %v", got, err)
	}
	a := twampAccept{Accept: 1, Port: 862, SID: [16]byte{9, 15: 8}}
	if b = a.pack(); len(b) != 48 || b[0] != 1 || b[2] != 3 || b[3] != 0x5e || b[4] != 9 || b[19] != 8 {
		t.Errorf("accept %x", b)
	}
	if b = packTWAMPStop(0, 2); len(b) != 32 || b[0] != 3 || b[7] != 2 {
		t.Errorf("stop %x", b)
	}
	ref := twampReflected{Seq: 1, Sent: 2, Error: 3, SSID: 4, Received: 5, SenderSeq: 6, SenderSent: 7, SenderErr: 8, SenderTTL: 9}
	b = make([]byte, 41)
	ref.put(b)
	if x := "0000000100000000000000020003000400000000000000050000000600000000000000070008000009"; x != hexText(b) {
		t.Errorf("reflected %x", b)
	}
	if got, ok := parseTWAMPReflected(b); !ok || got != ref {
		t.Errorf("reflected %+v", got)
	}
}

func hexText(b []byte) string {
	var s strings.Builder
	for _, x := range b {
		s.WriteString(strconv.FormatInt(int64(x)>>4, 16) + strconv.FormatInt(int64(x)&15, 16))
	}
	return s.String()
}

func TestTWAMPErrorEstimate(t *testing.T) {
	for _, d := range []time.Duration{0, time.Nanosecond, 100 * time.Microsecond, 16 * time.Millisecond, 3 * time.Second, 40 * time.Hour} {
		v := twampError(true, d)
		s, z, got := twampErrorOf(v)
		if !s || z || v&0xff == 0 || got < d || got > d+d/64+2*time.Nanosecond {
			t.Errorf("%v: %#x is %v", d, v, got)
		}
	}
	if s, _, _ := twampErrorOf(twampError(false, 0)); s {
		t.Error("synchronised")
	}
	ptp := twampTime(uint64(1700000000)<<32|500, 0x4001, time.Now())
	if ptp.Unix() != 1700000000 || ptp.Nanosecond() != 500 {
		t.Errorf("PTP time %v", ptp)
	}
}

// ---------------------------------------------------------------- reflector

func lightEngine(ls ...TWAMPLight) *twampEngine { return newTWAMPEngine(&twampPlan{light: ls}) }

func twampFrom(s, local, vrf string) twampMeta {
	return twampMeta{from: &svcAddr{UDPAddr: net.UDPAddrFromAddrPort(netip.MustParseAddrPort(s)), local: ip(local), vrf: vrf}, ttl: 61, tos: 0xb9}
}

func stampPacket(seq uint32, ssid uint16, tlvs ...byte) []byte {
	b := append(make([]byte, stampLen), tlvs...)
	packTWAMPTest(b, seq, toNTP(time.Now()), 0x8001, ssid)
	return b
}

func stampExt(typ byte, v ...byte) []byte {
	return append([]byte{stampU, typ, byte(len(v) >> 8), byte(len(v))}, v...)
}

func TestTWAMPReflectorAdmits(t *testing.T) {
	e := lightEngine(TWAMPLight{ID: 1, LocalIP: "192.0.2.2", LocalPort: 862, RemoteIP: "192.0.2.1", RemotePort: 5000},
		TWAMPLight{ID: 2, LocalIP: "192.0.2.2", LocalPort: 5001, RemoteIP: "192.0.2.1", VRF: "red"})
	for _, x := range []struct {
		from, local, vrf string
		port             uint16
		size             int
		ok               bool
	}{
		{"192.0.2.1:5000", "192.0.2.2", "", 862, 44, true},
		{"192.0.2.1:5000", "192.0.2.2", "", 862, 41, true},
		{"192.0.2.1:5000", "192.0.2.2", "", 862, 40, false}, // the answer would be longer
		{"192.0.2.1:5002", "192.0.2.2", "", 862, 44, false},
		{"192.0.2.9:5000", "192.0.2.2", "", 862, 44, false},
		{"192.0.2.1:5000", "192.0.2.3", "", 862, 44, false},
		{"192.0.2.1:5000", "192.0.2.2", "red", 862, 44, false},
		{"192.0.2.1:777", "192.0.2.2", "red", 5001, 1400, true},
		{"192.0.2.1:777", "192.0.2.2", "", 5001, 44, false},
	} {
		b := make([]byte, x.size)
		copy(b, stampPacket(0, 0)[:min(x.size, 44)])
		if _, ok := e.reflect(b, x.port, twampFrom(x.from, x.local, x.vrf)); ok != x.ok {
			t.Errorf("%+v: %v", x, ok)
		}
	}
	// an answer is never answered: two reflectors cannot be made to talk
	b := stampPacket(1, 0)
	m := twampFrom("192.0.2.1:5000", "192.0.2.2", "")
	if _, ok := e.reflect(b, 862, m); !ok {
		t.Fatal("not reflected")
	}
	if _, ok := e.reflect(b, 862, m); ok {
		t.Error("an answer was answered")
	}
}

func TestTWAMPReflectorFields(t *testing.T) {
	e := lightEngine(TWAMPLight{ID: 1, LocalIP: "192.0.2.2", LocalPort: 862, RemoteIP: "192.0.2.1"})
	m := twampFrom("192.0.2.1:5000", "192.0.2.2", "")
	m.at = time.Now().Add(-20 * time.Millisecond)
	b := stampPacket(5, 77)
	sent := ntpTime(binary.BigEndian.Uint64(b[4:]))
	tos, ok := e.reflect(b, 862, m)
	r, _ := parseTWAMPReflected(b)
	if !ok || tos != 0xb8 || r.Seq != 0 || r.SSID != 77 || r.SenderSeq != 5 || r.SenderSent != sent || r.SenderErr != 0x8001 || r.SenderTTL != 61 ||
		r.Received != uint64(toNTP(m.at)) || r.Sent <= r.Received {
		t.Errorf("tos %d, %+v", tos, r)
	}
	// the count is the reflector's own, for each stream
	for _, x := range []struct {
		seq  uint32
		ssid uint16
		want uint32
	}{{9, 77, 1}, {0, 78, 0}, {0, 77, 2}} {
		b = stampPacket(x.seq, x.ssid)
		e.reflect(b, 862, m)
		if r, _ = parseTWAMPReflected(b); r.Seq != x.want {
			t.Errorf("%+v: %d", x, r.Seq)
		}
	}
	at := time.Now().Add(time.Second)
	e.now = func() time.Time { return at }
	b = stampPacket(0, 77) // a new stream with the same identifier
	if e.reflect(b, 862, m); binary.BigEndian.Uint32(b) != 0 {
		t.Error("the count goes on in a new stream")
	}
	// TWAMP Light: padding stays, and the octets after the error estimate are zero
	b = bytes.Repeat([]byte{0x5a}, 100)
	packTWAMPTest(b, 1, toNTP(at), 1, 0x5a5a)
	e.reflect(b, 862, m)
	if b[14] != 0 || b[15] != 0 || !bytes.Equal(b[41:], bytes.Repeat([]byte{0x5a}, 59)) {
		t.Errorf("%x", b)
	}
	// a host cannot fill the memory with identifiers
	for i := range 5000 {
		e.reflect(stampPacket(1, uint16(i+1)), 862, m)
	}
	if n := len(e.light[0].flows); n > twampMaxPeers {
		t.Errorf("%d streams", n)
	}
}

func TestSTAMPExtensions(t *testing.T) {
	refl := func(e *twampEngine, tlvs ...[]byte) ([]byte, int) {
		m := twampFrom("192.0.2.1:5000", "192.0.2.2", "")
		b := stampPacket(1, 1, bytes.Join(tlvs, nil)...)
		n := len(b)
		tos, ok := e.reflect(b, 862, m)
		if !ok || len(b) != n {
			t.Fatal("not reflected")
		}
		return b[stampLen:], tos
	}
	engine := func() *twampEngine {
		return lightEngine(TWAMPLight{ID: 1, LocalIP: "192.0.2.2", LocalPort: 862, RemoteIP: "192.0.2.1"})
	}
	pad := func(n int) []byte { return make([]byte, n) }
	head := func(flags, typ byte, v ...byte) []byte { b := stampExt(typ, v...); b[0] = flags; return b }
	for name, x := range map[string]struct{ in, want []byte }{
		"padding": {stampExt(1, 1, 2, 3), head(0, 1, 1, 2, 3)},
		"unknown": {stampExt(200, 1, 2, 3), head(stampU, 200, 1, 2, 3)},
		"location": {stampExt(2, bytes.Join([][]byte{pad(4), {0, 1, 0, 8}, pad(8), {0, 4, 0, 16}, pad(16), {0, 7, 0, 16}, pad(16)}, nil)...),
			head(0, 2, bytes.Join([][]byte{{3, 0x5e, 0x13, 0x88}, {0, 3, 0, 8}, pad(8), {0, 5, 0, 16, 192, 0, 2, 2}, pad(12), {0, 8, 0, 16, 192, 0, 2, 1}, pad(12)}, nil)...)},
		"class of service":     {stampExt(4, 10<<2, 0, 0, 0), head(0, 4, 10<<2|46>>4, 46&15<<4|1<<2, 0, 0)},
		"direct measurement":   {stampExt(5, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0), head(0, 5, 0, 0, 0, 9, 0, 0, 0, 1, 0, 0, 0, 1)},
		"access report":        {stampExt(6, 0x10, 1, 0, 0), head(0, 6, 0x10, 1, 0, 0)},
		"access report, bad":   {stampExt(6, 0x30, 1, 0, 0), head(stampM, 6, 0x30, 1, 0, 0)},
		"follow-up, first":     {stampExt(7, pad(16)...), head(0, 7, pad(16)...)},
		"follow-up, bad":       {stampExt(7, 1, 2, 3), head(stampM, 7, 0, 0, 0)},
		"too long":             {[]byte{stampU, 1, 0, 9, 1}, []byte{stampM, 1, 0, 9, 1}},
		"no header":            {[]byte{0, 1}, []byte{stampM, 1}},
		"zero padding":         {pad(9), pad(9)},
		"stops after a bad":    {append(stampExt(4, 1), stampExt(1)...), append(head(stampM, 4, 1), stampExt(1)...)},
		"goes on after unread": {append(stampExt(99), stampExt(1)...), append(head(stampU, 99), head(0, 1)...)},
		"HMAC without a key":   {append(stampExt(4, 40, 0, 0, 0), stampExt(8, pad(16)...)...), append(head(stampI, 4, 40, 0, 0, 0), head(stampI, 8, pad(16)...)...)},
	} {
		if got, _ := refl(engine(), x.in); !bytes.Equal(got, x.want) {
			t.Errorf("%s:\n got %x\nwant %x", name, got, x.want)
		}
	}
	if _, tos := refl(engine(), stampExt(4, 10<<2, 0, 0, 0)); tos != 10<<2 {
		t.Errorf("answered with TOS %d", tos)
	}
	if got, _ := refl(engine(), stampExt(3, pad(4)...)); got[0] != 0 || got[5] != stampByLocal || got[4] != got[6] || got[4] == 0 {
		t.Errorf("time stamp information %x", got)
	}
	e := engine()
	b := stampPacket(1, 1)
	e.reflect(b, 862, twampFrom("192.0.2.1:5000", "192.0.2.2", ""))
	if got, _ := refl(e, stampExt(7, pad(16)...)); !bytes.Equal(got[8:16], b[4:12]) || got[16] != stampByLocal {
		t.Errorf("follow-up %x, the answer before went at %x", got, b[4:12])
	}
}

// ---------------------------------------------------------------- server and client

// twampPeer runs a server on 127.0.0.1 (or ::1) with real sockets. The test port is fixed,
// so no two tests may use it at once.
type twampPeer struct {
	e    *twampEngine
	addr string
	port int
}

// lossyTWAMP loses packets on their way in or out, by the sender's numbers.
type lossyTWAMP struct {
	twampConn
	in, out func(seq uint32) bool
}

func (l *lossyTWAMP) read(b []byte) (int, twampMeta, error) {
	for {
		n, m, err := l.twampConn.read(b)
		if err == nil && n >= 4 && l.in != nil && l.in(binary.BigEndian.Uint32(b)) {
			continue
		}
		return n, m, err
	}
}

func (l *lossyTWAMP) write(b []byte, to net.Addr, tos int) error {
	if l.out != nil && l.out(binary.BigEndian.Uint32(b[24:])) {
		return nil
	}
	return l.twampConn.write(b, to, tos)
}

func newTWAMPPeer(t *testing.T, addr string, p *twampPlan, lose *lossyTWAMP) *twampPeer {
	t.Helper()
	slaTestPort.Lock()
	t.Cleanup(slaTestPort.Unlock)
	e := newTWAMPEngine(p)
	uc, err := listenTWAMP("", netip.AddrPortFrom(ip(addr), twampPort))
	if err != nil {
		t.Skip(err)
	}
	l, err := net.Listen("tcp", net.JoinHostPort(addr, "0"))
	if err != nil {
		uc.Close()
		t.Skip(err)
	}
	if lose != nil {
		lose.twampConn = uc
		uc = lose
	}
	done := make(chan struct{}, 2)
	go func() { _ = e.serve(uc, twampPort); done <- struct{}{} }()
	go func() { _ = e.accept(l); done <- struct{}{} }()
	t.Cleanup(func() { l.Close(); e.close(); uc.Close(); <-done; <-done })
	return &twampPeer{e, addr, l.Addr().(*net.TCPAddr).Port}
}

func twampServed() *twampPlan { return &twampPlan{server: &TWAMPServer{}} }

func TestTWAMPOperations(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "::1"} {
		t.Run(a, func(t *testing.T) {
			plan := twampServed()
			plan.light = []TWAMPLight{{ID: 1, LocalIP: a, LocalPort: twampPort, RemoteIP: a}}
			n := newTWAMPPeer(t, a, plan, nil)
			c := IPSLAConfig{ID: 1, Type: "twamp", Target: a, Port: n.port, Timeout: 1000}
			c.NumPackets, c.Interval, c.TOS = 20, 4, 184
			res := slaRun(t, c)
			j := res.jitter
			if res.code != slaOK || j == nil || j.Received != 20 || j.PosSD.N+j.NegSD.N != 19 || j.MIA+j.LossSD+j.LossDS != 0 || res.rtt <= 0 {
				t.Fatalf("%+v %+v", res, j)
			}
			c.Type, c.Port, c.RequestSize = "twamp-light", twampPort, 300
			res = slaRun(t, c)
			if j = res.jitter; res.code != slaOK || j == nil || j.Received != 20 {
				t.Fatalf("light: %+v %+v", res, j)
			}
			st := n.e.status()
			if st.Light[0].Received != 20 || st.Light[0].Sent != 20 || st.Dropped != 0 {
				t.Errorf("status %+v", st)
			}
			waitUntil(t, "the connection ends", func() bool { return len(n.e.status().Connections) == 0 })
			if s := n.e.status().Sessions; len(s) != 1 || s[0].State != "stopped" || s[0].Received != 20 || s[0].DSCP != 46 || s[0].Padding != 30 {
				t.Errorf("sessions %+v", s)
			}
		})
	}
}

func TestTWAMPLossPerDirection(t *testing.T) {
	plan := twampServed()
	plan.light = []TWAMPLight{{ID: 1, LocalIP: "127.0.0.1", LocalPort: twampPort, RemoteIP: "127.0.0.1"}}
	n := newTWAMPPeer(t, "127.0.0.1", plan, &lossyTWAMP{in: func(s uint32) bool { return s == 0 || s == 3 || s == 9 }, out: func(s uint32) bool { return s == 5 }})
	c := IPSLAConfig{ID: 1, Type: "twamp", Target: "127.0.0.1", Port: n.port, Timeout: 300}
	for _, typ := range []string{"twamp", "twamp-light"} {
		if c.Type = typ; typ == "twamp-light" {
			c.Port = twampPort
		}
		// the last packet is lost: nobody knows on which way
		if j := slaRun(t, c).jitter; j == nil || j.Received != 6 || j.LossSD != 2 || j.LossDS != 1 || j.MIA != 1 {
			t.Errorf("%s: %+v", typ, j)
		}
	}
	c.Stateless = true
	if j := slaRun(t, c).jitter; j == nil || j.MIA != 4 || j.LossSD+j.LossDS != 0 {
		t.Errorf("stateless: %+v", j)
	}
}

// A reflector that goes on counting from an earlier stream is understood.
func TestTWAMPReflectorCountsOn(t *testing.T) {
	p := newTWAMPStream(IPSLAConfig{Type: "twamp-light"})
	for i, resp := range []uint32{0, 0, 101, 102, 0, 104} {
		if resp != 0 {
			p.ss[i].got, p.ss[i].respSeq = true, resp
			p.order++
		}
	}
	if !p.number() || p.ss[2].respSeq != 3 || p.ss[5].respSeq != 6 {
		t.Errorf("%+v", p.ss)
	}
}

func TestTWAMPOperationFailures(t *testing.T) {
	n := newTWAMPPeer(t, "127.0.0.1", &twampPlan{server: &TWAMPServer{}, acl: &dnsACL{}}, nil)
	op := IPSLAConfig{ID: 1, Type: "twamp", Target: "127.0.0.1", Port: n.port, Timeout: 300}
	if res := slaRun(t, op); res.code != slaNoConnection {
		t.Errorf("refused by the access list: %+v", res)
	}
	server := func(f func(c net.Conn)) int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Skip(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				f(c)
				time.AfterFunc(2*time.Second, func() { c.Close() })
			}
		}()
		return l.Addr().(*net.TCPAddr).Port
	}
	for want, f := range map[string]func(c net.Conn){
		"unauthenticated": func(c net.Conn) { _, _ = c.Write(twampGreeting{Modes: 6}.pack()) },
		"no connections":  func(c net.Conn) { _, _ = c.Write(twampGreeting{}.pack()) },
		"internal error":  func(c net.Conn) { _, _ = c.Write(append(twampGreeting{Modes: 1}.pack(), packTWAMPStart(2, 0)...)) },
		"temporary": func(c net.Conn) {
			b := append(twampGreeting{Modes: 7}.pack(), packTWAMPStart(0, 0)...)
			b = append(b, twampAccept{Accept: 5}.pack()...)
			_, _ = c.Write(append(b, twampAccept{Accept: 5}.pack()...))
		},
	} {
		op.Port = server(f)
		if res := slaRun(t, op); res.code != slaNoConnection || !strings.Contains(res.err, want) {
			t.Errorf("%s: %+v", want, res)
		}
	}
	// another port than asked for, and the socket for it cannot be opened (the operation
	// was stopped meanwhile, or something took the source port)
	op.Port = server(func(c net.Conn) {
		b := append(twampGreeting{Modes: 1}.pack(), packTWAMPStart(0, 0)...)
		_, _ = c.Write(append(b, twampAccept{Port: 5000}.pack()...))
	})
	dial := slaDialUDP
	slaDialUDP = func(ctx context.Context, c IPSLAConfig, sport uint16, dst netip.AddrPort) (net.Conn, error) {
		if dst.Port() == 5000 {
			return nil, syscall.EADDRINUSE
		}
		return dial(ctx, c, sport, dst)
	}
	res := slaRun(t, op)
	slaDialUDP = dial
	if res.code != slaError || !strings.Contains(res.err, "in use") {
		t.Errorf("no socket for the server's port: %+v", res)
	}
	op.Port = server(func(net.Conn) {})
	if res := slaRun(t, op); res.code != slaTimeout {
		t.Errorf("silent server: %+v", res)
	}
}

// rawTWAMP speaks to a server octet by octet.
type rawTWAMP struct {
	t *testing.T
	net.Conn
}

func (n *twampPeer) dial(t *testing.T) *rawTWAMP {
	t.Helper()
	c, err := net.Dial("tcp", net.JoinHostPort(n.addr, strconv.Itoa(n.port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &rawTWAMP{t, c}
}

// get reads n octets; nil when the server closed the connection.
func (r *rawTWAMP) get(n int) []byte {
	r.t.Helper()
	b := make([]byte, n)
	_ = r.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(r, b); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			r.t.Error("no answer")
		}
		return nil
	}
	return b
}

func (r *rawTWAMP) hello() *rawTWAMP {
	r.t.Helper()
	if g, err := parseTWAMPGreeting(r.get(64)); err != nil || g.Modes != 1 || g.Count < 1024 || g.Count&(g.Count-1) != 0 {
		r.t.Fatalf("greeting %+v %v", g, err)
	}
	_, _ = r.Write(packTWAMPSetup(1))
	if v, start, err := parseTWAMPStart(r.get(48)); err != nil || v != 0 || start == 0 {
		r.t.Fatal("server start", v, start, err)
	}
	return r
}

func (r *rawTWAMP) request(q twampRequest) twampAccept {
	r.t.Helper()
	_, _ = r.Write(q.pack())
	a, err := parseTWAMPAccept(r.get(48))
	if err != nil {
		r.t.Fatal(err)
	}
	return a
}

func TestTWAMPServerRefuses(t *testing.T) {
	n := newTWAMPPeer(t, "127.0.0.1", twampServed(), nil)
	good := twampRequest{SendPort: 5000, RecvPort: 7000, Padding: 27, Timeout: time.Second}
	c := n.dial(t).hello()
	for name, f := range map[string]func(r *twampRequest){
		"third party":  func(r *twampRequest) { r.Sender = ip("192.0.2.1") },
		"IPv6":         func(r *twampRequest) { r.V6 = true },
		"one-way":      func(r *twampRequest) { r.ConfSender = 1 },
		"schedule":     func(r *twampRequest) { r.Slots = 1 },
		"low port":     func(r *twampRequest) { r.SendPort = 53 },
		"amplifies":    func(r *twampRequest) { r.Padding = 26 },
		"sender only6": func(r *twampRequest) { r.V6, r.Sender = true, ip("::1") },
	} {
		q := good
		f(&q)
		if a := c.request(q); a.Accept != twampUnsupported || a.Port != 0 {
			t.Errorf("%s: %+v", name, a)
		}
	}
	a := c.request(good)
	if a.Accept != twampOK || a.Port != twampPort || a.SID == [16]byte{} {
		t.Fatalf("%+v", a)
	}
	if a := c.request(good); a.Accept != twampFail {
		t.Errorf("the same session twice: %+v", a)
	}
	other := n.dial(t).hello()
	if a := other.request(good); a.Accept != twampFail {
		t.Errorf("another client's session: %+v", a)
	}
	// nothing is reflected before the start, everything until the end
	m := twampFrom("127.0.0.1:5000", "127.0.0.1", "")
	test := func() bool {
		b := make([]byte, 41)
		packTWAMPTest(b, 0, toNTP(time.Now()), 1, 0)
		_, ok := n.e.reflect(b, twampPort, m)
		return ok
	}
	if test() {
		t.Error("reflected before Start-Sessions")
	}
	_, _ = c.Write(packTWAMPStartSessions())
	if b := c.get(32); b == nil || b[0] != 0 {
		t.Fatalf("start %x", b)
	}
	if !test() {
		t.Error("not reflected")
	}
	_, _ = c.Write(packTWAMPStop(0, 1))
	waitUntil(t, "stop", func() bool { s := n.e.status().Sessions; return len(s) == 1 && s[0].State == "stopped" })
	if !test() {
		t.Error("a late packet is not reflected")
	}
	c.Close()
	waitUntil(t, "close", func() bool { return len(n.e.status().Connections) == 1 })
	if !test() {
		t.Error("a late packet is not reflected after the client left")
	}
	n.e.mu.Lock()
	n.e.tests[twampKey{peer: netip.MustParseAddrPort("127.0.0.1:5000")}].stopped = time.Now().Add(-2 * time.Second)
	n.e.mu.Unlock()
	if test() {
		t.Error("reflected after the timeout")
	}
	n.e.sweep()
	if len(n.e.tests) != 0 {
		t.Error("the session is kept")
	}
	// a session of a client that vanished ends with it
	if a := other.request(good); a.Accept != twampOK {
		t.Fatalf("%+v", a)
	}
	_, _ = other.Write(packTWAMPStartSessions())
	other.get(32)
	if !test() {
		t.Error("not reflected")
	}
	other.Close()
	waitUntil(t, "close", func() bool { return len(n.e.status().Connections) == 0 })
	if test() {
		t.Error("reflected without a client")
	}
}

func TestTWAMPServerProtocolErrors(t *testing.T) {
	n := newTWAMPPeer(t, "127.0.0.1", twampServed(), nil)
	// another mode: Server-Start with a reason, then the end
	c := n.dial(t)
	c.get(64)
	_, _ = c.Write(packTWAMPSetup(4))
	if v, _, err := parseTWAMPStart(c.get(48)); err != nil || v != twampUnsupported {
		t.Errorf("encrypted mode: %d %v", v, err)
	}
	if c.get(1) != nil {
		t.Error("still open")
	}
	for name, msg := range map[string][]byte{
		"stop without start": packTWAMPStop(0, 0),
		"unknown command":    append([]byte{9}, make([]byte, 31)...),
		"OWAMP request":      append([]byte{twampCmdRequestOW}, make([]byte, 111)...),
	} {
		c := n.dial(t).hello()
		_, _ = c.Write(msg)
		b := c.get(48)
		if name == "stop without start" && b != nil || name != "stop without start" && (b == nil || b[0] != twampUnsupported) {
			t.Errorf("%s: %x", name, b)
		}
		if c.get(1) != nil {
			t.Errorf("%s: still open", name)
		}
	}
	c = n.dial(t).hello()
	_, _ = c.Write(packTWAMPStartSessions())
	if b := c.get(32); b == nil || b[0] == 0 {
		t.Errorf("started nothing: %x", b)
	}
	// limits: a host gets so many connections; the next is told to come back later
	c.Close()
	waitUntil(t, "close", func() bool { return len(n.e.status().Connections) == 0 })
	for range twampMaxPerHost {
		n.dial(t).hello()
	}
	if g, err := parseTWAMPGreeting(n.dial(t).get(64)); err != nil || g.Modes != 0 {
		t.Errorf("over the limit: %+v %v", g, err)
	}
	// a changed configuration ends the connections it does not allow
	n.e.configure(&twampPlan{server: &TWAMPServer{}, acl: &dnsACL{}})
	waitUntil(t, "the connections end", func() bool { return len(n.e.status().Connections) == 0 })
	if n.dial(t).get(1) != nil {
		t.Error("a client the access list refuses got an answer")
	}
}

func TestTWAMPTimers(t *testing.T) {
	plan := twampServed()
	plan.server.Inactivity, plan.responder.Timeout = 1, 5
	n := newTWAMPPeer(t, "127.0.0.1", plan, nil)
	c := n.dial(t).hello()
	at := time.Now()
	if c.get(1) != nil || time.Since(at) < 500*time.Millisecond {
		t.Error("the inactivity timer")
	}
	c = n.dial(t).hello()
	c.request(twampRequest{SendPort: 5000, Padding: 27})
	_, _ = c.Write(packTWAMPStartSessions())
	c.get(32)
	n.e.mu.Lock()
	n.e.now = func() time.Time { return time.Now().Add(6 * time.Second) }
	n.e.mu.Unlock()
	n.e.sweep()
	if len(n.e.status().Sessions) != 0 {
		t.Error("a session without packets is kept")
	}
}

// ---------------------------------------------------------------- the rest

func TestTWAMPFirewall(t *testing.T) {
	c, err := parseIOS(twampIOS + "firewall\n input-policy drop\ninterface eth0\n ip nat outside\n")
	if err != nil {
		t.Fatal(err)
	}
	a := &allowList{c: c, seen: map[string]bool{}}
	a.twampAllow()
	got := strings.Join(a.lines, "\n")
	for _, w := range []string{"tcp dport 8620", "udp dport 862 ", "ip saddr 192.0.2.1 ip daddr 192.0.2.2 udp sport 5000 udp dport 862",
		`iifname { "red" } ip6 saddr 2001:db8::1 ip6 daddr 2001:db8::2 udp dport 5001`} {
		if !strings.Contains(got, w) {
			t.Errorf("lacks %q:\n%s", w, got)
		}
	}
	c.TWAMP.Responder = nil
	a = &allowList{c: c, seen: map[string]bool{}}
	if a.twampAllow(); strings.Contains(strings.Join(a.lines, "\n"), "tcp dport") {
		t.Error("an idle server's port is open")
	}
}

func TestTWAMPShow(t *testing.T) {
	g := newModelRig(t, twampIOS)
	e := newTWAMPEngine(newTWAMPPlan(g.r.cfg))
	g.r.twamp.Store(&twampRun{eng: e, udp: map[int]*vrfBinder{}})
	c := &twampCtl{id: 3, peer: netip.MustParseAddrPort("192.0.2.9:4000"), local: netip.MustParseAddrPort("192.0.2.2:862"), vrf: "red", up: true, since: time.Now()}
	e.conns[3] = c
	if a, why := e.request(c, twampRequest{SendPort: 6000, Padding: 100, DSCP: 46}, time.Now()); a.Accept != 0 {
		t.Fatal(why)
	}
	for cmd, want := range map[string][]string{
		"show ip sla twamp connection requests":                       {"Client VRF", "192.0.2.9", "4000", "red", "current connections: 1", "not defined"},
		"show ip sla twamp connection detail":                         {"Connection Id: 3", "Unauthenticated", "Connected"},
		"show ip sla twamp session":                                   {"Recvr Addr: 192.0.2.2", "Recvr Port: 862", "Sender Port: 6000", "Sender VRF: red"},
		"show ip sla twamp session source-ip 192.0.2.9":               {"DSCP: 46", "Pad Length: 100"},
		"show ip sla twamp session source-ip 192.0.2.9 source-port 1": {"Test packets dropped: 0"},
		"show ip sla twamp-light session":                             {"Session ID: 7", "Remote Port: any", "Local Port: 5001", "VRF: red", "not listening"},
		"show ip sla configuration 1":                                 {"192.0.2.1 control port 8620/192.0.2.2", "Request size (data): 200"},
		"show ip sla configuration 2":                                 {"Reflector: stateless"},
	} {
		g.out.Reset()
		out := cliRun(t, g.c, g.out, cmd)
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s lacks %q:\n%s", cmd, w, out)
			}
		}
	}
	g.r.twamp.Store(nil)
}

// twampFuzz gives a message to everything that reads messages of others. The first octet
// chooses nothing: each reader gets it as it is.
func twampFuzz(b []byte) {
	_, _ = parseTWAMPGreeting(b)
	_, _ = parseTWAMPSetup(b)
	_, _, _ = parseTWAMPStart(b)
	_, _ = parseTWAMPRequest(b)
	_, _ = parseTWAMPAccept(b)
	_, _, _ = parseTWAMPStop(b)
	x := append([]byte(nil), b...)
	stampReflect(x, &stampInfo{Src: netip.MustParseAddrPort("192.0.2.1:5000"), Dst: netip.MustParseAddrPort("[2001:db8::1]:862")})
	e := lightEngine(TWAMPLight{ID: 1, LocalIP: "192.0.2.2", LocalPort: 862, RemoteIP: "192.0.2.1"})
	e.reflect(append([]byte(nil), b...), 862, twampFrom("192.0.2.1:5000", "192.0.2.2", ""))
	p := newTWAMPStream(IPSLAConfig{Type: "twamp-light"})
	p.wire[0] = 1
	if len(b) >= twampReflectMin {
		b = append([]byte(nil), b...)
		binary.BigEndian.PutUint32(b[24:], 0)
		binary.BigEndian.PutUint64(b[28:], 1)
	}
	p.answer(b, IPSLAConfig{Type: "twamp-light"}, time.Now(), time.Now())
	p.number()
	if len(b) > 0 && (b[0] == twampCmdRequest && len(b) >= twampRequestLen || (b[0] == twampCmdStart || b[0] == twampCmdStop) && len(b) >= twampShortLen) {
		_, _ = e.command(&twampCtl{peer: netip.MustParseAddrPort("192.0.2.1:4000"), local: netip.MustParseAddrPort("192.0.2.2:862")}, b)
	}
}

func twampSeeds() [][]byte {
	return [][]byte{twampGreeting{Modes: 1, Count: 1024}.pack(), twampRequest{SendPort: 5000, Padding: 27}.pack(), packTWAMPStop(0, 1),
		stampPacket(1, 1, append(stampExt(2, 0, 0, 0, 0, 0, 4, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0), stampExt(4, 0, 0, 0, 0)...)...)}
}

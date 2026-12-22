package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func hsrpTestMsg(v2 bool) *hsrpMsg {
	return &hsrpMsg{v2: v2, op: hsrpHello, state: hsrpActive, group: 1, prio: 100, hello: 3 * time.Second, hold: 10 * time.Second,
		vip: ip("192.0.2.254"), ident: [6]byte{2, 0, 0, 0, 0, 1}, src: ip("192.0.2.1")}
}

// Packets that IOS routers sent: tests/HSRP_election.pcap and HSRP_coup.pcap of
// tcpdump (github.com/the-tcpdump-group/tcpdump). Encoding gives the same bytes, IP
// and UDP headers included.
func TestHSRPv1Captures(t *testing.T) {
	for _, x := range []struct {
		src       string
		op, state int
		prio      int
		pkt       string
	}{
		{"192.168.0.10", hsrpHello, hsrpSpeak, 200, "45c000300000000001111849c0a8000ae000000207c107c1001c393d000004030ac80100636973636f000000c0a80001"},
		{"192.168.0.10", hsrpHello, hsrpStandby, 200, "45c000300000000001111849c0a8000ae000000207c107c1001c353d000008030ac80100636973636f000000c0a80001"},
		{"192.168.0.10", hsrpHello, hsrpActive, 200, "45c000300000000001111849c0a8000ae000000207c107c1001c2d3d000010030ac80100636973636f000000c0a80001"},
		{"192.168.0.30", hsrpHello, hsrpActive, 100, "45c000300000000001111835c0a8001ee000000207c107c1001c2d8d000010030a640100636973636f000000c0a80001"},
		{"192.168.0.10", hsrpCoup, hsrpListen, 200, "45c000300000000001111849c0a8000ae000000207c107c1001c3b3c000102030ac80100636973636f000000c0a80001"},
	} {
		want := mustHex(x.pkt)
		m := hsrpMsg{op: x.op, state: x.state, group: 1, prio: x.prio, hello: 3 * time.Second, hold: 10 * time.Second, vip: ip("192.168.0.1"), src: ip(x.src)}
		if got := hsrpPacket(m.src, false, m.encode(hsrpSigner{text: "cisco"})); !bytes.Equal(got, want) {
			t.Errorf("encoded\n%x\nwant\n%x", got, want)
		}
		src, p, ok := hsrpPayload(want, false, false)
		if !ok || src != m.src {
			t.Fatalf("payload of %x: %s %v", want, src, ok)
		}
		got, ok := decodeHSRP(p, false)
		m.text, m.hasTxt = "cisco", true
		got.src = src
		if !ok || got != m {
			t.Errorf("decoded %+v, want %+v", got, m)
		}
	}
	// an interface state advertisement (opcode 3) of the same capture is not for a group
	_, p, ok := hsrpPayload(mustHex("45c0002c0000000001111843c0a80014e000000207c107c10018de6900030001000e0200000000016f0000000000"), false, false)
	if !ok {
		t.Fatal("payload")
	}
	if _, ok := decodeHSRP(p, false); ok {
		t.Error("took an advertisement for a hello")
	}
}

// Captured messages with MD5 authentication and their keys: the test vectors of John
// the Ripper (src/hsrp_fmt_plug.c), HSRP version 1 and 2.
func TestHSRPMD5Vectors(t *testing.T) {
	for _, x := range []struct {
		v2               bool
		src, vip         string
		group, prio      int
		ident            [6]byte
		key, msg, digest string
	}{
		{false, "10.0.0.20", "10.0.0.100", 1, 100, [6]byte{}, "openwall12345",
			"000010030a64010000000000000000000a000064041c010000000a0000140000000000000000000000000000000000000000", "f02fc41b1b516e2d1261d8800d39ccea"},
		{true, "10.0.0.10", "10.0.0.100", 1, 100, [6]byte{0xaa, 0xbb, 0xcc, 0, 0x0a, 0}, "password",
			"0128020006040001aabbcc000a000000006400000bb8000027100a000064000000000000000000000000041c010000000a00000a0000000000000000000000000000000000000000", "642fedafe1f374bd2fdd8f1ba81d87a2"},
		{true, "10.0.0.20", "10.0.0.100", 1, 200, [6]byte{0xaa, 0xbb, 0xcc, 0, 0x14, 0}, "password12345",
			"0128020006040001aabbcc001400000000c800000bb8000027100a000064000000000000000000000000041c010000000a0000140000000000000000000000000000000000000000", "0481257f0fe583b275f03a48e88de72f"},
	} {
		want := mustHex(x.msg)
		copy(want[len(want)-16:], mustHex(x.digest))
		m, ok := decodeHSRP(want, x.v2)
		if !ok || !m.md5 || m.group != x.group || m.prio != x.prio || m.state != hsrpActive || m.vip != ip(x.vip) || m.hello != 3*time.Second || m.hold != 10*time.Second {
			t.Fatalf("decoded %+v %v", m, ok)
		}
		if !m.signedWith(want, x.key) {
			t.Errorf("%s: digest not accepted", x.key)
		}
		if m.signedWith(want, x.key+"x") {
			t.Errorf("%s: accepted another key", x.key)
		}
		e := hsrpMsg{v2: x.v2, op: hsrpHello, state: hsrpActive, group: x.group, prio: x.prio, hello: 3 * time.Second, hold: 10 * time.Second,
			vip: ip(x.vip), ident: x.ident, src: ip(x.src)}
		if got := e.encode(hsrpSigner{md5: true, key: x.key}); !bytes.Equal(got, want) {
			t.Errorf("encoded\n%x\nwant\n%x", got, want)
		}
		want[5] ^= 1
		if m, ok := decodeHSRP(want, x.v2); ok && m.signedWith(want, x.key) {
			t.Error("accepted a changed message")
		}
	}
	// a key as long as a block: the filling takes a second one
	m := hsrpTestMsg(true)
	b := m.encode(hsrpSigner{md5: true, keyID: 9, key: strings.Repeat("k", 64)})
	if d, ok := decodeHSRP(b, true); !ok || d.keyID != 9 || !d.signedWith(b, strings.Repeat("k", 64)) {
		t.Error("64 character key")
	}
}

func TestHSRPv2Codec(t *testing.T) {
	for _, vip := range []string{"192.0.2.254", "fe80::5:73ff:fea0:1"} {
		m := hsrpTestMsg(true)
		m.vip, m.group, m.hello, m.hold = ip(vip), 4000, 250*time.Millisecond, 750*time.Millisecond
		if m.vip.Is6() {
			m.src = ip("fe80::1")
		}
		b := m.encode(hsrpSigner{text: "abc"})
		pkt := hsrpPacket(m.src, true, b)
		src, p, ok := hsrpPayload(pkt, true, m.vip.Is6())
		if !ok || src != m.src || !bytes.Equal(p, b) {
			t.Fatalf("packet %x", pkt)
		}
		got, ok := decodeHSRP(p, true)
		got.src = src
		m.text, m.hasTxt = "abc", true
		if !ok || got != *m {
			t.Errorf("got %+v want %+v", got, m)
		}
		if _, _, ok := hsrpPayload(pkt, true, !m.vip.Is6()); ok {
			t.Error("accepted the other family")
		}
	}
	// version 1 cannot carry milliseconds
	m := hsrpTestMsg(false)
	m.hello, m.hold = 250*time.Millisecond, time.Second
	if d, ok := decodeHSRP(m.encode(hsrpSigner{}), false); !ok || d.hello != 0 || d.hold != 0 {
		t.Errorf("%+v", d)
	}
}

// tests/vrrp.pcap of tcpdump: a VRRPv2 advertisement of keepalived.
func TestVRRPv2Capture(t *testing.T) {
	want := mustHex("4500002812340000ff70bec40a00005be0000012212bbf01000aea2e0a042b960000000000000000")
	a, ok := decodeVRRP4v2(want, 0x2b)
	if !ok || a.priority != 191 || a.interval != 10*time.Second || a.source != ip("10.0.0.91") || !reflect.DeepEqual(a.addrs, []netip.Addr{ip("10.4.43.150")}) {
		t.Fatalf("%+v %v", a, ok)
	}
	if got := advert4v2(a.source, 0x2b, 191, a.interval, a.addrs); !bytes.Equal(got[20:], want[20:]) || got[8] != 255 || got[9] != 112 {
		t.Errorf("encoded\n%x\nwant\n%x", got, want)
	}
	if _, ok := decodeVRRP4(want, 0x2b); ok {
		t.Error("version 3 accepted a version 2 message")
	}
	if _, ok := decodeVRRP4v2(advert4(a.source, 0x2b, 191, time.Second, a.addrs), 0x2b); ok {
		t.Error("version 2 accepted a version 3 message")
	}
	// with a password (authentication type 1, RFC 2338), from the same file
	if _, ok := decodeVRRP4v2(mustHex("4500003012340000ff70bebc0a00005be0000012212abf03010af11f0a042a010a042a020a042a036162636465666768"), 0x2a); ok {
		t.Error("accepted authentication type 1")
	}
	e := &vrrpElection{prio: 192, interval: 4 * time.Second, masterInt: 4 * time.Second, v2: true}
	if d := e.masterDown(); d != 12*time.Second+250*time.Millisecond {
		t.Errorf("master down interval %s", d)
	}
}

// ---------------------------------------------------------------- state machine

// hsrpNet is a LAN with several routers.
type hsrpNet struct {
	now  time.Time
	es   []*hsrpElection
	up   []bool
	deaf map[int]bool
	log  []string
}

func (n *hsrpNet) flush(i int) {
	for _, o := range n.es[i].take() {
		e := n.es[i]
		hello, hold := e.timers()
		m := &hsrpMsg{op: o.op, state: o.state, prio: e.prio, hello: hello, hold: hold, vip: e.vip, src: e.local}
		if o.op != hsrpHello {
			n.log = append(n.log, []string{"", "coup", "resign"}[o.op]+" "+e.local.String())
		}
		for j, r := range n.es {
			if j != i && n.up[j] && !n.deaf[j] {
				r.receive(n.now, m)
			}
		}
	}
}

func (n *hsrpNet) step(d time.Duration) {
	for end := n.now.Add(d); n.now.Before(end); {
		n.now = n.now.Add(10 * time.Millisecond)
		for i, e := range n.es {
			if n.up[i] {
				e.tick(n.now)
				n.flush(i)
			}
		}
	}
}

func (n *hsrpNet) states() string {
	var s []string
	for i, e := range n.es {
		if n.up[i] {
			s = append(s, hsrpStateNames[e.state])
		} else {
			s = append(s, "-")
		}
	}
	return strings.Join(s, " ")
}

func newHSRPNet(prio ...int) *hsrpNet {
	n := &hsrpNet{now: time.Unix(1000, 0), deaf: map[int]bool{}}
	for i, p := range prio {
		e := &hsrpElection{local: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), prio: p, vip: ip("192.0.2.254"), state: hsrpInit}
		e.begin(n.now)
		n.es, n.up = append(n.es, e), append(n.up, true)
	}
	return n
}

func (n *hsrpNet) want(t *testing.T, what, states string) {
	t.Helper()
	if got := n.states(); got != states {
		t.Fatalf("%s: %s, want %s", what, got, states)
	}
}

func TestHSRPElection(t *testing.T) {
	n := newHSRPNet(150, 100, 90)
	n.step(9 * time.Second)
	n.want(t, "before the hold time", "Listen Listen Listen")
	n.step(33 * time.Second)
	n.want(t, "elected", "Active Standby Listen")

	// the active router is lost: the standby takes over after the hold time at most
	n.up[0] = false
	n.step(6900 * time.Millisecond)
	n.want(t, "within the hold time", "- Standby Listen")
	n.step(3200 * time.Millisecond)
	n.want(t, "after it", "- Active Listen")
	n.step(21 * time.Second)
	n.want(t, "a new standby", "- Active Standby")

	// it returns without preempt: stays behind
	n.es[0].begin(n.now)
	n.up[0] = true
	n.step(30 * time.Second)
	n.want(t, "no preemption", "Standby Active Listen")
	// with it: a coup, at once
	n.log = nil
	n.es[0].preempt = true
	n.step(3100 * time.Millisecond)
	if n.es[0].state != hsrpActive || n.es[1].state == hsrpActive || strings.Join(n.log, ",") != "coup 192.0.2.1,resign 192.0.2.2" {
		t.Fatalf("preemption: %s %v", n.states(), n.log)
	}
	n.step(20 * time.Second)
	n.want(t, "settled", "Active Standby Listen")

	// a planned stop: resign, and the standby is active at once
	n.es[0].end()
	n.flush(0)
	n.want(t, "resign", "Init Active Speak")
}

func TestHSRPEqualPriorities(t *testing.T) {
	n := newHSRPNet(100, 100)
	n.step(30 * time.Second)
	n.want(t, "the higher address wins", "Standby Active")
	// but does not preempt
	n.up[1] = false
	n.step(11 * time.Second)
	n.es[1].preempt = true
	n.es[1].begin(n.now)
	n.up[1] = true
	n.step(30 * time.Second)
	n.want(t, "equal priority does not preempt", "Active Standby")
}

func TestHSRPPreemptDelays(t *testing.T) {
	n := newHSRPNet(150, 100)
	a := n.es[0]
	a.preempt, a.delay = true, 20*time.Second
	n.up[0] = false
	n.step(30 * time.Second)
	n.want(t, "alone", "- Active")
	n.up[0] = true
	a.begin(n.now)
	n.step(19 * time.Second)
	if a.state == hsrpActive {
		t.Fatal("did not wait for the delay")
	}
	n.step(7 * time.Second)
	n.want(t, "after the delay", "Active Speak")
	n.step(10 * time.Second)

	// a tracked object lowers the priority of the active router; the other preempts
	n.es[1].preempt = true
	a.setPriority(n.now, 90)
	n.step(time.Second)
	if n.es[1].state != hsrpActive || a.state == hsrpActive {
		t.Fatalf("after a decrement: %s", n.states())
	}
	n.step(20 * time.Second)

	// the synchronisation of the connections holds preemption back, up to its limit
	syncing := true
	a.delay, a.syncing, a.syncMax = 0, func() bool { return syncing }, 30*time.Second
	a.setPriority(n.now, 150)
	n.step(20 * time.Second)
	n.want(t, "not synchronised yet", "Standby Active")
	syncing = false
	n.step(3100 * time.Millisecond)
	if a.state != hsrpActive {
		t.Fatal("synchronised, and still waiting")
	}
}

func TestHSRPLearn(t *testing.T) {
	n := newHSRPNet(100, 90)
	b := n.es[1]
	b.learnVIP = true
	b.begin(n.now)
	n.es[0].hello, n.es[0].hold = time.Second, 4*time.Second
	n.up[0] = false
	n.step(40 * time.Second)
	n.want(t, "nothing to learn from", "- Learn")
	n.up[0] = true
	n.es[0].begin(n.now)
	n.step(30 * time.Second)
	n.want(t, "learned", "Active Standby")
	if h, d := b.timers(); b.vip != ip("192.0.2.254") || h != time.Second || d != 4*time.Second {
		t.Fatalf("learned %s %s %s", b.vip, h, d)
	}
	n.up[0] = false
	n.step(4100 * time.Millisecond)
	n.want(t, "with the learned hold time", "- Active")
}

// Two active routers after the LAN was split: one gives way, and exactly one is left.
func TestHSRPHealsSplit(t *testing.T) {
	n := newHSRPNet(150, 100)
	n.deaf[0], n.deaf[1] = true, true
	n.step(30 * time.Second)
	n.want(t, "split", "Active Active")
	n.deaf = map[int]bool{}
	n.step(4 * time.Second)
	n.want(t, "healed", "Active Speak")
}

// Any loss of messages and restarts of routers: in the end one is active and one standby.
func TestHSRPSettles(t *testing.T) {
	for seed := range 40 {
		n := newHSRPNet(100+seed%3*10, 110, 100, 90)
		for i, e := range n.es {
			e.preempt = (seed>>i)&1 == 1
		}
		x := uint32(seed*7919 + 1)
		for range 60 {
			x = x*1664525 + 1013904223
			i := int(x>>16) % len(n.es)
			switch x >> 24 % 3 {
			case 0:
				n.deaf[i] = !n.deaf[i]
			case 1:
				if n.up[i] = !n.up[i]; n.up[i] {
					n.es[i].begin(n.now)
				}
			}
			n.step(time.Duration(x>>20) * time.Millisecond)
		}
		n.deaf = map[int]bool{}
		for i := range n.up {
			if !n.up[i] {
				n.up[i] = true
				n.es[i].begin(n.now)
			}
		}
		n.step(60 * time.Second)
		s := n.states()
		if strings.Count(s, "Active") != 1 || strings.Count(s, "Standby") != 1 || strings.Count(s, "Listen") != 2 {
			t.Fatalf("seed %d: %s", seed, s)
		}
	}
}

func TestHSRPPriority(t *testing.T) {
	down := func(ids ...int) func(int) bool {
		return func(id int) bool {
			for _, d := range ids {
				if d == id {
					return false
				}
			}
			return true
		}
	}
	tr := []HSRPTrack{{Track: 1}, {Track: 2, Decrement: 60}, {Track: 3, Shutdown: true}}
	for _, x := range []struct {
		up         func(int) bool
		prio, shut int
	}{{down(), 65, 0}, {down(1), 55, 0}, {down(1, 2), 0, 0}, {down(3), 65, 3}} {
		if p, s := hsrpPriority(65, tr, x.up); p != x.prio || s != x.shut {
			t.Errorf("%d %d, want %d %d", p, s, x.prio, x.shut)
		}
	}
}

// ---------------------------------------------------------------- virtual MAC

func TestVMACProgram(t *testing.T) {
	mac, bia := mustHex("00000c9ff001"), mustHex("020000000001")
	v4, v6, ll := ip("192.0.2.254"), ip("2001:db8::fe"), ip("fe80::5:73ff:fea0:1")
	code, err := vmacProgram(mac, []netip.Addr{v4, v6, ll}).assemble()
	if err != nil {
		t.Fatal(err)
	}
	host := mustHex("020000000099")
	frame := func(dst []byte, typ string, payload []byte) []byte {
		b := append(append(append([]byte{}, dst...), host...), mustHex(typ)...)
		return append(b, payload...)
	}
	arp := func(op byte, target netip.Addr) []byte {
		b := mustHex("0001080006040001020000000099c000020a000000000000")
		b[7] = op
		return append(b, target.AsSlice()...)
	}
	ns := func(target netip.Addr) []byte {
		body := append(make([]byte, 8), target.AsSlice()...)
		body[0] = 135
		return vrrp6Packet(ip("fe80::99"), ip("ff02::1:ffa0:1"), 58, append(body, mustHex("0101020000000099")...), 2)
	}
	bcast := mustHex("ffffffffffff")
	for _, x := range []struct {
		name    string
		in      vmRun
		verdict int32
		toHost  bool
	}{
		{"for the virtual MAC", vmRun{frame: frame(mac, "0800", make([]byte, 40))}, -1, true},
		{"short frame for it", vmRun{frame: frame(mac, "0800", nil)}, -1, true},
		{"for the interface", vmRun{frame: frame(bia, "0800", make([]byte, 40))}, -1, false},
		{"one byte off", vmRun{frame: frame(mustHex("00000c9ff002"), "0800", make([]byte, 40))}, -1, false},
		{"on a VLAN", vmRun{frame: frame(mac, "0800", make([]byte, 40)), vlanPresent: true}, -1, false},
		{"ARP request for the address", vmRun{frame: frame(bcast, "0806", arp(1, v4))}, 2, false},
		{"the same to the virtual MAC", vmRun{frame: frame(mac, "0806", arp(1, v4))}, 2, false},
		{"ARP request for another", vmRun{frame: frame(bcast, "0806", arp(1, ip("192.0.2.1")))}, -1, false},
		{"ARP reply", vmRun{frame: frame(mac, "0806", arp(2, v4))}, -1, true},
		{"NS for the address", vmRun{frame: frame(mustHex("3333ff0000fe"), "86dd", ns(v6))}, 2, false},
		{"NS for the link-local one", vmRun{frame: frame(mac, "86dd", ns(ll))}, 2, false},
		{"NS for another", vmRun{frame: frame(mustHex("3333ff0000fe"), "86dd", ns(ip("2001:db8::ff")))}, -1, false},
		{"IPv6 for the virtual MAC", vmRun{frame: frame(mac, "86dd", vrrp6Packet(ip("fe80::99"), v6, 17, make([]byte, 40), 6))}, -1, true},
	} {
		x.in.tc = true
		res, err := (&bpfVM{}).runProg(code, x.in)
		if err != nil || int32(res.verdict) != x.verdict || res.toHost != x.toHost {
			t.Errorf("%s: verdict %d, to host %v, %v", x.name, int32(res.verdict), res.toHost, err)
		}
	}

	// and the answers to what the program drops
	dst, p, ok := arpAnswer(frame(bcast, "0806", arp(1, v4)), []netip.Addr{v4}, mac)
	if !ok || !bytes.Equal(dst, host) || hex.EncodeToString(p) != "000108000604000200000c9ff001c00002fe020000000099c000020a" {
		t.Errorf("ARP answer to %x: %x %v", dst, p, ok)
	}
	if _, _, ok := arpAnswer(frame(bcast, "0806", arp(1, ip("192.0.2.1"))), []netip.Addr{v4}, mac); ok {
		t.Error("answered for another address")
	}
	dst, p, ok = ndAnswer(frame(mac, "86dd", ns(ll)), []netip.Addr{ll}, mac)
	if !ok || !bytes.Equal(dst, host) || p[40] != 136 || p[44] != 0xe0 || !bytes.Equal(p[48:64], ll.AsSlice()) || !bytes.Equal(p[66:72], mac) ||
		vrrp6Checksum(ll, ip("fe80::99"), 58, p[40:]) != 0 {
		t.Errorf("neighbour advertisement %x %v", p, ok)
	}
}

// ---------------------------------------------------------------- configuration

const hsrpConf = `router-id 192.0.2.1
key chain HK
 key 1
  key-string abc
!
interface eth0
 ip address 192.0.2.1/24
 ipv6 address 2001:db8:1::1/64
!
interface eth1
 ip address 198.51.100.1/24
!
track 1 interface eth1 line-protocol
!
`

func TestHSRPIOS(t *testing.T) {
	c, err := parseIOS(hsrpConf + `interface eth0
 standby delay minimum 30 reload 60
 standby version 2
 standby ip 192.0.2.250
 standby 1 ip 192.0.2.254
 standby 1 ip 192.0.2.253 secondary
 standby 1 timers msec 250 msec 750
 standby 1 priority 150
 standby 1 preempt delay minimum 30 reload 90 sync 20
 standby 1 authentication md5 key-string S3cret timeout 60
 standby 1 name LAN
 standby 1 track 1 decrement 60
 standby 2 ip
 standby 2 authentication md5 key-chain HK
 standby 2 track 1 shutdown
 standby 2 timers 1 4
 standby 4000 ipv6 autoconfig
 standby 4000 ipv6 2001:db8:1::fe/64
 standby 4000 preempt
 standby 4000 priority 0
 standby 4001 ipv6 fe80::1
 standby 4001 follow LAN
 standby 4001 mac-address 0200.0000.0001
interface eth1
 standby use-bia
 standby 1 ip 198.51.100.254
 standby 1 authentication secret
 standby 1 track 1
`)
	if err != nil {
		t.Fatal(err)
	}
	p := func(n int) *int { return &n }
	want := []HSRPGroup{
		{Interface: "eth0", ID: 0, Family: "ipv4", Address: "192.0.2.250"},
		{Interface: "eth0", ID: 1, Family: "ipv4", Address: "192.0.2.254", Secondary: []string{"192.0.2.253"}, HelloMS: 250, HoldMS: 750, Priority: p(150),
			Preempt: true, DelayMin: 30, DelayReload: 90, DelaySync: 20, AuthKey: "S3cret", AuthTimeout: 60, Name: "LAN", Tracks: []HSRPTrack{{Track: 1, Decrement: 60}}},
		{Interface: "eth0", ID: 2, Family: "ipv4", AuthChain: "HK", Tracks: []HSRPTrack{{Track: 1, Shutdown: true}}, HelloMS: 1000, HoldMS: 4000},
		{Interface: "eth0", ID: 4000, Family: "ipv6", Secondary: []string{"2001:db8:1::fe"}, Preempt: true, Priority: p(0)},
		{Interface: "eth0", ID: 4001, Family: "ipv6", Address: "fe80::1", Follow: "LAN", MAC: "02:00:00:00:00:01"},
		{Interface: "eth1", ID: 1, Family: "ipv4", Address: "198.51.100.254", AuthText: "secret", Tracks: []HSRPTrack{{Track: 1}}},
	}
	if !reflect.DeepEqual(c.HSRP, want) {
		t.Fatalf("got  %+v\nwant %+v", c.HSRP, want)
	}
	text := renderIOS(c)
	got, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(got, c) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	wantLines(t, text, " standby delay minimum 30 reload 60", " standby version 2", " standby 0 ip 192.0.2.250", " standby 1 timers msec 250 msec 750",
		" standby 1 preempt delay minimum 30 reload 90 sync 20", " standby 2 ip\n", " standby 4001 mac-address 0200.0000.0001", " standby use-bia",
		" standby 1 authentication text secret", " standby 1 track 1\n")
	if r := redactIOS(text); strings.Contains(r, "S3cret") || !strings.Contains(r, "timeout 60") {
		t.Errorf("redacted:\n%s", r)
	}
	// the addresses and MACs IOS derives
	if a := c.HSRP[3].primary(true); a != ip("fe80::5:73ff:fea0:fa0") {
		t.Errorf("autoconfig %s", a)
	}
	for _, x := range []struct {
		g    HSRPGroup
		v2   bool
		want string
	}{{HSRPGroup{ID: 7, Family: "ipv4"}, false, "00000c07ac07"}, {HSRPGroup{ID: 0x123, Family: "ipv4"}, true, "00000c9ff123"},
		{HSRPGroup{ID: 0x123, Family: "ipv6"}, true, "000573a00123"}, {want[4], true, "020000000001"}} {
		if m := x.g.vmac(x.v2); hex.EncodeToString(m[:]) != x.want {
			t.Errorf("virtual MAC %x, want %s", m, x.want)
		}
	}
}

func TestHSRPValidation(t *testing.T) {
	for name, body := range map[string]string{
		"group 256 in version 1": " standby 256 ip 192.0.2.4\n",
		"IPv6 in version 1":      " standby 1 ipv6 autoconfig\n",
		"interface address":      " standby 1 ip 192.0.2.1\n",
		"used twice":             " standby 1 ip 192.0.2.4\n standby 2 ip 192.0.2.4\n",
		"used by VRRP":           " vrrp 1 address-family ipv4\n  address 192.0.2.4\n standby 1 ip 192.0.2.4\n",
		"two families":           " standby version 2\n standby 1 ip 192.0.2.4\n standby 1 ipv6 autoconfig\n",
		"unknown track":          " standby 1 track 9\n",
		"hold below hello":       " standby 1 timers 5 4\n",
		"long text":              " standby 1 authentication text 123456789\n",
		"follows itself":         " standby 1 name A\n standby 1 follow A\n",
		"name twice":             " standby 1 name A\n standby 2 name A\n",
		"multicast MAC":          " standby 1 mac-address 0100.0000.0001\n",
	} {
		if _, err := parseIOS(hsrpConf + "interface eth0\n" + body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// lines in any order: a group without its address, or whose subnet is missing, waits
	for _, body := range []string{" standby 1 priority 110\n", " standby 1 ip 203.0.113.1\n", " standby 1 follow NOBODY\n"} {
		if _, err := parseIOS(hsrpConf + "interface eth0\n" + body); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
}

func TestVRRPv2Config(t *testing.T) {
	conf := vrrpBase + "fhrp version vrrp v2\ninterface eth0\n vrrp 1 address-family ipv4\n  address 192.0.2.254\n  timers advertise 2000\n vrrp 1 address-family ipv6\n  address 2001:db8:1::fe\n  timers advertise 500\n"
	c, err := parseIOS(conf)
	if err != nil || c.VRRPVersion != 2 || !vrrpV2(c, &c.VRRP[0]) || vrrpV2(c, &c.VRRP[1]) {
		t.Fatalf("%v %+v", err, c)
	}
	text := renderIOS(c)
	if got, err := parseIOS(text); err != nil || !reflect.DeepEqual(got, c) || !strings.Contains(text, "fhrp version vrrp v2") {
		t.Fatalf("round trip %v\n%s", err, text)
	}
	if _, err := parseIOS(strings.Replace(conf, "2000", "1500", 1)); err == nil {
		t.Error("accepted 1500 ms")
	}
	if c, err := parseIOS(strings.Replace(conf, "vrrp v2", "vrrp v3", 1)); err != nil || c.VRRPVersion != 0 {
		t.Errorf("v3 is the default: %v", err)
	}
}

// ---------------------------------------------------------------- manager and CLI

func TestHSRPManager(t *testing.T) {
	parse := func(body string) *Config {
		t.Helper()
		c, err := parseIOS(hsrpConf + "interface eth0\n standby version 2\n" + body)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	var mu sync.Mutex
	starts := map[string]int{}
	m := newHSRPManager(context.Background(), nil)
	m.serve = func(ctx context.Context, r *hsrpRun) error {
		mu.Lock()
		starts[r.cfg.Load().key()]++
		mu.Unlock()
		r.took(&m.ha, r.cfg.Load().syncName())
		r.publish(hsrpActive, "", nil)
		<-ctx.Done()
		r.gave(&m.ha, r.cfg.Load().syncName())
		return nil
	}
	var hooks []string
	m.ha.onTransition = func(g string, master bool) {
		mu.Lock()
		defer mu.Unlock()
		hooks = append(hooks, g+map[bool]string{true: "+", false: "-"}[master])
	}
	started := func(k string, n int) {
		t.Helper()
		for i := 0; ; i++ {
			mu.Lock()
			got := starts[k]
			mu.Unlock()
			if got == n {
				return
			}
			if i > 2000 {
				t.Fatalf("%s started %d times, want %d", k, got, n)
			}
			time.Sleep(time.Millisecond)
		}
	}
	base := " standby 1 ip 192.0.2.254\n standby 1 name LAN\n"
	m.configure(parse(base + " standby 1 authentication md5 key-string old\n standby 3 priority 7\n"))
	started("eth0/1", 1)
	for i := 0; !m.groupMaster("LAN"); i++ {
		if i > 2000 {
			t.Fatal("LAN is not active")
		}
		time.Sleep(time.Millisecond)
	}
	if m.groupMaster("WAN") || !m.groupMaster("") {
		t.Error("groupMaster")
	}
	if s := m.status(""); len(s) != 2 || s[1].State != "Init" || s[1].Reason != "no virtual IP address" || s[1].Priority != 7 {
		t.Errorf("%+v", s)
	}
	// in place, with the old key accepted for a while
	m.configure(parse(base + " standby 1 priority 120\n standby 1 authentication md5 key-string new timeout 60\n"))
	m.mu.Lock()
	r := m.groups["eth0/1"]
	m.mu.Unlock()
	now := time.Now()
	for _, x := range []struct {
		s    hsrpSigner
		at   time.Time
		want bool
	}{{hsrpSigner{md5: true, key: "new"}, now, true}, {hsrpSigner{md5: true, key: "old"}, now, true}, {hsrpSigner{md5: true, key: "old"}, now.Add(2 * time.Minute), false},
		{hsrpSigner{md5: true, key: "other"}, now, false}, {hsrpSigner{text: "cisco"}, now, false}} {
		b := hsrpTestMsg(true).encode(x.s)
		d, _ := decodeHSRP(b, true)
		if got := r.authentic(x.at, &d, b); got != x.want {
			t.Errorf("%+v: %v", x.s, got)
		}
	}
	started("eth0/1", 1)
	// another address restarts the group
	m.configure(parse(" standby 1 ip 192.0.2.253\n standby 1 name LAN\n"))
	started("eth0/1", 2)
	b := hsrpTestMsg(true).encode(hsrpSigner{md5: true, key: "x"})
	d, _ := decodeHSRP(b, true)
	m.mu.Lock()
	r = m.groups["eth0/1"]
	m.mu.Unlock()
	if r.authentic(now, &d, b) {
		t.Error("a group with text authentication accepted MD5")
	}
	m.stop()
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(hooks, " ") != "LAN+ LAN- LAN+ LAN-" {
		t.Errorf("hooks %v", hooks)
	}
}

func TestCLIShowStandby(t *testing.T) {
	rows := []HSRPStatus{
		{Interface: "eth0", ID: 1, Family: "ipv4", VRF: "blue", Version: 2, State: "Active", Address: "192.0.2.254", Secondary: []string{"192.0.2.253"}, Priority: 150,
			EffectivePriority: 90, Preempt: true, DelayMin: 30, HelloMS: 250, HoldMS: 1000, NextHelloMS: 120, Auth: "md5 key-string", MAC: "00:00:0c:9f:f0:01", VirtualMAC: true,
			Active: &HSRPPeerStatus{Address: "192.0.2.1", Local: true, Priority: 90}, Standby: &HSRPPeerStatus{Address: "192.0.2.2", Priority: 80, ExpiresMS: 700},
			Name: "LAN", Tracks: []HSRPTrackStatus{{Track: 1, Decrement: 60}, {Track: 2, Shutdown: true, Up: true}}},
		{Interface: "eth1", ID: 0, Family: "ipv4", VRF: "default", Version: 1, State: "Learn", Priority: 100, EffectivePriority: 100, HelloMS: 3000, HoldMS: 10000,
			Auth: "text", Name: "hsrp-eth1-0"},
	}
	c, out := newStatusCLI(t, map[string]any{"/api/hsrp": rows, "/api/redundancy": RedundancyStatus{HSRP: []VRRPStatus{rows[0].vrrp()}}})
	wantLines(t, cliRun(t, c, out, "show standby brief"), "Interface", "eth0", "Active", "local", "192.0.2.2", "192.0.2.254", "Learn", "unknown")
	wantLines(t, cliRun(t, c, out, "show standby"), "eth0 - Group 1 (version 2)", "State is Active", "Virtual IP address is 192.0.2.254", "Secondary virtual IP address 192.0.2.253",
		"Virtual MAC address is 0000.0c9f.f001 (MAC In Use)", "Hello time 250 msec, hold time 1 sec", "Authentication MD5, key-string", "Preemption enabled, delay min 30 secs",
		"Active router is local", "Standby router is 192.0.2.2, priority 80 (expires in 0.700 sec)", "Priority 90 (configured 150)", "Track object 1 state Down decrement 60",
		"Track object 2 state Up shutdown", `Group name is "LAN"`, "eth1 - Group 0", `Group name is "hsrp-eth1-0" (default)`)
	if got := cliRun(t, c, out, "show standby eth1 0 brief"); strings.Contains(got, "192.0.2.254") || !strings.Contains(got, "Learn") {
		t.Error(got)
	}
	wantLines(t, cliRun(t, c, out, "show redundancy"), "HSRP:", "ACTIVE", "LAN")
}

func TestHSRPKeepsPortInKernelOnVPP(t *testing.T) {
	c, err := parseIOS([]byte("router-id 192.0.2.1\ndataplane vpp\n port eth1 af-packet veth1\n port eth2 af-packet veth2\ninterface eth1\n ip address 192.0.2.1/24\n standby 1 ip 192.0.2.254\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m := vppPortModes(c); m["eth1"] != "HSRP" || m["eth2"] != "" {
		t.Fatalf("port modes %v", m)
	}
}

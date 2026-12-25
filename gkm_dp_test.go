package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// gkmFakeOps is the system under a member's data path: what gkmDP told it, in order, and
// what the kernel's IPsec would do with a packet.
type gkmFakeOps struct {
	f    *fakePorts
	next int
	als  map[string]string
	sas  map[string]espSA // by destination and SPI
	pols map[string][]byte
	log  []string
	fail string // the call that fails: a prefix of its log line
}

func (o *gkmFakeOps) note(format string, a ...any) error {
	s := fmt.Sprintf(format, a...)
	o.log = append(o.log, s)
	if o.fail != "" && strings.HasPrefix(s, o.fail) {
		return errors.New("refused")
	}
	return nil
}

func (o *gkmFakeOps) ip(args ...string) error {
	s := strings.Join(args, " ")
	if err := o.note("ip %s", s); err != nil {
		return err
	}
	switch {
	case strings.HasPrefix(s, "link add "):
		o.next++
		o.f.ifs[args[2]] = 100 + o.next
	case strings.HasPrefix(s, "link del "):
		delete(o.f.ifs, args[2])
		delete(o.als, args[2])
		for k := range o.f.on {
			if k.port == args[2] {
				delete(o.f.on, k)
			}
		}
	case strings.Contains(s, " alias "):
		o.als[args[2]] = args[4]
	}
	return nil
}
func (o *gkmFakeOps) sysctl(path, val string) error { return nil }
func (o *gkmFakeOps) mac(dev string) ([6]byte, error) {
	return [6]byte{2, 0x47, 0, 0, 0, 1}, nil
}
func (o *gkmFakeOps) mtu(string) int          { return 1500 }
func (o *gkmFakeOps) alias(dev string) string { return o.als[dev] }
func (o *gkmFakeOps) addSA(s espSA) error {
	if err := o.note("sa add %s %08x", s.Dst, s.SPI); err != nil {
		return err
	}
	k := fmt.Sprint(s.Dst, s.SPI)
	if _, ok := o.sas[k]; ok {
		return errors.New("exists")
	}
	o.sas[k] = s
	return nil
}
func (o *gkmFakeOps) delSA(dst netip.Addr, spi uint32) error {
	delete(o.sas, fmt.Sprint(dst, spi))
	return o.note("sa del %s %08x", dst, spi)
}
func (o *gkmFakeOps) policy(del bool, b []byte) error {
	if del {
		delete(o.pols, gkmPolicyKey(b))
	} else {
		o.pols[gkmPolicyKey(b)] = b
	}
	return o.note("policy %v", del)
}
func (o *gkmFakeOps) nft(string) error { return nil }
func (o *gkmFakeOps) close()           {}

// spi is the SA of the policy that takes a packet leaving the group device; 0 is a block.
func (o *gkmFakeOps) spi(t *testing.T, p []byte) uint32 {
	t.Helper()
	best, spi := uint32(1<<32-1), uint32(0)
	sport, dport := uint16(0), uint16(0)
	if binary.BigEndian.Uint16(p[6:])&0x1fff == 0 && (p[9] == protoTCP || p[9] == protoUDP) {
		sport, dport = binary.BigEndian.Uint16(p[20:]), binary.BigEndian.Uint16(p[22:])
	}
	in := func(net, a []byte, bits byte) bool {
		n := netip.AddrFrom4([4]byte(net[:4]))
		return netip.PrefixFrom(n, int(bits)).Contains(netip.AddrFrom4([4]byte(a)))
	}
	for _, b := range o.pols {
		prio := binary.NativeEndian.Uint32(b[152:])
		if b[160] != xfrmPolicyOut || prio >= best || !in(b, p[16:20], b[42]) || !in(b[16:], p[12:16], b[43]) || b[44] != 0 && b[44] != p[9] ||
			dport&binary.BigEndian.Uint16(b[34:]) != binary.BigEndian.Uint16(b[32:]) || sport&binary.BigEndian.Uint16(b[38:]) != binary.BigEndian.Uint16(b[36:]) {
			continue
		}
		best, spi = prio, 0
		if b[161] != xfrmActionBlock {
			spi = binary.BigEndian.Uint32(b[xfrmPolInfoLen+4+16:])
		}
	}
	return spi
}

// gkmRig is a member with one outside interface, eth0.
type gkmRig struct {
	t   *testing.T
	f   *fakePorts
	ops *gkmFakeOps
	dp  *gkmDP
	nft []string
	now time.Time
}

func newGKMRig(t *testing.T) *gkmRig {
	r := &gkmRig{t: t, f: newFakePorts(t, "eth0", "lan"), now: time.Unix(1e9, 0)}
	r.ops = &gkmFakeOps{f: r.f, als: map[string]string{}, sas: map[string]espSA{}, pols: map[string][]byte{}}
	sh := &gkmShield{load: func(s string) error { r.nft = append(r.nft, s); return r.ops.note("nft") }}
	if err := sh.set([]string{"eth0"}, true); err != nil {
		t.Fatal(err)
	}
	r.dp = newGKMDP(r.ops, r.f, sh, func() time.Time { return r.now })
	return r
}

func (r *gkmRig) set(c gkmPortConf) {
	r.t.Helper()
	if err := r.dp.set(map[string]gkmPortConf{"eth0": c}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *gkmRig) stats() [gkmStatCount]uint64 {
	c, _, _ := r.dp.counters("eth0")
	return c
}

func (r *gkmRig) run(prog, port string, in vmRun) vmResult {
	r.t.Helper()
	for k, p := range r.f.on {
		if k.port == port && k.name == prog {
			in.tc, in.ifindex = true, r.f.ifs[port]
			res, err := r.f.vm.runProg(p.code, in)
			if err != nil {
				r.t.Fatalf("%s: %v", prog, err)
			}
			return res
		}
	}
	r.t.Fatalf("%s is not on %s: %v", prog, port, r.f.attached())
	return vmResult{}
}

// send is a packet on its way out of eth0; what gets on the wire is returned. iif 0 is a
// packet of the router itself.
func (r *gkmRig) send(frame []byte, iif int) (wire [][]byte) {
	r.t.Helper()
	res := r.run("bgkm_tx", "eth0", vmRun{frame: frame, iif: iif, mark: 0x1234, prio: 7})
	switch int32(res.verdict) {
	case tcActUnspec:
		if !bytes.Equal(res.frame, frame) {
			r.t.Fatal("a packet that is let through was changed")
		}
		return [][]byte{frame}
	case tcActShot:
		return nil
	}
	gkm := r.f.ifs["gkm0"]
	for steps, todo := 0, []vmResult{res}; len(todo) > 0; steps++ {
		in := todo[0]
		todo = todo[1:]
		if in.redirect != gkm || !in.ingress || steps > 100 {
			r.t.Fatalf("redirected to %d", in.redirect)
		}
		p := bytes.Clone(in.frame)
		if !bytes.Equal(p[:6], []byte{2, 0x47, 0, 0, 0, 1}) {
			r.t.Fatal("not a frame for the group device")
		}
		if ipSum(p[14:34]) != 0 {
			r.t.Fatal("wrong checksum on the group device")
		}
		p[14+8]-- // the kernel forwards it
		fixIPSum(p[14:])
		frames := [][]byte{p}
		if in.mark>>24 == gkmMarkFrag>>24 {
			frames = fragment(p, gkmInnerMTU(1500))
		} else if spi := r.ops.spi(r.t, p[14:]); spi == 0 {
			continue // the policy blocks it
		} else {
			a, b := gkmAddrs(0)
			if _, ok := r.ops.sas[fmt.Sprint(b, spi)]; !ok {
				r.t.Fatalf("no outbound SA %08x", spi)
			}
			frames[0] = gkmTestESP(p[:14], a, b, spi, p[14:])
		}
		for _, f := range frames {
			res := r.run("bgkm_enc", "gkm0", vmRun{frame: f, iif: gkm, mark: in.mark, prio: 1})
			if int32(res.verdict) != tcActRedirect {
				r.t.Fatalf("verdict %d behind IPsec", int32(res.verdict))
			}
			if res.redirect == gkm {
				todo = append(todo, res)
				continue
			}
			if res.redirect != r.f.ifs["eth0"] || res.ingress || res.mark != 0x1234 || res.prio != 7 {
				r.t.Fatalf("sent to %d with mark %#x and priority %d", res.redirect, res.mark, res.prio)
			}
			last := r.run("bgkm_tx", "eth0", vmRun{frame: res.frame, iif: gkm, mark: res.mark})
			if int32(last.verdict) != tcActUnspec {
				r.t.Fatal("ESP of the group device does not get out")
			}
			wire = append(wire, last.frame)
		}
	}
	return wire
}

// receive is a frame from the wire; what the router gets of it is returned.
func (r *gkmRig) receive(frame []byte) []byte {
	r.t.Helper()
	res := r.run("bgkm_rx", "eth0", vmRun{frame: frame})
	if int32(res.verdict) != tcActUnspec {
		return nil
	}
	in, _ := gkmAddrs(0)
	ip := res.frame[14:]
	if netip.AddrFrom4([4]byte(ip[16:20])) != in {
		if !bytes.Equal(res.frame, frame) {
			r.t.Fatal("changed")
		}
		return res.frame
	}
	if ipSum(ip[:20]) != 0 {
		r.t.Fatal("wrong checksum of ESP for the kernel")
	}
	spi := binary.BigEndian.Uint32(ip[20:])
	if _, ok := r.ops.sas[fmt.Sprint(in, spi)]; !ok {
		return nil
	}
	x := make([]byte, 28)
	binary.NativeEndian.PutUint32(x, gkmReqid)
	clear := append(bytes.Clone(frame[:14]), ip[28:]...)
	res = r.run("bgkm_rx", "eth0", vmRun{frame: clear, xfrm: x, tcIndex: res.tcIndex})
	if int32(res.verdict) != tcActUnspec {
		return nil
	}
	return res.frame
}

func ipSum(h []byte) uint16 {
	s := uint32(0)
	for i := 0; i < 20; i += 2 {
		s += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func fixIPSum(h []byte) {
	h[10], h[11] = 0, 0
	binary.BigEndian.PutUint16(h[10:], ipSum(h))
}

func gkmTestIP(eth []byte, src, dst string, proto byte, frag uint16, body []byte) []byte {
	h := make([]byte, 20)
	h[0], h[8], h[9] = 0x45, 63, proto
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(body)))
	binary.BigEndian.PutUint16(h[6:], frag)
	copy(h[12:], netip.MustParseAddr(src).AsSlice())
	copy(h[16:], netip.MustParseAddr(dst).AsSlice())
	fixIPSum(h)
	if eth == nil {
		eth = mustHex("0200000000aa0200000000bb0800")
	}
	return slices.Concat(eth, h, body)
}

// gkmTestESP is ESP without its encryption: SPI, sequence number, the packet.
func gkmTestESP(eth []byte, src, dst netip.Addr, spi uint32, inner []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, spi)
	return gkmTestIP(eth, src.String(), dst.String(), protoESP, 0, append(binary.BigEndian.AppendUint32(b, 1), inner...))
}

func fragment(p []byte, mtu int) (out [][]byte) {
	body := p[34:]
	step := (mtu - 20) &^ 7
	for at := 0; at < len(body); at += step {
		end, more := min(at+step, len(body)), uint16(0x2000)
		if end == len(body) {
			more = 0
		}
		f := append(bytes.Clone(p[:34]), body[at:end]...)
		binary.BigEndian.PutUint16(f[16:], uint16(20+end-at))
		binary.BigEndian.PutUint16(f[20:], more|uint16(at/8))
		fixIPSum(f[14:])
		out = append(out, f)
	}
	return out
}

func portsBody(s, d uint16, n int) []byte {
	b := binary.BigEndian.AppendUint16(nil, s)
	return append(binary.BigEndian.AppendUint16(b, d), make([]byte, n)...)
}

func gkmRigTEK(r *gkmRig, n int) gkmTEK {
	key := func(c byte) secretBytes { return bytes.Repeat([]byte{c + byte(n)}, 32) }
	return gkmTEK{SPI: 0x11000000 + uint32(n), Suite: ikeSuite{Encr: ikeEncr{encrAESCBC, 256}, Integ: integSHA256},
		Encr: key(1), Integ: key(101), Expires: time.Unix(1e9+3600, 0)}
}

// gkmRigConf is SSH in clear, 10/8 to 10/8 encrypted, the rest in clear.
func gkmRigConf(r *gkmRig, use int, keys ...int) (c gkmPortConf) {
	c.Own = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	ten := netip.MustParsePrefix("10.0.0.0/8")
	c.Items = []gkmItem{
		{Box: cmapBox{Local: any4, Remote: any4, Proto: protoTCP, RPort: 22}},
		{Box: cmapBox{Local: any4, Remote: any4, Proto: protoTCP, LPort: 22}},
		{Box: cmapBox{Local: ten, Remote: ten}, Act: gkmEncrypt},
	}
	for _, n := range keys {
		c.Keys = append(c.Keys, gkmRigTEK(r, n))
	}
	if use > 0 {
		c.Flows = []gkmFlow{{c.Items[2].Box, gkmRigTEK(r, use).SPI}}
	}
	return c
}

func TestGKMDataPath(t *testing.T) {
	a, b := newGKMRig(t), newGKMRig(t)
	a.set(gkmRigConf(a, 1, 1))
	b.set(gkmRigConf(b, 1, 1))
	pkt := gkmTestIP(nil, "10.1.0.5", "10.2.0.5", protoUDP, 0, portsBody(1000, 2000, 100))
	wire := a.send(pkt, 11)
	if len(wire) != 1 {
		t.Fatalf("%d packets sent", len(wire))
	}
	w := wire[0]
	if w[23] != protoESP || !bytes.Equal(w[:14], pkt[:14]) || !bytes.Equal(w[26:34], pkt[26:34]) || ipSum(w[14:34]) != 0 {
		t.Fatalf("header not preserved: %x", w[:34])
	}
	if got := b.receive(w); !bytes.Equal(got, pkt) {
		t.Fatalf("received %x\nsent %x", got, pkt)
	}
	if s := b.stats(); s[gkmStatDecrypt] != 1 {
		t.Fatalf("counters %v", s)
	}

	// what the policy leaves in clear, both ways
	ssh := gkmTestIP(nil, "10.1.0.5", "10.2.0.5", protoTCP, 0, portsBody(1000, 22, 40))
	if w := a.send(ssh, 11); len(w) != 1 || w[0][23] != protoTCP || b.receive(w[0]) == nil {
		t.Fatal("an exception does not pass")
	}
	arp := append(mustHex("ffffffffffff0200000000bb0806"), make([]byte, 28)...)
	if w := a.send(arp, 0); len(w) != 1 || b.receive(arp) == nil {
		t.Fatal("ARP does not pass")
	}

	// large packets: fragments first, each of which is ESP by itself and fits
	big := gkmTestIP(nil, "10.1.0.5", "10.2.0.5", protoUDP, 0, portsBody(1000, 2000, 3000))
	wire = a.send(big, 11)
	if len(wire) != 3 {
		t.Fatalf("%d fragments", len(wire))
	}
	got := 0
	for i, w := range wire {
		p := b.receive(w)
		if w[23] != protoESP || binary.BigEndian.Uint16(w[20:])&0x3fff != 0 || p == nil {
			t.Fatalf("fragment %d", i)
		}
		got += len(p) - 34
		if (len(p)-14+2+15)&^15+20+8+16+32 > 1500 {
			t.Fatalf("a fragment of %d octets does not fit", len(p)-14)
		}
	}
	if got != 3004 {
		t.Fatalf("%d octets", got)
	}
	// with DF it goes to the kernel, which answers with ICMP: not in fragments
	binary.BigEndian.PutUint16(big[20:], 0x4000)
	fixIPSum(big[14:])
	if res := a.run("bgkm_tx", "eth0", vmRun{frame: big, iif: 11}); res.mark>>24 != gkmMark>>24 {
		t.Fatalf("mark %#x", res.mark)
	}

	// arriving in clear what should be encrypted: dropped, later fragments too
	drop := func(what string, frame []byte, stat int) {
		t.Helper()
		before := b.stats()[stat]
		if b.receive(frame) != nil {
			t.Fatalf("%s: let in", what)
		}
		if b.stats()[stat] != before+1 {
			t.Fatalf("%s: counters %v", what, b.stats())
		}
	}
	drop("clear", pkt, gkmStatClearIn)
	drop("clear fragment", gkmTestIP(nil, "10.1.0.5", "10.2.0.5", protoTCP, 100, make([]byte, 80)), gkmStatClearIn)
	drop("unknown SPI", gkmTestESP(nil, netip.MustParseAddr("10.1.0.5"), netip.MustParseAddr("10.2.0.5"), 0x999, pkt[14:]), gkmStatUnknownSPI)

	// a member that writes other addresses outside than inside, or sends what the policy
	// does not cover
	lie := bytes.Clone(w)
	copy(lie[26:], []byte{10, 9, 9, 9})
	fixIPSum(lie[14:])
	drop("other outer address", lie, gkmStatOuter)
	odd := gkmTestIP(nil, "198.51.100.1", "10.2.0.5", protoUDP, 0, portsBody(1, 2, 10))
	odd = gkmTestESP(nil, netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("10.2.0.5"), 0x11000001, odd[14:])
	drop("a policy that does not cover it", odd, gkmStatSelectorIn)

	// nobody outside can use the kernel's inner address
	if b.receive(gkmTestESP(nil, netip.MustParseAddr("10.1.0.5"), netip.MustParseAddr("240.71.0.1"), 0x11000001, pkt[14:])) != nil {
		t.Fatal("240.71.0.1 from outside")
	}

	// multicast has no header preservation here
	mc := gkmTestIP(nil, "10.1.0.5", "239.1.1.1", protoUDP, 0, portsBody(1, 2, 10))
	c := gkmRigConf(a, 1, 1)
	c.Items = append(c.Items, gkmItem{Box: cmapBox{Local: any4, Remote: netip.MustParsePrefix("239.0.0.0/8")}, Act: gkmEncrypt})
	a.set(c)
	if a.send(mc, 11) != nil || a.stats()[gkmStatMulticast] != 1 {
		t.Fatalf("multicast: %v", a.stats())
	}
}

// Every fragment of an ESP packet that somebody on the way fragmented goes to the kernel's
// address, although only the first says which SA it belongs to.
func TestGKMFragmentsOfESP(t *testing.T) {
	a, b := newGKMRig(t), newGKMRig(t)
	a.set(gkmRigConf(a, 1, 1))
	b.set(gkmRigConf(b, 1, 1))
	w := a.send(gkmTestIP(nil, "10.1.0.5", "10.2.0.5", protoUDP, 0, portsBody(1, 2, 1000)), 11)
	for i, f := range fragment(w[0], 400) {
		res := b.run("bgkm_rx", "eth0", vmRun{frame: f})
		if int32(res.verdict) != tcActUnspec || !bytes.Equal(res.frame[30:34], []byte{240, 71, 0, 1}) || ipSum(res.frame[14:34]) != 0 {
			t.Fatalf("fragment %d: %d %x", i, int32(res.verdict), res.frame[14:34])
		}
	}
	// ESP between addresses that the group does not protect is somebody else's
	for i, f := range fragment(gkmTestESP(nil, netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("192.0.2.1"), 5, make([]byte, 900)), 400) {
		if b.receive(f) == nil {
			t.Fatalf("fragment %d of other ESP", i)
		}
	}
}

// Without a key nothing that is protected leaves or gets in, in any state; with "no
// activate" it does.
func TestGKMWithoutKey(t *testing.T) {
	r := newGKMRig(t)
	protected := gkmTestIP(nil, "10.1.0.5", "10.2.0.5", protoUDP, 0, portsBody(1000, 2000, 100))
	other := gkmTestIP(nil, "10.1.0.5", "198.51.100.7", protoUDP, 0, portsBody(1000, 2000, 100))
	ike := gkmTestIP(nil, "192.0.2.1", "198.51.100.7", protoUDP, 0, portsBody(gkmUDPPort, gkmUDPPort, 100))
	ikeIn := gkmTestIP(nil, "198.51.100.7", "192.0.2.1", protoUDP, 0, portsBody(gkmUDPPort, gkmUDPPort, 100))
	ospf := gkmTestIP(nil, "192.0.2.1", "224.0.0.5", 89, 0, make([]byte, 40))
	mgmt := cmapBox{Local: any4, Remote: any4, Proto: protoTCP, LPort: 22}
	ssh := gkmTestIP(nil, "192.0.2.1", "198.51.100.7", protoTCP, 0, portsBody(22, 4000, 40))

	port := gkmPlanPort{Iface: "eth0", Except: []cmapBox{mgmt}}
	own := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	known := gkmKeys{Known: true, Items: gkmRigConf(r, 0).Items}
	for _, x := range []struct {
		name            string
		open            bool
		problem         string
		k               gkmKeys
		protected, rest bool
	}{
		{"not registered", false, "", gkmKeys{}, false, false},
		{"does not work", false, "x", gkmKeys{}, false, false},
		{"expired", false, "", known, false, true},
		{"open, not registered", true, "", gkmKeys{}, true, true},
		{"open, expired", true, "", known, true, true},
	} {
		p := port
		p.Open, p.Problem = x.open, x.problem
		c := p.conf(x.k, own)
		r.set(c)
		for _, y := range []struct {
			what  string
			frame []byte
			iif   int
			want  bool
		}{{"protected", protected, 11, x.protected}, {"the router's own protected", protected, 0, x.protected}, {"other traffic", other, 11, x.rest},
			{"key exchange", ike, 0, true}} {
			if got := r.send(y.frame, y.iif) != nil; got != y.want {
				t.Errorf("%s: %s leaves: %v", x.name, y.what, got)
			}
		}
		if got := r.receive(protected) != nil; got != x.protected {
			t.Errorf("%s: protected traffic gets in: %v", x.name, got)
		}
		if r.receive(ikeIn) == nil {
			t.Errorf("%s: no key exchange", x.name)
		}
		if r.send(ospf, 0) == nil || r.send(ssh, 0) == nil {
			t.Errorf("%s: the router's own protocols and exceptions do not pass", x.name)
		}
	}
}

// At a change of keys what may arrive comes first, and what is not needed stays a moment.
func TestGKMDataPathRekey(t *testing.T) {
	r, old, new := newGKMRig(t), newGKMRig(t), newGKMRig(t)
	pkt := gkmTestIP(nil, "10.1.0.5", "10.2.0.5", protoUDP, 0, portsBody(1000, 2000, 100))
	old.set(gkmRigConf(old, 1, 1))
	new.set(gkmRigConf(new, 2, 1, 2))
	spi := func(n int) string { return fmt.Sprintf("%08x", 0x11000000+n) }
	sent := func() string {
		t.Helper()
		w := r.send(pkt, 11)
		if len(w) != 1 {
			t.Fatalf("%d packets", len(w))
		}
		return fmt.Sprintf("%x", w[0][34:38])
	}
	r.set(gkmRigConf(r, 1, 1))
	r.ops.log = nil
	r.set(gkmRigConf(r, 1, 1, 2))
	if sent() != spi(1) || r.receive(old.send(pkt, 11)[0]) == nil || r.receive(new.send(pkt, 11)[0]) == nil {
		t.Fatal("before the activation both keys are accepted and the old one is sent with")
	}
	r.ops.log = nil
	r.set(gkmRigConf(r, 2, 1, 2))
	add, pol := slices.Index(r.ops.log, "sa add 240.71.0.2 "+spi(2)), slices.Index(r.ops.log, "policy false")
	if add < 0 || pol < add {
		t.Fatalf("order: %q", r.ops.log)
	}
	if sent() != spi(2) || r.receive(old.send(pkt, 11)[0]) == nil {
		t.Fatal("after the activation the old key is still accepted")
	}
	if slices.Contains(r.ops.log, "sa del 240.71.0.2 "+spi(1)) {
		t.Fatal("the old outbound SA went at once")
	}
	r.set(gkmRigConf(r, 2, 2))
	if r.receive(old.send(pkt, 11)[0]) != nil {
		t.Fatal("the old key is accepted after its end")
	}
	r.now = r.now.Add(gkmOutLinger + time.Second)
	r.dp.tick()
	if len(r.ops.sas) != 2 {
		t.Fatalf("SAs left: %v", r.ops.log)
	}
	// the same again does nothing
	r.ops.log = nil
	r.set(gkmRigConf(r, 2, 2))
	if len(r.ops.log) != 0 {
		t.Fatalf("changes without a change: %q", r.ops.log)
	}
}

// The shield opens for an interface when its classifiers are there, closes when they are
// not, and everything is gone in the end.
func TestGKMShieldAndDevice(t *testing.T) {
	r := newGKMRig(t)
	last := func() string { return r.nft[len(r.nft)-1] }
	if strings.Contains(last(), "elements") || !strings.Contains(last(), `oifname { "eth0" } oif != @ready`) {
		t.Fatalf("shield at the start:\n%s", last())
	}
	r2 := newGKMRig(t)
	r2.ops.fail = "ip link add"
	if err := r2.dp.set(map[string]gkmPortConf{"eth0": gkmRigConf(r2, 1, 1)}); err == nil || strings.Contains(r2.nft[len(r2.nft)-1], "elements") {
		t.Fatalf("open without a data path: %v", err)
	}
	r.set(gkmRigConf(r, 1, 1))
	if !strings.Contains(last(), "elements = { 10 }") {
		t.Fatalf("not open:\n%s", last())
	}
	if want := []string{"eth0 bgkm_rx", "eth0 bgkm_tx", "gkm0 bgkm_enc"}; !slices.Equal(r.f.attached(), want) {
		t.Fatalf("%v", r.f.attached())
	}
	// the interface goes and comes back as another one
	delete(r.f.ifs, "eth0")
	for k := range r.f.on {
		if k.port == "eth0" {
			delete(r.f.on, k)
		}
	}
	r.dp.tick()
	if strings.Contains(last(), "elements") {
		t.Fatal("open for an interface that is gone")
	}
	r.f.ifs["eth0"] = 77
	r.dp.tick()
	if !strings.Contains(last(), "elements = { 77 }") || r.send(gkmTestIP(nil, "10.1.0.5", "10.2.0.5", protoUDP, 0, portsBody(1, 2, 3)), 11) == nil {
		t.Fatalf("does not work again:\n%s", last())
	}
	if err := r.dp.set(nil); err != nil {
		t.Fatal(err)
	}
	if len(r.f.on)+len(r.ops.sas)+len(r.ops.pols) != 0 || r.f.ifs["gkm0"] != 0 || strings.Contains(last(), "elements") {
		t.Fatalf("left: %v %v %d policies", r.f.attached(), r.ops.sas, len(r.ops.pols))
	}
}

func TestGKMPolicyMessages(t *testing.T) {
	r := newGKMRig(t)
	c := gkmRigConf(r, 1, 1)
	c.Flows = append([]gkmFlow{{cmapBox{Local: any4, Remote: any4, Proto: protoTCP, RPort: 443}, 7}}, c.Flows...)
	p := &gkmPort{n: 3, dev: "gkm3", conf: c, outside: 5, index: 6}
	var out, block, frag, in int
	for _, b := range p.policyBodies() {
		if b[160] != xfrmPolicyOut {
			// the kernel compares the interface with the one a packet leaves by, and a policy
			// for all addresses would replace that of the crypto maps
			if in++; binary.NativeEndian.Uint32(b[48:]) != 0 || b[42] != 1 && b[43] != 1 {
				t.Errorf("inbound policy with selector %x", b[:xfrmSelectorLen])
			}
			continue
		}
		out++
		prio := binary.NativeEndian.Uint32(b[152:])
		if b[161] == xfrmActionBlock {
			block++
		} else if prio >= gkmPrioFrag {
			frag++
		}
		if id := gkmPolicyID(b); !bytes.Contains(id, append(nlU32(gkmMark|3<<16), nlU32(0xffff0000)...)) {
			t.Fatal("a policy is deleted without its mark")
		}
	}
	if out != 4 || block != 1 || frag != 1 || in != 4 {
		t.Fatalf("%d outbound policies, %d block, %d for later fragments, %d inbound", out, block, frag, in)
	}
	// without a mark of its SA, an ESP packet is routed as if it had none, past the device
	b, err := xfrmSA(p.sa(c.Keys[0], false, r.now))
	if m := rtattr(rtattr(nil, xfrmaSetMark, nlU32(gkmMark|3<<16)), xfrmaSetMarkM, nlU32(0xffff0000)); err != nil || !bytes.Contains(b, m) {
		t.Errorf("the SA has no mark: %v", err)
	}
}

package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// lispWorld is the system under one router's LISP data plane.
type lispWorld struct {
	t       *testing.T
	ports   *fakePorts
	hash    uint32 // the flow hash of the next packets
	be      *fakePorts
	log     []string
	masters map[string]string
	mtus    map[string]int
	rules   [2]map[string]bool
	routes  [2]map[string]bool
	ruleset string
	sent    [][]byte
	next    int
	fail    func(cmd string) error
	eng     *lispEngine
	dp      *lispDP
	rib     *MainRIB
}

type lispFakeTUN struct {
	w      *lispWorld
	name   string
	in     chan []byte
	closed chan struct{}
}

func (f *lispFakeTUN) Read(b []byte) (int, error) {
	select {
	case p := <-f.in:
		return copy(b, p), nil
	case <-f.closed:
		return 0, io.EOF
	}
}
func (f *lispFakeTUN) Write(b []byte) (int, error) { return len(b), nil }
func (f *lispFakeTUN) Close() error {
	close(f.closed)
	f.w.gone(f.name)
	return nil
}

func (w *lispWorld) add(name string) {
	w.next++
	w.ports.ifs[name] = w.next
}

// gone: with a device go its routes and programs.
func (w *lispWorld) gone(name string) {
	delete(w.ports.ifs, name)
	for f := range w.routes {
		for r := range w.routes[f] {
			if strings.Contains(r+" ", " dev "+name+" ") {
				delete(w.routes[f], r)
			}
		}
	}
	for k := range w.ports.on {
		if k.port == name {
			delete(w.ports.on, k)
		}
	}
}

func (w *lispWorld) backend() (tcBackend, error) {
	b, err := w.ports.open()
	w.be = b.(*fakePorts)
	return b, err
}

func (w *lispWorld) ip(args ...string) error {
	c := strings.Join(args, " ")
	w.log = append(w.log, "ip "+c)
	if w.fail != nil {
		if err := w.fail(c); err != nil {
			return err
		}
	}
	switch {
	case strings.HasPrefix(c, "link add "):
		w.add(args[2])
	case strings.HasPrefix(c, "link del "):
		w.gone(args[2])
	case strings.Contains(c, " master "):
		w.masters[args[2]] = args[4]
	case strings.Contains(c, " nomaster"):
		delete(w.masters, args[2])
	case strings.HasPrefix(c, "-4 rule del pref ") || strings.HasPrefix(c, "-6 rule del pref "):
		f := lispFam(args[0] == "-6")
		for r := range w.rules[f] {
			if strings.HasPrefix(r, "pref "+args[4]+" ") {
				delete(w.rules[f], r)
				return nil
			}
		}
		return errNoIface
	}
	return nil
}

func (w *lispWorld) batch(v6 bool, lines []string) (err error) {
	f := lispFam(v6)
	for _, l := range lines {
		w.log = append(w.log, l)
		if w.fail != nil {
			if e := w.fail(l); e != nil {
				err = e
				continue
			}
		}
		for _, x := range []struct {
			verb string
			m    map[string]bool
		}{{"rule add ", w.rules[f]}, {"route replace ", w.routes[f]}, {"rule del ", w.rules[f]}, {"route del ", w.routes[f]}} {
			if r, ok := strings.CutPrefix(l, x.verb); ok {
				if strings.Contains(x.verb, "del") {
					if !x.m[r] {
						err = errNoIface
					}
					delete(x.m, r)
				} else {
					if x.verb == "rule add " && x.m[r] {
						w.t.Errorf("rule %q added twice", r)
					}
					x.m[r] = true
				}
			}
		}
	}
	return err
}

func (w *lispWorld) nft(s string) error            { w.ruleset = s; return nil }
func (w *lispWorld) sysctl(path, val string) error { return nil }
func (w *lispWorld) tun(n string) (io.ReadWriteCloser, error) {
	w.add(n)
	return &lispFakeTUN{w, n, make(chan []byte, 10), make(chan struct{})}, nil
}
func (w *lispWorld) inject(_ int, p []byte) error { w.sent = append(w.sent, p); return nil }
func (w *lispWorld) ether(n string) bool          { return !strings.HasPrefix(n, "ppp") }
func (w *lispWorld) mtu(n string) int             { return w.mtus[n] }
func (w *lispWorld) master(n string) string       { return w.masters[n] }
func (w *lispWorld) members(vrf string) (out []string) {
	for n, m := range w.masters {
		if m == vrf {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func newLISPWorld(t *testing.T, e *lispEngine) *lispWorld {
	w := &lispWorld{t: t, ports: newFakePorts(t, "eth0", "eth1"), masters: map[string]string{}, mtus: map[string]int{"eth0": 1500}, next: 100, eng: e, rib: newMainRIB(nil)}
	for f := range w.rules {
		w.rules[f], w.routes[f] = map[string]bool{}, map[string]bool{}
	}
	w.dp = newLISPDP(e, w, func(string) *MainRIB { return w.rib }, func(v string) uint32 { return map[string]uint32{"red": 10, "under": 20}[v] })
	e.env.changed, e.env.release = w.dp.changed, w.dp.release
	w.dp.sync(true)
	return w
}

func (w *lispWorld) ok() {
	w.t.Helper()
	if st, _ := w.dp.status(); st.State != "ebpf" || st.Problem != "" {
		w.t.Fatalf("state %s: %s", st.State, st.Problem)
	}
}

func (w *lispWorld) prog(i int) []byte { return w.be.keep[i].code }

// innerPacket is a UDP packet with a TOS and TTL.
func innerPacket(src, dst string) []byte {
	s, d := ip(src), ip(dst)
	if s.Is4() {
		b := make([]byte, 28)
		b[0], b[1], b[8], b[9] = 0x45, 0xb8, 61, 17
		binary.BigEndian.PutUint16(b[2:], 28)
		copy(b[12:], s.AsSlice())
		copy(b[16:], d.AsSlice())
		return b
	}
	b := make([]byte, 48)
	b[0], b[1], b[5], b[6], b[7] = 0x6b, 0x80, 8, 17, 62
	copy(b[8:], s.AsSlice())
	copy(b[24:], d.AsSlice())
	return b
}

func ipProto(p []byte) uint16 {
	if p[0]>>4 == 6 {
		return 0xdd86
	}
	return 0x0008
}

// out sends a packet into an instance's device: where to, or why not.
func (w *lispWorld) out(dev string, p []byte) (vmResult, string) {
	w.t.Helper()
	res, err := w.ports.vm.runProg(w.prog(lpTx), vmRun{frame: p, tc: true, ifindex: w.ports.ifs[dev], l3: ipProto(p), hash: w.hash})
	if err != nil {
		w.t.Fatal(err)
	}
	switch int32(res.verdict) {
	case tcActUnspec:
		return res, "miss"
	case tcActShot:
		return res, "drop"
	}
	if res.redirect != w.ports.ifs[lispEncapDev] || res.ingress {
		w.t.Fatalf("redirected to %d", res.redirect)
	}
	return res, lispTunnelAddrOf(res.tunnel[4:], res.tunnelFlags&1 != 0).String()
}

// lispOnWire is a tunnel packet as another router sends it.
func lispOnWire(src, dst string, flags byte, iid uint32, csum bool, inner []byte) []byte {
	s, d := ip(src), ip(dst)
	n := 16 + len(inner)
	u := make([]byte, 16, n)
	binary.BigEndian.PutUint16(u, 50000)
	binary.BigEndian.PutUint16(u[2:], lispDataPort)
	binary.BigEndian.PutUint16(u[4:], uint16(n))
	u[8], u[9], u[10], u[11] = flags, 0xaa, 0xbb, 0xcc // the nonce
	binary.BigEndian.PutUint32(u[12:], iid<<8|0x03)    // with status bits
	u = append(u, inner...)
	if csum {
		binary.BigEndian.PutUint16(u[6:], lispUDPSum(s, d, u))
	}
	b := make([]byte, 14)
	if s.Is4() {
		h := make([]byte, 20)
		h[0], h[8], h[9] = 0x45, 64, 17
		binary.BigEndian.PutUint16(h[2:], uint16(20+n))
		copy(h[12:], s.AsSlice())
		copy(h[16:], d.AsSlice())
		b[12] = 8
		return append(append(b, h...), u...)
	}
	h := make([]byte, 40)
	h[0], h[6], h[7] = 0x60, 17, 64
	binary.BigEndian.PutUint16(h[4:], uint16(n))
	copy(h[8:], s.AsSlice())
	copy(h[24:], d.AsSlice())
	b[12], b[13] = 0x86, 0xdd
	return append(append(b, h...), u...)
}

func lispUDPSum(s, d netip.Addr, u []byte) uint16 {
	sum := uint32(17 + len(u))
	add := func(b []byte) {
		for i := 0; i < len(b); i += 2 {
			sum += uint32(b[i]) << 8
			if i+1 < len(b) {
				sum += uint32(b[i+1])
			}
		}
	}
	add(s.AsSlice())
	add(d.AsSlice())
	add(u)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// in takes a tunnel packet from eth0: the packet as the instance gets it, or the counter
// that says why not.
func (w *lispWorld) in(frame []byte) (string, []byte) {
	w.t.Helper()
	st := func() (n [lispStatCount]uint64) {
		for i := range n {
			if v := w.be.Get(lmStat, binary.NativeEndian.AppendUint32(nil, uint32(i))); v != nil {
				n[i] = binary.NativeEndian.Uint64(v)
			}
		}
		return n
	}
	before := st()
	why := func() string {
		for i, n := range st() {
			if n > before[i] {
				return lispStatNames[i]
			}
		}
		return "?"
	}
	res, err := w.ports.vm.runProg(w.prog(lpRx), vmRun{frame: frame, tc: true, ifindex: w.ports.ifs["eth0"]})
	if err != nil {
		w.t.Fatal(err)
	}
	if int32(res.verdict) == tcActShot {
		return why(), nil
	}
	f := res.frame
	l4 := 34
	v6 := f[12] == 0x86
	if v6 {
		l4 = 54
	}
	h := f[l4+8:]
	if h[0]&4 == 0 {
		return "untouched", f
	}
	if h[0] != 0x0c || h[1] != 0 || h[2] != 0 || h[7] != 0 || h[3] != map[byte]byte{4: 1, 6: 2}[h[8]>>4] {
		w.t.Fatalf("header % x is not GPE", h[:8])
	}
	src, _ := netip.AddrFromSlice(f[26:30])
	dst, _ := netip.AddrFromSlice(f[30:34])
	key := make([]byte, tunnelKeyGetLen)
	binary.NativeEndian.PutUint32(key, binary.BigEndian.Uint32(h[4:])>>8)
	if v6 {
		src, dst = netip.AddrFrom16([16]byte(f[22:38])), netip.AddrFrom16([16]byte(f[38:54]))
	}
	lispTunnelAddr(key[4:], src)
	if binary.BigEndian.Uint16(f[l4+6:]) != 0 && lispUDPSum(src, dst, f[l4:]) != 0 {
		w.t.Fatal("the UDP checksum is wrong now")
	}
	w.ports.vm.tunnel, w.ports.vm.tunnel6 = key, v6
	res, err = w.ports.vm.runProg(w.prog(lpDecap), vmRun{frame: h[8:], tc: true, ifindex: w.ports.ifs[lispEncapDev], l3: ipProto(h[8:])})
	if err != nil {
		w.t.Fatal(err)
	}
	if int32(res.verdict) == tcActShot {
		return why(), nil
	}
	if !res.ingress {
		w.t.Fatal("not redirected as received")
	}
	return w.ports.name(res.redirect), res.frame
}

func TestLISPDataPlane(t *testing.T) {
	n, a, b, _ := lispThree(t)
	wa, wb := newLISPWorld(t, a), newLISPWorld(t, b)
	wa.ok()
	wb.ok()

	// the first packet waits for the mapping
	first := innerPacket("10.1.0.5", "10.2.0.5")
	if _, to := wa.out("lisp0", first); to != "miss" {
		t.Fatalf("first packet: %s", to)
	}
	wa.dp.tuns["lisp0"].f.(*lispFakeTUN).in <- first
	for i := 0; i < 1000 && n.sent() == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	n.deliver()
	wa.dp.sync(false)
	wa.ok()
	if len(wa.sent) != 1 || string(wa.sent[0]) != string(first) {
		t.Fatalf("the packet that waited: %x", wa.sent)
	}

	res, to := wa.out("lisp0", first)
	if to != "192.0.2.2" || lispTunnelAddrOf(res.tunnel[28:], false) != ip("192.0.2.1") || res.tunnel[20] != 0xb8 || res.tunnel[21] != 61 || res.tunnelFlags != bpfFZeroCsumTx {
		t.Fatalf("to %s, key % x, flags %d", to, res.tunnel, res.tunnelFlags)
	}
	// an older kernel takes a shorter key
	wa.ports.vm.oldKey = true
	if res, to := wa.out("lisp0", first); to != "192.0.2.2" || len(res.tunnel) != tunnelKeyOldLen {
		t.Errorf("old kernel: %s", to)
	}
	wa.ports.vm.oldKey = false
	n.ask(a, 0, "2001:db8:b::5")
	wa.dp.sync(false)
	six := innerPacket("2001:db8:a::5", "2001:db8:b::5")
	if res, to := wa.out("lisp0", six); to != "192.0.2.2" || res.tunnel[20] != 0xb8 || res.tunnel[21] != 62 {
		t.Errorf("IPv6 over IPv4: %s % x", to, res.tunnel)
	}

	// the default route of a VRF brings packets that are not from our EIDs
	for _, src := range [][2]string{{"198.51.100.1", "10.2.0.5"}, {"2001:db8:ffff::1", "2001:db8:b::5"}} {
		if _, to := wa.out("lisp0", innerPacket(src[0], src[1])); to != "drop" {
			t.Errorf("from %s, no EID of ours: %s", src[0], to)
		}
	}

	// what arrives at the other side
	for _, x := range []struct {
		name, src, dst string
		flags          byte
		iid            uint32
		csum           bool
		inner          []byte
		want           string
	}{
		{"plain", "192.0.2.1", "192.0.2.2", 0, 0, false, first, "lisp0"},
		{"nonce, status bits and instance", "192.0.2.1", "192.0.2.2", 0xc8, 0, false, first, "lisp0"},
		{"UDP checksum", "192.0.2.1", "192.0.2.2", 0xc8, 0, true, first, "lisp0"},
		{"IPv6 inside", "192.0.2.1", "192.0.2.2", 0x08, 0, true, six, "lisp0"},
		{"IPv6 outside", "2001:db8::1", "2001:db8::2", 0x08, 0, false, first, "lisp0"},
		{"IPv6 outside with checksum", "2001:db8::1", "2001:db8::2", 0, 0, true, six, "lisp0"},
		{"in transit", "192.0.2.1", "192.0.2.77", 0, 0, false, first, "untouched"},
		{"another instance", "192.0.2.1", "192.0.2.2", 8, 7, false, first, "unknown-instance"},
		{"encrypted", "192.0.2.1", "192.0.2.2", 0x09, 0, false, first, "encrypted"},
		{"no IP packet", "192.0.2.1", "192.0.2.2", 0x08, 0, false, make([]byte, 40), "bad-packet"},
		{"to somebody else", "192.0.2.1", "192.0.2.2", 0, 0, false, innerPacket("10.1.0.5", "10.9.0.1"), "not-our-eid"},
		{"to somebody else, IPv6", "192.0.2.1", "192.0.2.2", 0, 0, false, innerPacket("2001:db8:a::5", "2001:db8:c::5"), "not-our-eid"},
		{"from ourselves", "192.0.2.1", "192.0.2.2", 0, 0, false, innerPacket("10.2.0.9", "10.2.0.5"), "source-is-our-eid"},
		{"from ourselves, IPv6", "192.0.2.1", "192.0.2.2", 0, 0, false, innerPacket("2001:db8:b::9", "2001:db8:b::5"), "source-is-our-eid"},
	} {
		got, p := wb.in(lispOnWire(x.src, x.dst, x.flags, x.iid, x.csum, x.inner))
		if got != x.want || got == "lisp0" && string(p) != string(x.inner) {
			t.Errorf("%s: %s, want %s", x.name, got, x.want)
		}
	}
	// LISP-GPE says what is inside; VPP sends it without the I bit
	for _, x := range []struct {
		flags, proto byte
		iid          uint32
		inner        []byte
		want         string
	}{{0x04, 1, 0, first, "lisp0"}, {0x0c, 1, 0, first, "lisp0"}, {0x04, 2, 0, six, "lisp0"}, {0x0c, 1, 7, first, "unknown-instance"},
		{0x04, 3, 0, first, "bad-packet"}, {0x04, 0, 0, first, "bad-packet"}, {0x05, 1, 0, first, "bad-packet"}, {0x04, 1, 0, make([]byte, 40), "bad-packet"}} {
		f := lispOnWire("192.0.2.1", "192.0.2.2", x.flags, x.iid, false, x.inner)
		f[43], f[44], f[45] = 0, 0, x.proto
		if got, p := wb.in(f); got != x.want || got == "lisp0" && string(p) != string(x.inner) {
			t.Errorf("GPE flags %#x, protocol %d: %s, want %s", x.flags, x.proto, got, x.want)
		}
	}
	// other traffic is not touched
	f := lispOnWire("192.0.2.1", "192.0.2.2", 0, 0, false, first)
	f[37] = 53
	if got, p := wb.in(f); got != "untouched" || string(p) != string(f) {
		t.Errorf("DNS: %s", got)
	}
	f = lispOnWire("192.0.2.1", "192.0.2.2", 0, 0, false, first)
	f[21] = 1 // a later fragment
	if got, p := wb.in(f); got != "untouched" || string(p) != string(f) {
		t.Errorf("fragment: %s", got)
	}

	// counters and use
	wa.dp.poll(a.forwarding())
	wb.dp.poll(b.forwarding())
	st, vals := wa.dp.status()
	if c := vals[lispEID{0, pfx("10.2.0.0/16")}]; c != [2]uint64{2, 56} || st.Interfaces[0].OutPackets != 3 {
		t.Errorf("counters %v, %+v", c, st.Interfaces)
	}
	if st, _ := wb.dp.status(); st.Interfaces[0].InPackets != 9 || st.Dropped["not-our-eid"] != 2 {
		t.Errorf("counters %+v", st)
	}
	b.mu.Lock()
	peers := len(b.peers)
	b.mu.Unlock()
	if peers != 2 {
		t.Errorf("b heard of %d routers, want its peer's two locators", peers)
	}

	// a changed entry keeps its counters
	b.setAddrs(map[string][]lispIfAddr{"eth0": {{ip("192.0.2.2"), true}, {ip("2001:db8::2"), false}}})
	n.run(10 * time.Second)
	wa.dp.sync(false)
	wa.dp.poll(a.forwarding())
	if _, vals := wa.dp.status(); vals[lispEID{0, pfx("10.2.0.0/16")}][0] != 2 {
		t.Errorf("counters after a change: %v", vals)
	}

	// everything goes
	ifs := len(wa.ports.ifs)
	a.configure(nil)
	wa.dp.sync(false)
	if len(wa.ports.ifs) != ifs-2 || len(wa.ports.on)+len(wa.rules[0])+len(wa.rules[1])+len(wa.routes[0])+len(wa.routes[1]) != 0 || strings.Contains(wa.ruleset, "chain") {
		t.Errorf("left: %v %v %v %v", wa.ports.ifs, wa.ports.on, wa.rules, wa.routes)
	}
}

func TestLISPSlots(t *testing.T) {
	loc := func(w ...uint8) (out []lispFwdLoc) {
		for _, x := range w {
			out = append(out, lispFwdLoc{Remote: ip("192.0.2.1"), Weight: x})
		}
		return out
	}
	for _, x := range []struct {
		w    []uint8
		want []int
	}{{[]uint8{100}, []int{64}}, {[]uint8{0}, []int{64}}, {[]uint8{0, 0}, []int{32, 32}}, {[]uint8{50, 50}, []int{32, 32}}, {[]uint8{75, 25}, []int{48, 16}},
		{[]uint8{100, 0}, []int{64, 0}}, {[]uint8{255, 1}, []int{63, 1}}, {[]uint8{1, 2, 1}, []int{16, 32, 16}}} {
		n := make([]int, len(x.w))
		for _, s := range lispSlotsOf(loc(x.w...)) {
			n[s]++
		}
		if !slices.Equal(n, x.want) {
			t.Errorf("weights %v: %v, want %v", x.w, n, x.want)
		}
	}
}

func lispEngineOf(t *testing.T, text string, addrs ...string) (*lispNet, *lispEngine) {
	n := newLISPNet(t)
	return n, n.router("x", text, addrs...)
}

func TestLISPForwardingChoice(t *testing.T) {
	_, e := lispEngineOf(t, `router lisp
 instance-id 5
  service ipv4
   eid-table default
   itr
   itr map-resolver 192.0.2.100
   use-petr 192.0.2.50 priority 1 weight 1
   map-cache 10.1.0.0/16 192.0.2.10 priority 1 weight 50
   map-cache 10.1.0.0/16 192.0.2.11 priority 1 weight 50
   map-cache 10.1.0.0/16 192.0.2.12 priority 2 weight 50
   map-cache 10.2.0.0/16 drop
   map-cache 10.3.0.0/16 native-forward
   map-cache 10.4.0.0/16 192.0.2.1 priority 1 weight 1
   map-cache 10.5.0.0/16 192.0.2.10 priority 255 weight 1
   map-cache 10.1.7.0/24 map-request
   database-mapping 10.9.0.0/16 192.0.2.1 priority 1 weight 1
`, "192.0.2.1")
	w := newLISPWorld(t, e)
	w.ok()
	for dst, want := range map[string]string{"10.2.0.1": "drop", "10.3.0.1": "192.0.2.50", "10.4.0.1": "drop", "10.5.0.1": "drop", "10.1.7.1": "miss", "10.200.0.1": "miss"} {
		if _, got := w.out("lisp5", innerPacket("10.9.0.1", dst)); got != want {
			t.Errorf("%s: %s, want %s", dst, got, want)
		}
	}
	n := map[string]int{}
	for h := uint32(0); h < 64; h++ {
		w.hash = h
		res, to := w.out("lisp5", innerPacket("10.9.0.1", "10.1.0.1"))
		n[to]++
		if to != "drop" && binary.NativeEndian.Uint32(res.tunnel) != 5 {
			t.Fatalf("instance in % x", res.tunnel)
		}
	}
	if n["192.0.2.10"] != 32 || n["192.0.2.11"] != 32 {
		t.Errorf("flows: %v", n)
	}
	// a locator that does not answer probes is not used
	e.mu.Lock()
	e.paths[ip("192.0.2.10")] = &lispPath{}
	e.dirty = true
	e.mu.Unlock()
	w.dp.sync(false)
	w.hash = 0
	if _, to := w.out("lisp5", innerPacket("10.9.0.1", "10.1.0.1")); to != "192.0.2.11" {
		t.Errorf("with a dead locator: %s", to)
	}
}

func lispKeys(m map[string]bool) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func TestLISPRoutes(t *testing.T) {
	_, e := lispEngineOf(t, `router lisp
 locator-table vrf under
 instance-id 0
  service ipv4
   eid-table default
   itr
   itr map-resolver 192.0.2.100
   map-cache 172.16.0.0/12 native-forward
   database-mapping 10.9.0.0/16 192.0.2.1 priority 1 weight 1
 instance-id 7
  service ipv4
   eid-table vrf red
   itr
   itr map-resolver 192.0.2.100
   database-mapping 10.9.0.0/16 192.0.2.1 priority 1 weight 1
  service ipv6
   eid-table vrf red
   itr
   itr map-resolver 192.0.2.100
   database-mapping 2001:db8:9::/48 2001:db8::1 priority 1 weight 1
`, "192.0.2.1", "2001:db8::1")
	w := newLISPWorld(t, e)
	w.masters["eth1"] = "red"
	w.dp.sync(true)
	w.ok()
	if got, want := strings.Join(lispKeys(w.rules[0]), "\n"), strings.TrimSpace(`
pref 1101 from 10.9.0.0/16 lookup main suppress_prefixlength 0
pref 1102 from 10.9.0.0/16 lookup 1275068416
pref 971 fwmark 0x30000000/0xf8000000 lookup 20
pref 991 from 10.9.0.0/16 iif eth1 lookup 10 suppress_prefixlength 0
pref 991 from 10.9.0.0/16 iif red lookup 10 suppress_prefixlength 0
pref 991 from 10.9.0.0/16 oif red lookup 10 suppress_prefixlength 0
pref 992 from 10.9.0.0/16 iif eth1 lookup 1275068423
pref 992 from 10.9.0.0/16 iif red lookup 1275068423
pref 992 from 10.9.0.0/16 oif red lookup 1275068423`); got != want {
		t.Errorf("rules:\n%s\nwant:\n%s", got, want)
	}
	if got, want := strings.Join(lispKeys(w.routes[0]), "\n"), strings.TrimSpace(`
0.0.0.0/0 dev lisp0 table 1275068416
0.0.0.0/0 dev lisp7 table 10 metric 4278198271
0.0.0.0/0 dev lisp7 table 1275068423
throw 10.9.0.0/16 table 1275068416
throw 10.9.0.0/16 table 1275068423
throw 172.16.0.0/12 table 1275068416`); got != want {
		t.Errorf("routes:\n%s\nwant:\n%s", got, want)
	}
	if len(w.routes[1]) != 3 || !w.routes[1]["::/0 dev lisp7 table 1275068423"] {
		t.Errorf("IPv6 routes: %v", w.routes[1])
	}
	if w.masters["lisp7"] != "red" || w.masters["lisp0"] != "" {
		t.Errorf("masters: %v", w.masters)
	}
	if !slices.Contains(w.log, "ip link set lisp7 mtu 1444 up") || !slices.Contains(w.log, "ip link set lisp0 mtu 1464 up") {
		t.Errorf("MTU of IPv6 and IPv4 locators: %s", strings.Join(w.log, "\n"))
	}
	// the tunnel's packets have the mark that leads to the locators' VRF
	w.dp.sync(true)
	if v := w.be.Get(lmDev, binary.NativeEndian.AppendUint32(nil, uint32(w.ports.ifs["lisp7"]))); binary.NativeEndian.Uint32(v[8:]) != lispMark {
		t.Errorf("lisp_dev: % x", v)
	}

	// nothing changes: no command
	w.log = nil
	w.dp.sync(true)
	if len(w.log) != 0 {
		t.Errorf("commands without a change: %q", w.log)
	}
	// a device that goes comes back, with its routes and programs
	w.gone("lisp7")
	w.dp.sync(true)
	w.ok()
	w.gone(lispEncapDev)
	w.dp.sync(true)
	w.ok()
	if !w.routes[0]["0.0.0.0/0 dev lisp7 table 10 metric 4278198271"] || w.ports.on[tcAt{lispEncapDev, "bgpr_lisp_decap", false}] == nil {
		t.Errorf("after losing %s: %v %v", lispEncapDev, w.routes[0], w.ports.attached())
	}
	// a command that fails is tried again
	w.masters["eth0"] = "red"
	w.fail = func(c string) error {
		if strings.Contains(c, "iif eth0") {
			return errNoIface
		}
		return nil
	}
	w.dp.sync(true)
	if st, _ := w.dp.status(); st.Problem == "" {
		t.Error("a failing command is not reported")
	}
	w.fail = nil
	w.dp.sync(true)
	w.ok()
	if !w.rules[0]["pref 991 from 10.9.0.0/16 iif eth0 lookup 10 suppress_prefixlength 0"] {
		t.Error("not tried again")
	}
}

func TestLISPTablesDiffer(t *testing.T) {
	_, e := lispEngineOf(t, `router lisp
 instance-id 7
  service ipv4
   eid-table vrf red
   etr
  service ipv6
   eid-table default
   etr
 instance-id 8
  service ipv4
   etr
`, "192.0.2.1")
	w := newLISPWorld(t, e)
	w.dp.poll(e.forwarding())
	st, _ := w.dp.status()
	if len(st.Interfaces) != 1 || st.Interfaces[0].Table != "red" || fmt.Sprint(st.Idle) != "[{7 ipv6 the eid-table of service ipv4 is red: both have to be the same} {8 ipv4 no eid-table}]" {
		t.Errorf("%+v", st)
	}
}

func TestLISPProxies(t *testing.T) {
	_, e := lispEngineOf(t, `router lisp
 instance-id 0
  service ipv4
   eid-table default
   proxy-itr 192.0.2.1
   proxy-etr
   itr map-resolver 192.0.2.100
   map-cache 10.0.0.0/8 map-request
`, "192.0.2.1")
	w := newLISPWorld(t, e)
	w.ok()
	if len(w.rules[0]) != 0 {
		t.Errorf("a proxy ITR has rules: %v", w.rules[0])
	}
	find := func() string {
		for _, r := range w.rib.Selected() {
			if r.Prefix == pfx("10.0.0.0/8") {
				return fmt.Sprint(r.Proto, " ", r.Distance, " ", r.Ifindex == w.ports.ifs["lisp0"])
			}
		}
		return ""
	}
	if got := find(); got != "lisp 250 true" {
		t.Errorf("route: %q", got)
	}
	if _, to := w.out("lisp0", innerPacket("198.51.100.1", "10.1.0.1")); to != "miss" {
		t.Errorf("proxy ITR: %s", to)
	}
	if got, _ := w.in(lispOnWire("192.0.2.9", "192.0.2.1", 0, 0, false, innerPacket("10.1.0.1", "198.51.100.1"))); got != "lisp0" {
		t.Errorf("proxy ETR: %s", got)
	}
	if got, _ := w.in(lispOnWire("192.0.2.9", "192.0.2.1", 0, 0, false, innerPacket("2001:db8:1::1", "2001:db8:2::1"))); got != "unknown-instance" {
		t.Errorf("proxy ETR for IPv4 only: %s", got)
	}
	e.configure(nil)
	w.dp.sync(false)
	if got := find(); got != "" {
		t.Errorf("route left: %s", got)
	}
}

func TestLISPInVPP(t *testing.T) {
	c := &Config{VPP: &VPPConfig{Ports: []VPPPort{{Name: "eth0"}, {Name: "eth1"}, {Name: "eth2"}}}, Interfaces: []InterfaceConf{{Name: "eth1", VRF: "red"}, {Name: "eth2", VRF: "blue"}},
		LISP: lispCfg("router lisp\n instance-id 7\n  service ipv4\n   eid-table vrf red\n   etr\n")}
	m := vppPortModes(c)
	if !strings.Contains(m["eth0"], "LISP") || !strings.Contains(m["eth1"], "LISP") || m["eth2"] != "" {
		t.Errorf("%v", m)
	}
}

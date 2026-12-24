package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// guardRig is a switch with the LAN guard on it: frames go to the learner, as the packet
// sockets see them, and then through the real program in the interpreter.
type guardRig struct {
	t    *testing.T
	g    *lanGuard
	be   *fakeGuard
	time time.Time
}

type fakeGuard struct {
	vm       *bpfVM
	code     []byte
	ifs      map[string]int
	attached map[string]bool
	down     map[string]bool
	socks    map[string]func(bool, uint16, []byte)
	own      map[string]bool
	fdb      map[guardFDBKey]string
	addrs    map[string][]netip.Addr
	maxSteps int
	twin     guardTwin // the same program in a kernel, or nil
	twinRuns int
}

// guardTwin is set up by languard_linux_test.go when the tests run as root.
type guardTwin interface {
	Load([]guardFilter) error
	Put(m int, key, val []byte) error
	Del(m int, key []byte) error
	Run(ifindex int, frame []byte) (uint32, error)
}

var guardKernelTwin func(t *testing.T, f *fakeGuard) guardTwin

// guardLargeFilters are as many access list entries as a configuration may have.
func guardLargeFilters() []guardFilter {
	var fs []guardFilter
	for f := range 200 {
		x := guardFilter{List: "L"}
		for i := range guardMaxACEs / 200 {
			e, _ := compileARPACE(ARPACE{"permit", fmt.Sprintf("10.%d.%d.0 0.0.0.255", f, i), fmt.Sprintf("0200.00%02x.%02x00 0000.0000.00ff", f, i)})
			x.Entries = append(x.Entries, e)
		}
		fs = append(fs, x)
	}
	return fs
}

func newFakeGuard(ports ...string) *fakeGuard {
	f := &fakeGuard{ifs: map[string]int{}, attached: map[string]bool{}, down: map[string]bool{}, socks: map[string]func(bool, uint16, []byte){},
		fdb: map[guardFDBKey]string{}, addrs: map[string][]netip.Addr{}, own: map[string]bool{}}
	f.vm = &bpfVM{maps: map[int]*vmMap{}, now: 1e12}
	for i, d := range guardMaps {
		m := newVMHash(int(d.key), int(d.value))
		if i == gmPrefix6 {
			m.typ = 11
		}
		f.vm.maps[100+i] = m
	}
	for i, p := range ports {
		f.ifs[p] = 10 + i
	}
	return f
}

func (f *fakeGuard) Load(filters []guardFilter) error {
	if f.twin != nil {
		if err := f.twin.Load(filters); err != nil {
			return err
		}
	}
	var fds [gmCount]int
	for i := range fds {
		fds[i] = 100 + i
	}
	a := guardProgram(filters, fds)
	a.prune()
	if err := a.validate(); err != nil {
		return err
	}
	var err error
	f.code, err = a.assemble()
	return err
}
func (f *fakeGuard) Index(p string) int { return f.ifs[p] }
func (f *fakeGuard) Attach(p string) error {
	if f.ifs[p] == 0 {
		return fmt.Errorf("no such interface")
	}
	f.attached[p] = true
	return nil
}
func (f *fakeGuard) Attached(p string) bool { return f.attached[p] }
func (f *fakeGuard) Detach(p string)        { delete(f.attached, p) }
func (f *fakeGuard) Sweep(keep map[string]bool) {
	for p := range f.attached {
		if !keep[p] {
			delete(f.attached, p)
		}
	}
}
func (f *fakeGuard) Put(m int, key, val []byte) error {
	vm := f.vm.maps[100+m]
	if len(key) != vm.key || len(val) != vm.val {
		return fmt.Errorf("map %d: key %d value %d", m, len(key), len(val))
	}
	if m == gmPrefix6 {
		_ = f.Del(m, key)
	}
	if f.twin != nil {
		if err := f.twin.Put(m, key, val); err != nil {
			return err
		}
	}
	if m == gmPrefix6 {
		vm.lpm = append(vm.lpm, vmLPM{key, val})
		return nil
	}
	vm.hash[string(key)] = val
	return nil
}
func (f *fakeGuard) Del(m int, key []byte) error {
	if f.twin != nil {
		_ = f.twin.Del(m, key)
	}
	vm := f.vm.maps[100+m]
	if m == gmPrefix6 {
		for i, e := range vm.lpm {
			if string(e.key) == string(key) {
				vm.lpm = append(vm.lpm[:i:i], vm.lpm[i+1:]...)
				break
			}
		}
		return nil
	}
	delete(vm.hash, string(key))
	return nil
}
func (f *fakeGuard) Dump(m int) ([]guardKV, error) {
	var out []guardKV
	for k, v := range f.vm.maps[100+m].hash {
		out = append(out, guardKV{[]byte(k), v})
	}
	return out, nil
}

type closeFn func()

func (c closeFn) Close() error { c(); return nil }

func (f *fakeGuard) Listen(p string, own bool, fn func(bool, uint16, []byte)) (io.Closer, error) {
	f.socks[p], f.own[p] = fn, own
	return closeFn(func() { delete(f.socks, p) }), nil
}
func (f *fakeGuard) FDB() (map[guardFDBKey]string, error) { return f.fdb, nil }
func (f *fakeGuard) Up(p string) bool                     { return !f.down[p] }
func (f *fakeGuard) Addrs(i string) []netip.Addr          { return f.addrs[i] }
func (f *fakeGuard) Close() { // the maps go with their descriptors
	f.twin = nil
	for _, m := range f.vm.maps {
		clear(m.hash)
		m.lpm = nil
	}
}

const guardL2Text = `router-id 192.0.2.1
vlan 10
interface eth1
 switchport mode access
 switchport access vlan 10
interface eth2
 switchport mode access
 switchport access vlan 10
interface eth3
 switchport mode access
 switchport access vlan 10
interface eth4
 switchport mode trunk
 switchport trunk allowed vlan 10,20
interface vlan10
 ip address 10.10.0.1 255.255.255.0
`

func guardConf(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS(guardL2Text + text)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newGuardRig(t *testing.T, text string) *guardRig {
	t.Helper()
	be := newFakeGuard("eth1", "eth2", "eth3", "eth4", "sw0")
	if guardKernelTwin != nil {
		if be.twin = guardKernelTwin(t, be); be.twin != nil {
			t.Cleanup(func() { t.Logf("%d frames judged by the kernel too", be.twinRuns) })
		}
	}
	r := &guardRig{t: t, be: be, time: time.Unix(1_900_000_000, 0)}
	r.g = newLANGuard(func() (guardBackend, error) { return be, nil })
	r.g.now = func() time.Time { return r.time }
	r.g.file = filepath.Join(t.TempDir(), "new", "bindings.json")
	t.Cleanup(func() { // the file must not be written while its directory is removed
		r.g.mu.Lock()
		saving := r.g.saving
		r.g.mu.Unlock()
		if saving != nil {
			<-saving
		}
	})
	r.conf(text)
	return r
}

func (r *guardRig) conf(text string) {
	r.t.Helper()
	if err := r.g.configure(guardConf(r.t, text)); err != nil {
		r.t.Fatal(err)
	}
}

// send passes a frame into a port and reports whether the guard let it through.
func (r *guardRig) send(port string, frame []byte) bool { return r.sendTag(port, -1, frame) }

func (r *guardRig) sendTag(port string, tci int, frame []byte) bool {
	r.t.Helper()
	if fn := r.be.socks[port]; fn != nil {
		fn(tci >= 0, uint16(max(tci, 0)), frame)
	}
	return r.verdict(port, tci, frame)
}

func (r *guardRig) verdict(port string, tci int, frame []byte) bool {
	r.t.Helper()
	if !r.be.attached[port] {
		return true
	}
	res, err := r.be.vm.runProg(r.be.code, vmRun{frame: frame, tc: true, ifindex: r.be.ifs[port], vlanPresent: tci >= 0, vlanTCI: uint16(max(tci, 0)), vlanProto: 0x0081})
	if err != nil {
		r.t.Fatalf("%s: %v (frame %x)", port, err, frame)
	}
	r.be.maxSteps = max(r.be.maxSteps, r.be.vm.steps)
	if int32(res.verdict) != tcActUnspec && res.verdict != tcActShot {
		r.t.Fatalf("verdict %d", int32(res.verdict))
	}
	// a test run takes no VLAN tag and at least an Ethernet header, and its clock is not ours
	if r.be.twin != nil && tci < 0 && len(frame) >= 14 && len(r.be.vm.maps[100+gmRate].hash) == 0 {
		v, err := r.be.twin.Run(r.be.ifs[port], frame)
		if errors.Is(err, syscall.ENODEV) { // a port the test recreated
			return res.verdict != tcActShot
		}
		// newer kernels refuse to test an IP frame without a whole IP header
		if et := binary.BigEndian.Uint16(frame[12:]); errors.Is(err, syscall.EINVAL) && (et == 0x0800 && len(frame) < 14+20 || et == 0x86dd && len(frame) < 14+40) {
			return res.verdict != tcActShot
		}
		if err != nil {
			r.t.Fatalf("test run: %v (%d bytes)", err, len(frame))
		}
		if v != uint32(res.verdict) {
			r.t.Fatalf("%s: the kernel says %d, the interpreter %d: %x", port, int32(v), int32(res.verdict), frame)
		}
		r.be.twinRuns++
	}
	return res.verdict != tcActShot
}

func (r *guardRig) router(vlan int, frame []byte) { r.be.socks["sw0"](true, uint16(vlan), frame) }

func (r *guardRig) want(what string, got, want bool) {
	r.t.Helper()
	if got != want {
		r.t.Errorf("%s: passed %v, want %v", what, got, want)
	}
}

func (r *guardRig) bound(addr string) *guardBinding {
	for k, b := range r.g.binds {
		if b.text() == addr && k.Domain == 10 {
			return b
		}
	}
	return nil
}

func gmac(n byte) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 0, n} }

var guardBcast = net.HardwareAddr{255, 255, 255, 255, 255, 255}

func ethFrame(dst, src net.HardwareAddr, typ uint16, body []byte) []byte {
	b := append(append([]byte{}, dst...), src...)
	return append(binary.BigEndian.AppendUint16(b, typ), body...)
}

func udp4Frame(src net.HardwareAddr, from, to string, sport, dport uint16, body []byte) []byte {
	return ethFrame(guardBcast, src, 0x0800, buildUDP4(netip.MustParseAddr(from), netip.MustParseAddr(to), sport, dport, body))
}

func dhcpMsg(typ uint8, mac net.HardwareAddr, xid uint32, mod func(p *dhcpPacket)) []byte {
	z := netip.IPv4Unspecified()
	p := &dhcpPacket{Op: 1, XID: xid, CHAddr: mac, CIAddr: z, YIAddr: z, SIAddr: z, GIAddr: z}
	p.setOpt(optMsgType, []byte{typ})
	if mod != nil {
		mod(p)
	}
	return p.encode()
}

func clientFrame(typ uint8, mac net.HardwareAddr, xid uint32, mod func(p *dhcpPacket)) []byte {
	return udp4Frame(mac, "0.0.0.0", "255.255.255.255", 68, 67, dhcpMsg(typ, mac, xid, mod))
}

func serverFrame(typ uint8, client net.HardwareAddr, xid uint32, ip string, lease uint32) []byte {
	return udp4Frame(gmac(0xfe), "10.10.0.254", "255.255.255.255", 67, 68, dhcpMsg(typ, client, xid, func(p *dhcpPacket) {
		p.Op, p.YIAddr = 2, netip.MustParseAddr(ip)
		p.setOpt(optLeaseTime, binary.BigEndian.AppendUint32(nil, lease))
	}))
}

func arpFrame(op uint16, src, sha net.HardwareAddr, spa string, tha net.HardwareAddr, tpa string) []byte {
	b := []byte{0, 1, 8, 0, 6, 4, 0, byte(op)}
	s, d := netip.MustParseAddr(spa).As4(), netip.MustParseAddr(tpa).As4()
	b = append(append(append(append(b, sha...), s[:]...), tha...), d[:]...)
	return ethFrame(guardBcast, src, 0x0806, b)
}

func ip6Frame(src net.HardwareAddr, from, to string, nh byte, body []byte) []byte {
	b := []byte{0x60, 0, 0, 0, byte(len(body) >> 8), byte(len(body)), nh, 255}
	s, d := netip.MustParseAddr(from).As16(), netip.MustParseAddr(to).As16()
	return ethFrame(net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}, src, 0x86dd, append(append(append(b, s[:]...), d[:]...), body...))
}

func ndMsg(typ byte, target string, lla net.HardwareAddr) []byte {
	b := []byte{typ, 0, 0, 0, 0, 0, 0, 0}
	if target != "" {
		a := netip.MustParseAddr(target).As16()
		b = append(b, a[:]...)
	}
	if lla != nil {
		k := byte(1)
		if typ == 136 {
			k = 2
		}
		b = append(append(b, k, 1), lla...)
	}
	return b
}

func raMsg(hop, flags byte) []byte {
	return []byte{134, 0, 0, 0, hop, flags, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0}
}

func guardUDP6(sport, dport uint16, body []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, sport)
	b = binary.BigEndian.AppendUint16(b, dport)
	b = binary.BigEndian.AppendUint16(b, uint16(8+len(body)))
	return append(append(b, 0, 0), body...)
}

// lease runs a whole DHCP exchange of a host on port with a server on eth1.
func (r *guardRig) lease(port string, mac net.HardwareAddr, xid uint32, ip string, secs uint32) {
	r.t.Helper()
	r.want("DISCOVER", r.send(port, clientFrame(1, mac, xid, nil)), true)
	r.want("OFFER", r.send("eth1", serverFrame(dhcpOffer, mac, xid, ip, secs)), true)
	r.want("REQUEST", r.send(port, clientFrame(3, mac, xid, nil)), true)
	r.want("ACK", r.send("eth1", serverFrame(dhcpAck, mac, xid, ip, secs)), true)
}

const guard4Text = `ip dhcp snooping
ip dhcp snooping vlan 10
ip arp inspection vlan 10
interface eth1
 ip dhcp snooping trust
 ip arp inspection trust
interface eth2
 ip verify source port-security
interface eth3
 ip verify source
`

func TestLANGuardIPv4(t *testing.T) {
	r := newGuardRig(t, guard4Text)
	a, b, evil := gmac(2), gmac(3), gmac(0x66)
	z := make(net.HardwareAddr, 6)
	pkt := func(mac net.HardwareAddr, ip string) []byte { return udp4Frame(mac, ip, "192.0.2.1", 1000, 53, nil) }

	r.want("packet before a lease", r.send("eth2", pkt(a, "10.10.0.50")), false)
	r.lease("eth2", a, 1, "10.10.0.50", 3600)
	if x := r.bound("10.10.0.50"); x == nil || x.Port != "eth2" || x.MAC != [6]byte(a) || x.Lease != time.Hour {
		t.Fatalf("binding %+v", x)
	}
	r.want("bound packet", r.send("eth2", pkt(a, "10.10.0.50")), true)
	r.want("stolen address, other port", r.send("eth3", pkt(evil, "10.10.0.50")), false)
	r.want("wrong MAC with port-security", r.send("eth2", pkt(evil, "10.10.0.50")), false)
	r.want("other address", r.send("eth2", pkt(a, "10.10.0.51")), false)
	r.want("trusted port", r.send("eth1", pkt(evil, "10.10.0.99")), true)

	r.lease("eth3", b, 2, "10.10.0.60", 3600)
	r.want("any MAC without port-security", r.send("eth3", pkt(evil, "10.10.0.60")), true)

	r.want("ARP of the owner", r.send("eth2", arpFrame(1, a, a, "10.10.0.50", z, "10.10.0.1")), true)
	r.want("ARP probe", r.send("eth2", arpFrame(1, a, a, "0.0.0.0", z, "10.10.0.50")), true)
	r.want("ARP for the gateway's address", r.send("eth3", arpFrame(2, b, b, "10.10.0.1", a, "10.10.0.50")), false)
	r.want("ARP for another host's address", r.send("eth3", arpFrame(1, b, b, "10.10.0.50", z, "10.10.0.1")), false)
	r.want("priority-tagged ARP spoof", r.sendTag("eth3", 0xe000, arpFrame(1, b, b, "10.10.0.50", z, "10.10.0.1")), false)
	r.want("ARP on the trusted port", r.send("eth1", arpFrame(2, evil, evil, "10.10.0.1", a, "10.10.0.50")), true)
	short := arpFrame(1, b, b, "10.10.0.60", z, "10.10.0.1")[:30]
	r.want("truncated ARP", r.send("eth3", short), false)

	r.want("rogue server", r.send("eth3", serverFrame(dhcpOffer, a, 9, "10.10.0.200", 60)), false)
	r.want("reply to a relay", r.send("eth3", udp4Frame(b, "10.10.0.60", "10.10.0.1", 67, 67, dhcpMsg(5, a, 9, func(p *dhcpPacket) { p.Op = 2 }))), false)
	r.want("other client's address inside", r.send("eth3", udp4Frame(evil, "0.0.0.0", "255.255.255.255", 68, 67, dhcpMsg(1, a, 7, nil))), false)
	r.want("option 82 from a host", r.send("eth3", clientFrame(1, b, 7, func(p *dhcpPacket) { p.setOpt(82, []byte{1, 1, 1}) })), false)
	r.want("relay address from a host", r.send("eth3", clientFrame(1, b, 7, func(p *dhcpPacket) { p.GIAddr = netip.MustParseAddr("10.10.0.9") })), false)
	forged := func(typ uint8, from net.HardwareAddr) []byte {
		return clientFrame(typ, from, 8, func(p *dhcpPacket) {
			if typ == dhcpRelease {
				p.CIAddr = netip.MustParseAddr("10.10.0.50")
			} else {
				p.setOpt(optRequested, []byte{10, 10, 0, 50})
			}
		})
	}
	r.want("forged release", r.send("eth3", forged(dhcpRelease, b)), false)
	r.want("forged release, forged MAC", r.send("eth3", forged(dhcpRelease, a)), false)
	r.want("forged decline", r.send("eth3", forged(dhcpDecline, b)), false)
	if r.bound("10.10.0.50") == nil {
		t.Fatal("a forged release removed the binding")
	}
	frag := clientFrame(1, b, 7, nil)
	frag[14+6] = 0x20
	r.want("fragmented DHCP", r.send("eth3", frag), false)
	r.want("own release", r.send("eth2", forged(dhcpRelease, a)), true)
	if r.bound("10.10.0.50") != nil {
		t.Fatal("the binding outlived its release")
	}
	r.want("packet after the release", r.send("eth2", pkt(a, "10.10.0.50")), false)

	r.g.tick()
	st := r.g.status()
	var viol []string
	for _, v := range st.Violations {
		viol = append(viol, v.Interface+" "+v.Reason+" "+v.MAC+" "+v.Address)
	}
	all := strings.Join(viol, "\n")
	for _, w := range []string{"eth3 " + guardReasonText[grARPBinding] + " 0200.0000.0003 10.10.0.50",
		"eth2 " + guardReasonText[grSource4] + " 0200.0000.0066 10.10.0.50", "eth3 " + guardReasonText[grDHCPServer]} {
		if !strings.Contains(all, w) {
			t.Errorf("violations lack %q:\n%s", w, all)
		}
	}
}

// A host that moves: a new exchange on the other port takes the binding with it. An
// attacker who repeats a client's broadcast does not.
func TestLANGuardMoveAndRace(t *testing.T) {
	r := newGuardRig(t, guard4Text)
	a := gmac(2)
	r.lease("eth2", a, 1, "10.10.0.50", 3600)
	r.lease("eth3", a, 2, "10.10.0.50", 3600)
	if b := r.bound("10.10.0.50"); b.Port != "eth3" {
		t.Fatalf("bound to %s", b.Port)
	}
	r.want("new port", r.send("eth3", udp4Frame(a, "10.10.0.50", "192.0.2.1", 1, 53, nil)), true)
	r.want("old port", r.send("eth2", udp4Frame(a, "10.10.0.50", "192.0.2.1", 1, 53, nil)), false)

	req := clientFrame(3, a, 77, nil)
	r.send("eth3", req)
	r.send("eth2", req)
	r.send("eth1", serverFrame(dhcpAck, a, 77, "10.10.0.50", 3600))
	if b := r.bound("10.10.0.50"); b.Port != "eth3" {
		t.Fatalf("a repeated broadcast moved the binding to %s", b.Port)
	}
	// renewal pushes the expiry
	r.time = r.time.Add(50 * time.Minute)
	r.send("eth3", clientFrame(3, a, 78, nil))
	r.send("eth1", serverFrame(dhcpAck, a, 78, "10.10.0.50", 3600))
	r.time = r.time.Add(30 * time.Minute)
	r.g.tick()
	if r.bound("10.10.0.50") == nil {
		t.Fatal("expired in spite of the renewal")
	}
	r.time = r.time.Add(31 * time.Minute)
	r.g.tick()
	if r.bound("10.10.0.50") != nil {
		t.Fatal("not expired")
	}
	r.want("after expiry", r.send("eth3", udp4Frame(a, "10.10.0.50", "192.0.2.1", 1, 53, nil)), false)
}

// The router's own server: its answers leave through the bridge device, and leases from
// before the guard are found through the MAC table.
func TestLANGuardOwnServer(t *testing.T) {
	r := newGuardRig(t, guard4Text)
	a, b := gmac(2), gmac(3)
	r.send("eth2", clientFrame(3, a, 5, nil))
	r.router(10, serverFrame(dhcpAck, a, 5, "10.10.0.70", 600))
	if x := r.bound("10.10.0.70"); x == nil || x.Port != "eth2" {
		t.Fatalf("%+v", x)
	}
	r.be.fdb[guardFDBKey{10, [6]byte(b)}] = "eth3"
	r.g.leases = func() []DHCPLeaseStatus {
		return []DHCPLeaseStatus{
			{Interface: "vlan10", IP: "10.10.0.71", MAC: b.String(), State: "active", Expires: "infinite"},
			{Interface: "vlan10", IP: "10.10.0.72", MAC: gmac(9).String(), State: "active"},
			{Interface: "vlan10", IP: "10.10.0.73", MAC: b.String(), State: "expired"},
			{Interface: "eth9", IP: "10.10.0.74", MAC: b.String(), State: "active"},
		}
	}
	r.g.tick()
	if x := r.bound("10.10.0.71"); x == nil || x.Port != "eth3" || x.Source != guardSrcLease || !x.Expiry.IsZero() {
		t.Fatalf("%+v", x)
	}
	for _, no := range []string{"10.10.0.72", "10.10.0.73", "10.10.0.74"} {
		if r.bound(no) != nil {
			t.Errorf("%s bound", no)
		}
	}
	r.want("seeded host", r.send("eth3", arpFrame(1, b, b, "10.10.0.71", b, "10.10.0.1")), true)
}

func TestLANGuardRestart(t *testing.T) {
	r := newGuardRig(t, guard4Text)
	a := gmac(2)
	r.lease("eth2", a, 1, "10.10.0.50", 3600)
	pkt := udp4Frame(a, "10.10.0.50", "192.0.2.1", 1, 53, nil)
	for _, attached := range []bool{false, true} {
		r.g.shutdown(attached)
		if r.be.attached["eth2"] != attached {
			t.Fatalf("attached %v after shutdown(%v)", r.be.attached["eth2"], attached)
		}
		for _, m := range r.be.vm.maps { // new maps, as in a new process
			clear(m.hash)
		}
		r.time = r.time.Add(59 * time.Minute)
		r.conf(guard4Text)
		r.want("bound host after a restart", r.send("eth2", pkt), true)
		r.want("another host after a restart", r.send("eth3", pkt), false)
		if left := r.bound("10.10.0.50").Expiry.Sub(r.time); left < 29*time.Minute || left > time.Hour {
			t.Fatalf("lifetime after the restart: %s", left)
		}
	}
	// taking the guard away takes everything out of the kernel
	r.conf("")
	if len(r.be.attached) != 0 || len(r.be.vm.maps[100+gmCtx].hash) != 0 || len(r.be.vm.maps[100+gmBind4].hash) != 0 || len(r.be.socks) != 0 {
		t.Fatalf("left behind: %v %v", r.be.attached, r.be.socks)
	}
}

// A disk that takes its time holds up neither the bindings of new hosts nor the loop, and
// what changed meanwhile is written next.
func TestLANGuardSlowDisk(t *testing.T) {
	r := newGuardRig(t, guard4Text)
	begun, disk := make(chan string, 9), make(chan error)
	r.g.write = func(_ string, data []byte, _ os.FileMode) error { begun <- string(data); return <-disk }
	r.lease("eth2", gmac(2), 1, "10.10.0.50", 3600)
	r.g.tick()
	if data := <-begun; !strings.Contains(data, "10.10.0.50") {
		t.Fatalf("written: %s", data)
	}
	// while it is being written
	r.lease("eth3", gmac(3), 2, "10.10.0.60", 3600)
	r.want("a host with a new lease", r.send("eth3", udp4Frame(gmac(3), "10.10.0.60", "192.0.2.1", 1, 53, nil)), true)
	r.g.tick()
	if len(begun) != 0 {
		t.Fatal("two writes at a time")
	}
	saving := r.g.saving
	disk <- errors.New("disk full")
	<-saving
	r.g.tick()
	if data := <-begun; !strings.Contains(data, "10.10.0.50") || !strings.Contains(data, "10.10.0.60") {
		t.Errorf("written next: %s", data)
	}
	// a shutdown waits for it, and its own table is the last
	stopped := make(chan bool)
	go func() { r.g.shutdown(false); close(stopped) }()
	disk <- nil
	<-begun
	disk <- nil
	<-stopped
}

func TestLANGuardFileClock(t *testing.T) {
	r := newGuardRig(t, guard4Text)
	r.lease("eth2", gmac(2), 1, "10.10.0.50", 3600)
	r.lease("eth3", gmac(3), 2, "10.10.0.60", 0xffffffff)
	data := r.g.encodeBindings()
	for _, c := range []struct {
		name string
		now  time.Time
		n    int
		left time.Duration
	}{
		{"at once", r.time, 2, time.Hour},
		{"no clock yet", time.Unix(1000, 0), 2, time.Hour},
		{"after the lease", r.time.Add(3 * time.Hour), 2, 30 * time.Minute},
		{"after days", r.time.Add(72 * time.Hour), 1, 0},
	} {
		bs, err := decodeGuardBindings(data, c.now)
		if err != nil || len(bs) != c.n {
			t.Fatalf("%s: %d bindings, %v", c.name, len(bs), err)
		}
		if c.left != 0 && bs[0].Expiry.Sub(c.now) != c.left {
			t.Errorf("%s: %s left, want %s", c.name, bs[0].Expiry.Sub(c.now), c.left)
		}
		if l := bs[len(bs)-1]; !l.Expiry.IsZero() {
			t.Errorf("%s: the infinite lease expires %v", c.name, l.Expiry)
		}
	}
	if _, err := decodeGuardBindings([]byte("{"), r.time); err == nil {
		t.Error("garbage accepted")
	}
}

func TestLANGuardMonitorAndInterfaces(t *testing.T) {
	r := newGuardRig(t, guard4Text+"first-hop-security monitor vlan 10\n")
	r.want("monitored rogue server", r.send("eth3", serverFrame(dhcpOffer, gmac(2), 9, "10.10.0.200", 60)), true)
	r.want("monitored source", r.send("eth2", udp4Frame(gmac(2), "10.10.0.5", "192.0.2.1", 1, 53, nil)), true)
	r.g.tick()
	st := r.g.status()
	if len(st.Violations) != 2 || !st.Violations[0].Monitor {
		t.Fatalf("%+v", st.Violations)
	}
	// from monitoring to enforcing, in place
	r.conf(guard4Text)
	r.want("enforced", r.send("eth3", serverFrame(dhcpOffer, gmac(2), 9, "10.10.0.200", 60)), false)
	// the interface goes and comes back with another index
	r.lease("eth2", gmac(2), 1, "10.10.0.50", 3600)
	pkt := udp4Frame(gmac(2), "10.10.0.50", "192.0.2.1", 1, 53, nil)
	r.be.ifs["eth2"] = 0
	delete(r.be.attached, "eth2")
	r.g.tick()
	r.be.ifs["eth2"] = 77
	r.g.tick()
	r.want("bound after the interface returned", r.send("eth2", pkt), true)
	r.want("still guarded", r.send("eth2", udp4Frame(gmac(2), "10.10.0.51", "192.0.2.1", 1, 53, nil)), false)
	for k := range r.be.vm.maps[100+gmCtx].hash {
		if binary.NativeEndian.Uint32([]byte(k)) == 11 {
			t.Error("a context of the old index is left")
		}
	}
	// somebody removed the classifier
	delete(r.be.attached, "eth3")
	for range 5 {
		r.g.tick()
	}
	if !r.be.attached["eth3"] {
		t.Error("not attached again")
	}
}

func TestLANGuardRates(t *testing.T) {
	r := newGuardRig(t, "ip dhcp snooping\nip dhcp snooping vlan 10\nip arp inspection vlan 10\nip source binding 0200.0000.0002 vlan 10 10.10.0.5 interface eth2\n"+
		"interface eth2\n ip dhcp snooping limit rate 5\n ip arp inspection limit rate 3 burst interval 2\n")
	n := 0
	for i := range 20 {
		if r.send("eth2", clientFrame(1, gmac(2), uint32(i), nil)) {
			n++
		}
	}
	if n != 5 {
		t.Errorf("%d DHCP messages passed a limit of 5", n)
	}
	r.be.vm.now += 2e9
	r.want("next second", r.send("eth2", clientFrame(1, gmac(2), 99, nil)), true)
	n = 0
	for range 20 {
		if r.send("eth2", arpFrame(1, gmac(2), gmac(2), "10.10.0.5", gmac(9), "10.10.0.1")) {
			n++
		}
	}
	if n != 6 {
		t.Errorf("%d ARP packets passed 3/s in 2 s", n)
	}
	// a flood of clients does not crowd out another port's exchange
	r.send("eth3", clientFrame(3, gmac(3), 5, nil))
	for i := range 3000 {
		m := net.HardwareAddr{2, 9, 9, 9, byte(i >> 8), byte(i)}
		r.be.socks["eth2"](false, 0, clientFrame(1, m, uint32(i), nil))
	}
	if len(r.g.pending) > guardMaxPending+1 {
		t.Errorf("%d exchanges followed", len(r.g.pending))
	}
	r.router(10, serverFrame(dhcpAck, gmac(3), 5, "10.10.0.70", 600))
	if r.bound("10.10.0.70") == nil {
		t.Error("the flood on eth2 broke a lease on eth3")
	}
}

func TestLANGuardARPLists(t *testing.T) {
	text := `arp access-list PRINTERS
 permit ip host 10.10.0.200 mac host 0200.0000.0020
 permit ip 10.10.0.208 0.0.0.7 mac 0200.0000.0030 0000.0000.000f
 deny ip any mac host 0200.0000.0066
ip arp inspection vlan 10
ip arp inspection filter PRINTERS vlan 10%s
ip arp inspection validate src-mac dst-mac ip
ip source binding 0200.0000.0066 vlan 10 10.10.0.66 interface eth3
ip source binding 0200.0000.0002 vlan 10 10.10.0.2 interface eth2
`
	r := newGuardRig(t, fmt.Sprintf(text, ""))
	arp := func(mac byte, ip string) []byte { return arpFrame(1, gmac(mac), gmac(mac), ip, gmac(1), "10.10.0.1") }
	r.want("listed", r.send("eth3", arp(0x20, "10.10.0.200")), true)
	r.want("listed address, other MAC", r.send("eth3", arp(0x21, "10.10.0.200")), false)
	r.want("wildcards", r.send("eth3", arp(0x3c, "10.10.0.213")), true)
	r.want("outside the wildcards", r.send("eth3", arp(0x3c, "10.10.0.216")), false)
	r.want("denied although bound", r.send("eth3", arp(0x66, "10.10.0.66")), false)
	r.want("fallback to the bindings", r.send("eth2", arp(2, "10.10.0.2")), true)
	r.want("sender MAC differs", r.send("eth2", arpFrame(1, gmac(9), gmac(2), "10.10.0.2", gmac(1), "10.10.0.1")), false)
	r.want("target MAC differs", r.send("eth2", arpFrame(2, gmac(2), gmac(2), "10.10.0.2", gmac(1), "10.10.0.1")), false)
	good := arpFrame(2, gmac(2), gmac(2), "10.10.0.2", gmac(1), "10.10.0.1")
	copy(good, gmac(1))
	r.want("good reply", r.send("eth2", good), true)
	r.want("multicast sender", r.send("eth2", arp(2, "224.0.0.5")), false)
	r.want("probe with validate ip", r.send("eth2", arp(2, "0.0.0.0")), false)
	r.conf(strings.Replace(fmt.Sprintf(text, " static"), "mac ip\n", "mac ip allow zeros\n", 1))
	r.want("static filter: no fallback", r.send("eth2", arp(2, "10.10.0.2")), false)
	r.want("static filter: listed", r.send("eth2", arp(0x20, "10.10.0.200")), true)
	r.conf(strings.Replace(fmt.Sprintf(text, ""), "mac ip\n", "mac ip allow zeros\n", 1))
	r.want("probe with allow zeros", r.send("eth2", arp(2, "0.0.0.0")), true)
}

const guard6Text = `ipv6 nd raguard policy UPLINK
 trusted-port
ipv6 dhcp guard policy UPLINK
 device-role server
ipv6 nd inspection policy UPLINK
 trusted-port
ipv6 source-guard policy UPLINK
 trusted
vlan configuration 10
 ipv6 nd raguard
 ipv6 dhcp guard
 ipv6 nd inspection
 ipv6 source-guard
interface eth1
 ipv6 nd raguard attach-policy UPLINK
 ipv6 dhcp guard attach-policy UPLINK
 ipv6 nd inspection attach-policy UPLINK
 ipv6 source-guard attach-policy UPLINK
`

// hideIPv6 puts an ICMPv6 or UDP body behind a header chain.
func hideIPv6(chain []byte, upper byte, body []byte) (nh byte, out []byte) {
	out, nh = body, upper
	for i := len(chain) - 1; i >= 0; i-- {
		switch chain[i] {
		case 44:
			out = append([]byte{nh, 0, 0, 0, 1, 2, 3, 4}, out...)
		case 51:
			out = append(append([]byte{nh, 4}, make([]byte, 22)...), out...)
		default:
			out = append([]byte{nh, 0, 1, 4, 0, 0, 0, 0}, out...)
		}
		nh = chain[i]
	}
	return nh, out
}

func TestLANGuardRAEvasion(t *testing.T) {
	r := newGuardRig(t, "vlan configuration 10\n ipv6 nd raguard\n ipv6 dhcp guard\ninterface eth1\n ipv6 nd raguard attach-policy R\n"+
		"ipv6 nd raguard policy R\n device-role router\n hop-limit minimum 64\n hop-limit maximum 64\n managed-config-flag off\n other-config-flag on\n router-preference maximum medium\n")
	evil := gmac(0x66)
	ra := raMsg(64, 0)
	redirect := append([]byte{137}, make([]byte, 39)...)
	dhcp := guardUDP6(547, 546, []byte{7, 1, 2, 3})
	rnd := rand.New(rand.NewSource(3))
	exts := []byte{0, 43, 44, 51, 60, 135, 139, 140}
	for i := range 400 {
		var chain []byte
		for range i % 12 {
			chain = append(chain, exts[rnd.Intn(len(exts))])
		}
		for what, m := range map[string]struct {
			nh   byte
			body []byte
		}{"RA": {58, ra}, "redirect": {58, redirect}, "DHCPv6 reply": {17, dhcp}} {
			nh, b := hideIPv6(chain, m.nh, m.body)
			f := ip6Frame(evil, "fe80::66", "ff02::1", nh, b)
			r.want(fmt.Sprintf("%s behind %v", what, chain), r.send("eth3", f), false)
			r.want("the same with a priority tag", r.sendTag("eth3", 0, f), false)
			inner := append([]byte{0, 0}, f[12:]...)
			r.want("behind a second tag", r.sendTag("eth3", 0, ethFrame(guardBcast, evil, 0x8100, inner)), false)
			snap := append([]byte{0xaa, 0xaa, 3, 0, 0, 0}, f[12:]...)
			r.want("behind LLC/SNAP", r.send("eth3", ethFrame(guardBcast, evil, uint16(len(snap)), snap)), false)
			// a first fragment that ends before the message does
			if cut := f[:54+rnd.Intn(len(b)+1)]; len(cut) < len(f)-len(m.body)+1 {
				r.want(fmt.Sprintf("%s behind %v cut at %d", what, chain, len(cut)), r.send("eth3", cut), false)
			}
		}
	}
	// what is not guarded passes: a later fragment, other ICMPv6, plain UDP, STP
	later := append([]byte{58, 0, 0x05, 0xa8, 1, 2, 3, 4}, ra...)
	r.want("later fragment", r.send("eth3", ip6Frame(evil, "fe80::66", "ff02::1", 44, later)), true)
	r.want("echo", r.send("eth3", ip6Frame(evil, "fe80::66", "ff02::1", 58, []byte{128, 0, 0, 0, 0, 0, 0, 0})), true)
	r.want("NS", r.send("eth3", ip6Frame(evil, "fe80::66", "ff02::1", 58, ndMsg(135, "fe80::1", evil))), true)
	r.want("no next header", r.send("eth3", ip6Frame(evil, "fe80::66", "ff02::1", 59, nil)), true)
	r.want("DHCPv6 solicit", r.send("eth3", ip6Frame(evil, "fe80::66", "ff02::1:2", 17, guardUDP6(546, 547, []byte{1, 1, 2, 3}))), true)
	r.want("STP", r.send("eth3", ethFrame(guardBcast, evil, 38, append([]byte{0x42, 0x42, 3}, make([]byte, 35)...))), true)
	r.want("CDP", r.send("eth3", ethFrame(guardBcast, evil, 20, []byte{0xaa, 0xaa, 3, 0, 0, 0xc, 0x20, 0, 2, 180, 0, 0, 0, 0, 0, 0})), true)

	for _, c := range []struct {
		hop, flags byte
		ok         bool
	}{{64, 0x40, true}, {63, 0x40, false}, {65, 0x40, false}, {64, 0, false}, {64, 0xc0, false}, {64, 0x48, false}, {64, 0x58, true}} {
		r.want(fmt.Sprintf("router port RA hop %d flags %#x", c.hop, c.flags), r.send("eth1", ip6Frame(gmac(1), "fe80::1", "ff02::1", 58, raMsg(c.hop, c.flags))), c.ok)
	}
	nh, b := hideIPv6([]byte{44}, 58, raMsg(64, 0x40))
	r.want("fragmented RA on the router port", r.send("eth1", ip6Frame(gmac(1), "fe80::1", "ff02::1", nh, b)), false)
	r.want("VLAN 20 is not guarded", r.sendTag("eth4", 20, ip6Frame(evil, "fe80::66", "ff02::1", 58, ra)), true)
	r.want("VLAN 10 on the trunk is", r.sendTag("eth4", 10, ip6Frame(evil, "fe80::66", "ff02::1", 58, ra)), false)
	t.Logf("longest run %d instructions, program %d", r.be.maxSteps, len(r.be.code)/8)
}

func TestLANGuardIPv6Bindings(t *testing.T) {
	r := newGuardRig(t, guard6Text)
	a, evil, gw := gmac(2), gmac(0x66), gmac(1)
	nd := func(mac net.HardwareAddr, src string, typ byte, target string, lla net.HardwareAddr) []byte {
		return ip6Frame(mac, src, "ff02::1", 58, ndMsg(typ, target, lla))
	}
	data := func(mac net.HardwareAddr, src string) []byte {
		return ip6Frame(mac, src, "2001:db8:ffff::1", 6, make([]byte, 20))
	}
	r.want("gateway", r.send("eth1", nd(gw, "fe80::1", 136, "fe80::1", gw)), true)
	r.want("data before a binding", r.send("eth2", data(a, "2001:db8::2")), false)
	r.want("DAD", r.send("eth2", nd(a, "::", 135, "2001:db8::2", nil)), true)
	r.want("data after DAD", r.send("eth2", data(a, "2001:db8::2")), true)
	r.want("stolen address", r.send("eth3", data(evil, "2001:db8::2")), false)
	r.want("claim of a bound address", r.send("eth3", nd(evil, "fe80::66", 136, "2001:db8::2", evil)), false)
	if b := r.bound("2001:db8::2"); b == nil || b.Port != "eth2" {
		t.Fatalf("stolen: %+v", b)
	}
	r.want("claim of the gateway", r.send("eth3", nd(evil, "fe80::66", 136, "fe80::1", evil)), false)
	if b := r.bound("fe80::1"); b == nil || b.Port != "eth1" {
		t.Fatalf("gateway: %+v", b)
	}
	r.want("other link-layer address", r.send("eth2", nd(a, "2001:db8::2", 135, "fe80::1", evil)), false)
	eight := ndMsg(136, "2001:db8::2", nil)
	for range 9 {
		eight = append(eight, 14, 1, 0, 0, 0, 0, 0, 0)
	}
	r.want("link-layer address behind many options", r.send("eth2", ip6Frame(a, "2001:db8::2", "ff02::1", 58, append(eight, append([]byte{2, 1}, evil...)...))), false)
	r.want("router solicitation without a source", r.send("eth3", ip6Frame(evil, "::", "ff02::2", 58, ndMsg(133, "", nil))), true)
	r.want("a source-less TCP packet", r.send("eth3", data(evil, "::")), false)
	r.want("the host itself", r.send("eth2", nd(a, "2001:db8::2", 135, "fe80::1", a)), true)

	// the owner's port loses its link: the address is free again
	r.be.down["eth2"] = true
	r.send("eth3", nd(evil, "::", 135, "2001:db8::2", nil))
	if b := r.bound("2001:db8::2"); b.Port != "eth3" {
		t.Fatalf("not taken over: %+v", b)
	}
	r.be.down = map[string]bool{}

	// the router's own addresses are nobody's
	r.be.addrs["vlan10"] = []netip.Addr{netip.MustParseAddr("fe80::aa")}
	r.g.tick()
	r.want("the router's address", r.send("eth3", nd(evil, "::", 136, "fe80::aa", evil)), false)
	if r.bound("fe80::aa") != nil {
		t.Error("bound the router's address")
	}

	// DHCPv6: an address and a delegated prefix from the server behind eth1
	solicit := func(xid byte) []byte {
		return ip6Frame(a, "fe80::2", "ff02::1:2", 17, guardUDP6(546, 547, []byte{3, 0, 0, xid}))
	}
	r.want("DHCPv6 request", r.send("eth2", solicit(9)), true)
	ia := append(make([]byte, 12), encodeIAAddr("2001:db8::100", 600)...)
	body := appendDH6Opts([]byte{7, 0, 0, 9}, []dh6Opt{{o6IANA, ia}, {o6IAPD, encodeDH6IAPD(1, 0, 0, []dh6PDGrant{{netip.MustParsePrefix("2001:db8:100::/56"), 600, 600}}, -1)}})
	reply := ip6Frame(gw, "fe80::1", "fe80::2", 17, guardUDP6(547, 546, body))
	r.want("rogue DHCPv6 reply", r.send("eth3", reply), false)
	if r.bound("2001:db8::100") != nil {
		t.Fatal("believed the rogue reply")
	}
	r.want("DHCPv6 reply", r.send("eth1", reply), true)
	r.want("DHCPv6 address", r.send("eth2", data(a, "2001:db8::100")), true)
	r.want("delegated prefix", r.send("eth2", data(a, "2001:db8:100:7::9")), true)
	r.want("beyond the prefix", r.send("eth2", data(a, "2001:db8:101::9")), false)
	r.want("delegated prefix on another port", r.send("eth3", data(evil, "2001:db8:100:7::9")), false)
	r.time = r.time.Add(11 * time.Minute)
	r.g.tick()
	r.want("after the lease", r.send("eth2", data(a, "2001:db8:100:7::9")), false)

	st := r.g.status()
	if len(st.Bindings) == 0 || len(st.Violations) == 0 {
		t.Fatalf("%+v", st)
	}
}

func encodeIAAddr(a string, valid uint32) []byte {
	x := netip.MustParseAddr(a).As16()
	b := binary.BigEndian.AppendUint32(append([]byte{}, x[:]...), valid)
	return appendDH6Opts(nil, []dh6Opt{{o6IAAddr, binary.BigEndian.AppendUint32(b, valid)}})
}

func TestLANGuardNDLimit(t *testing.T) {
	r := newGuardRig(t, "ipv6 nd inspection policy FEW\n limit address-count 3\nvlan configuration 10\n ipv6 nd inspection attach-policy FEW\n")
	for i := range 20 {
		r.send("eth2", ip6Frame(gmac(2), "::", "ff02::1", 58, ndMsg(135, fmt.Sprintf("2001:db8::%x", i+1), nil)))
	}
	if n := r.g.countND("eth2"); n != 3 {
		t.Errorf("%d addresses on a port that may hold 3", n)
	}
}

// Whatever arrives, the program neither reads out of bounds nor runs away, and the
// learner does not panic.
func TestLANGuardRandomFrames(t *testing.T) {
	r := newGuardRig(t, guard4Text+guard6Text+"arp access-list L\n deny ip any mac any\nip arp inspection filter L vlan 10\nip arp inspection validate src-mac dst-mac ip\n")
	rnd := rand.New(rand.NewSource(1))
	seeds := [][]byte{
		clientFrame(1, gmac(2), 1, func(p *dhcpPacket) { p.setOpt(12, []byte("host")); p.setOpt(55, []byte{1, 3, 6}) }),
		serverFrame(5, gmac(2), 1, "10.10.0.9", 60), arpFrame(1, gmac(2), gmac(2), "10.10.0.9", gmac(1), "10.10.0.1"),
		ip6Frame(gmac(2), "fe80::2", "ff02::1", 58, ndMsg(136, "fe80::2", gmac(2))), ip6Frame(gmac(2), "fe80::2", "ff02::1", 58, raMsg(64, 0)),
		ip6Frame(gmac(2), "fe80::2", "ff02::1", 44, append([]byte{60, 0, 0, 1, 0, 0, 0, 0}, make([]byte, 40)...)),
	}
	for i := range 30000 {
		f := append([]byte{}, seeds[rnd.Intn(len(seeds))]...)
		for range rnd.Intn(6) {
			f[12+rnd.Intn(min(len(f)-12, 90))] = byte(rnd.Int())
		}
		f = f[:rnd.Intn(len(f)+1)]
		if i%3 == 0 {
			f = append(f, make([]byte, rnd.Intn(300))...)
		}
		r.send([]string{"eth1", "eth2", "eth3"}[i%3], f)
	}
}

// The learning sockets' filter passes what the learner reads and nothing else.
func TestLANGuardSocketFilter(t *testing.T) {
	run := func(p []byte) bool {
		var a, x uint32
		for pc := 0; ; pc++ {
			i := guardFilterProg[pc]
			k := i[3]
			ld := func(n uint32, size uint32) (uint32, bool) {
				if uint32(len(p)) < n+size {
					return 0, false
				}
				if size == 1 {
					return uint32(p[n]), true
				}
				return uint32(binary.BigEndian.Uint16(p[n:])), true
			}
			ok := true
			jump := func(c bool) {
				if c {
					pc += int(i[1])
				} else {
					pc += int(i[2])
				}
			}
			switch i[0] {
			case 0x28:
				a, ok = ld(k, 2)
			case 0x30:
				a, ok = ld(k, 1)
			case 0x48:
				a, ok = ld(x+k, 2)
			case 0xb1:
				x, ok = ld(k, 1)
				x = 4 * (x & 15)
			case 0x15:
				jump(a == k)
			case 0x25:
				jump(a > k)
			case 0x35:
				jump(a >= k)
			case 0x45:
				jump(a&k != 0)
			case 0x06:
				return k != 0
			default:
				t.Fatalf("opcode %#x", i[0])
			}
			if !ok {
				return false
			}
		}
	}
	m := gmac(2)
	for _, c := range []struct {
		name string
		f    []byte
		want bool
	}{
		{"DHCP client", clientFrame(1, m, 1, nil), true},
		{"DHCP server", serverFrame(5, m, 1, "10.10.0.9", 1), true},
		{"DNS", udp4Frame(m, "10.0.0.1", "10.0.0.2", 53, 53, nil), false},
		{"port 69", udp4Frame(m, "10.0.0.1", "10.0.0.2", 53, 69, nil), false},
		{"ARP", arpFrame(1, m, m, "10.0.0.1", m, "10.0.0.2"), false},
		{"DHCPv6 547", ip6Frame(m, "fe80::1", "ff02::1", 17, guardUDP6(1, 547, nil)), true},
		{"DHCPv6 546", ip6Frame(m, "fe80::1", "ff02::1", 17, guardUDP6(1, 546, nil)), true},
		{"UDP 545", ip6Frame(m, "fe80::1", "ff02::1", 17, guardUDP6(1, 545, nil)), false},
		{"UDP 548", ip6Frame(m, "fe80::1", "ff02::1", 17, guardUDP6(1, 548, nil)), false},
		{"RS", ip6Frame(m, "fe80::1", "ff02::1", 58, ndMsg(133, "", nil)), true},
		{"NA", ip6Frame(m, "fe80::1", "ff02::1", 58, ndMsg(136, "fe80::1", nil)), true},
		{"echo", ip6Frame(m, "fe80::1", "ff02::1", 58, make([]byte, 8)), false},
		{"redirect", ip6Frame(m, "fe80::1", "ff02::1", 58, append([]byte{137}, make([]byte, 39)...)), false},
		{"TCP", ip6Frame(m, "fe80::1", "ff02::1", 6, make([]byte, 20)), false},
	} {
		if got := run(c.f); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
		if _, err := parseGuardFrame(c.f); c.want && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestLANGuardFDB(t *testing.T) {
	m := guardFDB([]fdbEntry{
		{MAC: "02:00:00:00:00:02", Dev: "eth2", Master: "sw0", VLAN: 10},
		{MAC: "02:00:00:00:00:02", Dev: "eth2", Master: "sw0"},
		{MAC: "02:00:00:00:00:03", Dev: "eth3", Master: "sw0", VLAN: 10, State: "permanent"},
		{MAC: "02:00:00:00:00:04", Dev: "eth5", Master: "bg7"},
		{MAC: "33:33:00:00:00:01", Dev: "eth5", Master: "bg7"},
	})
	if len(m) != 2 || m[guardFDBKey{10, [6]byte(gmac(2))}] != "eth2" || m[guardFDBKey{guardDomainOf(0, 7), [6]byte(gmac(4))}] != "eth5" {
		t.Errorf("%v", m)
	}
}

// Seen by TestStatefulConfig: the line of a default alone left an empty section behind.
func TestLANGuardDefaultLineLeavesNothing(t *testing.T) {
	c, err := parseIOS("router-id 192.0.2.1\nip dhcp snooping verify mac-address\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.LANGuard != nil {
		t.Errorf("section %+v", c.LANGuard)
	}
}

const guardAllText = `ip dhcp snooping
ip dhcp snooping vlan 10,20
no ip dhcp snooping verify mac-address
ip dhcp snooping information option allow-untrusted
ip arp inspection vlan 10
ip arp inspection validate src-mac dst-mac ip allow zeros
ip arp inspection filter STATIC vlan 10
ip arp inspection filter STATIC vlan 20 static
ip source binding 0200.0000.0009 vlan 10 10.10.0.9 interface eth3
ipv6 neighbor binding vlan 10 2001:db8::9 interface eth3 0200.0000.0009
first-hop-security monitor vlan 20
arp access-list STATIC
 permit ip host 10.10.0.9 mac host 0200.0000.0009
 permit ip 10.10.1.0 0.0.0.255 mac 0200.0000.0000 0000.0000.ffff
 deny ip any mac any
ipv6 nd raguard policy UPLINK
 device-role router
 hop-limit minimum 32
 hop-limit maximum 128
 managed-config-flag off
 other-config-flag on
 router-preference maximum medium
ipv6 nd raguard policy TRUST
 trusted-port
ipv6 dhcp guard policy SRV
 device-role server
ipv6 nd inspection policy FEW
 limit address-count 3
ipv6 source-guard policy LL
 permit link-local
ipv6 source-guard policy UP
 trusted
vlan configuration 10,20
 ipv6 nd raguard
 ipv6 dhcp guard
 ipv6 nd inspection attach-policy FEW
interface eth1
 ip dhcp snooping trust
 ip arp inspection trust
 ipv6 nd raguard attach-policy TRUST
 ipv6 dhcp guard attach-policy SRV
interface eth2
 ip dhcp snooping limit rate 20
 ip arp inspection limit rate 15 burst interval 3
 ip verify source port-security
 ipv6 source-guard attach-policy LL
interface eth3
 ip verify source
 ip arp inspection limit rate 30
`

func TestLANGuardIOSRoundTrip(t *testing.T) {
	c := guardConf(t, guardAllText)
	text := renderIOS(c)
	for _, l := range strings.Split(guardAllText, "\n") {
		if l != "" && !strings.Contains(text, l+"\n") {
			t.Errorf("missing %q", l)
		}
	}
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if again := renderIOS(c2); again != text {
		t.Fatalf("not stable:\n%s", again)
	}
	// lists add up, also on several lines
	c = guardConf(t, "ip dhcp snooping vlan 10\nip dhcp snooping vlan 30-32\nip dhcp snooping vlan 20\n")
	if got := c.LANGuard.SnoopVLANs; got != "10,20,30-32" {
		t.Fatal(got)
	}
	for _, bad := range []string{
		"ip dhcp snooping vlan 5000", "ip dhcp snooping vlan x",
		"ip arp inspection filter NONE vlan 10",
		"ip source binding 0200.0000.0009 vlan 10 2001:db8::1 interface eth3",
		"ipv6 neighbor binding vlan 10 10.0.0.1 interface eth3 0200.0000.0009",
		"interface eth2\n ipv6 nd raguard attach-policy NONE",
		"arp access-list A\n permit ip 10.0.0.1 mac any",
	} {
		if _, err := parseIOS(guardL2Text + bad + "\n"); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

// TestLANGuardCLI runs the show and clear commands on the state of a rig, over HTTP.
func TestLANGuardCLI(t *testing.T) {
	r := newGuardRig(t, guard4Text+" ip arp inspection limit rate 15\narp access-list L\n permit ip any mac any\nip arp inspection filter L vlan 20\nipv6 nd raguard policy UP\n trusted-port\nvlan configuration 10\n ipv6 nd raguard\ninterface eth1\n ipv6 nd raguard attach-policy UP\nip source binding 0200.0000.0009 vlan 10 10.10.0.9 interface eth3\n")
	r.lease("eth2", gmac(2), 1, "10.10.0.50", 3600)
	r.send("eth3", serverFrame(dhcpOffer, gmac(4), 9, "10.10.0.66", 600))
	r.g.tick()
	old := lanGuardRT
	lanGuardRT = r.g
	defer func() { lanGuardRT = old }()
	mux := newAPIMux()
	registerLANGuardAPI(mux)
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.ConnContext = markAPISocket
	srv.Start()
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}
	run := func(cmd string) string {
		t.Helper()
		var ls []string // columns one space apart
		for _, l := range strings.Split(cliRun(t, c, out, cmd), "\n") {
			ls = append(ls, strings.Join(strings.Fields(l), " "))
		}
		out := strings.Join(ls, "\n")
		t.Logf("# %s\n%s", cmd, out)
		return out
	}
	wantLines(t, run("show ip dhcp snooping"), "DHCP snooping is enabled", "VLANs: 10", "eth1 vlan 10 yes unlimited", "eth2 vlan 10 no unlimited enforce")
	wantLines(t, run("show ip dhcp snooping binding"), "0200.0000.0002 10.10.0.50 3600 dhcp-snooping vlan 10 eth2", "Total number of bindings: 1")
	wantLines(t, run("show ip source binding interface eth3"), "0200.0000.0009 10.10.0.9 infinite static vlan 10 eth3", "Total number of bindings: 1")
	wantLines(t, run("show ip dhcp snooping statistics"), "eth3 vlan 10 1 DHCP server message on an untrusted port")
	wantLines(t, run("show ip arp inspection"), "eth1 vlan 10 yes", "Access list L on vlan 20")
	wantLines(t, run("show ip arp inspection statistics"), "Interface")
	wantLines(t, run("show ip verify source"), "eth2 ip-mac active 10.10.0.50 0200.0000.0002 vlan 10", "eth3 ip active 10.10.0.9 permit-all vlan 10")
	wantLines(t, run("show ipv6 neighbors binding"), "Total number of bindings: 0")
	wantLines(t, run("show first-hop-security"), "eth3 vlan 10 enforce 1 dhcp-snooping arp-inspection verify-source ra-guard")
	wantLines(t, run("show first-hop-security statistics"), "eth3 vlan 10 1")
	wantLines(t, run("show first-hop-security violations"), "0200.0000.00fe 10.10.0.254 1 dropped DHCP server")
	wantLines(t, run("show first-hop-security policies"), "raguard default - vlan 10", "raguard UP trusted-port eth1")
	run("clear first-hop-security counters")
	wantLines(t, run("show first-hop-security"), "eth3 vlan 10 enforce 0")
	wantLines(t, run("clear ip dhcp snooping binding interface eth2"), "1 cleared")
	wantLines(t, run("clear ip dhcp snooping binding *"), "0 cleared")
}

// TestLANGuardListSession: lists add up in configure terminal and "no" takes numbers out.
func TestLANGuardListSession(t *testing.T) {
	e := newE2ERigPorts(t, guardL2Text+"ip dhcp snooping\nip dhcp snooping vlan 10\n", "eth1", "eth2", "eth3", "eth4")
	vlans := func() string {
		if g := e.r.config().LANGuard; g != nil {
			return g.SnoopVLANs + "/" + g.ARPVLANs + "/" + g.MonitorVLANs
		}
		return "none"
	}
	e.mustApply(t, "ip dhcp snooping vlan 20-22", "ip arp inspection vlan 10", "first-hop-security monitor vlan 10", "end")
	if got := vlans(); got != "10,20-22/10/10" {
		t.Fatal(got)
	}
	e.mustApply(t, "no ip dhcp snooping vlan 21", "no first-hop-security monitor vlan 10", "end")
	if got := vlans(); got != "10,20,22/10/" {
		t.Fatal(got)
	}
	if out := e.session(t, "no ip dhcp snooping vlan 99", "end"); !strings.Contains(out, "Nothing to remove") {
		t.Fatal(out)
	}
	e.mustApply(t, "no ip dhcp snooping", "end")
	if got := vlans(); got != "10,20,22/10/" || e.r.config().LANGuard.Snooping {
		t.Fatalf("no ip dhcp snooping took the lists along: %s", got)
	}
	e.mustApply(t, "no ip dhcp snooping vlan 10,20,22", "no ip arp inspection vlan 10", "end")
	if e.r.config().LANGuard != nil {
		t.Fatalf("left: %+v", e.r.config().LANGuard)
	}
}

// Every jump of the largest program reaches its target.
func TestLANGuardLargeLists(t *testing.T) {
	if err := newFakeGuard().Load(guardLargeFilters()); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("arp access-list BIG\n")
	for i := range guardMaxACEs + 1 {
		fmt.Fprintf(&b, " permit ip host 10.0.%d.%d mac any\n", i/250, 1+i%250)
	}
	if _, err := parseIOS(guardL2Text + b.String() + "ip arp inspection filter BIG vlan 10\n"); err == nil {
		t.Error("more entries than fit accepted")
	}
}

// Under VPP every port a guard applies to is forwarded by the kernel, where the program is.
func TestLANGuardPortsStayInTheKernelOnVPP(t *testing.T) {
	c := guardConf(t, guardAllText+"bridge 3 protocol ieee\ninterface eth5\n bridge-group 3\n ip verify source\nip dhcp snooping bridge 3\ndataplane vpp\n port eth1 af-packet v1\n port eth2 af-packet v2\n port eth3 af-packet v3\n port eth4 af-packet v4\n port eth5 af-packet v5\n")
	modes, ports := vppPortModes(c), planGuard(c).enforced()
	if !slices.Contains(ports, "eth5") || !slices.Contains(ports, "eth2") {
		t.Fatalf("guarded: %v", ports)
	}
	for _, p := range ports {
		if modes[p] == "" {
			t.Errorf("%s is guarded but forwarded by VPP", p)
		}
	}
}

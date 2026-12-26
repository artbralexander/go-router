package main

// MACsec from the configuration to the frames on the wire: two routers whose classifiers
// run in the interpreter, with the key agreement between them and a model of the kernel's
// devices. The engine alone is tested in mka_test.go, the kernel in macsec_linux_test.go
// and lab/macsec.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const msKeys = `key chain WAN macsec
 key 1000
  key-string 0123456789abcdef0123456789abcdef
mka policy FAST
 key-server priority 10
 macsec-cipher-suite gcm-aes-256
`

func msConfig(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS("hostname r\nrouter-id 192.0.2.1\n" + text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	return c
}

// ---------------------------------------------------------------- two routers

type msFrame struct {
	b    []byte
	vlan int
	mark uint32
	prio uint32
}

type msNode struct {
	w     *msWorld
	f     *fakePorts
	m     *macsecRuntime
	mac   [6]byte
	links map[string]*dot1xLink
	devs  map[string]*msDev // by the MACsec device's name
	lis   map[string]func(dst, src [6]byte, pdu []byte)
	next  int
	// what the ports delivered upwards, and what reached the wire
	up, wire []msFrame
	raised   []string
	peer     *msNode
	noSetup  error
	kernel   stall
}

type msDev struct {
	simSecY
	n      *msNode
	names  macsecNames
	sci    macsecSCI
	window int
}

type msWorld struct {
	t     *testing.T
	now   time.Time
	queue []func()
	cut   bool
}

func (n *msNode) Link(port string) dot1xLink { n.kernel.wait(); return *n.links[port] }
func (n *msNode) Setup(x macsecNames) error {
	if n.noSetup != nil {
		return n.noSetup
	}
	n.Remove(x)
	n.add(x.Outer)
	n.add(x.Inner)
	return nil
}
func (n *msNode) add(dev string) { n.next++; n.f.ifs[dev] = 1000 + n.next }
func (n *msNode) del(dev string) {
	delete(n.f.ifs, dev)
	for k := range n.f.on {
		if k.port == dev {
			delete(n.f.on, k)
		}
	}
}
func (n *msNode) Remove(x macsecNames) {
	for _, d := range []string{x.Crypt, x.Inner, x.Outer} {
		n.del(d)
	}
	delete(n.devs, x.Crypt)
}
func (n *msNode) Clean() {}
func (n *msNode) SecY(x macsecNames, sci macsecSCI, window int) macsecDev {
	return &msDev{n: n, names: x, sci: sci, window: window}
}
func (n *msNode) Listen(port string, fn func(dst, src [6]byte, pdu []byte)) (io.Closer, error) {
	n.lis[port] = fn
	return msCloser(func() { delete(n.lis, port) }), nil
}

type msCloser func()

func (c msCloser) Close() error { c(); return nil }

func (n *msNode) Send(port string, pdu []byte) error {
	pdu = bytes.Clone(pdu)
	n.w.queue = append(n.w.queue, func() {
		if fn := n.peer.lis[port]; fn != nil && !n.w.cut {
			fn(paeGroup, n.mac, pdu)
		}
	})
	return nil
}
func (n *msNode) Close() {}

func (d *msDev) Suite(suite uint64, encrypt bool) error {
	fresh := d.suite != suite || d.n.devs[d.names.Crypt] != d
	if err := d.simSecY.Suite(suite, encrypt); err != nil {
		return err
	}
	if fresh {
		d.n.del(d.names.Crypt)
		d.n.add(d.names.Crypt)
		d.n.devs[d.names.Crypt] = d
	}
	return nil
}
func (d *msDev) SetWindow(n int) error { d.window = n; return nil }
func (d *msDev) State() (macsecDevState, bool) {
	d.n.kernel.wait()
	st := macsecDevState{TX: map[byte]uint32{}}
	for an, k := range d.tx {
		st.TX[an] = uint32(k.pn)
		st.Counters.OutEncrypted += k.pn
	}
	return st, d.suite != 0
}

func newMSWorld(t *testing.T, cfg ...string) (*msWorld, [2]*msNode) {
	w := &msWorld{t: t, now: time.Now()}
	var ns [2]*msNode
	for i := range ns {
		n := &msNode{w: w, f: newFakePorts(t, "eth1", "eth2"), mac: [6]byte{2, 0, 0, 0, 1, byte(i + 1)}, devs: map[string]*msDev{},
			lis: map[string]func(dst, src [6]byte, pdu []byte){}}
		n.links = map[string]*dot1xLink{"eth1": {Up: true, MAC: n.mac}, "eth2": {Up: true, MAC: [6]byte{2, 0, 0, 0, 2, byte(i + 1)}}}
		n.m = newMACsecRuntime(func() (macsecBackend, error) { return n, nil }, n.f.open)
		n.m.now = func() time.Time { return w.now }
		n.patience(time.Minute)
		n.m.raise = func(p string) error { n.raised = append(n.raised, p); return nil }
		ns[i] = n
		if err := n.m.configure(msConfig(t, cfg[i%len(cfg)])); err != nil {
			t.Fatal(err)
		}
	}
	ns[0].peer, ns[1].peer = ns[1], ns[0]
	return w, ns
}

// patience is how long the runtime waits for the kernel's answers. The world has its own time, so
// a busy machine must not make them late.
func (n *msNode) patience(d time.Duration) {
	l := &n.m.late
	l.links.wait, l.attached.wait, l.states.wait, l.ipw.wait = d, d, d, d
}

func (w *msWorld) run(d time.Duration, ns [2]*msNode, each func()) {
	for end := w.now.Add(d); w.now.Before(end); {
		w.now = w.now.Add(200 * time.Millisecond)
		for _, n := range ns {
			n.m.tick()
		}
		for len(w.queue) > 0 {
			f := w.queue[0]
			w.queue = w.queue[1:]
			f()
		}
		if each != nil {
			each()
		}
	}
}

// hook runs a port's classifiers and follows the frame through the devices.
func (n *msNode) hook(port string, egress bool, fr msFrame) {
	t := n.w.t
	t.Helper()
	var ps []*tcLoaded
	for k, p := range n.f.on {
		if k.port == port && k.egress == egress {
			ps = append(ps, p)
		}
	}
	slices.SortFunc(ps, func(a, b *tcLoaded) int { return int(a.prio) - int(b.prio) })
	for _, p := range ps {
		in := vmRun{frame: fr.b, tc: true, ifindex: n.f.ifs[port], mark: fr.mark, prio: fr.prio, vlanPresent: fr.vlan >= 0, vlanTCI: uint16(max(fr.vlan, 0)), vlanProto: 0x0081}
		res, err := n.f.vm.runProg(p.code, in)
		if err != nil {
			t.Fatalf("%s on %s: %v", p.name, port, err)
		}
		fr.mark, fr.prio = res.mark, res.prio
		switch int32(res.verdict) {
		case tcActUnspec:
			continue
		case tcActOK:
		case tcActRedirect:
			to := n.f.name(res.redirect)
			if to == "" {
				t.Fatalf("%s on %s sends to interface %d, which does not exist", p.name, port, res.redirect)
			}
			n.hook(to, !res.ingress, fr)
			return
		default:
			return
		}
		break
	}
	kind, dev, _ := strings.Cut(port, "-")
	switch {
	case egress && kind == "ms": // the MACsec device encrypts, and the pair hands it on
		d := n.devs[port]
		k := d.tx[d.use]
		if k == nil {
			t.Fatalf("%s sends without a key", port)
		}
		k.pn++
		e := append(bytes.Clone(fr.b[:12]), 0x88, 0xe5, d.use)
		e = append(append(e, d.sci[:]...), byte(len(k.key)))
		e = append(append(e, k.key...), byte(b2i(fr.vlan >= 0)), byte(fr.vlan>>8), byte(fr.vlan))
		n.hook("mo-"+dev, false, msFrame{b: append(e, fr.b[12:]...), vlan: -1, mark: fr.mark})
	case egress && kind == "mo": // arrives at the MACsec device
		d := n.devs["ms-"+dev]
		if d == nil {
			return
		}
		var sci macsecSCI
		copy(sci[:], fr.b[15:])
		k, l := d.peers[sci][fr.b[14]], int(fr.b[23])
		if k == nil || k.key != string(fr.b[24:24+l]) {
			return
		}
		rest := fr.b[24+l:]
		vlan := -1
		if rest[0] == 1 {
			vlan = int(rest[1])<<8 | int(rest[2])
		}
		n.hook("ms-"+dev, false, msFrame{b: append(bytes.Clone(fr.b[:12]), rest[3:]...), vlan: vlan})
	case egress:
		n.wire = append(n.wire, fr)
		if n.peer != nil && !n.w.cut {
			n.peer.hook(port, false, msFrame{b: fr.b, vlan: fr.vlan, mark: fr.mark}) // as a veth does
		}
	case kind == "ms" || kind == "mo":
		t.Fatalf("a frame ends at %s: the router's own stack would see it", port)
	default:
		n.up = append(n.up, fr)
	}
}

func msData(ether uint16, text string) []byte {
	b := make([]byte, 12, 64)
	b[0], b[6] = 2, 2
	return append(binary.BigEndian.AppendUint16(b, ether), text...)
}

// passes sends a frame and tells whether it arrived, and whether it was readable on the way.
func (n *msNode) passes(fr msFrame) (ok, clear bool) {
	n.w.t.Helper()
	n.wire, n.peer.up = nil, nil
	n.hook("eth1", true, fr)
	for _, x := range n.wire {
		clear = clear || !bytes.Equal(x.b[12:14], []byte{0x88, 0xe5})
	}
	for _, x := range n.peer.up {
		if bytes.Equal(x.b, fr.b) && x.vlan == fr.vlan {
			ok = true
			if x.mark != 0 {
				n.w.t.Error("the mark of the classifiers stays on a received frame")
			}
		}
	}
	return ok, clear
}

func (w *msWorld) both(when string, ns [2]*msNode) {
	w.t.Helper()
	for _, n := range ns {
		for _, fr := range []msFrame{{b: msData(0x0800, "data"), vlan: -1, prio: 5}, {b: msData(0x86dd, "tagged"), vlan: 20}} {
			if ok, clear := n.passes(fr); !ok || clear {
				w.t.Fatalf("%s: arrived %v, readable %v; %+v", when, ok, clear, n.m.status().Ports)
			}
		}
	}
}

const msPort = msKeys + "interface eth1\n mka policy FAST\n mka pre-shared-key key-chain WAN\n macsec\n"

func TestMACsecTwoRouters(t *testing.T) {
	w, ns := newMSWorld(t, msPort)
	a, b := ns[0], ns[1]
	if ok, clear := a.passes(msFrame{b: msData(0x0800, "early"), vlan: -1}); ok || clear {
		t.Error("data passes before there is a key")
	}
	if ok, _ := a.passes(msFrame{b: msData(ethPPAE, "eapol"), vlan: -1}); !ok {
		t.Error("EAPOL does not pass")
	}
	w.run(8*time.Second, ns, nil)
	w.both("start", ns)
	if a.passes(msFrame{b: msData(0x0800, "queued"), vlan: -1, prio: 7}); len(a.wire) != 1 || a.wire[0].prio != 7 {
		t.Errorf("the priority is lost on the way to the port's queues: %+v", a.wire)
	}
	// from the wire: neither plain data nor a forged frame gets in
	b.up = nil
	b.hook("eth1", false, msFrame{b: msData(0x0800, "intruder"), vlan: -1})
	b.hook("eth1", false, msFrame{b: msData(ethPPAE, "tagged EAPOL"), vlan: 5})
	if len(b.up) != 0 {
		t.Error("unencrypted data is accepted")
	}
	st := b.m.status().Ports[0]
	if !st.Secured || st.Cipher != "GCM-AES-256" || st.Counters.RefusedPlainIn != 2 || len(st.Peers) != 1 || st.Problem != "" ||
		len(st.Sessions) != 1 || st.Sessions[0].Status != "Secured" || st.Sessions[0].CKN != "1000" {
		t.Errorf("status %+v", st)
	}
	if js, _ := json.Marshal(st); strings.Contains(string(js), "0123456789abcdef") {
		t.Error("the status shows the key")
	}
	if !slices.Contains(b.raised, "eth1") || !b.m.mayUp("eth1", b.f.ifs["eth1"]) || b.m.mayUp("eth1", 9999) {
		t.Error("the port is not brought up, or could be while it is open")
	}
	// the link is cut: closed after the life time, and secured again later
	w.cut = true
	w.run(10*time.Second, ns, nil)
	if ok, clear := a.passes(msFrame{b: msData(0x0800, "alone"), vlan: -1}); ok || clear || a.m.status().Ports[0].Secured {
		t.Error("open without a peer")
	}
	if a.m.status().Ports[0].Counters.RefusedPlainOut == 0 {
		t.Error("what was refused is not counted")
	}
	w.cut = false
	w.run(15*time.Second, ns, nil)
	w.both("again", ns)
	// the interface is another one with the same name
	b.del("eth1")
	b.f.ifs["eth1"] = 77
	w.run(20*time.Second, ns, nil)
	w.both("a new device", ns)
	if n, err := a.m.clear("eth1"); n != 1 || err != nil {
		t.Error(n, err)
	}
	if _, err := a.m.clear("eth2"); err == nil {
		t.Error("eth2 has no session, and clear says nothing")
	}
	w.run(20*time.Second, ns, nil)
	w.both("after clear", ns)
}

func TestMACsecKeyChange(t *testing.T) {
	w, ns := newMSWorld(t, msPort)
	w.run(8*time.Second, ns, nil)
	w.both("start", ns)
	// another setting of the port, then a second key on one side after the other: nothing is lost
	more := strings.Replace(msPort, "mka policy FAST\n key", " key 2000\n  key-string fedcba9876543210fedcba9876543210\n  lifetime 00:00:00 1 January 2024 infinite\nmka policy FAST\n key", 1)
	for _, n := range ns {
		if err := n.m.configure(msConfig(t, more+" macsec replay-protection window-size 32\n")); err != nil {
			t.Fatal(err)
		}
		w.run(15*time.Second, ns, func() { w.both("second key", ns) })
	}
	if n := ns[0].devs["ms-eth1"].window; n != 32 {
		t.Errorf("replay window %d", n)
	}
	for _, s := range ns[1].m.status().Ports[0].Sessions {
		if s.Secured != (s.CKN == "2000") {
			t.Errorf("not the newest key is in use: %+v", s)
		}
	}
	for _, n := range ns { // the old key goes
		c := strings.Replace(more, " key 1000\n  key-string 0123456789abcdef0123456789abcdef\n", "", 1)
		if err := n.m.configure(msConfig(t, c)); err != nil {
			t.Fatal(err)
		}
		w.run(15*time.Second, ns, func() { w.both("without the old key", ns) })
	}
}

func TestMACsecShouldSecure(t *testing.T) {
	should := msPort + " macsec access-control should-secure\n"
	w, ns := newMSWorld(t, should, "interface eth1\n description plain\n")
	if ok, clear := ns[0].passes(msFrame{b: msData(0x0800, "plain"), vlan: -1}); !ok || !clear {
		t.Error("should-secure does not talk to a neighbor without MACsec")
	}
	if ok, _ := ns[1].passes(msFrame{b: msData(0x0800, "plain"), vlan: 30}); !ok {
		t.Error("nor the other way")
	}
	if err := ns[1].m.configure(msConfig(t, should)); err != nil {
		t.Fatal(err)
	}
	w.run(10*time.Second, ns, nil)
	w.both("both have it", ns)
	ns[1].up = nil
	ns[1].hook("eth1", false, msFrame{b: msData(0x0800, "intruder"), vlan: -1})
	if len(ns[1].up) != 0 {
		t.Error("a secured link accepts unencrypted data")
	}
	if !ns[0].m.mayUp("eth1", 1234) {
		t.Error("a port that may be open is kept down")
	}
}

func TestMACsecComesAndGoes(t *testing.T) {
	w, ns := newMSWorld(t, msPort)
	w.run(8*time.Second, ns, nil)
	n := ns[0]
	if err := n.m.configure(msConfig(t, "interface eth1\n description plain\n")); err != nil {
		t.Fatal(err)
	}
	if got := n.f.attached(); len(got) != 0 {
		t.Errorf("left on the ports: %v", got)
	}
	if got := slices.Sorted(maps.Keys(n.f.ifs)); !reflect.DeepEqual(got, []string{"eth1", "eth2"}) {
		t.Errorf("devices left: %v", got)
	}
	if len(n.lis) != 0 {
		t.Error("the socket is still open")
	}
	if ok, clear := n.passes(msFrame{b: msData(0x0800, "plain"), vlan: -1}); ok || !clear {
		t.Error("without macsec the port sends nothing, or the neighbor accepts it")
	}
	// the router restarts: the programs stay, and refuse
	n = ns[1]
	n.m.shutdown(true)
	if !slices.Contains(n.f.attached(), "eth1 bgprouter_ms_in") {
		t.Errorf("the port opens when the router stops: %v", n.f.attached())
	}
	if ok, clear := n.passes(msFrame{b: msData(0x0800, "plain"), vlan: -1}); ok || clear {
		t.Error("it sends in clear")
	}
	n.up = nil
	n.hook("eth1", false, msFrame{b: msData(0x0800, "plain"), vlan: -1})
	if len(n.up) != 0 {
		t.Error("it accepts plain data")
	}
}

func TestMACsecKernelRefuses(t *testing.T) {
	w, ns := newMSWorld(t, msPort)
	// a kernel without classifiers: the port is down
	lowered := ""
	bad := newMACsecRuntime(func() (macsecBackend, error) { return ns[0], nil }, func() (tcBackend, error) { return nil, io.ErrUnexpectedEOF })
	bad.lower = func(p string) error { lowered += p; return nil }
	if err := bad.configure(msConfig(t, msPort)); err == nil || bad.status().Error == "" || bad.mayUp("eth1", 10) || lowered != "eth1" {
		t.Errorf("without classifiers the port is not kept down: %v, %q", err, lowered)
	}
	// a kernel without MACsec: up, and closed
	f := newFakePorts(t, "eth1")
	alone := &msNode{w: w, f: f, peer: &msNode{w: w, f: newFakePorts(t, "eth1")}}
	alone.peer.peer = alone
	bad = newMACsecRuntime(func() (macsecBackend, error) { return nil, io.ErrUnexpectedEOF }, f.open)
	bad.raise = func(string) error { return nil }
	if err := bad.configure(msConfig(t, msPort)); err == nil || bad.status().Error == "" {
		t.Errorf("the kernel's refusal is not told: %v", err)
	}
	if ok, clear := alone.passes(msFrame{b: msData(0x0800, "plain"), vlan: -1}); ok || clear {
		t.Error("without MACsec in the kernel the port is open")
	}
	if !macsecRefusesIn(bad, "eth1", 0) || macsecRefusesIn(bad, "eth1", msMark) || macsecRefusesIn(bad, "eth2", 0) {
		t.Error("packet sockets")
	}
	ns[1].noSetup = io.ErrShortWrite
	ns[1].Remove(macsecDevices("eth1"))
	w.run(10*time.Second, ns, nil)
	if st := ns[1].m.status().Ports[0]; !strings.Contains(st.Problem, "devices") || st.Secured {
		t.Errorf("%+v", st)
	}
	if ok, clear := ns[1].passes(msFrame{b: msData(0x0800, "plain"), vlan: -1}); ok || clear {
		t.Error("open without its devices")
	}
	ns[1].noSetup = nil
	w.run(20*time.Second, ns, nil)
	w.both("the devices can be made again", ns)
}

func macsecRefusesIn(m *macsecRuntime, port string, mark uint32) bool {
	old := macsecRT.view.Load()
	defer macsecRT.view.Store(old)
	macsecRT.view.Store(m.view.Load())
	return macsecRefuses(port, mark)
}

// ---------------------------------------------------------------- configuration

func TestMACsecConfig(t *testing.T) {
	text := `key chain BACKUP macsec
 key ab
  cryptographic-algorithm aes-256-cmac
  key-string 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
  lifetime 00:00:00 Jan 1 2026 infinite
key chain WAN macsec
 key 1000
  key-string 0123456789abcdef0123456789abcdef
mka policy FAST
 key-server priority 10
 macsec-cipher-suite gcm-aes-256
 sak-rekey interval 3600
 include-icv-indicator
interface eth1
 mka policy FAST
 mka pre-shared-key key-chain WAN fallback-key-chain BACKUP
 macsec access-control should-secure
 macsec replay-protection window-size 64
 macsec
`
	c := msConfig(t, text)
	out := renderIOS(c)
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("%q is not rendered:\n%s", l, out)
		}
	}
	d, err := parseIOS(out)
	if err != nil || !reflect.DeepEqual(c.MACsec, d.MACsec) {
		t.Errorf("round trip: %v\n%+v\n%+v", err, c.MACsec, d.MACsec)
	}
	hidden := redactIOS(out)
	js, _ := json.Marshal(redactedConfig(c))
	for _, s := range []string{hidden, string(js)} {
		if strings.Contains(s, "0123456789abcdef") || !strings.Contains(s, "1000") {
			t.Errorf("the keys are shown, or their names are not:\n%s", s)
		}
	}
	// what only states a default leaves nothing
	c = msConfig(t, "interface eth1\n macsec access-control must-secure\n macsec replay-protection window-size 0\n")
	if c.MACsec != nil {
		t.Errorf("%+v", c.MACsec)
	}
	for _, bad := range []string{
		"key chain X macsec\n key 123\n", "key chain X macsec\n key zz\n", "key chain X macsec\n key 12\n  key-string 1234\n",
		"interface loopback0\n macsec\n", "interface vlan10\n macsec\n", "interface eth1.10\n macsec\n", "mka policy P\n confidentiality-offset 30\n",
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	now := time.Now()
	for text, want := range map[string]string{
		"interface eth1\n macsec\n":                                                               "no key",
		"interface eth1\n macsec\n mka pre-shared-key key-chain NONE\n":                           "not defined",
		msKeys + "interface eth1\n macsec\n mka pre-shared-key key-chain WAN\n mka policy NONE\n": "defaults are used",
		"key chain X macsec\n key 01\n  cryptographic-algorithm aes-256-cmac\n  key-string 0123456789abcdef0123456789abcdef\ninterface eth1\n macsec\n mka pre-shared-key key-chain X\n": "no usable key",
		msPort: "",
	} {
		if got := macsecWarnings(msConfig(t, text), now)["eth1"]; !strings.Contains(got, want) || want == "" && got != "" {
			t.Errorf("warning %q, want %q for\n%s", got, want, text)
		}
	}
}

func TestMACsecMTU(t *testing.T) {
	for text, want := range map[string]int{
		"interface eth1\n macsec\n":                                                         0, // its own: only packets get smaller
		"interface eth1\n mtu 9000\n macsec\n":                                              9000,
		"interface eth1\n switchport mode access\n macsec\n":                                1532,
		"interface eth1\n switchport mode access\n mtu 9000\n macsec\n":                     9032,
		"interface eth1\n channel-group 1 mode active\n macsec\ninterface po1\n mtu 9000\n": 9032,
	} {
		if got := msConfig(t, text).kernelMTUs()["eth1"]; got != want {
			t.Errorf("MTU %d, want %d for\n%s", got, want, text)
		}
	}
	const sub = "interface eth1.10\n encapsulation dot1q 10\n ip address 192.0.2.1 255.255.255.0\n"
	for text, want := range map[string]int{
		"interface eth1\n macsec\n" + sub:                            1468,
		"interface eth1\n mtu 9000\n macsec\n" + sub:                 8968,
		"interface eth1\n mtu 9000\n macsec\n" + sub + " mtu 1500\n": 1500,
	} {
		if got := msConfig(t, text).kernelMTUs()["eth1.10"]; got != want {
			t.Errorf("subinterface: MTU %d, want %d for\n%s", got, want, text)
		}
	}
}

// After a restart the ports still have the MTU of the earlier run.
func TestMACsecMTUAfterRestart(t *testing.T) {
	c := msConfig(t, "interface eth1\n macsec\ninterface eth1.10\n encapsulation dot1q 10\n ip address 192.0.2.1 255.255.255.0\ninterface eth2\n mtu 9000\ninterface eth3\n switchport mode access\n macsec\n")
	f := &fakeMTUs{links: map[string]linkMTU{"eth1": {2, 1500}, "eth1.10": {3, 1468}, "eth2": {4, 9000}, "eth3": {5, 1532}}}
	k := f.keeper()
	k.adoptMACsec(c)
	k.apply(c.kernelMTUs(), nil)
	k.adoptMACsec(c)
	if len(f.cmds) != 0 {
		t.Errorf("a restart changes MTUs: %v", f.cmds)
	}
	k.apply(msConfig(t, "interface eth2\n mtu 9000\n").kernelMTUs(), nil)
	if f.links["eth1"].mtu != 1500 || f.links["eth1.10"].mtu != 1500 || f.links["eth2"].mtu != 9000 || f.links["eth3"].mtu != 1500 {
		t.Errorf("without MACsec: %v", f.links)
	}
	// one that had another MTU of its own gets that back
	f.links["eth3"] = linkMTU{5, 1400}
	k.adoptMACsec(c)
	k.apply(c.kernelMTUs(), nil)
	k.apply(map[string]int{}, nil)
	if f.links["eth3"].mtu != 1400 {
		t.Errorf("the port's own MTU is lost: %v", f.links)
	}
}

// Packets on a routed port are 32 octets smaller than its MTU: IPv6 by the interface's own
// setting, IPv4 by the routes.
func TestMACsecIPMTU(t *testing.T) {
	defer ipMTUs.Store(nil)
	links := map[string]ipMTULink{"eth1": {index: 7, mtu: 1500, up: true, addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}}
	const attached = "192.0.2.0/24 scope link src 192.0.2.1"
	const first = "192.0.2.0/24 dev eth1 proto kernel scope link src 192.0.2.1"
	routes := map[string]string{"kernel": attached, "boot": "default via 192.0.2.9 table 1000001"}
	same := first
	var did []string
	var again []map[int]bool
	k := &macsecIP{
		link:   func(p string) (ipMTULink, bool) { l, ok := links[p]; return l, ok },
		sysctl: func(p, v string) error { did = append(did, p+"="+v); return nil },
		run: func(a ...string) ([]byte, error) {
			s := strings.Join(a, " ")
			if i := slices.Index(a, "proto"); i > 0 && strings.Contains(s, "route show") {
				return []byte(routes[a[i+1]] + "\n"), nil
			} else if strings.Contains(s, "show exact 192") {
				return []byte(same + "\n"), nil
			} else if strings.Contains(s, "show exact") {
				return []byte("default via 192.0.2.9 dev eth1 proto boot\n"), nil
			}
			did = append(did, s)
			return nil, nil
		},
		changed: func(m map[int]bool) { again = append(again, m) },
	}
	flaps := 1
	changes := func(string) int { return flaps }
	want := func(when string, cmds ...string) {
		t.Helper()
		if !slices.Equal(did, cmds) {
			t.Errorf("%s:\n got %q\nwant %q", when, did, cmds)
		}
		did = nil
	}
	set := []string{"net/ipv6/conf/eth1/mtu=1468", "ip -4 route change 192.0.2.0/24 scope link src 192.0.2.1 dev eth1 proto kernel mtu 1468",
		"ip -4 route change default via 192.0.2.9 table 1000001 dev eth1 proto boot mtu 1468"}
	k.sync([]string{"eth1", "missing"}, changes)
	want("new", set...)
	k.sync([]string{"eth1"}, changes)
	want("nothing changed")
	if len(again) != 1 || !again[0][7] {
		t.Errorf("the RIB's routes are not written again: %v", again)
	}
	if ifaceIPMTU("eth1", 1500) != 1468 || ifaceIPMTU("eth1", 1400) != 1400 || ifaceIPMTU("eth2", 1500) != 1500 {
		t.Error("the MTU protocols see")
	}
	if a := ipMTUArgs("eth1"); len(a) != 2 || a[1] != "1468" || ipMTUArgs("eth2") != nil {
		t.Error(a)
	}
	gw := netip.MustParseAddr("192.0.2.9")
	pfx := netip.MustParsePrefix("198.51.100.0/24")
	metric := string(rtattr(nil, rtaMetrics|nlaFNested, rtattr(nil, rtaxMTU, nlU32(1468))))
	for _, x := range []struct {
		r    *Route
		want bool
	}{
		{&Route{Prefix: pfx, NextHop: gw, Ifindex: 7}, true},
		{&Route{Prefix: pfx, NextHop: gw}, true}, // the kernel finds the interface
		{&Route{Prefix: pfx, NextHop: gw, Ifindex: 8, Alt: []PathNH{{Addr: gw, Ifindex: 7}}}, true},
		{&Route{Prefix: pfx, NextHop: gw, Ifindex: 8}, false},
		{&Route{Prefix: netip.MustParsePrefix("2001:db8::/32"), NextHop: netip.MustParseAddr("fe80::1"), Ifindex: 7}, false},
	} {
		if got := strings.Contains(string(routeMsg(rtmNewRoute, x.r, rtTableMain)), metric); got != x.want {
			t.Errorf("MTU in the route %v: %+v", got, x.r)
		}
		if strings.Contains(string(routeMsg(rtmDelRoute, x.r, rtTableMain)), metric) {
			t.Error("MTU in a delete")
		}
	}
	// a flap: the kernel made its route again, without the MTU
	flaps++
	k.sync([]string{"eth1"}, changes)
	want("after a flap", set...)
	// two interfaces in one subnet: the other's route is not touched, and the order stays
	const other = "192.0.2.0/24 dev eth2 proto kernel scope link src 192.0.2.5"
	same = first + "\n" + other
	flaps++
	k.sync([]string{"eth1"}, changes)
	want("subnet attached twice", set...)
	same = other + "\n" + first
	flaps++
	k.sync([]string{"eth1"}, changes)
	want("subnet attached twice, the other first", set[0], "ip -4 route append 192.0.2.0/24 scope link src 192.0.2.1 dev eth1 proto kernel mtu 1468",
		"ip -4 route del 192.0.2.0/24 scope link src 192.0.2.1 dev eth1 proto kernel", set[2])
	same = first
	routes["kernel"] += " mtu 1468"
	routes["boot"] += " mtu 1468"
	k.sync(nil, nil)
	want("without MACsec", "net/ipv6/conf/eth1/mtu=1500", "ip -4 route change 192.0.2.0/24 scope link src 192.0.2.1 dev eth1 proto kernel",
		"ip -4 route change default via 192.0.2.9 table 1000001 dev eth1 proto boot")
	if ipMTUs.Load() != nil || len(again) != 2 {
		t.Errorf("left: %v %v", ipMTUs.Load(), again)
	}
}

// "key 2" typed after the lines of key 1 is the next key, not short for "key-string 2".
func TestKeyAfterKey(t *testing.T) {
	e := newE2ERig(t, mergeBase)
	for _, x := range [][2]string{
		{"key chain A\nkey 1\nkey-string one\nkey 2\nkey-string two\nkey 1\nkey-string three\nkey chain B\nkey 7\nkey-string b\n",
			"key chain A\n key 1\n  key-string three\n key 2\n  key-string two\nkey chain B\n key 7\n  key-string b\n"},
		{"key chain M macsec\nkey 1000\nkey-string 00112233445566778899aabbccddeeff\nkey 2000\nkey-string ffeeddccbbaa99887766554433221100\n",
			"key chain M macsec\n key 1000\n  key-string 00112233445566778899aabbccddeeff\n key 2000\n  key-string ffeeddccbbaa99887766554433221100\n"},
		{"key chain A\nkey 1\nno key 2\n", "key chain A\n key 1\n  key-string three\nkey chain B\n"},
	} {
		if code, a := e.post(t, "/api/config/merge", x[0]); code != 200 || !a.OK {
			t.Fatalf("%q: %d %+v", x[0], code, a)
		}
		if s := runningText(e.r.config()); !strings.Contains(s, x[1]) {
			t.Errorf("typed\n%s\ngives\n%s", x[0], s)
		}
	}
}

func TestMACsecHeldPorts(t *testing.T) {
	idx := func(string) int { return 5 }
	if h := macsecHeld(msConfig(t, msPort), idx, nil); !h["eth1"] {
		t.Error("a port that is not closed yet is not held down")
	}
	if h := macsecHeld(msConfig(t, msPort+" macsec access-control should-secure\n"), idx, nil); len(h) != 0 {
		t.Errorf("held: %v", h)
	}
	if h := dot1xHeld(msConfig(t, msPort), idx, nil); !h["eth1"] {
		t.Error("the layer 2 unit does not hear of it")
	}
}

func TestMACsecNames(t *testing.T) {
	a, b := macsecDevices("enp130s0f0np0"), macsecDevices("enp130s0f0np1")
	if a == b || len(a.Outer) > 15 || macsecDevices("eth1").Crypt != "ms-eth1" {
		t.Error(a, b)
	}
}

// ---------------------------------------------------------------- netlink

func TestMACsecNetlink(t *testing.T) {
	sci := macsecSCI{2, 0, 0, 0, 0, 1, 0, 1}
	find := func(b []byte, path ...uint16) []byte {
		t.Helper()
		for _, p := range path {
			l, err := nlAttrList(b)
			if err != nil {
				t.Fatal(err)
			}
			b = nil
			for _, a := range l {
				if a.Type == p {
					b = a.Data
				}
			}
			if b == nil {
				t.Fatalf("no attribute %d of %v", p, path)
			}
		}
		return b
	}
	b := macsecLinkBody("ms-eth1", 7, sci, macsecGCM256, true, 32)[16:]
	if string(find(b, iflaIfname)) != "ms-eth1\x00" || !bytes.Equal(find(b, iflaLinkinfo, 2, iflaMacsecSCI), sci[:]) ||
		binary.NativeEndian.Uint64(find(b, iflaLinkinfo, 2, iflaMacsecCipher)) != macsecGCM256 || find(b, iflaLinkinfo, 2, iflaMacsecValidation)[0] != macsecValidateStrict {
		t.Error("link message")
	}
	on, key := true, bytes.Repeat([]byte{3}, 16)
	b = macsecSABody(macsecCmdAddRXSA, 9, &sci, macsecSA{an: 2, active: &on, pn: 5, key: key, ki: mkaKI{mkaMI{1}, 4}})
	if b[0] != macsecCmdAddRXSA || !bytes.Equal(find(b[4:], macsecAttrRXSC, macsecRXSCSCI), sci[:]) || !bytes.Equal(find(b[4:], macsecAttrSA, macsecSAKey), key) ||
		find(b[4:], macsecAttrSA, macsecSAAN)[0] != 2 || len(find(b[4:], macsecAttrSA, macsecSAKeyID)) != 16 {
		t.Error("SA message")
	}
	// what the kernel answers
	sa := func(an byte, pn uint32) []byte {
		return rtattr(nil, 1|nlaFNested, rtattr(rtattr(nil, macsecSAAN, []byte{an}), macsecSAPN, nlU32(pn)))
	}
	rx := rtattr(rtattr(nil, macsecRXSCSCI, sci[:]), macsecRXSCSAs|nlaFNested, sa(1, 900))
	rx = rtattr(rx, macsecRXSCStats|nlaFNested, rtattr(rtattr(nil, 5, nlU64(12)), 8, nlU64(3)))
	msg := macsecHead(macsecCmdGetTXSC, 9)
	msg = rtattr(msg, macsecAttrTXSAList|nlaFNested, sa(1, 700))
	msg = rtattr(msg, macsecAttrTXSCStat|nlaFNested, rtattr(nil, 2, nlU64(44)))
	msg = rtattr(msg, macsecAttrRXSCList|nlaFNested, rtattr(nil, 1|nlaFNested, rx))
	msg = rtattr(msg, macsecAttrSecYStat|nlaFNested, rtattr(nil, 4, nlU64(6)))
	st, ok, err := macsecParseDump([][]byte{macsecHead(macsecCmdGetTXSC, 8), msg}, 9)
	if err != nil || !ok || st.TX[1] != 700 || st.RX[sci][1] != 900 || st.pn(1) != 900 || st.Counters.OutEncrypted != 44 || st.Counters.InOK != 12 ||
		st.Counters.InNotValid != 3 || st.Counters.InNoTag != 6 {
		t.Errorf("%+v %v %v", st, ok, err)
	}
	if _, ok, err := macsecParseDump([][]byte{msg}, 10); ok || err != nil {
		t.Error("another device's state")
	}
	for i := range msg { // cut anywhere: an error or nothing, never a panic
		macsecParseDump([][]byte{msg[:i]}, 9)
	}
}

// The link stays secured while nobody can tell the state of the port and of its device.
func TestMACsecOutlivesStuckKernel(t *testing.T) {
	w, ns := newMSWorld(t, msPort)
	w.run(8*time.Second, ns, nil)
	w.both("start", ns)
	a, b := ns[0], ns[1]
	a.patience(0)
	a.m.tc = lateTC{stuckTC{a.m.tc.(lateTC).tcBackend, &a.kernel}, &a.m.late.attached}
	a.kernel.stick()
	t.Cleanup(a.kernel.release)
	done := make(chan struct{})
	go func() { defer close(done); w.run(time.Minute, ns, nil) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the runtime waits for the kernel")
	}
	if a.kernel.asked.Load() < 3 {
		t.Fatal("nobody asked the stuck kernel")
	}
	for _, n := range ns {
		if st := n.m.status().Ports[0]; !st.Secured || st.Problem != "" {
			t.Errorf("%+v", st)
		}
	}
	if ok, clear := b.passes(msFrame{b: msData(0x0800, "data"), vlan: -1}); !ok || clear {
		t.Error("data does not pass")
	}
}

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------- a rig: ports in memory

// fakeDot1x is the kernel: the programs run in the interpreter.
type fakeDot1x struct {
	r        *dot1xRig
	vm       *bpfVM
	code     [2][]byte
	ifs      map[string]int
	links    map[string]*dot1xLink
	attached map[string]bool
	vlans    map[string]int
	acls     string
	own      [2][]string
	noOwn    error
	noLoad   error
	noAttach error
	noVLAN   error
	noACL    error
	boot     string
	log      []string // what happened in which order
}

type dot1xNop struct{}

func (dot1xNop) Close() error { return nil }

func (f *fakeDot1x) Load() error {
	if f.noLoad != nil {
		return f.noLoad
	}
	var fds [dmMaps]int
	f.vm = &bpfVM{maps: map[int]*vmMap{}}
	for i, d := range dot1xMapDefs {
		fds[i] = 100 + i
		f.vm.maps[100+i] = newVMHash(int(d.key), int(d.value))
	}
	for i, a := range []*bpfAsm{dot1xIngress(fds), dot1xEgress(fds)} {
		a.prune()
		if err := a.validate(); err != nil {
			return err
		}
		code, err := a.assemble()
		if err != nil {
			return err
		}
		f.code[i] = code
	}
	return nil
}
func (f *fakeDot1x) Index(p string) int { return f.ifs[p] }
func (f *fakeDot1x) Attach(p string) error {
	if f.noAttach != nil {
		return f.noAttach
	}
	f.attached[p] = true
	return nil
}
func (f *fakeDot1x) Attached(p string) bool { return f.attached[p] }
func (f *fakeDot1x) Detach(p string)        { delete(f.attached, p) }
func (f *fakeDot1x) Sweep(keep map[string]bool) {
	for p := range f.attached {
		if !keep[p] {
			delete(f.attached, p)
		}
	}
}
func (f *fakeDot1x) Put(m int, key, val []byte) error {
	x := f.vm.maps[100+m]
	if len(key) != x.key || len(val) != x.val {
		return fmt.Errorf("map %d: key %d value %d", m, len(key), len(val))
	}
	if m == dmHost && x.hash[string(key)] == nil {
		f.log = append(f.log, "open")
	}
	x.hash[string(key)] = slices.Clone(val)
	return nil
}
func (f *fakeDot1x) Get(m int, key []byte) []byte { return f.vm.maps[100+m].hash[string(key)] }
func (f *fakeDot1x) Del(m int, key []byte) error {
	x := f.vm.maps[100+m]
	if m == dmHost && x.hash[string(key)] != nil {
		f.log = append(f.log, "close")
	}
	delete(x.hash, string(key))
	return nil
}
func (f *fakeDot1x) Dump(m int) (out []guardKV, _ error) {
	for k, v := range f.vm.maps[100+m].hash {
		out = append(out, guardKV{[]byte(k), v})
	}
	slices.SortFunc(out, func(a, b guardKV) int { return slices.Compare(a.Key, b.Key) })
	return out, nil
}
func (f *fakeDot1x) Now() uint64             { return uint64(f.r.now.UnixNano()) }
func (f *fakeDot1x) Boot() string            { return f.boot }
func (f *fakeDot1x) Link(p string) dot1xLink { return *f.links[p] }
func (f *fakeDot1x) Listen(p string, fn func([6]byte, []byte)) (io.Closer, error) {
	f.r.rx[p] = fn
	return dot1xNop{}, nil
}
func (f *fakeDot1x) Send(p string, dst [6]byte, pdu []byte) error {
	f.r.sent = append(f.r.sent, sentEAPOL{p, dst, slices.Clone(pdu)})
	return nil
}
func (f *fakeDot1x) SetVLAN(p string, vlan, _ int) error {
	if f.noVLAN != nil {
		return f.noVLAN
	}
	f.vlans[p] = vlan
	f.log = append(f.log, fmt.Sprintf("vlan %d", vlan))
	return nil
}
func (f *fakeDot1x) LoadACLs(s string) error {
	if f.noACL != nil {
		return f.noACL
	}
	f.acls = s
	f.log = append(f.log, "acl")
	return nil
}
func (f *fakeDot1x) OwnLists(h [2][]string) error {
	if f.noOwn != nil {
		return f.noOwn
	}
	f.own = h
	f.log = append(f.log, "own")
	return nil
}
func (f *fakeDot1x) Close() {}

type sentEAPOL struct {
	port string
	dst  [6]byte
	pdu  []byte
}

type dot1xRig struct {
	loads  int // downloadable lists asked for
	t      testing.TB
	d      *dot1xRuntime
	f      *fakeDot1x
	now    time.Time
	rx     map[string]func([6]byte, []byte)
	sent   []sentEAPOL
	links  []string // setLink calls
	asks   []func()
	server func(q dot1xAsk) dot1xAnswer
	acct   []dot1xRecord
	nets   bool // aaa authorization network
	upd    int
	info   bool
	hosts  map[[6]byte]*supplicant
	c      *Config
}

// the rig is the AAA client too
func (r *dot1xRig) Ask(q dot1xAsk, done func(dot1xAnswer)) {
	r.asks = append(r.asks, func() { done(r.server(q)) })
}
func (r *dot1xRig) Authorizes() bool { return r.nets }
func (r *dot1xRig) Download(g *dot1xGrant) error {
	r.loads++
	if g.DACL[0] != "#ACSACL#-IP-WEB-1" {
		return errors.New("the server does not have it")
	}
	g.ACL4 = []string{"remark web only", "permit tcp any any eq 443"}
	return nil
}
func (r *dot1xRig) Account(x dot1xRecord) { r.acct = append(r.acct, x) }
func (r *dot1xRig) Update() (int, bool)   { return r.upd, r.info }
func (r *dot1xRig) setLink(p string, up bool) error {
	r.links = append(r.links, fmt.Sprint(p, " ", up))
	if l := r.f.links[p]; l != nil && l.Up != up {
		l.Up = up
		l.Changes++
	}
	return nil
}

// supplicant answers EAPOL like a host with 802.1X.
type supplicant struct {
	user, pass string
	mute       bool
	got        []byte // codes received last
}

func mac1x(n byte) [6]byte { return [6]byte{2, 0, 0, 0, 1, n} }

const dot1xTestHead = "router-id 192.0.2.254\naaa new-model\nradius server R\n address ipv4 192.0.2.1\n key k\naaa authentication dot1x default group radius\ndot1x system-auth-control\nvlan 10\n name staff\nvlan 20\nvlan 30\nvlan 40\n"

func newDot1xRig(t testing.TB, ports string) *dot1xRig {
	r := &dot1xRig{t: t, now: time.Unix(1_800_000_000, 0), rx: map[string]func([6]byte, []byte){}, nets: true, hosts: map[[6]byte]*supplicant{}}
	r.server = r.radius
	r.f = &fakeDot1x{r: r, ifs: map[string]int{}, links: map[string]*dot1xLink{}, attached: map[string]bool{}, vlans: map[string]int{}, boot: "b1"}
	for i, p := range []string{"eth1", "eth2", "eth3"} {
		r.f.ifs[p] = 10 + i
		r.f.links[p] = &dot1xLink{Up: true, Changes: 1, MAC: [6]byte{2, 0, 0, 0, 0, byte(i + 1)}}
	}
	r.d = r.runtime(filepath.Join(t.TempDir(), "sessions.json"))
	r.configure(ports)
	return r
}

func (r *dot1xRig) runtime(file string) *dot1xRuntime {
	d := newDot1x(func() (dot1xBackend, error) { return r.f, nil }, r)
	d.now, d.file, d.setLink = func() time.Time { return r.now }, file, r.setLink
	d.errs = newErrDisable(r.setLink)
	d.errs.now = d.now
	d.errs.after = func(time.Duration, func()) func() { return func() {} } // tests call expire
	d.errs.mayUp = func(name string) bool { return d.mayUp(name, r.f.Index(name)) }
	d.errs.onRecover(errDot1x, d.recovered)
	d.errs.onRecover(errCoA, d.recovered)
	d.running = true
	return d
}

func (r *dot1xRig) configure(ports string) {
	r.t.Helper()
	c, err := parseIOS(dot1xTestHead + ports)
	if err != nil {
		r.t.Fatal(err)
	}
	r.c = c
	if err := r.d.configure(c); err != nil {
		r.t.Fatal(err)
	}
}

// radius: users "good" and "vlanN" have the password "pw" (EAP type 4 stands for any
// method: one challenge, the answer is the password); MAC 02:00:00:00:01:0x with x < 8
// is known for MAB.
func (r *dot1xRig) radius(q dot1xAsk) dot1xAnswer {
	grant := func(user string) dot1xGrant {
		g := dot1xGrant{User: user}
		if v, ok := strings.CutPrefix(user, "vlan"); ok {
			g.VLAN = v
		}
		if v, ok := strings.CutPrefix(user, "acl"); ok {
			g.Filter = v
		}
		if user == "phone" {
			g.Voice = true
		}
		return g
	}
	if q.EAP == nil {
		if q.MAC[5] < 8 {
			return dot1xAnswer{Code: radAccessAccept, Server: "radius/R", Grant: dot1xGrant{User: "mab", Voice: q.MAC[5] == 7}}
		}
		return dot1xAnswer{Code: radAccessReject, Server: "radius/R"}
	}
	p, _, err := parsePaddedEAP(q.EAP)
	if err != nil {
		r.t.Fatalf("the server got a bad EAP packet: %v", err)
	}
	id := p.ID + 1
	switch {
	case p.Type == eapIdentity:
		return dot1xAnswer{Code: radAccessChallenge, Server: "radius/R", State: []byte(p.Data), EAP: eapPacket{eapRequest, id, eapTypeMD5, []byte("?")}.encode()}
	case string(p.Data) == "pw" && string(q.State) == q.User:
		return dot1xAnswer{Code: radAccessAccept, Server: "radius/R", EAP: eapPacket{Code: eapSuccess, ID: p.ID}.encode(), Grant: grant(q.User)}
	}
	return dot1xAnswer{Code: radAccessReject, Server: "radius/R", EAP: eapPacket{Code: eapFailure, ID: p.ID}.encode()}
}

// frame sends one frame from a host through the ingress program.
func (r *dot1xRig) frame(port string, src [6]byte, tag int) bool {
	r.t.Helper()
	return r.run(0, port, [6]byte{2, 0, 0, 0, 0, 0x99}, src, tag, 0x0800, 7)
}

// toHost sends one frame out of a port.
func (r *dot1xRig) toHost(port string, dst [6]byte) bool {
	r.t.Helper()
	return r.run(1, port, dst, [6]byte{2, 0, 0, 0, 0, 0x99}, 0, 0x0800, 7)
}

func (r *dot1xRig) run(prog int, port string, dst, src [6]byte, tag int, et uint16, iif int) bool {
	r.t.Helper()
	if !r.f.links[port].Up {
		return false
	}
	if !r.f.attached[port] {
		return true
	}
	f := append(append(append([]byte{}, dst[:]...), src[:]...), byte(et>>8), byte(et))
	f = append(f, make([]byte, 46)...)
	r.f.vm.now = r.f.Now()
	res, err := r.f.vm.runProg(r.f.code[prog], vmRun{frame: f, tc: true, ifindex: r.f.ifs[port], iif: iif, vlanPresent: tag >= 0 && prog == 0 && tag != 0, vlanTCI: uint16(tag)})
	if err != nil {
		r.t.Fatal(err)
	}
	switch int32(res.verdict) {
	case tcActUnspec:
		return true
	case []int32{tcActShot, tcActStolen}[prog]:
		return false
	}
	r.t.Fatalf("verdict %d", int32(res.verdict))
	return false
}

// settle carries out what is in flight: answers of the server, EAPOL to and from hosts.
func (r *dot1xRig) settle() {
	for n := 0; len(r.asks)+len(r.sent) > 0; n++ {
		if n > 1000 {
			r.t.Fatal("does not settle")
		}
		asks, sent := r.asks, r.sent
		r.asks, r.sent = nil, nil
		for _, a := range asks {
			a()
		}
		for _, s := range sent {
			f, err := parseEAPOL(s.pdu)
			if err != nil {
				r.t.Fatal(err)
			}
			e, _, err := parsePaddedEAP(f.Body)
			if err != nil {
				r.t.Fatal(err)
			}
			for mac, h := range r.hosts {
				if mac != s.dst && s.dst != paeGroup || h.mute || !strings.HasPrefix(s.port, "") {
					continue
				}
				h.got = append(h.got, e.Code)
				if e.Code != eapRequest || r.rx[s.port] == nil {
					continue
				}
				a := eapPacket{Code: eapResponse, ID: e.ID, Type: e.Type, Data: []byte(h.user)}
				if e.Type != eapIdentity {
					a.Data = []byte(h.pass)
				}
				r.rx[s.port](mac, eapolFrame{1, eapolEAP, a.encode()}.marshal())
			}
		}
	}
}

// pass lets time go by in steps of half a second.
func (r *dot1xRig) pass(d time.Duration) {
	for end := r.now.Add(d); r.now.Before(end); {
		r.now = r.now.Add(500 * time.Millisecond)
		r.d.tick()
		r.settle()
	}
}

func (r *dot1xRig) eapol(port string, mac [6]byte, typ byte) {
	r.rx[port](mac, eapolFrame{1, typ, nil}.marshal())
	r.settle()
}

func (r *dot1xRig) session(port string, mac [6]byte) *dot1xSession {
	if p := r.d.ports[port]; p != nil {
		return p.hosts[mac]
	}
	return nil
}

func (r *dot1xRig) wantOpen(port string, mac [6]byte, open bool) {
	r.t.Helper()
	if got := r.frame(port, mac, 0); got != open {
		s := r.session(port, mac)
		r.t.Fatalf("frame of %x on %s passes: %v, want %v (session %+v)", mac, port, got, open, s)
	}
}

func (r *dot1xRig) counts(status uint32) (n int) {
	for _, a := range r.acct {
		if a.Status == status {
			n++
		}
	}
	return n
}

const access1x = "interface eth1\n switchport mode access\n switchport access vlan 40\n authentication port-control auto\n dot1x pae authenticator\n"

// ---------------------------------------------------------------- tests

func TestDot1xLogin(t *testing.T) {
	r := newDot1xRig(t, access1x)
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "vlan10", pass: "pw"}
	r.wantOpen("eth1", h, false)
	if r.toHost("eth1", h) {
		t.Fatal("a frame left a closed port")
	}
	r.eapol("eth1", h, eapolStart)
	r.wantOpen("eth1", h, true)
	if !r.toHost("eth1", h) {
		t.Fatal("no frame leaves the open port")
	}
	if r.f.vlans["eth1"] != 10 {
		t.Fatalf("VLAN %d", r.f.vlans["eth1"])
	}
	// the VLAN before the port opens
	if got := strings.Join(r.f.log, ","); got != "vlan 10,open" {
		t.Fatal(got)
	}
	if o := dot1xOverlayOf(r.d, r.c); o.L2.port("eth1").AccessVLAN != 10 || r.c.L2.port("eth1").AccessVLAN != 40 {
		t.Fatal("the layer 2 planner does not see the VLAN")
	}
	if got := r.hosts[h].got; got[len(got)-1] != eapSuccess {
		t.Fatal(got)
	}
	r.pass(10 * time.Second)
	if r.counts(radAcctStart) != 1 || r.acct[0].User != "vlan10" {
		t.Fatalf("%+v", r.acct)
	}
	r.eapol("eth1", h, eapolLogoff)
	r.hosts[h].mute = true
	r.wantOpen("eth1", h, false)
	if r.f.vlans["eth1"] != 40 {
		t.Fatalf("VLAN after logoff %d", r.f.vlans["eth1"])
	}
	if r.counts(radAcctStop) != 1 || r.acct[1].Cause != radTermUserRequest || r.acct[1].InPackets == 0 {
		t.Fatalf("%+v", r.acct)
	}
}

// dot1xOverlayOf is dot1xOverlay for a runtime of a test.
func dot1xOverlayOf(d *dot1xRuntime, c *Config) *Config {
	old := dot1xRT
	defer func() { dot1xRT = old }()
	dot1xRT = d
	return dot1xOverlay(c)
}

// Without EAPOL-Start the port asks by itself: the group address first.
func TestDot1xPortAsks(t *testing.T) {
	r := newDot1xRig(t, access1x)
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "good", pass: "pw"}
	r.pass(time.Second)
	r.wantOpen("eth1", h, true)
}

func TestDot1xEAPOLNeverCrosses(t *testing.T) {
	r := newDot1xRig(t, access1x)
	h := mac1x(9)
	if r.run(0, "eth1", mac1x(1), h, 0, ethPPAE, 0) {
		t.Fatal("a closed host sent EAPOL through the router")
	}
	if !r.run(1, "eth1", h, mac1x(1), 0, ethPPAE, 0) {
		t.Fatal("the router's own EAPOL does not leave")
	}
	if r.run(1, "eth1", h, mac1x(1), 0, ethPPAE, 12) {
		t.Fatal("another host's EAPOL left the port")
	}
}

func TestDot1xReject(t *testing.T) {
	r := newDot1xRig(t, access1x)
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "good", pass: "wrong"}
	r.eapol("eth1", h, eapolStart)
	r.wantOpen("eth1", h, false)
	if s := r.session("eth1", h); s.state != dsHeld || s.held == "" {
		t.Fatalf("%+v", s)
	}
	if got := r.hosts[h].got; got[len(got)-1] != eapFailure {
		t.Fatal(got)
	}
	// quiet-period: nothing the host sends shortens it
	n := len(r.hosts[h].got)
	r.eapol("eth1", h, eapolStart)
	if len(r.hosts[h].got) != n {
		t.Fatal("answered in the quiet period")
	}
	r.hosts[h].pass = "pw"
	r.pass(59 * time.Second)
	r.wantOpen("eth1", h, false)
	r.pass(3 * time.Second)
	r.wantOpen("eth1", h, true)
}

// An Access-Accept that contradicts its EAP packet, or grants what cannot be done, does
// not open the port.
func TestDot1xBadAccept(t *testing.T) {
	for name, a := range map[string]dot1xAnswer{
		"EAP failure":    {Code: radAccessAccept, EAP: eapPacket{Code: eapFailure, ID: 1}.encode()},
		"EAP request":    {Code: radAccessAccept, EAP: eapPacket{Code: eapRequest, ID: 1, Type: 4}.encode()},
		"EAP garbage":    {Code: radAccessAccept, EAP: []byte{1, 2, 3}},
		"unknown VLAN":   {Code: radAccessAccept, Grant: dot1xGrant{VLAN: "99"}},
		"unknown name":   {Code: radAccessAccept, Grant: dot1xGrant{VLAN: "nobody"}},
		"unknown list":   {Code: radAccessAccept, Grant: dot1xGrant{Filter: "NONE"}},
		"bad entry":      {Code: radAccessAccept, Grant: dot1xGrant{ACL4: []string{"permit nonsense"}}},
		"injected line":  {Code: radAccessAccept, Grant: dot1xGrant{ACL4: []string{"permit ip any any\n!\nhostname x"}}},
		"bad attribute":  {Code: radAccessAccept, Err: "two Filter-Id attributes"},
		"challenge only": {Code: radAccessChallenge},
		"reject":         {Code: radAccessReject, EAP: eapPacket{Code: eapSuccess, ID: 1}.encode()},
	} {
		t.Run(name, func(t *testing.T) {
			r := newDot1xRig(t, access1x)
			r.server = func(dot1xAsk) dot1xAnswer { return a }
			h := mac1x(9)
			r.hosts[h] = &supplicant{user: "good", pass: "pw"}
			r.eapol("eth1", h, eapolStart)
			r.wantOpen("eth1", h, false)
			if len(r.acct) != 0 {
				t.Fatalf("%+v", r.acct)
			}
			if got := r.hosts[h].got; got[len(got)-1] != eapFailure {
				t.Fatal(got)
			}
		})
	}
}

func TestDot1xVLANByName(t *testing.T) {
	r := newDot1xRig(t, access1x)
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "vlanstaff", pass: "pw"}
	r.eapol("eth1", h, eapolStart)
	if r.f.vlans["eth1"] != 10 {
		t.Fatalf("%v", r.f.vlans)
	}
}

// Without "aaa authorization network" the grants are ignored, as on IOS.
func TestDot1xNoAuthorization(t *testing.T) {
	r := newDot1xRig(t, access1x)
	r.nets = false
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "vlan10", pass: "pw"}
	r.eapol("eth1", h, eapolStart)
	r.wantOpen("eth1", h, true)
	if r.f.vlans["eth1"] == 10 {
		t.Fatal("VLAN applied")
	}
}

func TestDot1xFallsBackToMAB(t *testing.T) {
	r := newDot1xRig(t, access1x+" mab\n dot1x timeout tx-period 5\n")
	h := mac1x(3)
	r.frame("eth1", h, 0)
	r.pass(14 * time.Second)
	r.wantOpen("eth1", h, false)
	r.pass(3 * time.Second)
	r.wantOpen("eth1", h, true)
	if s := r.session("eth1", h); s.method != dot1xMAB || s.user != "mab" || s.status[dot1xMethod] != "No Response" {
		t.Fatalf("%+v", s)
	}
	// 802.1X has the higher priority: the host starts a supplicant later
	r.hosts[h] = &supplicant{user: "vlan20", pass: "pw"}
	r.eapol("eth1", h, eapolStart)
	if s := r.session("eth1", h); s.method != dot1xMethod || !s.authz || r.f.vlans["eth1"] != 20 {
		t.Fatalf("%+v", s)
	}
}

func TestDot1xMABFirst(t *testing.T) {
	r := newDot1xRig(t, access1x+" mab\n authentication order mab dot1x\n")
	h := mac1x(3)
	r.frame("eth1", h, 0)
	r.pass(time.Second)
	r.wantOpen("eth1", h, true)
	// the order is the priority: EAPOL does not take over
	r.hosts[h] = &supplicant{user: "vlan20", pass: "pw"}
	r.eapol("eth1", h, eapolStart)
	if s := r.session("eth1", h); s.method != dot1xMAB {
		t.Fatalf("%+v", s)
	}
	// an unknown address goes on to 802.1X
	r2 := newDot1xRig(t, access1x+" mab\n authentication order mab dot1x\n")
	u := mac1x(9)
	r2.hosts[u] = &supplicant{user: "good", pass: "pw"}
	r2.frame("eth1", u, 0)
	r2.pass(2 * time.Second)
	r2.wantOpen("eth1", u, true)
	if s := r2.session("eth1", u); s.method != dot1xMethod {
		t.Fatalf("%+v", s)
	}
}

func TestDot1xGuestVLAN(t *testing.T) {
	r := newDot1xRig(t, access1x+" dot1x timeout tx-period 5\n authentication event no-response action authorize vlan 30\n")
	h := mac1x(9)
	r.pass(20 * time.Second) // nobody answers
	r.frame("eth1", h, 0)
	r.pass(time.Second)
	r.wantOpen("eth1", h, true)
	if r.f.vlans["eth1"] != 30 || r.session("eth1", h).special != dot1xGuest || len(r.acct) != 0 {
		t.Fatalf("%v %+v", r.f.vlans, r.acct)
	}
	// it can still log in
	r.hosts[h] = &supplicant{user: "vlan10", pass: "pw"}
	r.eapol("eth1", h, eapolStart)
	if r.f.vlans["eth1"] != 10 || r.session("eth1", h).special != "" {
		t.Fatalf("%v", r.f.vlans)
	}
}

// A host that speaks EAPOL and fails is no guest.
func TestDot1xNoGuestAfterEAPOL(t *testing.T) {
	r := newDot1xRig(t, access1x+" dot1x timeout tx-period 5\n authentication event no-response action authorize vlan 30\n")
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "good", pass: "wrong"}
	r.eapol("eth1", h, eapolStart)
	r.hosts[h].mute = true
	r.pass(3 * time.Minute)
	r.wantOpen("eth1", h, false)
}

func TestDot1xAuthFailVLAN(t *testing.T) {
	r := newDot1xRig(t, access1x+" authentication event fail retry 1 action authorize vlan 30\n dot1x timeout quiet-period 5\n")
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "good", pass: "wrong"}
	r.eapol("eth1", h, eapolStart)
	r.wantOpen("eth1", h, false)
	r.pass(7 * time.Second)
	r.wantOpen("eth1", h, true)
	if s := r.session("eth1", h); s.special != dot1xAuthFail || r.f.vlans["eth1"] != 30 {
		t.Fatalf("%+v", s)
	}
}

func TestDot1xFailNextMethod(t *testing.T) {
	r := newDot1xRig(t, access1x+" mab\n authentication event fail action next-method\n")
	h := mac1x(3)
	r.hosts[h] = &supplicant{user: "good", pass: "wrong"}
	r.eapol("eth1", h, eapolStart)
	r.wantOpen("eth1", h, true)
	if s := r.session("eth1", h); s.method != dot1xMAB {
		t.Fatalf("%+v", s)
	}
}

func TestDot1xCritical(t *testing.T) {
	r := newDot1xRig(t, access1x+" authentication event server dead action authorize vlan 30\n authentication event server alive action reinitialize\n authentication periodic\n authentication timer reauthenticate 100\n")
	good := r.server
	dead := func(dot1xAsk) dot1xAnswer { return dot1xAnswer{Dead: true, Err: "timeout"} }
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "vlan10", pass: "pw"}
	r.server = dead
	r.eapol("eth1", h, eapolStart)
	r.wantOpen("eth1", h, true)
	if s := r.session("eth1", h); s.special != dot1xCritical || r.f.vlans["eth1"] != 30 {
		t.Fatalf("%+v", s)
	}
	r.server = good
	r.pass(32 * time.Second)
	if s := r.session("eth1", h); s.special != "" || r.f.vlans["eth1"] != 10 {
		t.Fatalf("%+v %v", s, r.f.vlans)
	}
	// a host that is in keeps what it has while the servers are away
	r.server = dead
	r.f.log = nil
	r.pass(200 * time.Second)
	r.wantOpen("eth1", h, true)
	if r.f.vlans["eth1"] != 10 || slices.Contains(r.f.log, "close") {
		t.Fatalf("%v %v", r.f.vlans, r.f.log)
	}
}

// "action reinitialize": hosts that are in move as well, on every port that wants it, and
// come back one after the other.
func TestDot1xCriticalReinitialize(t *testing.T) {
	port := func(n int, more string) string {
		return strings.Replace(access1x, "eth1", fmt.Sprint("eth", n), 1) + " authentication periodic\n authentication event server alive action reinitialize\n" + more
	}
	re := " authentication event server dead action reinitialize vlan 30\n"
	r := newDot1xRig(t, "authentication critical recovery delay 5000\n"+port(1, re+" authentication timer reauthenticate 100\n")+port(2, re)+port(3, ""))
	good := r.server
	for i, p := range []string{"eth1", "eth2", "eth3"} {
		h := mac1x(byte(10 + i))
		r.hosts[h] = &supplicant{user: "vlan10", pass: "pw"}
		r.eapol(p, h, eapolStart)
		r.wantOpen(p, h, true)
	}
	r.server = func(dot1xAsk) dot1xAnswer { return dot1xAnswer{Dead: true, Err: "timeout"} }
	r.pass(105 * time.Second) // eth1's host is the one that finds out
	for i, want := range []struct {
		special string
		vlan    int
	}{{dot1xCritical, 30}, {dot1xCritical, 30}, {"", 10}} {
		p, h := fmt.Sprint("eth", i+1), mac1x(byte(10+i))
		r.wantOpen(p, h, true)
		if s := r.session(p, h); s.special != want.special || r.f.vlans[p] != want.vlan {
			t.Errorf("%s: %q in VLAN %d", p, s.special, r.f.vlans[p])
		}
	}
	// a host that comes now is not in: "authorize" is another setting
	r.server = good
	back := func() (n int) {
		for i := range 2 {
			if r.session(fmt.Sprint("eth", i+1), mac1x(byte(10+i))).special == "" {
				n++
			}
		}
		return n
	}
	at := map[int]time.Time{}
	for range 60 {
		r.pass(time.Second)
		if n := back(); at[n].IsZero() {
			at[n] = r.now
		}
	}
	if d := at[2].Sub(at[1]); at[1].IsZero() || at[2].IsZero() || d < 4*time.Second || d > 7*time.Second {
		t.Errorf("back at %v", at)
	}
	if r.f.vlans["eth1"] != 10 || r.f.vlans["eth2"] != 10 {
		t.Errorf("%v", r.f.vlans)
	}
}

// "dot1x guest-vlan supplicant": the guest VLAN also for a host that began and went silent.
func TestDot1xGuestSupplicant(t *testing.T) {
	r := newDot1xRig(t, "dot1x guest-vlan supplicant\n"+access1x+" dot1x timeout tx-period 5\n dot1x timeout quiet-period 5\n authentication event no-response action authorize vlan 30\n")
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "good", pass: "wrong"}
	r.eapol("eth1", h, eapolStart)
	r.wantOpen("eth1", h, false)
	r.hosts[h].mute = true
	r.pass(time.Minute)
	r.wantOpen("eth1", h, true)
	if s := r.session("eth1", h); s.special != dot1xGuest || r.f.vlans["eth1"] != 30 {
		t.Fatalf("%+v", s)
	}
}

func TestDot1xServerDeadCloses(t *testing.T) {
	r := newDot1xRig(t, access1x+" authentication periodic\n authentication timer reauthenticate 100\n")
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "good", pass: "pw"}
	r.eapol("eth1", h, eapolStart)
	r.wantOpen("eth1", h, true)
	r.server = func(dot1xAsk) dot1xAnswer { return dot1xAnswer{Dead: true, Err: "timeout"} }
	r.pass(105 * time.Second)
	r.wantOpen("eth1", h, false)
}

func TestDot1xReauth(t *testing.T) {
	r := newDot1xRig(t, access1x+" authentication periodic\n authentication timer reauthenticate 60\n")
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "vlan10", pass: "pw"}
	r.eapol("eth1", h, eapolStart)
	id := r.session("eth1", h).id
	r.f.log = nil
	r.pass(200 * time.Second)
	r.wantOpen("eth1", h, true)
	if s := r.session("eth1", h); s.id != id || slices.Contains(r.f.log, "close") || r.counts(radAcctStart) != 1 {
		t.Fatalf("re-authentication interrupted the host: %v", r.f.log)
	}
	n := len(r.hosts[h].got)
	if n < 9 {
		t.Fatalf("not authenticated again: %v", r.hosts[h].got)
	}
	r.hosts[h].pass = "changed"
	r.pass(61 * time.Second)
	r.wantOpen("eth1", h, false)
	if r.f.vlans["eth1"] != 40 || r.counts(radAcctStop) != 1 {
		t.Fatalf("%v", r.f.vlans)
	}
}

func TestDot1xServerTimers(t *testing.T) {
	r := newDot1xRig(t, access1x+" mab\n authentication order mab\n authentication periodic\n authentication timer reauthenticate server\n authentication timer inactivity server\n")
	asked := 0
	reauth := true
	r.server = func(dot1xAsk) dot1xAnswer {
		asked++
		return dot1xAnswer{Code: radAccessAccept, Grant: dot1xGrant{SessionTimeout: 50, Reauth: reauth, IdleTimeout: 0}}
	}
	h := mac1x(3)
	r.frame("eth1", h, 0)
	r.pass(40 * time.Second)
	if asked != 1 {
		t.Fatal(asked)
	}
	r.pass(15 * time.Second)
	if asked != 2 || !r.session("eth1", h).authz {
		t.Fatal(asked)
	}
	reauth = false
	r.pass(50 * time.Second)
	r.pass(55 * time.Second)
	if s := r.session("eth1", h); s != nil {
		t.Fatalf("Termination-Action Default did not end the session: %+v", s)
	}
}

func TestDot1xInactivity(t *testing.T) {
	r := newDot1xRig(t, access1x+" mab\n authentication order mab\n authentication timer inactivity 60\n")
	h := mac1x(3)
	r.frame("eth1", h, 0)
	for range 6 {
		r.pass(30 * time.Second)
		r.wantOpen("eth1", h, true)
	}
	r.pass(70 * time.Second)
	if r.session("eth1", h) != nil || r.acct[len(r.acct)-1].Cause != radTermIdleTimeout {
		t.Fatalf("%+v", r.acct)
	}
}

func TestDot1xInterimAccounting(t *testing.T) {
	r := newDot1xRig(t, access1x+" mab\n authentication order mab\n")
	r.upd = 1
	h := mac1x(3)
	r.frame("eth1", h, 0)
	r.pass(200 * time.Second)
	if n := r.counts(radAcctInterim); n != 3 {
		t.Fatal(n)
	}
}

// ---------------------------------------------------------------- host modes

const mabPort = access1x + " mab\n authentication order mab\n"

func TestDot1xSingleHost(t *testing.T) {
	for _, mode := range []string{"shutdown", "restrict", "protect", "replace"} {
		t.Run(mode, func(t *testing.T) {
			r := newDot1xRig(t, mabPort+" authentication violation "+mode+"\n")
			a, b := mac1x(1), mac1x(2)
			r.frame("eth1", a, 0)
			r.pass(time.Second)
			r.wantOpen("eth1", a, true)
			r.wantOpen("eth1", b, false)
			r.pass(time.Second)
			switch mode {
			case "shutdown":
				if r.f.links["eth1"].Up || r.d.ports["eth1"].errdis.IsZero() {
					t.Fatal("the port is not err-disabled")
				}
				// a crash right after it does not lose the state
				r.d = r.runtime(r.d.file)
				r.configure(mabPort + " authentication violation " + mode + "\n")
				if r.d.ports["eth1"].errdis.IsZero() {
					t.Fatal("the next start does not know that the port is err-disabled")
				}
				r.pass(5 * time.Minute)
				if r.f.links["eth1"].Up {
					t.Fatal("came back by itself")
				}
				if _, err := r.d.clear("eth1", "", false); err != nil {
					t.Fatal(err)
				}
				r.pass(time.Second)
				r.frame("eth1", a, 0)
				r.pass(time.Second)
				r.wantOpen("eth1", a, true)
			case "replace":
				r.wantOpen("eth1", b, true)
				r.wantOpen("eth1", a, false)
			default:
				r.wantOpen("eth1", a, true)
				r.wantOpen("eth1", b, false)
				if r.d.ports["eth1"].viols == 0 {
					t.Fatal("violation not counted")
				}
			}
		})
	}
}

func TestDot1xMultiHost(t *testing.T) {
	r := newDot1xRig(t, mabPort+" authentication host-mode multi-host\n")
	a, b := mac1x(1), mac1x(9)
	r.wantOpen("eth1", b, false)
	r.pass(time.Second) // b is refused by the server and gives its place to a
	r.frame("eth1", a, 0)
	r.pass(time.Second)
	r.wantOpen("eth1", a, true)
	r.wantOpen("eth1", b, true)
	r.d.clear("", a2mac(a), false)
	r.wantOpen("eth1", b, false)
}

func a2mac(m [6]byte) string { return guardMACText(m) }

func TestDot1xMultiDomain(t *testing.T) {
	r := newDot1xRig(t, mabPort+" switchport voice vlan 20\n authentication host-mode multi-domain\n authentication violation restrict\n")
	pc, pc2, phone := mac1x(1), mac1x(2), mac1x(7)
	r.frame("eth1", phone, 20)
	r.pass(time.Second)
	if !r.frame("eth1", phone, 20) || r.frame("eth1", phone, 0) {
		t.Fatal("the phone belongs into the voice VLAN only")
	}
	r.frame("eth1", pc, 0)
	r.pass(time.Second)
	r.wantOpen("eth1", pc, true)
	if r.frame("eth1", pc, 20) {
		t.Fatal("the PC got into the voice VLAN")
	}
	r.frame("eth1", pc2, 0)
	r.pass(time.Second)
	r.wantOpen("eth1", pc2, false)
	r.wantOpen("eth1", pc, true)
}

// One VLAN per port: the first host's. Others with another VLAN are refused.
func TestDot1xMultiAuth(t *testing.T) {
	r := newDot1xRig(t, access1x+" authentication host-mode multi-auth\n")
	a, b, c := mac1x(9), mac1x(10), mac1x(11)
	for m, u := range map[[6]byte]string{a: "vlan10", b: "vlan20", c: "good"} {
		r.hosts[m] = &supplicant{user: u, pass: "pw", mute: true}
	}
	for _, m := range [][6]byte{a, b, c} {
		r.hosts[m].mute = false
		r.eapol("eth1", m, eapolStart)
	}
	r.wantOpen("eth1", a, true)
	r.wantOpen("eth1", b, false)
	r.wantOpen("eth1", c, true)
	if r.f.vlans["eth1"] != 10 {
		t.Fatal(r.f.vlans)
	}
	// the VLAN stays until the last one leaves
	r.d.clear("", a2mac(a), false)
	r.hosts[a].mute = true
	if r.f.vlans["eth1"] != 10 {
		t.Fatal(r.f.vlans)
	}
	r.d.clear("", a2mac(c), false)
	if r.f.vlans["eth1"] != 40 {
		t.Fatal(r.f.vlans)
	}
}

func TestDot1xMove(t *testing.T) {
	r := newDot1xRig(t, mabPort+strings.ReplaceAll(mabPort, "eth1", "eth2"))
	h := mac1x(1)
	r.frame("eth1", h, 0)
	r.pass(time.Second)
	r.frame("eth2", h, 0)
	r.pass(time.Second)
	r.wantOpen("eth2", h, true)
	r.wantOpen("eth1", h, false)
	if r.counts(radAcctStop) != 1 {
		t.Fatalf("%+v", r.acct)
	}
}

func TestDot1xPortControl(t *testing.T) {
	h := mac1x(1)
	r := newDot1xRig(t, "interface eth1\n authentication port-control force-unauthorized\ninterface eth2\n authentication port-control auto\n authentication open\n mab\ninterface eth3\n authentication port-control auto\n authentication control-direction in\n dot1x pae authenticator\n")
	r.wantOpen("eth1", h, false)
	if r.toHost("eth1", h) {
		t.Fatal("force-unauthorized sends")
	}
	r.wantOpen("eth2", h, true) // open, and still authenticated
	r.pass(time.Second)
	if s := r.session("eth2", h); s == nil || !s.authz {
		t.Fatalf("%+v", s)
	}
	r.wantOpen("eth3", h, false)
	if !r.toHost("eth3", h) {
		t.Fatal("control-direction in blocks what leaves")
	}
}

// ---------------------------------------------------------------- the daemon stops, links flap

func TestDot1xLeaseEnds(t *testing.T) {
	r := newDot1xRig(t, mabPort)
	h := mac1x(1)
	r.frame("eth1", h, 0)
	r.pass(5 * time.Minute)
	r.wantOpen("eth1", h, true)
	r.now = r.now.Add(100 * time.Second) // the daemon hangs
	r.wantOpen("eth1", h, true)
	r.now = r.now.Add(21 * time.Second)
	r.wantOpen("eth1", h, false)
	if r.toHost("eth1", h) {
		t.Fatal("frames leave")
	}
}

func TestDot1xRestart(t *testing.T) {
	const conf = access1x + " authentication periodic\n authentication timer reauthenticate 300\n"
	login := func(t *testing.T) (*dot1xRig, [6]byte) {
		r := newDot1xRig(t, conf)
		h := mac1x(9)
		r.hosts[h] = &supplicant{user: "vlan10", pass: "pw"}
		r.eapol("eth1", h, eapolStart)
		r.pass(time.Second)
		return r, h
	}
	again := func(r *dot1xRig, conf string) {
		r.rx = map[string]func([6]byte, []byte){}
		r.d = r.runtime(r.d.file)
		r.configure(conf)
	}
	t.Run("orderly", func(t *testing.T) {
		r, h := login(t)
		id := r.session("eth1", h).id
		r.d.shutdown(true)
		r.wantOpen("eth1", h, true)
		r.wantOpen("eth1", mac1x(1), false)
		r.now = r.now.Add(20 * time.Second)
		r.wantOpen("eth1", h, true)
		r.hosts[h].mute = true
		again(r, conf)
		r.wantOpen("eth1", h, true)
		s := r.session("eth1", h)
		if s == nil || s.id != id || s.user != "vlan10" || r.f.vlans["eth1"] != 10 || r.counts(radAcctStart) != 1 || r.counts(radAcctStop) != 0 {
			t.Fatalf("%+v %+v", s, r.acct)
		}
		if left := s.reauthAt.Sub(r.now); left < 270*time.Second || left > 280*time.Second {
			t.Fatal(left)
		}
	})
	t.Run("crash", func(t *testing.T) {
		r, h := login(t)
		again(r, conf)
		r.wantOpen("eth1", h, true)
	})
	for name, change := range map[string]func(r *dot1xRig){
		"link flapped": func(r *dot1xRig) { r.f.links["eth1"].Changes += 2 },
		"link down":    func(r *dot1xRig) { r.f.links["eth1"].Up = false; r.f.links["eth1"].Changes++ },
		"other port":   func(r *dot1xRig) { r.f.ifs["eth1"] = 77 },
		"reboot":       func(r *dot1xRig) { r.f.boot = "b2" },
	} {
		t.Run(name, func(t *testing.T) {
			r, h := login(t)
			r.d.shutdown(true)
			r.hosts[h].mute = true
			change(r)
			r.rx = map[string]func([6]byte, []byte){}
			r.d = r.runtime(r.d.file)
			r.d.early = true // as the unit starts it
			r.configure(conf)
			if r.counts(radAcctStop) != 0 {
				t.Fatal("a record went out before the server can be reached")
			}
			r.d.start()
			r.d.halt()
			r.d.running = true
			r.f.links["eth1"].Up = true
			r.wantOpen("eth1", h, false)
			if r.counts(radAcctStop) != 1 {
				t.Fatalf("%+v", r.acct)
			}
		})
	}
	t.Run("other settings", func(t *testing.T) {
		r, h := login(t)
		r.d.shutdown(true)
		r.hosts[h].mute = true
		again(r, access1x)
		r.wantOpen("eth1", h, false)
	})
	t.Run("removed", func(t *testing.T) {
		r, h := login(t)
		r.d.shutdown(false)
		r.wantOpen("eth1", mac1x(1), true) // nothing is left on the port
		if len(r.f.attached) != 0 || r.f.vlans["eth1"] != 40 || r.counts(radAcctStop) != 1 {
			t.Fatalf("%v %v", r.f.attached, r.f.vlans)
		}
		_ = h
	})
	t.Run("ended session stays ended", func(t *testing.T) {
		r, h := login(t)
		r.hosts[h].mute = true
		r.d.clear("", a2mac(h), false)
		again(r, conf) // the daemon crashes at once
		r.wantOpen("eth1", h, false)
	})
}

func TestDot1xLinkFlap(t *testing.T) {
	r := newDot1xRig(t, mabPort)
	h := mac1x(1)
	r.frame("eth1", h, 0)
	r.pass(time.Second)
	r.wantOpen("eth1", h, true)
	r.f.links["eth1"].Changes += 2 // too short to be seen down
	r.server = func(dot1xAsk) dot1xAnswer { return dot1xAnswer{Code: radAccessReject} }
	r.pass(time.Second)
	r.wantOpen("eth1", h, false)
}

func TestDot1xFailsClosed(t *testing.T) {
	r := newDot1xRig(t, "")
	r.f.noAttach = errors.New("no tc")
	c, err := parseIOS(dot1xTestHead + mabPort)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.d.configure(c); err == nil {
		t.Fatal("no error")
	}
	if r.f.links["eth1"].Up {
		t.Fatal("a port that cannot be closed is up")
	}
	r.f.noAttach = nil
	r.pass(time.Second)
	if !r.f.links["eth1"].Up || !r.f.attached["eth1"] {
		t.Fatal("did not recover")
	}
	r.wantOpen("eth1", mac1x(1), false)

	// the programs do not load at all
	r2 := newDot1xRig(t, "")
	r2.f.noLoad = errors.New("no bpf")
	if err := r2.d.configure(c); err == nil || r2.f.links["eth1"].Up {
		t.Fatal(err, r2.f.links["eth1"])
	}
	r2.f.noLoad = nil
	r2.pass(15 * time.Second)
	if !r2.f.links["eth1"].Up || !r2.f.attached["eth1"] {
		t.Fatal("did not recover")
	}
}

// What cannot be put into the kernel does not open the port.
func TestDot1xKernelRefuses(t *testing.T) {
	r := newDot1xRig(t, "ip access-list extended WEB\n permit tcp any any eq 80\n"+access1x)
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "vlan10", pass: "pw"}
	r.f.noVLAN = errors.New("bridge")
	r.eapol("eth1", h, eapolStart)
	r.wantOpen("eth1", h, false)
	r.f.noVLAN, r.f.noACL = nil, errors.New("nft")
	r.d.clear("eth1", "", false)
	r.hosts[h].user = "aclWEB"
	r.eapol("eth1", h, eapolStart)
	r.wantOpen("eth1", h, false)
	r.f.noACL = nil
	r.d.clear("eth1", "", false)
	r.f.log = nil
	r.eapol("eth1", h, eapolStart)
	r.wantOpen("eth1", h, true)
	if got := strings.Join(r.f.log, ","); got != "acl,open" {
		t.Fatal(got)
	}
	for _, want := range []string{"table netdev bgprouter_dot1x {", `hook ingress device "eth1"`, "ether saddr 02:00:00:00:01:09 ether type ip jump h0_4", "tcp dport 80", "{ 0x8100, 0x88a8 } counter drop"} {
		if !strings.Contains(r.f.acls, want) {
			t.Fatalf("%q is not in\n%s", want, r.f.acls)
		}
	}
	// the operator removes the list: the host must not stay without it
	r.configure(access1x)
	r.wantOpen("eth1", h, false)
	if r.f.acls != "" {
		t.Fatal(r.f.acls)
	}
}

func TestDot1xInlineACL(t *testing.T) {
	g := dot1xGrant{ACL4: []string{"permit udp any any eq 53", "deny ip any 10.0.0.0 0.255.255.255", "permit ip any any"}, ACL6: []string{"permit ipv6 any 2001:db8::/32"}}
	progs, err := dot1xACLProgs(&Config{}, g)
	if err != nil {
		t.Fatal(err)
	}
	s := dot1xACLScript([]dot1xACLHost{{"eth1", mac1x(1), progs}}, nil)
	for _, want := range []string{"udp dport 53", "ip daddr 10.0.0.0/8", "ip6 daddr 2001:db8::/32", "ether type ip6 jump h0_6"} {
		if !strings.Contains(s, want) {
			t.Fatalf("%q is not in\n%s", want, s)
		}
	}
}

// A new access VLAN of the operator takes effect without ending sessions; other settings
// start the hosts again.
func TestDot1xReconfigure(t *testing.T) {
	r := newDot1xRig(t, mabPort)
	h := mac1x(1)
	r.frame("eth1", h, 0)
	r.pass(time.Second)
	r.configure(strings.ReplaceAll(mabPort, "vlan 40", "vlan 20"))
	r.wantOpen("eth1", h, true)
	r.configure(mabPort + " authentication host-mode multi-auth\n")
	r.wantOpen("eth1", h, false)
	r.pass(time.Second)
	r.wantOpen("eth1", h, true)
	r.configure("")
	if len(r.f.attached) != 0 || len(r.d.ports) != 0 {
		t.Fatal("left behind")
	}
}

// ---------------------------------------------------------------- random events

// Whatever happens in whatever order: a frame passes only for a host the runtime
// has authorized, the kernel agrees with the runtime, and every start of accounting has
// one stop.
func TestDot1xRandom(t *testing.T) {
	confs := []string{
		access1x + " mab\n dot1x timeout tx-period 1\n authentication timer restart 3\n",
		access1x + " mab\n authentication host-mode multi-auth\n dot1x timeout quiet-period 2\n authentication periodic\n authentication timer reauthenticate 7\n",
		access1x + " mab\n authentication host-mode multi-domain\n switchport voice vlan 20\n authentication violation replace\n authentication event server dead action authorize vlan 30\n authentication event no-response action authorize vlan 30\n dot1x timeout tx-period 1\n",
		access1x + " authentication host-mode multi-host\n authentication event fail retry 0 action authorize vlan 30\n authentication violation restrict\n",
	}
	for seed := range uint64(150) {
		rnd := rand.New(rand.NewPCG(seed, 1))
		conf := confs[rnd.IntN(len(confs))]
		r := newDot1xRig(t, conf)
		good := r.server
		macs := [][6]byte{mac1x(1), mac1x(2), mac1x(7), mac1x(9), mac1x(10)}
		var trace []string
		for range 150 {
			m := macs[rnd.IntN(len(macs))]
			op := rnd.IntN(12)
			trace = append(trace, fmt.Sprint(op, "/", m[5]))
			switch op {
			case 0, 1:
				r.frame("eth1", m, []int{0, 0, 20}[rnd.IntN(3)])
			case 2:
				r.hosts[m] = &supplicant{user: []string{"good", "vlan10", "vlan20", "vlan99", "phone", "aclX"}[rnd.IntN(6)], pass: []string{"pw", "pw", "no"}[rnd.IntN(3)]}
				r.eapol("eth1", m, eapolStart)
			case 3:
				r.eapol("eth1", m, eapolLogoff)
			case 4:
				delete(r.hosts, m)
			case 5:
				r.f.links["eth1"].Changes++
				r.f.links["eth1"].Up = !r.f.links["eth1"].Up
			case 6:
				r.server = func(dot1xAsk) dot1xAnswer { return dot1xAnswer{Dead: true, Err: "x"} }
			case 7:
				r.server = good
			case 8:
				r.d.clear("eth1", "", rnd.IntN(2) == 0)
			case 9:
				r.d.shutdown(true)
				r.d = r.runtime(r.d.file)
				r.configure(conf)
				r.f.vlans["eth1"] = dot1xOverlayOf(r.d, r.c).L2.port("eth1").access() // the layer 2 unit starts next
			case 10:
				r.rx["eth1"](m, eapolFrame{1, byte(rnd.IntN(4)), []byte{byte(rnd.IntN(6)), byte(rnd.IntN(4)), 0, byte(rnd.IntN(9)), 1}}.marshal())
				r.settle()
			default:
				r.pass(time.Duration(rnd.IntN(6000)) * time.Millisecond)
			}
			p := r.d.ports["eth1"]
			any := false
			data := 0
			for _, s := range p.hosts {
				any = any || s.authz
				if s.authz && s.domain == dot1xData {
					data++
				}
				if s.authz != (s.special != "" || s.method != "") {
					t.Fatalf("seed %d: %v: %+v", seed, trace, s)
				}
			}
			for _, m := range macs {
				s := p.hosts[m]
				want := s != nil && s.authz || any && p.conf.hostMode() == dot1xMultiHost
				got := r.frame("eth1", m, 0) || r.frame("eth1", m, 20)
				if got && !want || r.f.links["eth1"].Up && got != want {
					t.Fatalf("seed %d: %v: frame of %x passes: %v, authorized: %v", seed, trace, m, got, want)
				}
			}
			if data > 1 && p.conf.hostMode() != dot1xMultiAuth {
				t.Fatalf("seed %d: %v: %d data hosts", seed, trace, data)
			}
			if data == 0 && p.vlan != 0 {
				t.Fatalf("seed %d: %v: VLAN %d without a host", seed, trace, p.vlan)
			}
			if v := r.f.vlans["eth1"]; v != 0 && v != orInt(p.vlan, p.base) {
				t.Fatalf("seed %d: %v: VLAN %d in the kernel, %d wanted", seed, trace, v, p.vlan)
			}
		}
		r.d.shutdown(false)
		open := map[string]int{}
		for _, a := range r.acct {
			switch a.Status {
			case radAcctStart:
				open[a.AcctID]++
			case radAcctStop:
				open[a.AcctID]--
			}
		}
		for id, n := range open {
			if n != 0 {
				t.Fatalf("seed %d: accounting session %s: %d starts without stop", seed, id, n)
			}
		}
		if n := len(r.f.vm.maps[100+dmHost].hash) + len(r.f.vm.maps[100+dmPort].hash) + len(r.f.vm.maps[100+dmCount].hash); n != 0 {
			t.Fatalf("seed %d: %d entries left in the kernel", seed, n)
		}
	}
}

// ---------------------------------------------------------------- dynamic authorization

func coaRequest(code byte, secret string, at time.Time, attrs ...radiusAttr) []byte {
	p := &radiusPacket{Code: code, ID: 7, Attrs: attrs}
	p.addInt(radEventTimestamp, uint32(at.Unix()))
	b, err := radiusAccountingRequest(p, []byte(secret)) // the same authenticator
	if err != nil {
		panic(err)
	}
	return b
}

func TestDot1xDynamicAuthor(t *testing.T) {
	r := newDot1xRig(t, "ip access-list extended WEB\n permit tcp any any eq 80\n"+access1x)
	old := dot1xBounceTime
	dot1xBounceTime = time.Millisecond
	defer func() { dot1xBounceTime = old }()
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "good", pass: "pw"}
	da := newDynAuthor(&RadiusDynAuthor{Key: "k", Clients: []RadiusDynClient{{Address: "192.0.2.1"}, {Address: "192.0.2.2", VRF: "m", Key: "k2"}}}, r.d.dynRequest)
	from := netip.MustParseAddr("192.0.2.1")
	port := 4000
	do := func(code byte, attrs ...radiusAttr) (byte, uint32) {
		t.Helper()
		port++
		b := coaRequest(code, "k", r.now, attrs...)
		out := da.handle(b, from, port, "", r.now)
		if out == nil {
			t.Fatal("no answer")
		}
		req, _ := parseRadius(b)
		p, err := parseRadius(out)
		if err != nil {
			t.Fatal(err)
		}
		if string(radiusResponseAuth(out, req.Auth, []byte("k"))) != string(p.Auth[:]) {
			t.Fatal("bad response authenticator")
		}
		return p.Code, radiusAttrUint(p, radErrorCause)
	}
	login := func() {
		r.d.clear("", "", false)
		r.f.links["eth1"].Up = true
		r.pass(time.Second)
		r.eapol("eth1", h, eapolStart)
		r.wantOpen("eth1", h, true)
	}
	login()
	mac := radiusAttr{radCallingStation, []byte("02-00-00-00-01-09")}
	av := func(s string) radiusAttr { return radiusAttr{radVendorSpecific, radiusCiscoAVPair(s)} }

	// who may not
	if da.handle(coaRequest(40, "k", r.now, mac), netip.MustParseAddr("192.0.2.9"), 1, "", r.now) != nil ||
		da.handle(coaRequest(40, "k2", r.now, mac), netip.MustParseAddr("192.0.2.2"), 1, "", r.now) != nil ||
		da.handle(coaRequest(40, "wrong", r.now, mac), from, 1, "", r.now) != nil ||
		da.handle(coaRequest(40, "k", r.now.Add(-time.Hour), mac), from, 1, "", r.now) != nil ||
		da.handle(coaRequest(1, "k", r.now, mac), from, 1, "", r.now) != nil {
		t.Fatal("answered a request it must drop")
	}
	r.wantOpen("eth1", h, true)

	if c, e := do(40); c != 42 || e != radErrMissingAttr {
		t.Fatal(c, e)
	}
	if c, e := do(40, radiusAttr{radCallingStation, []byte("02-00-00-00-01-0A")}); c != 42 || e != radErrNoSession {
		t.Fatal(c, e)
	}
	if c, e := do(40, mac, radiusAttr{radAcctSessionID, []byte("other")}); c != 42 || e != radErrNoSession {
		t.Fatal(c, e)
	}
	// another VLAN and an access list
	vlan := []radiusAttr{{radTunnelType, []byte{0, 0, 0, 13}}, {radTunnelMedium, []byte{0, 0, 0, 6}}, {radTunnelGroupID, []byte("10")}}
	if c, e := do(43, append(vlan, mac)...); c != 44 || r.f.vlans["eth1"] != 10 {
		t.Fatal(c, e, r.f.vlans)
	}
	if c, e := do(43, mac, radiusAttr{radFilterID, []byte("WEB.in")}); c != 44 || !strings.Contains(r.f.acls, "WEB") || r.f.vlans["eth1"] != 10 {
		t.Fatal(c, e)
	}
	if c, e := do(43, mac, radiusAttr{radFilterID, []byte("NONE")}); c != 45 || e != radErrInvalidRequest || !strings.Contains(r.f.acls, "WEB") {
		t.Fatal(c, e)
	}
	// a downloadable list, and one that cannot be had: the host keeps what it has
	if c, e := do(43, mac, av("ACS:CiscoSecure-Defined-ACL=#ACSACL#-IP-WEB-1")); c != 44 || !strings.Contains(r.f.acls, "443") || strings.Contains(r.f.acls, "WEB implicit") {
		t.Fatal(c, e, r.f.acls)
	}
	if js, _ := json.Marshal(r.d.status()); !strings.Contains(string(js), "#ACSACL#-IP-WEB-1 (downloaded)") {
		t.Errorf("%s", js)
	}
	if c, e := do(43, mac, av("ACS:CiscoSecure-Defined-ACL=#ACSACL#-IP-GONE-1")); c != 45 || e != radErrInvalidValue || !strings.Contains(r.f.acls, "443") {
		t.Fatal(c, e)
	}
	r.wantOpen("eth1", h, true)
	id := r.session("eth1", h).id
	if c, e := do(43, av("audit-session-id="+id), av("subscriber:command=reauthenticate")); c != 44 {
		t.Fatal(c, e)
	}
	r.hosts[h].user = "vlan20"
	r.pass(time.Second)
	if r.f.vlans["eth1"] != 20 || r.f.acls != "" {
		t.Fatal(r.f.vlans, r.f.acls)
	}
	if c, e := do(43, mac, av("subscriber:command=nonsense")); c != 45 || e != radErrUnsupportedServ {
		t.Fatal(c, e)
	}
	// disconnect; a repeated packet is answered again and not carried out again
	b := coaRequest(40, "k", r.now, mac)
	one := da.handle(b, from, 5, "", r.now)
	r.wantOpen("eth1", h, false)
	r.eapol("eth1", h, eapolStart)
	two := da.handle(b, from, 5, "", r.now)
	if one == nil || string(one) != string(two) {
		t.Fatal("the repetition got another answer")
	}
	r.wantOpen("eth1", h, true)

	if c, _ := do(43, mac, av("subscriber:command=disable-host-port")); c != 44 || r.f.links["eth1"].Up || !r.d.errs.has("eth1", errCoA) {
		t.Fatal(c)
	}
	login()
	r.links = nil
	if c, _ := do(43, mac, av("subscriber:command=bounce-host-port")); c != 44 {
		t.Fatal(c)
	}
	for range 500 {
		r.d.mu.Lock()
		n := len(r.links)
		r.d.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	r.d.mu.Lock()
	defer r.d.mu.Unlock()
	if strings.Join(r.links, ",") != "eth1 false,eth1 true" {
		t.Fatal(r.links)
	}
}

// ---------------------------------------------------------------- others that look at the ports

func TestDot1xLANGuardWaits(t *testing.T) {
	r := newDot1xRig(t, mabPort)
	old := dot1xRT
	dot1xRT = r.d
	defer func() { dot1xRT = old }()
	h := mac1x(1)
	if dot1xAdmits("eth1", h) || !dot1xAdmits("eth2", h) {
		t.Fatal("before")
	}
	r.frame("eth1", h, 0)
	r.pass(time.Second)
	if !dot1xAdmits("eth1", h) || dot1xAdmits("eth1", mac1x(2)) {
		t.Fatal("after")
	}
}

func TestDot1xStatus(t *testing.T) {
	r := newDot1xRig(t, mabPort)
	r.frame("eth1", mac1x(1), 0)
	r.pass(time.Second)
	st := r.d.status()
	if len(st.Ports) != 1 || len(st.Ports[0].Sessions) != 1 || !st.Ports[0].Sessions[0].Authorized || st.Ports[0].VLAN != 40 {
		t.Fatalf("%+v", st)
	}
}

// The layer 2 unit keeps a port down that is not closed yet, and gives a closed one the
// VLAN of its host.
func TestDot1xLayer2(t *testing.T) {
	r := newDot1xRig(t, mabPort+"interface eth2\n switchport mode access\n switchport access vlan 10\n switchport voice vlan 20\n")
	old := dot1xRT
	dot1xRT = r.d
	defer func() { dot1xRT = old }()
	r.server = func(q dot1xAsk) dot1xAnswer {
		return dot1xAnswer{Code: radAccessAccept, Server: "radius/R", Grant: dot1xGrant{VLAN: "30"}}
	}
	vlans := func(port string) map[int]vlanFlags {
		v, err := desiredVLANs(dot1xOverlay(r.c).L2.port(port))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := vlans("eth1"); len(v) != 1 || !v[40].PVID {
		t.Fatalf("before: %v", v)
	}
	r.frame("eth1", mac1x(1), 0)
	r.pass(time.Second)
	if v := vlans("eth1"); len(v) != 1 || !v[30].PVID || !v[30].Untagged {
		t.Fatalf("after: %v", v)
	}
	if r.c.L2.port("eth1").AccessVLAN != 40 {
		t.Fatal("the overlay changed the configuration")
	}
	if v := vlans("eth2"); len(v) != 2 || !v[10].Untagged || v[20] != (vlanFlags{}) || v[20].Untagged {
		t.Fatalf("voice: %v", v)
	}
	r.rx["eth1"], r.now = nil, r.now.Add(time.Second)
	if _, err := r.d.clear("eth1", "", false); err != nil {
		t.Fatal(err)
	}
	if v := vlans("eth1"); !v[40].PVID {
		t.Fatalf("after the session: %v", v)
	}
	// a held port goes down whatever the plan wants
	st := l2State{Links: map[string]l2Link{"eth1": {}, "eth2": {}}, PortVLANs: map[string]map[int]vlanFlags{}, Held: map[string]bool{"eth1": true}}
	cmds, err := planL2(r.c, st)
	if err != nil {
		t.Fatal(err)
	}
	var text []string
	for _, c := range cmds {
		text = append(text, strings.Join(c.Args, " "))
	}
	all := strings.Join(text, "\n")
	if !strings.Contains(all, "link set eth1 down") || strings.Contains(all, "link set eth1 up") || !strings.Contains(all, "link set eth2 up") {
		t.Fatalf("plan:\n%s", all)
	}
}

// Packet sockets see the frames of a closed port. Nothing may be learned from them.
func TestDot1xNoBindingBeforeAuthorization(t *testing.T) {
	r := newDot1xRig(t, "interface eth2\n switchport mode access\n switchport access vlan 10\n authentication port-control auto\n mab\n")
	old := dot1xRT
	dot1xRT = r.d
	defer func() { dot1xRT = old }()
	g := newGuardRig(t, guard4Text)
	r.server = func(q dot1xAsk) dot1xAnswer { return dot1xAnswer{Code: radAccessAccept, Server: "radius/R"} }
	h := gmac(5) // no address of a port of the rig
	g.lease("eth2", h, 1, "10.10.0.50", 600)
	if g.bound("10.10.0.50") != nil {
		t.Fatal("a host that is not authorized has a binding")
	}
	r.frame("eth2", [6]byte(h), 0)
	r.pass(time.Second)
	r.wantOpen("eth2", [6]byte(h), true)
	g.lease("eth2", h, 2, "10.10.0.50", 600)
	if g.bound("10.10.0.50") == nil {
		t.Fatal("an authorized host gets no binding")
	}
}

func TestDot1xShow(t *testing.T) {
	r := newDot1xRig(t, access1x+" authentication host-mode multi-auth\n mab\n authentication periodic\n")
	r.hosts[mac1x(20)] = &supplicant{user: "vlan30", pass: "pw"}
	r.eapol("eth1", mac1x(20), eapolStart)
	r.frame("eth1", mac1x(21), 0) // unknown to MAB, no supplicant
	r.pass(2 * time.Minute)
	mux := http.NewServeMux()
	var posted []string
	mux.HandleFunc("GET /api/dot1x", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(r.d.status()) })
	mux.HandleFunc("POST /api/dot1x/", func(w http.ResponseWriter, q *http.Request) { posted = append(posted, q.URL.String()) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var out strings.Builder
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: &out, clock: time.Now}
	wantLines(t, cliRun(t, c, &out, "show authentication sessions"), "0200.0000.0114   dot1x   DATA    Auth", "0200.0000.0115", "Unauth")
	wantLines(t, cliRun(t, c, &out, "show authentication sessions mac 0200.0000.0114 details"), "User-Name:  vlan30", "VLAN:  30", "Reauthentication in:", "dot1x            Authc Success")
	wantLines(t, cliRun(t, c, &out, "show authentication sessions interface eth1 details"), "Refused because:  rejected by the server", "mab              Authc Failed")
	wantLines(t, cliRun(t, c, &out, "show dot1x"), "Sysauthcontrol              Enabled")
	wantLines(t, cliRun(t, c, &out, "show dot1x all"), "PortControl               = AUTO", "State                     = controlled", "VLAN                      = 30", "HostMode                  = MULTI_AUTH")
	wantLines(t, cliRun(t, c, &out, "show dot1x interface eth1 details"), "Supplicant = 0200.0000.0114  User = vlan30")
	wantLines(t, cliRun(t, c, &out, "show dot1x interface eth1 statistics"), "RxTotal = ")
	wantLines(t, cliRun(t, c, &out, "show dot1x interface eth9"), "not configured on eth9")
	cliRun(t, c, &out, "clear authentication sessions")
	cliRun(t, c, &out, "clear authentication sessions interface eth1")
	cliRun(t, c, &out, "clear authentication sessions mac 0200.0000.0114")
	cliRun(t, c, &out, "dot1x re-authenticate interface eth1")
	want := []string{"/api/dot1x/clear", "/api/dot1x/clear?interface=eth1", "/api/dot1x/clear?mac=0200.0000.0114", "/api/dot1x/reauthenticate?interface=eth1"}
	if !slices.Equal(posted, want) {
		t.Fatalf("%q", posted)
	}
}

// TestDot1xStopKeepsPortsClosed: a router that stops leaves its ports under control;
// only taking the configuration away opens them.
func TestDot1xStopKeepsPortsClosed(t *testing.T) {
	for _, stops := range []bool{true, false} {
		r := newDot1xRig(t, access1x)
		was := dot1xRT
		dot1xRT = r.d
		rt := &Router{st: newUnitState(), target: r.c}
		u := rt.dot1xUnit()
		if err := u.start(r.c); err != nil {
			t.Fatal(err)
		}
		if stops {
			rt.target = nil // as Router.stop does
		}
		rt.stopUnit("dot1x")
		dot1xRT = was
		if on := r.f.attached["eth1"]; on != stops {
			t.Errorf("router stops: %v, the port is under control: %v", stops, on)
		}
	}
}

// TestDot1xUnitOrder: the AAA lists are there before saved sessions are taken over, and
// nobody asks a server before the interfaces and VRFs exist.
func TestDot1xUnitOrder(t *testing.T) {
	c := mustIOS(t, dot1xTestHead+access1x)
	at := map[string]int{}
	for i, u := range (&Router{st: newUnitState()}).units(nil, c) {
		at[u.name] = i + 1
	}
	order := []string{"aaa", "dot1x", "layer2", "interfaces", "dot1x-authenticator", "radius-dynamic-author"}
	for i, n := range order {
		if at[n] == 0 || i > 0 && at[n] < at[order[i-1]] {
			t.Errorf("order of the units: %v", at)
		}
	}
}

// TestDot1xAdmitsFrame: what the packet sockets of other parts hear on a closed port.
func TestDot1xAdmitsFrame(t *testing.T) {
	r := newDot1xRig(t, mabPort)
	was := dot1xRT
	dot1xRT = r.d
	defer func() { dot1xRT = was }()
	in, out := mac1x(1), mac1x(9)
	frame := func(m [6]byte) []byte { return append(append(make([]byte, 6), m[:]...), 8, 6) }
	if dot1xAdmitsFrame("eth1", frame(in)) {
		t.Error("a host is heard before it is authorized")
	}
	r.frame("eth1", in, 0)
	r.pass(time.Second)
	if !dot1xAdmitsFrame("eth1", frame(in)) || dot1xAdmitsFrame("eth1", frame(out)) {
		t.Error("only the authorized host may be heard")
	}
	if !dot1xAdmitsFrame("eth9", frame(out)) {
		t.Error("a port that is not controlled is closed")
	}
	if dot1xAdmitsFrame("eth1", nil) {
		t.Error("no frame")
	}
}

// A device that comes back under the port's name is a new one, without the programs. The
// keepers of recreated interfaces leave it down until it is closed, and give it the VLAN
// of the host that is authorized, if there is one.
func TestDot1xRecreatedDevice(t *testing.T) {
	const routed = "interface eth3\n ip address 192.0.2.129 255.255.255.128\n authentication port-control auto\n mab\n"
	r := newDot1xRig(t, mabPort+routed)
	old := dot1xRT
	dot1xRT = r.d
	defer func() { dot1xRT = old }()

	// layer 2
	k := newL2Kernel("eth1", "eth2", "eth3")
	index := func(n string) int { // the runtime and the keepers look at the same devices
		return k.links()[n]
	}
	follow := func() {
		for _, n := range []string{"eth1", "eth3"} {
			r.f.ifs[n] = index(n)
		}
	}
	follow()
	r.pass(time.Second)
	if err := applyL2With(r.c, k.run); err != nil {
		t.Fatal(err)
	}
	p := newL2Keeper(r.c)
	p.links, p.master, p.run = k.links, k.master, k.run
	p.alias = func(n string) string {
		if d := k.devs[n]; d != nil {
			return d.alias
		}
		return ""
	}
	p.applied()
	for _, seenGone := range []bool{false, true} { // whether the runtime looked while it was gone
		r.links = nil
		k.del("eth1")
		if seenGone {
			follow()
			r.pass(time.Second)
		}
		k.add("eth1")
		r.f.attached["eth1"] = false
		if back := p.pass(); !slices.Equal(back, []string{"eth1"}) {
			t.Fatalf("set up %v", back)
		}
		if d := k.devs["eth1"]; d.up || d.master != "sw0" {
			t.Fatalf("before it is closed: %+v, want it in the switch and down", d)
		}
		follow()
		r.pass(time.Second)
		if !r.f.attached["eth1"] || !slices.Contains(r.links, "eth1 true") {
			t.Fatalf("closed %v, links %v: want it closed and then up", r.f.attached["eth1"], r.links)
		}
		k.devs["eth1"].up = true
		if back := p.pass(); back != nil {
			t.Errorf("again: %v", back)
		}
	}

	// closed while the keeper is at work on a plan that has it down: the "up" comes last
	k.del("eth1")
	k.add("eth1")
	var closing sync.WaitGroup
	run, once := p.run, sync.Once{}
	set := r.d.setLink
	r.d.errs.link = func(n string, up bool) error {
		k.devs[n].up = up
		return set(n, up)
	}
	p.run = func(args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "ip link set eth1 down" {
			once.Do(func() {
				follow()
				closing.Add(1)
				go func() { defer closing.Done(); r.pass(time.Second) }()
				time.Sleep(50 * time.Millisecond) // it waits, or has raised the port already
			})
		}
		return run(args...)
	}
	p.pass()
	closing.Wait()
	if !k.devs["eth1"].up {
		t.Error("the keeper's old plan took a closed port down for good")
	}
	p.run, r.d.errs.link = run, set

	// closed first, then found by the keeper: up at once
	k.del("eth1")
	k.add("eth1")
	follow()
	r.pass(time.Second)
	if p.pass(); !k.devs["eth1"].up {
		t.Error("a closed port was left down")
	}

	// routed, also when it joins a VRF
	r.d.mu.Lock()
	r.d.publish()
	r.d.mu.Unlock()
	rt := memberRouter(&fakeMember{})
	rt.st.links = k.links
	if !rt.mayRaise(r.c, "eth3") || !rt.mayRaise(r.c, "eth2") {
		t.Error("a closed port, or one without access control, may not come up")
	}
	k.del("eth3")
	k.add("eth3")
	if rt.mayRaise(r.c, "eth3") {
		t.Error("a new device may come up open")
	}

	// a subinterface does not bring the port under it up either
	st := l2State{Links: map[string]l2Link{"eth3": {}}, PortVLANs: map[string]map[int]vlanFlags{}, Held: map[string]bool{"eth3": true}}
	c, err := parseIOS("router-id 192.0.2.1\ninterface eth3.7\n encapsulation dot1q 7\ninterface eth3.8\n encapsulation dot1q 8 second-dot1q 5\n")
	if err != nil {
		t.Fatal(err)
	}
	cmds, err := planL2(c, st)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range cmds {
		if strings.Join(x.Args, " ") == "ip link set eth3 up" {
			t.Error("a subinterface brought a held port up")
		}
	}
}

// What the router itself tells the device on the wire leaves a closed port, as on IOS.
func TestDot1xOwnControlFrames(t *testing.T) {
	r := newDot1xRig(t, access1x)
	own := [6]byte{2, 0, 0, 0, 0, 1}
	for _, x := range []struct {
		dst  [6]byte
		from uint32
		want bool
	}{
		{[6]byte{1, 0x80, 0xc2, 0, 0, 0}, 0, true},        // spanning tree
		{[6]byte{1, 0x80, 0xc2, 0, 0, 0xe}, 0, true},      // LLDP
		{[6]byte{1, 0, 0xc, 0xcc, 0xcc, 0xcc}, 0, true},   // CDP, UDLD
		{[6]byte{1, 0, 0xc, 0xcc, 0xcc, 0xcd}, 0, true},   // PVST+
		{[6]byte{1, 0, 0xc, 0xcc, 0xcc, 0xce}, 0, false},  // neither
		{[6]byte{1, 0x80, 0xc2, 0, 0, 0x10}, 0, false},    // outside the block
		{[6]byte{1, 0x80, 0xc2, 0, 1, 0}, 0, false},       //
		{[6]byte{1, 0, 0x5e, 0, 0, 5}, 0, false},          // multicast in general
		{[6]byte{255, 255, 255, 255, 255, 255}, 0, false}, // broadcast
		{[6]byte{1, 0x80, 0xc2, 0, 0, 0}, 12, false},      // from another port
		{[6]byte{1, 0, 0xc, 0xcc, 0xcc, 0xcc}, 12, false}, //
	} {
		if got := r.run(1, "eth1", x.dst, own, 0, 0x88cc, int(x.from)); got != x.want {
			t.Errorf("to %x from %d passes: %v", x.dst, x.from, got)
		}
	}
}

const pvlan1x = "vlan 100\n private-vlan primary\n private-vlan association 101\nvlan 101\n private-vlan isolated\n"

// A private VLAN port keeps its VLAN, whatever the server says, and no other port gets
// into a private VLAN.
func TestDot1xPrivateVLAN(t *testing.T) {
	r := newDot1xRig(t, pvlan1x+"interface eth1\n switchport mode private-vlan host\n switchport private-vlan host-association 100 101\n authentication port-control auto\n dot1x pae authenticator\n"+
		"interface eth2\n switchport mode access\n authentication port-control auto\n dot1x pae authenticator\n")
	for i, x := range []struct {
		port, user string
		open       bool
	}{
		{"eth1", "vlan10", false}, {"eth1", "good", true}, {"eth1", "vlan100", true}, {"eth1", "vlan101", true},
		{"eth2", "vlan100", false}, {"eth2", "vlan101", false}, {"eth2", "vlan10", true},
	} {
		h := mac1x(byte(20 + i))
		r.hosts[h] = &supplicant{user: x.user, pass: "pw"}
		r.eapol(x.port, h, eapolStart)
		if got := r.frame(x.port, h, 0); got != x.open {
			t.Errorf("%s on %s: in %v, want %v", x.user, x.port, got, x.open)
		}
		if !x.open {
			if s := r.session(x.port, h); s == nil || !strings.Contains(s.held, "private VLAN") {
				t.Errorf("%s on %s: no reason: %+v", x.user, x.port, s)
			}
		}
		if v, moved := r.f.vlans["eth1"]; moved {
			t.Fatalf("the private VLAN port was moved to %d", v)
		}
		r.hosts[h].mute = true
		_, _ = r.d.clear("", a2mac(h), false)
	}
	// the server may name the VLAN before it becomes private
	h := mac1x(40)
	r.hosts[h] = &supplicant{user: "vlan30", pass: "pw"}
	r.eapol("eth2", h, eapolStart)
	r.wantOpen("eth2", h, true)
	r.hosts[h].mute = true
	r.configure(pvlan1x + "vlan 30\n private-vlan community\ninterface eth2\n switchport mode access\n authentication port-control auto\n dot1x pae authenticator\n")
	r.wantOpen("eth2", h, false)
}

// A telephone that uses the access VLAN (dot1p, untagged): voice is then only a second
// place on the port.
func TestDot1xVoiceInAccessVLAN(t *testing.T) {
	for _, voice := range []string{"dot1p", "untagged"} {
		r := newDot1xRig(t, mabPort+" switchport voice vlan "+voice+"\n authentication host-mode multi-domain\n authentication violation restrict\n")
		pc, phone := mac1x(1), mac1x(7)
		for _, m := range [][6]byte{phone, pc} {
			r.frame("eth1", m, 0)
			r.pass(time.Second)
			r.wantOpen("eth1", m, true)
		}
		if s := r.session("eth1", phone); s.domain != dot1xVoice {
			t.Fatalf("%s: %+v", voice, s)
		}
		if st := r.d.status(); st.Ports[0].Sessions[1].VLAN != 40 {
			t.Fatalf("%+v", st.Ports[0].Sessions)
		}
	}
}

// Err-disabled ports are in the registry all features share (errdisable.go).
func TestDot1xErrDisableRegistry(t *testing.T) {
	a, b := mac1x(1), mac1x(2)
	violate := func(r *dot1xRig) {
		t.Helper()
		r.frame("eth1", a, 0)
		r.pass(time.Second)
		r.wantOpen("eth1", a, true)
		r.wantOpen("eth1", b, false)
		r.pass(time.Second)
		if r.f.links["eth1"].Up || !r.d.errs.has("eth1", errDot1x) {
			t.Fatal("not err-disabled")
		}
	}
	back := func(r *dot1xRig, why string) {
		t.Helper()
		if !r.f.links["eth1"].Up || !r.d.ports["eth1"].errdis.IsZero() || len(r.d.errs.held()) != 0 {
			t.Fatalf("%s: up %v, %+v", why, r.f.links["eth1"].Up, r.d.errs.status())
		}
		r.pass(time.Second)
		r.wantOpen("eth1", b, false) // up is not open
		r.pass(time.Second)
		r.wantOpen("eth1", b, true)
	}
	all := func(string, time.Time) bool { return true }

	r := newDot1xRig(t, mabPort)
	violate(r)
	if err := r.d.errs.recover("eth1", true, "clear errdisable", all); err != nil {
		t.Fatal(err)
	}
	back(r, "clear errdisable")

	r = newDot1xRig(t, mabPort)
	r.d.errs.configure(&ErrDisableConfig{Recovery: []string{errDot1x}, Interval: 60}, nil)
	violate(r)
	r.pass(30 * time.Second)
	if r.d.errs.expire(); r.f.links["eth1"].Up {
		t.Fatal("back too early")
	}
	r.pass(30 * time.Second)
	r.d.errs.expire()
	back(r, "timer")

	// a second cause keeps the port down
	r = newDot1xRig(t, mabPort)
	violate(r)
	_ = r.d.errs.disable("eth1", errStorm, "test")
	if _, err := r.d.clear("eth1", "", false); err != nil {
		t.Fatal(err)
	}
	r.pass(time.Second)
	if r.f.links["eth1"].Up || !r.d.ports["eth1"].errdis.IsZero() {
		t.Fatal("up although storm control holds it")
	}
	r.links = nil
	r.f.ifs["eth1"]++ // recreated: closed again, but not raised
	r.pass(6 * time.Second)
	if !r.f.attached["eth1"] || slices.Contains(r.links, "eth1 true") {
		t.Fatalf("attached %v, links %v", r.f.attached["eth1"], r.links)
	}
	_ = r.d.errs.clear("eth1", errStorm)
	if !r.f.links["eth1"].Up {
		t.Fatal("still down without a cause")
	}

	// recovery does not open a port that could not be closed
	r = newDot1xRig(t, mabPort)
	violate(r)
	r.f.noAttach = errors.New("no")
	r.f.ifs["eth1"]++
	r.pass(time.Second)
	_ = r.d.errs.recover("eth1", true, "clear errdisable", all)
	if r.f.links["eth1"].Up {
		t.Fatal("an open port came up")
	}
	r.f.noAttach = nil
	r.pass(6 * time.Second)
	back(r, "closed at last")

	// port control taken off, and "shutdown"
	r = newDot1xRig(t, mabPort)
	violate(r)
	r.configure("interface eth1\n switchport mode access\n")
	if !r.f.links["eth1"].Up || len(r.d.errs.held()) != 0 {
		t.Fatal("down without port control")
	}
	r = newDot1xRig(t, mabPort)
	violate(r)
	r.configure(mabPort + " shutdown\n")
	r.d.errs.configure(nil, []string{"eth1"})
	if r.f.links["eth1"].Up || len(r.d.errs.held()) != 0 || !r.d.ports["eth1"].errdis.IsZero() {
		t.Fatal("shutdown does not end it, or brings the port up")
	}
}

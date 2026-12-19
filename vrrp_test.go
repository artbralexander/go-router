package main

import (
	"context"
	"encoding/binary"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const vrrpBase = `router-id 192.0.2.1
interface eth0
 ip address 192.0.2.1/24
 ipv6 address 2001:db8:1::1/64
!
track 1 interface eth9 line-protocol
!
`

func TestVRRPIOS(t *testing.T) {
	c, err := parseIOS(vrrpBase + `interface eth0
 vrrp 7 address-family ipv4
  description LAN gateway
  address 192.0.2.254 primary
  address 192.0.2.253 secondary
  priority 150
  preempt delay minimum 30
  timers advertise 500
  track 1 decrement 60
  sync-group LAN
 vrrp 7 address-family ipv6
  address 2001:db8:1::fe/64
  no preempt
  virtual-mac
 vrrp 9 ip 192.0.2.250
 vrrp 9 priority 120
 vrrp 9 timers advertise 2
 vrrp 9 shutdown
`)
	if err != nil {
		t.Fatal(err)
	}
	want := []VRRPGroup{
		{Interface: "eth0", ID: 7, Family: "ipv4", Addresses: []string{"192.0.2.254", "192.0.2.253"}, Priority: 150, PreemptDelay: 30,
			AdvertiseMS: 500, Tracks: []VRRPTrack{{1, 60}}, Description: "LAN gateway", SyncGroup: "LAN"},
		{Interface: "eth0", ID: 7, Family: "ipv6", Addresses: []string{"2001:db8:1::fe"}, NoPreempt: true, VirtualMAC: true},
		{Interface: "eth0", ID: 9, Family: "ipv4", Addresses: []string{"192.0.2.250"}, Priority: 120, AdvertiseMS: 2000, Shutdown: true},
	}
	if !reflect.DeepEqual(c.VRRP, want) {
		t.Fatalf("got %+v", c.VRRP)
	}
	text := renderIOS(c)
	got, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(got, c) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	wantLines(t, text, " vrrp 7 address-family ipv4", "  address 192.0.2.254 primary", "  address 192.0.2.253 secondary",
		"  preempt delay minimum 30", "  track 1 decrement 60", "  sync-group LAN", "  no preempt", "  virtual-mac", " vrrp 9 address-family ipv4", "  shutdown")
}

func TestVRRPValidation(t *testing.T) {
	bad := map[string]string{
		"group 0":           " vrrp 0 address-family ipv4\n  address 192.0.2.4\n",
		"priority 255":      " vrrp 1 address-family ipv4\n  address 192.0.2.4\n  priority 255\n",
		"broadcast":         " vrrp 1 address-family ipv4\n  address 192.0.2.255\n",
		"network":           " vrrp 1 address-family ipv4\n  address 192.0.2.0\n",
		"interface address": " vrrp 1 address-family ipv4\n  address 192.0.2.1\n",
		"other subnet":      " vrrp 1 address-family ipv4\n  address 192.0.3.4\n",
		"wrong family":      " vrrp 1 address-family ipv4\n  address 2001:db8:1::5\n",
		"no address":        " vrrp 1 address-family ipv4\n  priority 110\n",
		"duplicate vip":     " vrrp 1 address-family ipv4\n  address 192.0.2.4\n vrrp 2 address-family ipv4\n  address 192.0.2.4\n",
		"unknown track":     " vrrp 1 address-family ipv4\n  address 192.0.2.4\n  track 5 decrement 10\n",
		"odd interval":      " vrrp 1 address-family ipv4\n  address 192.0.2.4\n  timers advertise 1005\n",
		"ipv6 multicast":    " vrrp 1 address-family ipv6\n  address ff02::12\n",
		"ipv6 loopback":     " vrrp 1 address-family ipv6\n  address ::1\n",
		"two link-locals":   " vrrp 1 address-family ipv6\n  address fe80::1 primary\n  address fe80::2\n  virtual-mac\n",
		"ll without vmac":   " vrrp 1 address-family ipv6\n  address fe80::1 primary\n",
		"ipv6 in use":       " vrrp 1 address-family ipv6\n  address 2001:db8:1::1\n",
		"two primaries":     " vrrp 1 address-family ipv4\n  address 192.0.2.4 primary\n  address 192.0.2.5 primary\n",
	}
	for name, body := range bad {
		if _, err := parseIOS(vrrpBase + "interface eth0\n" + body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a group on an interface without an address, and sync groups across VRFs
	if _, err := parseIOS("router-id 192.0.2.1\ninterface eth3\n vrrp 1 address-family ipv4\n  address 192.0.2.4\n"); err == nil {
		t.Error("accepted a group without an interface address")
	}
	two := `router-id 192.0.2.1
vrf definition blue
!
interface eth0
 ip address 192.0.2.1/24
 vrrp 1 address-family ipv4
  address 192.0.2.4
  sync-group S
!
interface eth1
 vrf forwarding blue
 ip address 192.0.2.1/24
 vrrp 1 address-family ipv4
  address 192.0.2.4
  sync-group S
`
	if _, err := parseIOS(two); err == nil || !strings.Contains(err.Error(), "spans VRFs") {
		t.Errorf("sync group across VRFs: %v", err)
	}
	// the same address in two VRFs is fine
	if _, err := parseIOS(strings.ReplaceAll(two, "  sync-group S\n", "")); err != nil {
		t.Errorf("same virtual address in two VRFs: %v", err)
	}
}

func TestVRRPWire4(t *testing.T) {
	src := ip("192.0.2.2")
	addrs := []netip.Addr{ip("192.0.2.254"), ip("192.0.2.253")}
	pkt := advert4(src, 7, 150, 500*time.Millisecond, addrs)
	if len(pkt) != 20+8+8 || pkt[8] != 255 || pkt[9] != 112 || ipChecksum(pkt[:20]) != 0 {
		t.Fatalf("bad header %x", pkt)
	}
	a, ok := decodeVRRP4(pkt, 7)
	if !ok || a.source != src || a.priority != 150 || a.interval != 500*time.Millisecond || !reflect.DeepEqual(a.addrs, addrs) {
		t.Fatalf("decoded %+v %v", a, ok)
	}
	if _, ok := decodeVRRP4(pkt, 8); ok {
		t.Fatal("accepted another group")
	}
	for i := range pkt {
		if _, ok := decodeVRRP4(pkt[:i], 7); ok {
			t.Fatalf("accepted %d bytes", i)
		}
	}
	for _, i := range []int{0, 8, 9, 12, 16, 19, 20, 21, 23, 26, 28, 35} {
		pkt[i] ^= 1
		if _, ok := decodeVRRP4(pkt, 7); ok {
			t.Errorf("accepted a change at byte %d", i)
		}
		pkt[i] ^= 1
	}
	// the checksum includes the IPv4 pseudo-header (RFC 9568 5.2.8, as FRR and keepalived)
	body := pkt[20:]
	if pseudoChecksum4(src, vrrp4Group, 112, body) != 0 {
		t.Fatal("checksum")
	}
	g := garp(ip("192.0.2.254"), []byte{0, 0, 0x5e, 0, 1, 7})
	if len(g) != 28 || g[7] != 1 || !reflect.DeepEqual(g[14:18], g[24:28]) {
		t.Fatalf("garp %x", g)
	}
}

func TestVRRPWire6(t *testing.T) {
	g := VRRPGroup{ID: 7, Family: "ipv6", Addresses: []string{"2001:db8:1::fe"}}
	virt := g.virtual()
	if len(virt) != 2 || virt[0] != ip("fe80::200:5eff:fe00:207") {
		t.Fatalf("virtual %v", virt)
	}
	src := ip("fe80::2")
	pkt := advert6(src, 7, 150, time.Second, virt)
	if len(pkt) != 40+8+32 || pkt[43] != 2 {
		t.Fatalf("bad advert %x", pkt)
	}
	a, ok := decodeVRRP6(pkt, 7)
	if !ok || a.priority != 150 || a.source != src || a.interval != time.Second || !reflect.DeepEqual(a.addrs, virt) {
		t.Fatal(a)
	}
	for i := range pkt {
		if _, ok := decodeVRRP6(pkt[:i], 7); ok {
			t.Fatalf("accepted %d bytes", i)
		}
	}
	for _, i := range []int{4, 6, 7, 8, 24, 40, 41, 43, 45, 46, 48, 79} {
		pkt[i] ^= 1
		if _, ok := decodeVRRP6(pkt, 7); ok {
			t.Errorf("accepted a change at byte %d", i)
		}
		pkt[i] ^= 1
	}
	na := vrrp6Neighbor(virt[1], []byte{0, 0, 0x5e, 0, 2, 7})
	if na[40] != 136 || na[44] != 0xa0 || na[64] != 2 || na[71] != 7 || vrrp6Checksum(virt[1], ip("ff02::1"), 58, na[40:]) != 0 {
		t.Fatalf("bad unsolicited NA %x", na)
	}
	if binary.BigEndian.Uint16(pkt[4:]) != 40 {
		t.Fatal("payload length")
	}
}

// vrrpNet runs elections against each other: every advertisement a master
// sends reaches the others.
type vrrpNet struct {
	now time.Time
	es  []*vrrpElection
	up  []bool
}

func (n *vrrpNet) step(d time.Duration) {
	end := n.now.Add(d)
	for n.now.Before(end) {
		n.now = n.now.Add(10 * time.Millisecond)
		for i, e := range n.es {
			if !n.up[i] {
				continue
			}
			if _, send := e.tick(n.now); send {
				for j, o := range n.es {
					if j != i && n.up[j] {
						o.receive(n.now, vrrpAdvert{source: e.local, priority: e.prio, interval: e.interval})
					}
				}
			}
		}
	}
}

func (n *vrrpNet) masters() []int {
	var out []int
	for i, e := range n.es {
		if n.up[i] && e.master {
			out = append(out, i)
		}
	}
	return out
}

func TestVRRPElection(t *testing.T) {
	now := time.Unix(1000, 0)
	mk := func(addr string, prio int) *vrrpElection {
		e := &vrrpElection{local: ip(addr), prio: prio, preempt: true, interval: time.Second}
		e.begin(now)
		return e
	}
	a, b := mk("192.0.2.1", 150), mk("192.0.2.2", 100)
	n := &vrrpNet{now: now, es: []*vrrpElection{a, b}, up: []bool{true, true}}
	n.step(5 * time.Second)
	if m := n.masters(); len(m) != 1 || m[0] != 0 {
		t.Fatalf("masters %v", m)
	}
	// the master fails: the backup takes over after 3 intervals plus skew
	n.up[0] = false
	n.step(2*time.Second + 500*time.Millisecond)
	if b.master {
		t.Fatal("took over before the master down interval")
	}
	n.step(1200 * time.Millisecond)
	if !b.master {
		t.Fatal("no takeover")
	}
	// the master comes back and preempts
	a.begin(n.now)
	n.up[0] = true
	n.step(5 * time.Second)
	if m := n.masters(); len(m) != 1 || m[0] != 0 {
		t.Fatalf("no preemption: masters %v", m)
	}
	// a tracked object takes priority off: the other preempts
	a.setPriority(n.now, 90)
	n.step(5 * time.Second)
	if m := n.masters(); len(m) != 1 || m[0] != 1 {
		t.Fatalf("no failover on priority drop: masters %v", m)
	}
	// without preemption the higher priority router stays backup
	a.setPriority(n.now, 150)
	a.preempt = false
	n.step(5 * time.Second)
	if m := n.masters(); len(m) != 1 || m[0] != 1 {
		t.Fatalf("preempted with preemption off: masters %v", m)
	}
	// equal priority: the higher address wins
	c, d := mk("192.0.2.9", 100), mk("192.0.2.3", 100)
	n = &vrrpNet{now: now, es: []*vrrpElection{c, d}, up: []bool{true, true}}
	n.step(10 * time.Second)
	if m := n.masters(); len(m) != 1 || m[0] != 0 {
		t.Fatalf("tie-break: masters %v", m)
	}
}

func TestVRRPPreemptDelayAndResign(t *testing.T) {
	now := time.Unix(1000, 0)
	e := &vrrpElection{local: ip("192.0.2.1"), prio: 200, preempt: true, delay: 10 * time.Second, interval: time.Second}
	e.begin(now)
	low := vrrpAdvert{source: ip("192.0.2.2"), priority: 100, interval: time.Second}
	// a lower priority master is followed for the delay, then preempted
	var took time.Time
	for i := 0; i < 2000 && took.IsZero(); i++ {
		now = now.Add(10 * time.Millisecond)
		if i%100 == 0 {
			e.receive(now, low)
		}
		if became, _ := e.tick(now); became {
			took = now
		}
	}
	if took.IsZero() || took.Sub(time.Unix(1000, 0)) < 10*time.Second {
		t.Fatalf("preempted after %v, want at least the 10 s delay", took.Sub(time.Unix(1000, 0)))
	}
	// a master that resigns (priority 0): the backup takes over after the skew time
	e = &vrrpElection{local: ip("192.0.2.1"), prio: 100, preempt: true, interval: time.Second}
	e.begin(now)
	e.receive(now, vrrpAdvert{source: ip("192.0.2.2"), priority: 0, interval: time.Second})
	if e.downAt.Sub(now) != e.skew() {
		t.Fatalf("down timer %v, want skew %v", e.downAt.Sub(now), e.skew())
	}
	// a master answers a resignation at once
	e.tick(e.downAt)
	if !e.master {
		t.Fatal("not master")
	}
	e.advAt = now.Add(time.Hour)
	e.receive(now, vrrpAdvert{source: ip("192.0.2.2"), priority: 0, interval: time.Second})
	if _, send := e.tick(now); !send {
		t.Fatal("no immediate advertisement")
	}
	// inhibited (sync group fault): never becomes master
	e = &vrrpElection{local: ip("192.0.2.1"), prio: 100, preempt: true, interval: time.Second, inhibit: true}
	e.begin(now)
	if became, _ := e.tick(now.Add(time.Minute)); became {
		t.Fatal("inhibited group became master")
	}
	if p := effectivePriority(100, []VRRPTrack{{1, 30}, {2, 90}}, func(id int) bool { return id == 1 }); p != 10 {
		t.Fatalf("effective priority %d", p)
	}
	if p := effectivePriority(100, []VRRPTrack{{2, 200}}, func(int) bool { return false }); p != 1 {
		t.Fatalf("effective priority floor %d", p)
	}
}

// The manager: groups start, update in place, restart on address changes,
// stop; a sync group holds its members back while one is in fault.
func TestVRRPManager(t *testing.T) {
	c, err := parseIOS(vrrpBase + `interface eth0
 vrrp 1 address-family ipv4
  address 192.0.2.254
  sync-group S
 vrrp 1 address-family ipv6
  address 2001:db8:1::fe
  sync-group S
`)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	starts := map[string]int{}
	fault := map[string]bool{}
	m := newVRRPManager(context.Background(), func(int) bool { return true })
	m.serve = func(ctx context.Context, r *vrrpRun) error {
		g := r.cfg.Load()
		mu.Lock()
		starts[g.key()]++
		mu.Unlock()
		for ctx.Err() == nil {
			mu.Lock()
			f := fault[g.key()]
			mu.Unlock()
			if f {
				return errTestFault
			}
			_, inhibit, why := r.syncView()
			state := "Master"
			if inhibit {
				state = "Backup"
			}
			r.publish(func(s *VRRPStatus) { s.State, s.Reason = state, why })
			time.Sleep(5 * time.Millisecond)
		}
		return nil
	}
	m.retry = 10 * time.Millisecond
	m.configure(c)
	defer m.stop()
	wait := func(what string, f func([]VRRPStatus) bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if f(m.status("")) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("%s: %+v", what, m.status(""))
	}
	state := func(ss []VRRPStatus, fam string) string {
		for _, s := range ss {
			if s.Family == fam {
				return s.State
			}
		}
		return ""
	}
	wait("both master", func(ss []VRRPStatus) bool { return state(ss, "ipv4") == "Master" && state(ss, "ipv6") == "Master" })
	mu.Lock()
	fault["eth0/1/ipv6"] = true
	mu.Unlock()
	wait("sync group follows the fault", func(ss []VRRPStatus) bool { return state(ss, "ipv4") == "Backup" && state(ss, "ipv6") == "Fault" })
	mu.Lock()
	fault["eth0/1/ipv6"] = false
	mu.Unlock()
	wait("recovered", func(ss []VRRPStatus) bool { return state(ss, "ipv4") == "Master" && state(ss, "ipv6") == "Master" })

	// a priority change is applied in place; an address change restarts the group
	mu.Lock()
	before := starts["eth0/1/ipv4"]
	mu.Unlock()
	c2 := *c
	c2.VRRP = append([]VRRPGroup(nil), c.VRRP...)
	c2.VRRP[0].Priority = 120
	m.configure(&c2)
	if got := m.status("")[0].Priority; got != 120 {
		t.Fatalf("priority %d", got)
	}
	mu.Lock()
	if starts["eth0/1/ipv4"] != before {
		t.Fatal("a priority change restarted the group")
	}
	mu.Unlock()
	c2.VRRP[0].Addresses = []string{"192.0.2.253"}
	m.configure(&c2)
	wait("restarted", func(ss []VRRPStatus) bool {
		mu.Lock()
		defer mu.Unlock()
		return starts["eth0/1/ipv4"] > before
	})
	c2.VRRP = c2.VRRP[1:]
	m.configure(&c2)
	if n := len(m.status("")); n != 1 {
		t.Fatalf("%d groups after removing one", n)
	}
}

var errTestFault = &testErr{"link down"}

type testErr struct{ s string }

func (e *testErr) Error() string { return e.s }

func TestCLIShowVRRP(t *testing.T) {
	rows := []VRRPStatus{
		{Interface: "eth0", ID: 7, Family: "ipv4", VRF: "default", State: "Master", Addresses: []string{"192.0.2.254"}, Priority: 150,
			EffectivePriority: 90, Preempt: true, PreemptDelay: 30, AdvertiseMS: 1000, Local: "192.0.2.1", MAC: "52:54:00:00:00:01",
			Tracks: []VRRPTrackStatus{{Track: 1, Decrement: 60, Up: false}}, SyncGroup: "LAN"},
		{Interface: "eth0", ID: 7, Family: "ipv6", VRF: "default", State: "Backup", Addresses: []string{"fe80::200:5eff:fe00:207", "2001:db8:1::fe"},
			Priority: 100, EffectivePriority: 100, AdvertiseMS: 1000, MasterAddr: "fe80::2", MasterAdvertMS: 1000, VirtualMAC: true},
	}
	c, out := newStatusCLI(t, map[string]any{"/api/vrrp": rows})
	wantLines(t, cliRun(t, c, out, "show vrrp brief"), "Interface", "eth0", "IPv4", "MASTER", "192.0.2.1(local)", "192.0.2.254", "BACKUP", "fe80::2", "2001:db8:1::fe")
	wantLines(t, cliRun(t, c, out, "show vrrp"), "eth0 - Group 7 - Address-Family IPv4", "State is MASTER", "Virtual IP address is 192.0.2.254",
		"Preemption enabled, delay min 30 secs", "Priority is 90 (configured 150)", "Track object 1 state Down decrement 60", "Sync group LAN",
		"Master Router is 192.0.2.1 (local)", "Address-Family IPv6", "Preemption disabled", "Master Router is fe80::2")
	wantLines(t, cliRun(t, c, out, "show vrrp interface eth0 brief"), "MASTER")
	if got := cliRun(t, c, out, "show vrrp interface eth5"); !strings.Contains(got, "No VRRP groups") {
		t.Fatal(got)
	}
}

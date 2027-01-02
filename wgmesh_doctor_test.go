package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// "test wireguard mesh" against every fault that it must name. The routers are whole (see
// wgmesh_world_test.go); only what the command asks the kernel is made up here.

// doctor is what the command finds outside of the mesh.
type doctor struct {
	route    string                  // why there is no route
	shot     map[int]error           // what knocking at a UDP port gives; silence otherwise
	dead     bool                    // nobody answers ping
	carries  int                     // the largest packet that passes; 0: all
	mtu      map[string]int          // by interface
	addrs    map[string][]netip.Addr // by interface
	firewall func(FWPacket) (*FWExplain, error)
	ntp      *NTPStatus
	now      time.Duration // the clock is ahead
	sent     []string
}

func (x *meshNode) doctor(d doctor, target string) wgTestReport {
	x.w.t.Helper()
	c := x.config()
	env := wgTestEnv{
		route: func(vrf string, to netip.Addr) (FwdLookup, error) {
			if d.route != "" {
				return FwdLookup{Error: d.route}, nil
			}
			return FwdLookup{Type: "unicast", Prefix: "0.0.0.0/0", Gateway: "192.0.2.254", Iface: "Dialer0", PrefSrc: x.wan.String()}, nil
		},
		linkMTU: func(name string) int {
			if n := d.mtu[name]; n != 0 {
				return n
			}
			if strings.HasPrefix(name, "wg-") {
				return 1420
			}
			return 1500
		},
		knock: func(_ context.Context, _ string, to netip.AddrPort) error {
			if err := d.shot[int(to.Port())]; err != nil {
				return err
			}
			return errKnockSilent
		},
		ping: func(_ context.Context, _ string, _, _ netip.Addr, size int, _ bool) (bool, string, error) {
			return !d.dead && (d.carries == 0 || size <= d.carries), "", nil
		},
		ntp:      func() *NTPStatus { return d.ntp },
		firewall: func(k FWPacket) (*FWExplain, error) { return explainFirewall(c, k) },
		addresses: func(name string) []netip.Addr {
			if as, ok := d.addrs[name]; ok {
				return as
			}
			if name == "" || name == "Dialer0" {
				return []netip.Addr{x.wan}
			}
			return nil
		},
		inVRF: func(string) string { return "" },
	}
	if d.firewall != nil {
		env.firewall = d.firewall
	}
	var id netip.Addr
	if target != "" {
		id = ip(target)
	}
	r := wgMeshTest(context.Background(), env, c, x.m, x.keys, id, time.Now().Add(d.now))
	var out strings.Builder
	showMeshTest(&out, &r)
	x.w.t.Logf("%s:\n%s", x.name, out.String())
	return r
}

// first wants the first fault to be this one, with something to do and how it is known.
func (r wgTestReport) first(t *testing.T, step, state, found, do string) {
	t.Helper()
	if r.First < 0 {
		t.Errorf("no fault was found, want %s: %s", step, found)
		return
	}
	c := r.Checks[r.First]
	if c.Step != step || c.State != state || !strings.Contains(c.Found, found) || !strings.Contains(c.Do, do) || c.Do == "" || r.Result != state {
		t.Errorf("first fault:\n %s %s: %s\n do: %s\nwant\n %s %s: %s\n do: %s", c.State, c.Step, c.Found, c.Do, state, step, found, do)
	}
}

func (r wgTestReport) has(t *testing.T, state, step, found string) {
	t.Helper()
	if !slices.ContainsFunc(r.Checks, func(c wgTestCheck) bool {
		return c.State == state && c.Step == step && strings.Contains(c.Found, found)
	}) {
		t.Errorf("no check %s %q with %q", state, step, found)
	}
}

func (r wgTestReport) good(t *testing.T) {
	t.Helper()
	if r.Result != wgTestOK || r.First != -1 {
		t.Errorf("a fault where there is none: %+v", r.Checks[max(0, r.First)])
	}
}

// recert gives the router another certificate.
func (x *meshNode) recert(root ed25519.PrivateKey, change func(*wgCert)) {
	n := x.id.As4()[3]
	_, pub := enKey(n)
	role := uint8(certRoleSpoke)
	if strings.Contains(x.text, "role anchor") {
		role = certRoleAnchor
	}
	c := testCert(x.name, pub, testKey(100+n), role, "65000:100")
	c.Serial, c.ASN = uint64(n), 4200000000+uint32(n)
	c.NotBefore, c.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour)
	if change != nil {
		change(&c)
	}
	if err := x.keys.replace("SITE", keyKindCert, issueCert(c, root)); err != nil {
		x.w.t.Fatal(err)
	}
}

// alone boots one site whose anchor is not there, and waits for its first pass.
func alone(t *testing.T, change func(x *meshNode)) *meshNode {
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText)
	x := w.node(2, meshSpokeText, a.anchorLine())
	if change != nil {
		change(x)
	}
	x.boot()
	w.wait("the first pass", func() bool { v := x.m.view.Load(); return v.problem != "" || v.control != nil })
	return x
}

// What can be wrong on this router alone.
func TestWGMeshDoctorOwnSide(t *testing.T) {
	t.Parallel()
	root := testKey(10)
	for _, c := range []struct {
		name        string
		change      func(x *meshNode)
		d           doctor
		step, state string
		found, do   string
	}{
		{"incomplete", func(x *meshNode) { x.text = strings.Replace(x.text, " certificate SITE\n", "", 1) }, doctor{}, "configuration", "failed", "needs a signing key and a certificate", "add what is missing"},
		{"expired", func(x *meshNode) { x.recert(root, func(c *wgCert) { c.NotAfter = time.Now().Add(-time.Minute) }) }, doctor{}, "own certificate", "failed", "expired", "issue a new certificate"},
		{"not yet", func(x *meshNode) { x.recert(root, func(c *wgCert) { c.NotBefore = time.Now().Add(time.Hour) }) }, doctor{}, "own certificate", "failed", "not valid yet", "if the clock is behind"},
		{"revoked", func(x *meshNode) {
			x.text = strings.Replace(x.text, " trust root-key", " trust revoke serial 2\n trust root-key", 1)
		}, doctor{}, "own certificate", "failed", "revoked", "issue a new certificate"},
		{"other site", func(x *meshNode) { x.recert(root, func(c *wgCert) { c.SiteID = ip("10.255.0.77") }) }, doctor{}, "own certificate", "failed", "for the site 10.255.0.77", "say the same"},
		{"other role", func(x *meshNode) { x.recert(root, func(c *wgCert) { c.Role = certRoleAnchor }) }, doctor{}, "own certificate", "failed", "for the role anchor", "say the same"},
		{"other AS", func(x *meshNode) { x.recert(root, func(c *wgCert) { c.ASN = 64500 }) }, doctor{}, "own certificate", "failed", "for AS 64500", "say the same"},
		{"route target", func(x *meshNode) { x.recert(root, func(c *wgCert) { c.RTs = []uint64{mustRT("65000:7")} }) }, doctor{}, "own certificate", "failed", "does not allow the route target 65000:100 of vrf red", "say the same"},
		{"other key", func(x *meshNode) { x.recert(root, func(c *wgCert) { _, c.WGKey = enKey(99) }) }, doctor{}, "own certificate", "failed", "is for the WireGuard key", "keys that this router has now"},
		{"damaged", func(x *meshNode) { _ = x.keys.replace("SITE", keyKindCert, []byte("nothing")) }, doctor{}, "own certificate", "failed", "is damaged", "import it again"},
		{"missing", func(x *meshNode) {
			_ = os.RemoveAll(filepath.Join(x.keys.dir, "SITE"))
			x.text = strings.Replace(x.text, "certificate SITE", "certificate GONE", 1)
		}, doctor{}, "own certificate", "failed", "cannot be read", "import the certificate"},
		{"other root", func(x *meshNode) { x.recert(testKey(11), nil) }, doctor{}, "root", "failed", "does not trust", "trust root-key"},
		{"no wireguard", func(x *meshNode) {
			x.failOS = func(op string) error {
				if strings.HasPrefix(op, "open") || strings.HasPrefix(op, "create") {
					return syscall.EOPNOTSUPP
				}
				return nil
			}
		}, doctor{}, "mesh", "failed", "not supported", "the kernel has no WireGuard"},
		{"clock went back", nil, doctor{now: -time.Hour}, "clock", "failed", "went back", "set the clock"},
		{"no route", nil, doctor{route: "network is unreachable"}, "underlay", "failed", "no route to the anchor 192.0.2.1", "default route"},
		{"no address", nil, doctor{addrs: map[string][]netip.Addr{"Dialer0": nil}}, "underlay", "failed", "Dialer0 has no IPv4 address", "bring the uplink up"},
		{"own firewall", func(x *meshNode) {
			x.text += "ip access-list extended WAN\n deny udp any any eq 51901\n permit ip any any\n!\ninterface Dialer0\n ip access-group WAN in\n!\n"
		}, doctor{}, "own firewall", "failed", "UDP port 51901 (vrf red)", "permit UDP port 51901"},
		{"anchor port closed", nil, doctor{shot: map[int]error{51819: syscall.ECONNREFUSED}}, "anchor 192.0.2.1:51819", "failed", "port 51819 is closed", "start the anchor"},
		{"anchor unreachable", nil, doctor{shot: map[int]error{51819: syscall.EHOSTUNREACH}}, "anchor 192.0.2.1:51819", "failed", "do not arrive", "traceroute"},
		{"anchor silent", nil, doctor{}, "anchor 192.0.2.1:51819", "unknown", "either a firewall drops UDP 51819, the anchor is not running, or", "on the anchor, run its test"},
		{"anchor dead", nil, doctor{dead: true}, "anchor 192.0.2.1:51819", "unknown", "either the host is down", "on the anchor, run its test"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			alone(t, c.change).doctor(c.d, "").first(t, c.step, c.state, c.found, c.do)
		})
	}
	t.Run("no mesh", func(t *testing.T) {
		r := wgMeshTest(context.Background(), wgTestEnv{}, &Config{}, nil, nil, netip.Addr{}, time.Now())
		r.first(t, "configuration", "failed", "no \"wireguard mesh\"", "configure it")
	})
	t.Run("not running", func(t *testing.T) {
		x := alone(t, nil)
		m := x.m
		x.m = nil
		defer func() { x.m = m }()
		x.w.mu.Lock()
		defer x.w.mu.Unlock()
		r := wgMeshTest(context.Background(), wgTestEnv{}, x.config(), nil, x.keys, netip.Addr{}, time.Now())
		r.first(t, "mesh", "failed", "does not run", "show processes")
	})
}

// A mesh in order is reported as that, from every place, and the command leaves it alone.
func TestWGMeshDoctorGood(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText)
	b := w.node(2, meshSpokeText, a.anchorLine())
	c := w.node(3, meshSpokeText, a.anchorLine(), "direct-peering")
	for _, x := range []*meshNode{a, b, c} {
		x.recert(testKey(10), nil)
		x.boot()
	}
	b.net()
	c.net()
	w.wait("traffic", bothWays(b, c))
	before := slices.Clone(a.sessions())
	synced := doctor{ntp: &NTPStatus{Synchronized: true, Reference: "192.0.2.123"}}
	b.doctor(synced, "").good(t)
	r := b.doctor(synced, c.name)
	r.good(t)
	for _, s := range []string{"clock", "own certificate", "root", "mesh", "own firewall", "underlay", "anchor 192.0.2.1:51819", "advertisement", "certificate", "tunnel wg-red", "MTU", "VPN routes"} {
		r.has(t, "ok", s, "")
	}
	if len(r.Sent) > 2 {
		t.Errorf("sent %v", r.Sent)
	}
	a.doctor(doctor{}, "").good(t)
	r = a.doctor(doctor{}, b.name)
	r.good(t)
	r.has(t, "ok", "enrollment", "is enrolled here")
	if got := a.sessions(); !slices.Equal(got, before) || !bothWays(b, c)() {
		t.Errorf("the mesh has changed: %v", got)
	}

	// what the surroundings alone can spoil
	c.doctor(doctor{}, "10.255.0.99").first(t, "advertisement", "failed", "no anchor knows the site", "is the site ID right?")
	c.doctor(doctor{mtu: map[string]int{"Dialer0": 1400}}, b.name).first(t, "MTU", "failed", "full packets do not fit", "set \"mtu 1340\"")
	c.doctor(doctor{carries: 1300}, b.name).first(t, "MTU", "failed", "small packets reach the site, those of 1420 octets do not", "smaller \"mtu\"")
	c.doctor(doctor{dead: true}, b.name).has(t, "warning", "MTU", "does not answer ping")

	// a route that the site may not send
	c.b.mu.Lock()
	for s := range c.b.sessions {
		if s.peer.addr == a.id {
			at := ceAttrs()
			at.NextHop, at.ExtCommunities = b.id, []uint64{mustRT("65000:100")}
			c.b.addPath(s, nlri{Fam: famVPNv4, Prefix: pfx("10.66.0.0/24"), RD: routeDist{7: 7}}, at, nil)
		}
	}
	c.b.mu.Unlock()
	c.doctor(doctor{}, b.name).first(t, "VPN routes", "failed", "10.66.0.0/24: it comes from AS", "certificate")

	// the router's own rules for customers
	drop := func(k FWPacket) (*FWExplain, error) {
		if k.Proto == 17 {
			return &FWExplain{Verdict: "accept"}, nil
		}
		return &FWExplain{Verdict: "drop", Steps: []FWStep{{Stage: "forward", Rule: "policy drop"}}}, nil
	}
	rib := c.vs.lookup("red").mrib
	testConnected(rib, "10.9.0.0/24")
	c.text += "firewall\n!\n"
	c.doctor(doctor{firewall: drop}, b.name).has(t, "warning", "firewall", "drops ping")

	// the other site goes away: its tunnel has had a handshake, so first nothing is wrong, and
	// then nobody vouches for it
	b.halt(true)
	w.wait("the site to go", func() bool { return !c.sees(b) })
	c.doctor(doctor{}, b.name).first(t, "advertisement", "failed", "no anchor knows the site", "")
}

// What is wrong between two routers that both run.
func TestWGMeshDoctorTwoSides(t *testing.T) {
	t.Parallel()
	root := testKey(10)
	type mesh struct {
		w       *meshWorld
		a, b, c *meshNode
	}
	start := func(t *testing.T, change func(m *mesh)) *mesh {
		t.Parallel()
		w := newMeshWorld(t)
		m := &mesh{w: w}
		m.a = w.node(1, meshAnchorText)
		m.b, m.c = w.node(2, meshSpokeText, m.a.anchorLine()), w.node(3, meshSpokeText, m.a.anchorLine())
		if change != nil {
			change(m)
		}
		for _, x := range []*meshNode{m.a, m.b, m.c} {
			x.boot()
		}
		return m
	}
	asked := func(x *meshNode, result string) func() bool {
		return func() bool { return x.m.enroll.status(time.Now()).Requests[result] > 0 }
	}
	t.Run("another key in the anchor line", func(t *testing.T) {
		m := start(t, func(m *mesh) {
			_, pub := enKey(88)
			m.b.text = strings.Replace(m.b.text, m.a.anchorLine(), "anchor 192.0.2.1 port 51820 key "+base64.StdEncoding.EncodeToString(pub[:]), 1)
		})
		m.w.wait("a request", func() bool { return len(m.a.m.enroll.refusals.list("enrollment")) > 0 })
		m.b.doctor(doctor{}, "").first(t, "anchor 192.0.2.1:51819", "unknown", "it got the requests and refuses them", "test wireguard mesh site 10.255.0.2")
		r := m.a.doctor(doctor{}, m.b.name)
		r.first(t, "enrollment", "unknown", "some whose sender could not be read", "Compare the key")
	})
	t.Run("nobody comes", func(t *testing.T) {
		m := start(t, nil)
		m.w.wait("the others", func() bool { return len(m.a.sessions()) == 2 })
		m.a.doctor(doctor{}, "10.255.0.9").first(t, "enrollment", "unknown", "no enrollment of the site has arrived here", "on the site, run")
	})
	t.Run("another root", func(t *testing.T) {
		m := start(t, func(m *mesh) {
			other := testKey(11)
			b64 := func(k ed25519.PrivateKey) string {
				return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
			}
			m.b.recert(other, nil)
			m.b.text = strings.Replace(m.b.text, b64(root), b64(other), 1)
		})
		m.w.wait("a refusal", asked(m.a, "certificate"))
		m.a.doctor(doctor{}, m.b.name).first(t, "enrollment", "failed", "unknown root", "checks its certificate")
	})
	t.Run("one key twice", func(t *testing.T) {
		m := start(t, func(m *mesh) {
			priv, pub := enKey(3)
			_ = m.b.keys.replace("WG", keyKindWireGuard, priv[:])
			m.b.recert(root, func(c *wgCert) { c.WGKey = pub })
		})
		m.w.wait("a refusal", asked(m.a, "duplicate-key"))
		m.w.wait("the first of them", func() bool { return len(m.a.sessions()) == 1 })
		late := m.b
		if m.a.sessions()[0] == m.b.name {
			late = m.c
		}
		m.a.doctor(doctor{}, late.name).first(t, "enrollment", "failed", "has the same WireGuard key", "a copy of one key")
	})
	t.Run("full", func(t *testing.T) {
		m := start(t, func(m *mesh) {
			m.a.text = strings.Replace(m.a.text, " role anchor\n", " role anchor\n enrollment maximum-sites 1\n", 1)
		})
		m.w.wait("a refusal", asked(m.a, "full"))
		late := m.b
		if _, ok := m.a.m.enroll.peers()[m.b.id]; ok {
			late = m.c
		}
		m.a.doctor(doctor{}, late.name).first(t, "enrollment", "failed", "the maximum", "enrollment maximum-sites")
	})
	t.Run("clock of the site went back", func(t *testing.T) {
		m := start(t, nil)
		m.w.wait("the site", func() bool { return len(m.a.sessions()) == 2 })
		m.b.halt(true)
		m.a.m.enroll.mu.Lock()
		m.a.m.enroll.sites[m.b.id].Time += uint64(time.Hour / time.Millisecond)
		m.a.m.enroll.mu.Unlock()
		_ = os.Remove(filepath.Join(m.b.dir, "wg-enroll.json"))
		m.b.boot()
		m.w.wait("a refusal", asked(m.a, "replayed"))
		r := m.a.doctor(doctor{}, m.b.name)
		r.has(t, "warning", "enrollment", "not newer than its last request")
		if r.Result == wgTestOK {
			t.Error("nothing is wrong?")
		}
	})
	t.Run("control tunnel blocked", func(t *testing.T) {
		m := start(t, func(m *mesh) { m.w.block = func(_, _ *meshNode, dev string) bool { return dev == "wg-ctl" } })
		m.w.wait("the answer", func() bool {
			as := m.b.m.enroll.status(time.Now()).Anchors
			return len(as) == 1 && !as[0].Answered.IsZero()
		})
		const step = "anchor 192.0.2.1:51819"
		m.b.doctor(doctor{}, "").first(t, step, "unknown", "no WireGuard handshake completes on UDP port 51820", "let UDP 51820 through")
		m.b.doctor(doctor{shot: map[int]error{51820: syscall.ECONNREFUSED}}, "").first(t, step, "failed", "its UDP port 51820 for the tunnel is closed", "\"port\"")
		m.a.doctor(doctor{}, m.b.name).first(t, "advertisement", "failed", "is enrolled, but has sent nothing", "on the site")
	})
	t.Run("no BGP session", func(t *testing.T) {
		m := start(t, func(m *mesh) { m.w.refuse = errors.New("connection refused") })
		m.w.wait("an error of the session", func() bool {
			for _, n := range m.b.b.NeighborStatus() {
				if n.LastError != "" {
					return true
				}
			}
			return false
		})
		m.b.doctor(doctor{}, "").first(t, "anchor 192.0.2.1:51819", "failed", "the control tunnel is up, but the BGP session with 10.255.0.1 is not up", "the other side has no neighbor")
	})
	t.Run("the anchor has gone", func(t *testing.T) {
		m := start(t, nil)
		m.w.wait("the session", func() bool { return len(m.b.sessions()) == 1 })
		m.a.halt(true)
		m.w.wait("its end", func() bool {
			as := m.b.m.enroll.status(time.Now()).Anchors
			return len(m.b.sessions()) == 0 && len(as) == 1 && !as[0].Session
		})
		const step = "anchor 192.0.2.1:51819"
		// its last handshake is fresh: that alone must not count as a tunnel that is up
		m.b.doctor(doctor{dead: true}, "").first(t, step, "unknown", "the anchor does not answer", "on the anchor, run its test")
		m.b.doctor(doctor{shot: map[int]error{51819: syscall.ECONNREFUSED}}, "").first(t, step, "failed", "port 51819 is closed", "start the anchor")
		m.b.doctor(doctor{shot: map[int]error{51819: syscall.EHOSTUNREACH}}, "").first(t, step, "failed", "do not arrive", "traceroute")
		m.b.doctor(doctor{}, "").first(t, step, "failed", "but the BGP session with 10.255.0.1 is not up", "on the anchor, run its test")
	})
	t.Run("revoked here", func(t *testing.T) {
		m := start(t, func(m *mesh) {
			m.c.text = strings.Replace(m.c.text, " trust root-key", " trust revoke serial 2\n trust root-key", 1)
		})
		m.w.wait("the refusal", func() bool { return len(m.c.m.refusals.list("advertisement")) > 0 })
		m.c.doctor(doctor{}, m.b.name).first(t, "advertisement", "failed", "revoked", "needs a new certificate")
		m.c.doctor(doctor{}, "").has(t, "warning", "advertisement", "site 10.255.0.2 from 10.255.0.1 is refused")
	})
	t.Run("no common VRF", func(t *testing.T) {
		m := start(t, func(m *mesh) {
			m.c.text = strings.Replace(m.c.text, "route-target both 65000:100", "route-target both 65000:200", 1)
			m.c.recert(root, func(c *wgCert) { c.RTs = []uint64{mustRT("65000:200")} })
		})
		m.w.wait("the site", func() bool { return m.b.sees(m.c) })
		m.w.wait("its rows", func() bool { return len(m.b.m.view.Load().paths) >= 2 })
		m.b.doctor(doctor{}, m.c.name).first(t, "VRFs", "failed", "no VRF in common", "import a route target")
	})
	t.Run("tunnel blocked", func(t *testing.T) {
		m := start(t, func(m *mesh) { m.w.block = func(_, _ *meshNode, dev string) bool { return dev == "wg-red" } })
		m.w.wait("the tunnel's row", func() bool {
			return m.b.sees(m.c) && slices.ContainsFunc(m.b.m.view.Load().paths, func(p wgPathStatus) bool { return p.Site == m.c.name && p.Device == "wg-red" })
		})
		m.b.doctor(doctor{}, m.c.name).first(t, "tunnel wg-red", "unknown", "no handshake completes", "let UDP 51901 in")
		m.b.doctor(doctor{shot: map[int]error{51901: syscall.ECONNREFUSED}}, m.c.name).first(t, "tunnel wg-red", "failed", "UDP port 51901 is closed", "is the site's mesh running")
		m.b.doctor(doctor{}, "").first(t, "site 10.255.0.3: tunnel wg-red", "unknown", "no handshake completes", "let UDP 51901 in")
	})
	conflict := func(x *meshNode) func() bool {
		return func() bool {
			return slices.ContainsFunc(x.m.view.Load().paths, func(p wgPathStatus) bool { return p.State == "address conflict" })
		}
	}
	t.Run("the tunnel address of this router", func(t *testing.T) {
		m := start(t, func(m *mesh) {
			m.c.text = strings.Replace(m.c.text, "tunnel-address 100.64.1.3/24", "tunnel-address 100.64.1.2/24", 1)
		})
		m.w.wait("the conflict", conflict(m.b))
		m.b.doctor(doctor{}, m.c.name).first(t, "tunnel wg-red", "failed", "this router has the tunnel address 100.64.1.2 too", "\"tunnel-address\" of its own")
	})
	t.Run("one tunnel address twice", func(t *testing.T) {
		m := start(t, func(m *mesh) {
			d := m.w.node(4, strings.Replace(meshSpokeText, "tunnel-address 100.64.1.%[5]d/24", "tunnel-address 100.64.1.3/24", 1), m.a.anchorLine())
			d.boot()
		})
		m.w.wait("the conflict", conflict(m.b))
		late := m.c.name
		for _, p := range m.b.m.view.Load().paths {
			if p.State == "address conflict" {
				late = p.Site
			}
		}
		m.b.doctor(doctor{}, late).first(t, "tunnel wg-red", "failed", "another site has the tunnel address 100.64.1.3 too", "\"tunnel-address\" of its own")
	})
	t.Run("discovery only", func(t *testing.T) {
		m := start(t, func(m *mesh) {
			m.a.text = strings.Replace(m.a.text, " role anchor\n", " role anchor\n discovery-only\n", 1)
		})
		m.w.wait("the reason", func() bool { return m.b.sees(m.c) && m.b.m.view.Load().noRoutes != "" })
		m.w.wait("the tunnel", func() bool { m.w.mu.Lock(); defer m.w.mu.Unlock(); return m.b.tunnel(m.c, "wg-red") })
		time.Sleep(100 * time.Millisecond)
		m.b.doctor(doctor{}, m.c.name).first(t, "VPN routes", "failed", "direct-peering", "direct-peering")
	})
	t.Run("the anchor's port", func(t *testing.T) {
		m := start(t, nil)
		m.a.m.runner.Store(&enrollRunner{e: m.a.m.enroll, err: "listen udp :51819: bind: address already in use"})
		m.w.wait("the first pass", func() bool { return m.a.m.view.Load().control != nil })
		m.a.doctor(doctor{}, "").first(t, "enrollment port", "failed", "UDP port 51819 is not open", "another program has the UDP port")
	})
}

// Two sites behind NAT: with the relay, without one, and with "no nat-traversal".
func TestWGMeshDoctorNAT(t *testing.T) {
	t.Parallel()
	t.Run("relay", func(t *testing.T) {
		t.Parallel()
		w, _, x, y := natMesh(t, simSym, 1)
		w.wait("the relay", bothOn(x, y, "relay"))
		w.wait("traffic", passes(x, y))
		r := x.doctor(doctor{}, y.name)
		r.good(t)
		r.has(t, "ok", "NAT", "joined by the relay of anchor 10.255.0.1")
	})
	t.Run("punched", func(t *testing.T) {
		t.Parallel()
		w, _, x, y := natMesh(t, simEIM, 1)
		w.wait("the hole", bothOn(x, y, "punched"))
		x.doctor(doctor{}, y.name).has(t, "ok", "NAT", "a hole is punched")
	})
	t.Run("no relay", func(t *testing.T) {
		t.Parallel()
		w := newMeshWorld(t)
		hidden := strings.Replace(meshSpokeText, "ipv4 dynamic", "ipv4 nat", 1)
		a := w.node(1, meshAnchorText).boot()
		x, y := w.node(3, hidden, a.anchorLine()).boot(), w.node(4, hidden, a.anchorLine()).boot()
		w.wait("the reason", func() bool {
			return slices.ContainsFunc(x.m.view.Load().paths, func(p wgPathStatus) bool { return p.Site == y.name && strings.HasPrefix(p.State, "no direct path") })
		})
		x.doctor(doctor{}, y.name).first(t, "NAT", "failed", "no direct path", "configure \"relay\" on an anchor")
	})
}

// What anybody can send does not crowd out what sites were refused for, and nothing grows.
func TestWGMeshRefusalsBounded(t *testing.T) {
	var l wgRefusals
	now := time.Now()
	l.add(wgRefusal{What: "enrollment", Site: "10.255.0.2", From: "192.0.2.2", Result: "full", Reason: "site 10.255.0.2: 5 sites are enrolled, the maximum", At: now})
	for i := range 10000 {
		from := netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}).String()
		l.add(wgRefusal{What: "enrollment", From: from, Result: "undecryptable", At: now})
		l.add(wgRefusal{What: "enrollment", Site: from, From: from, Result: "certificate", Reason: "unknown root", At: now})
	}
	if n := len(l.list("enrollment")); n != wgRefusalsWeak+1 {
		t.Errorf("%d rows", n)
	}
	for range 3 {
		l.add(wgRefusal{What: "route", Site: "10.255.0.2", Reason: "x", At: now})
	}
	if r := l.list("route"); len(r) != 1 || r[0].Count != 3 {
		t.Errorf("%+v", r)
	}
	l.taken("enrollment", "10.255.0.2", "")
	if slices.ContainsFunc(l.list("enrollment"), func(r wgRefusal) bool { return r.Site == "10.255.0.2" }) {
		t.Error("a site that is enrolled is still refused")
	}
}

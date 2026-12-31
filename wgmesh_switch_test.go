package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A site changes its key, and its tunnels notice one after the other. The sites that know it
// must keep its session, its tunnels and the site itself, with an anchor and without one.

// announce gives a node a next key; the switch comes with switchKey.
func (x *meshNode) announce(n byte) (pub [32]byte) {
	x.w.t.Helper()
	own := x.id.As4()[3]
	priv, pub := enKey(n)
	cert := testCert(x.name, pub, testKey(100+own), certRoleSpoke, "65000:100")
	cert.Serial, cert.ASN = uint64(n), 4200000000+uint32(own)
	cert.NotBefore, cert.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	if err := x.keys.write("WG2", keyKindWireGuard, priv[:]); err != nil {
		x.w.t.Fatal(err)
	}
	if err := x.keys.write("SITE2", keyKindCert, issueCert(cert, testKey(10))); err != nil {
		x.w.t.Fatal(err)
	}
	x.edit(" certificate SITE\n", " certificate SITE\n next-identity key WG2\n next-certificate SITE2\n rotation-delay 300\n")
	return pub
}

func (x *meshNode) edit(from, to string) {
	x.w.t.Helper()
	if !strings.Contains(x.text, from) {
		x.w.t.Fatalf("%s: no %q", x.name, from)
	}
	x.text = strings.Replace(x.text, from, to, 1)
	x.m.reconfigure(x.config(), x.keys)
}

func (x *meshNode) switchKey() { x.edit(" rotation-delay 300\n", " rotation-delay 1\n") }

// session is the established session with a node, or nil.
func (x *meshNode) session(y *meshNode) *session {
	p := x.b.peerMap()[y.id]
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.est
}

// uses: the packets for y go to this key.
func (x *meshNode) uses(y *meshNode, dev string, key [32]byte) bool {
	x.w.mu.Lock()
	defer x.w.mu.Unlock()
	to := netip.PrefixFrom(y.id, 32)
	if dev != "wg-ctl" {
		to = netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 1, y.id.As4()[3]}), 32)
	}
	k, ok := x.k.allowed(dev, to)
	return ok && k == key
}

func TestWGMeshSiteSwitchesKey(t *testing.T) {
	t.Parallel()
	const late = 3 * time.Second // longer than drop-after
	for _, tc := range []struct {
		name   string
		slow   string // the device whose handshake with the new key comes late
		both   bool   // two sites switch at the same time
		anchor bool   // the anchor is there
	}{
		{name: "a VRF first", slow: "wg-ctl"},
		{name: "wg-ctl first", slow: "wg-red"},
		{name: "two sites, a VRF first", slow: "wg-ctl", both: true},
		{name: "two sites, wg-ctl first", slow: "wg-red", both: true},
		{name: "with the anchor", slow: "wg-ctl", anchor: true},
		{name: "all at once"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newMeshWorld(t)
			a := w.node(1, meshAnchorText).boot()
			var xs []*meshNode
			for n := byte(2); n <= 4; n++ {
				xs = append(xs, w.node(n, meshSpokeText, a.anchorLine(), "direct-peering", "direct-peering stale-sites drop-after 2").boot())
				xs[n-2].lan(xs[n-2].lanPrefix())
			}
			pairs := func(f func(x, y *meshNode) bool) bool {
				for _, x := range xs {
					for _, y := range xs {
						if x != y && !f(x, y) {
							return false
						}
					}
				}
				return true
			}
			routes := func() bool {
				return pairs(func(x, y *meshNode) bool { return x.forwards(y.lanPrefix(), y) && x.session(y) != nil })
			}
			w.wait("the direct sessions", routes)
			moving, keys := xs[:1], [][32]byte{}
			if tc.both {
				moving = xs[:2]
			}
			for i, x := range moving {
				keys = append(keys, x.announce(byte(71+i)))
			}
			w.wait("the next keys", func() bool {
				return pairs(func(x, y *meshNode) bool {
					r := x.m.view.Load().sites[y.id]
					return r != nil && (r.site.NextKey != nil || !slices.Contains(moving, y))
				})
			})
			if !tc.anchor {
				a.halt(true)
				w.wait("the sites to be stale", func() bool {
					return pairs(func(x, y *meshNode) bool { r := x.m.view.Load().sites[y.id]; return r != nil && r.stale })
				})
				time.Sleep(late) // beyond drop-after: only the sessions keep the sites
			}
			all := append([]*meshNode{}, xs...)
			if tc.anchor {
				all = append(all, a)
			}
			was := map[[2]*meshNode]*session{}
			for _, x := range all {
				for _, y := range all {
					if x != y {
						was[[2]*meshNode{x, y}] = x.session(y)
					}
				}
			}
			w.mu.Lock()
			w.block = func(_, _ *meshNode, dev string) bool { return dev == tc.slow }
			// From here on nobody sends anything by himself: what the others send to the old key is
			// lost, and only the site that changes its key can tell them.
			w.quiet = true
			for _, x := range all {
				for _, d := range x.k.devs {
					clear(d.calls)
				}
			}
			w.mu.Unlock()
			for _, x := range moving {
				x.switchKey()
			}
			quick := "wg-red"
			if tc.slow == quick {
				quick = "wg-ctl"
			}
			kept := func(when string) {
				t.Helper()
				for p, s := range was {
					if p[0].session(p[1]) != s {
						t.Fatalf("%s: the session of %s with %s has ended", when, p[0].name, p[1].name)
					}
					if p[1] != a && p[0] != a && !p[0].sees(p[1]) {
						t.Fatalf("%s: %s has lost the site %s", when, p[0].name, p[1].name)
					}
				}
			}
			moved := func(dev string) bool {
				for i, y := range moving {
					for _, x := range xs {
						if x != y && !x.uses(y, dev, keys[i]) {
							return false
						}
					}
				}
				return true
			}
			if tc.slow == "" {
				w.wait("the switch", func() bool { return moved("wg-ctl") && moved("wg-red") && routes() })
				kept("all devices have switched")
				return
			}
			w.wait("the switch in "+quick, func() bool { return moved(quick) })
			for end := time.Now().Add(late); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
				kept("one device has switched")
			}
			w.mu.Lock()
			w.block = nil
			w.mu.Unlock()
			w.wait("the switch in "+tc.slow, func() bool { return moved(tc.slow) && routes() })
			kept("all devices have switched")
		})
	}
}

func (x *meshNode) lanPrefix() string {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 44, x.id.As4()[3], 0}), 24).String()
}

// A site that has switched is restored from a backup made before that, while the anchor is
// away: it has its old key again, and the others accept it.
func TestWGMeshSiteReturnsToOldKey(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine(), "direct-peering", "direct-peering stale-sites drop-after 20").boot()
	c := w.node(3, meshSpokeText, a.anchorLine(), "direct-peering", "direct-peering stale-sites drop-after 20").boot()
	b.lan(b.lanPrefix())
	works := func() bool { return b.session(c) != nil && c.forwards(b.lanPrefix(), b) }
	w.wait("the direct session", works)
	_, k1 := enKey(2)
	k2 := b.announce(71)
	w.wait("the next key", func() bool { r := c.m.view.Load().sites[b.id]; return r != nil && r.site.NextKey != nil })
	state := filepath.Join(b.dir, "wg-mesh-state.json")
	backup, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	text := b.text
	a.halt(true)
	w.wait("the anchor to be away", func() bool { return c.session(a) == nil })
	b.switchKey()
	w.wait("the new key", func() bool { return c.uses(b, "wg-ctl", k2) && c.uses(b, "wg-red", k2) && works() })
	b.halt(true)
	if err := os.WriteFile(state, backup, 0o600); err != nil {
		t.Fatal(err)
	}
	b.text = text
	b.boot()
	b.lan(b.lanPrefix())
	w.wait("the old key", func() bool { return c.uses(b, "wg-ctl", k1) && c.uses(b, "wg-red", k1) && works() })
}

// A new key in one device says nothing of the control tunnel: one that is dead is noticed after
// the time that a handshake is good for, or soon after an advertisement has taken the old key away.
func TestWGSwitchWithDeadControlTunnel(t *testing.T) {
	k2 := [32]byte{7, 7}
	setup := func(t *testing.T) (*wgFailRig, wgFailSite) {
		r := newWGFailRig(t)
		x := r.sites[0]
		r.learn(11, 2, func(ad *wgSiteAdvert) {
			cert := testCert(x.id.String(), k2, testKey(111), certRoleSpoke, "65550:100", "65550:200")
			cert.Serial, cert.ASN = 211, 4200000011
			cert.NotBefore, cert.NotAfter = r.now.Add(-time.Hour), r.now.Add(time.Hour)
			ad.NextKey, ad.NextKeyEpoch, ad.NextCert = &k2, ad.Epoch+1, issueCert(cert, testKey(11))
		})
		r.pass(2)
		return r, x
	}
	hands := func(r *wgFailRig, dev string, key [32]byte) {
		for i := range r.k.devs[dev].Peers {
			if p := &r.k.devs[dev].Peers[i]; p.PublicKey == key {
				p.LastHandshake = r.now
				p.RxBytes += 100
			}
		}
	}
	control := func(r *wgFailRig, x wgFailSite) bool { return r.m.view.Load().control[x.id] != 0 }
	t.Run("switched in a VRF", func(t *testing.T) {
		r, x := setup(t)
		last := r.now
		hands(r, "wg-ctl", x.key)
		r.pass(1)
		hands(r, "wg-RED", k2)
		for r.now.Sub(last) < 170*time.Second {
			r.pass(1)
			hands(r, "wg-RED", k2)
			if !control(r, x) {
				t.Fatalf("the control tunnel is gone %v after its handshake", r.now.Sub(last))
			}
		}
		if key, _ := r.k.allowed("wg-RED", x.lan(0)); key != k2 {
			t.Error("the VRF did not follow the switch")
		}
		r.pass(15)
		if control(r, x) {
			t.Error("nobody noticed that the control tunnel is dead")
		}
	})
	t.Run("the advertisement first", func(t *testing.T) {
		r, x := setup(t)
		r.learn(11, 3, func(ad *wgSiteAdvert) {
			cert := testCert(x.id.String(), k2, testKey(111), certRoleSpoke, "65550:100", "65550:200")
			cert.Serial, cert.ASN = 211, 4200000011
			cert.NotBefore, cert.NotAfter = r.now.Add(-time.Hour), r.now.Add(time.Hour)
			ad.PublicKey, ad.Epoch, ad.Cert = k2, ad.Epoch+1, issueCert(cert, testKey(11))
		})
		for range 20 {
			r.pass(1)
			if !control(r, x) {
				t.Fatal("the control tunnel had no time for its handshake with the new key")
			}
		}
		r.pass(20)
		if control(r, x) {
			t.Error("nobody noticed that the control tunnel is dead")
		}
	})
}

// Two that hold the two keys of a site take turns: the tunnel does not follow at every pass.
func TestWGSwitchBackAndForth(t *testing.T) {
	r := newWGFailRig(t)
	x, k2 := r.sites[0], [32]byte{7, 7}
	r.learn(11, 2, func(ad *wgSiteAdvert) {
		cert := testCert(x.id.String(), k2, testKey(111), certRoleSpoke, "65550:100", "65550:200")
		cert.Serial, cert.ASN = 211, 4200000011
		cert.NotBefore, cert.NotAfter = r.now.Add(-time.Hour), r.now.Add(time.Hour)
		ad.NextKey, ad.NextKeyEpoch, ad.NextCert = &k2, ad.Epoch+1, issueCert(cert, testKey(11))
	})
	r.pass(2)
	changes, was := 0, x.key
	for i := range 120 {
		for j := range r.k.devs["wg-RED"].Peers {
			if p := &r.k.devs["wg-RED"].Peers[j]; i%2 == 0 && p.PublicKey == k2 || i%2 == 1 && p.PublicKey == x.key {
				p.LastHandshake = r.now
			}
		}
		r.pass(1)
		if key, _ := r.k.allowed("wg-RED", x.lan(0)); key != was {
			changes, was = changes+1, key
		}
	}
	if changes < 2 || changes > 13 {
		t.Errorf("%d changes in two minutes", changes)
	}
}

// Our own key changes: every peer of every device is called at once, and again when it does
// not answer, but not one that has.
func TestWGSwitchCallsEveryPeer(t *testing.T) {
	r := newWGFailRig(t)
	calls := func(dev string, x wgFailSite) int { return r.k.devs[dev].calls[x.key] }
	reset := func() {
		for _, d := range r.k.devs {
			clear(d.calls)
		}
	}
	reset()
	for _, d := range r.k.devs { // as if the kernel had the key before
		d.PublicKey = [32]byte{8}
	}
	r.pass(1)
	for dev := range r.k.devs {
		for _, x := range r.sites {
			if calls(dev, x) != 1 {
				t.Errorf("%s: %d calls to %v after the change", dev, calls(dev, x), x.id)
			}
		}
	}
	quiet := r.sites[1]
	for _, d := range r.k.devs {
		for i := range d.Peers {
			if p := &d.Peers[i]; p.PublicKey != quiet.key {
				p.LastHandshake = r.now.Add(time.Millisecond)
			}
		}
	}
	reset()
	r.pass(60)
	for dev := range r.k.devs {
		if calls(dev, r.sites[0]) != 0 {
			t.Errorf("%s: one that answered was called again", dev)
		}
		if n := calls(dev, quiet); n < 4 || n > 6 {
			t.Errorf("%s: %d more calls to one that does not answer", dev, n)
		}
	}
}

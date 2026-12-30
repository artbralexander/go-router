package main

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestWGAllowedBeforeFIB(t *testing.T) {
	for _, prefix := range []string{"0.0.0.0/0", "192.0.2.0/24", "::/0", "2001:db8::/32"} {
		t.Run(prefix, func(t *testing.T) {
			p := pfx(prefix)
			fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
			m := newMainRIB(fib)
			r := Route{Prefix: p, Proto: "bgp", Encap: "wireguard", wgPeer: ip("10.0.0.2"), Ifindex: 37, Distance: distIBGP}
			m.Set(&r)
			check := func(want bool) {
				t.Helper()
				if _, ok := fib.routes[p]; ok != want {
					t.Fatalf("FIB installed %v, want %v", ok, want)
				}
			}
			check(false)
			owners := map[netip.Prefix]netip.Addr{p: r.wgPeer}
			m.wgReady(38, owners)
			check(false)
			m.wgReady(37, owners)
			check(true)
			attrs := rtattrs(t, routeMsg(rtmNewRoute, &r, 4001))
			if !bytes.Equal(attrs[rtaOif], nlU32(37)) || attrs[rtaGateway] != nil || attrs[rtaEncap] != nil {
				t.Fatalf("unexpected tunnel attributes: %x", attrs)
			}
			moved := r
			moved.wgPeer = ip("10.0.0.3")
			m.Set(&moved)
			check(false)
			m.wgReady(37, owners)
			check(false)
			m.wgReady(37, map[netip.Prefix]netip.Addr{p: moved.wgPeer})
			check(true)
			m.wgReady(37, nil)
			check(false)
		})
	}
}

func TestWGPlanPeerDiff(t *testing.T) {
	id := ip("10.0.0.2")
	ep := netip.MustParseAddrPort("192.0.2.2:51820")
	priv := secretKey{5}
	pub, _ := wgPublicKey(priv)
	k := [32]byte{10}
	a, b := pfx("2001:db8::/64"), pfx("192.0.2.0/24")
	plan := &wgPlan{name: "wg-red", port: 51901, keepalive: 25, peers: map[netip.Addr]*wgPeerChange{id: {PublicKey: k, Endpoint: ep, AllowedIPs: []netip.Prefix{a, b}, ReplaceIPs: true}}}
	d := &wgDeviceState{PublicKey: pub, HasKey: true, ListenPort: 51901, Peers: []wgPeerState{{PublicKey: k, Endpoint: ep, Keepalive: 25, AllowedIPs: []netip.Prefix{b, a}}}}
	if ch, err := plan.diff(d, &priv, pub); ch != nil || err != nil {
		t.Fatalf("unnecessary change %v", err)
	}
	d.Peers[0].AllowedIPs = nil
	ch, err := plan.diff(d, &priv, pub)
	if err != nil || len(ch.Peers) != 1 || !ch.Peers[0].ReplaceIPs || len(ch.Peers[0].AllowedIPs) != 2 || ch.PrivateKey != nil || ch.ListenPort != nil {
		t.Fatal("incorrect prefix repair")
	}
	plan.peers[ip("10.0.0.3")] = &wgPeerChange{PublicKey: [32]byte{12}, AllowedIPs: []netip.Prefix{b}}
	if _, err := plan.diff(d, &priv, pub); err == nil {
		t.Fatal("conflicting allowed IP accepted")
	}
	clear(plan.peers)
	ch, err = plan.diff(d, &priv, pub)
	if err != nil || len(ch.Peers) != 1 || !ch.Peers[0].Remove || ch.Peers[0].PublicKey != k {
		t.Fatal("stale peer kept")
	}
}

func TestWGPathProbe(t *testing.T) {
	for _, fixed := range []bool{false, true} {
		m := &WGMeshConfig{ProbeInterval: 60, ProbeFixed: fixed}
		now := certNow
		a, b := netip.MustParseAddrPort("[2001:db8::2]:51820"), netip.MustParseAddrPort("192.0.2.2:51820")
		opts := []netip.AddrPort{a, b}
		var c wgChoice
		if e, up := c.selectPath(m, opts, wgPeerState{}, wgSense{}, now); e != a || up {
			t.Fatal("initial endpoint")
		}
		if e, _ := c.selectPath(m, opts, wgPeerState{}, wgSense{}, now.Add(11*time.Second)); e != b {
			t.Fatal("no fallback")
		}
		if delay := c.next.Sub(now.Add(11 * time.Second)); delay < 48*time.Second || delay > 72*time.Second {
			t.Fatalf("probe jitter %v", delay)
		}
		peer := wgPeerState{Endpoint: b, LastHandshake: now.Add(12 * time.Second)}
		if e, up := c.selectPath(m, opts, peer, wgSense{}, c.next); e != a || !up || !c.probing {
			t.Fatal("no preferred-family probe")
		}
		if e, up := c.selectPath(m, opts, peer, wgSense{}, c.next.Add(2*time.Second)); e != b || !up || c.result != "timeout" {
			t.Fatal("failed revert")
		}
		if fixed && c.backoff != 60 || !fixed && c.backoff != 120 {
			t.Fatal(c.backoff)
		}
		peer.LastHandshake = c.next.Add(-time.Second)
		c.selectPath(m, opts, peer, wgSense{}, c.next)
		peer.Endpoint = a
		peer.LastHandshake = c.next.Add(time.Second)
		if e, up := c.selectPath(m, opts, peer, wgSense{}, peer.LastHandshake); e != a || !up || c.probing || c.backoff != 60 {
			t.Fatal("failed return to preferred family")
		}
	}
}
func TestWGPathSelection(t *testing.T) {
	site := &wgSiteAdvert{Port: 51820, Endpoints: []wgEndpoint{{Addr: ip("192.0.2.1"), Port: 51820}, {Addr: ip("2001:db8::1"), Port: 51820}}}
	cfg := &WGMeshConfig{}
	opts := cfg.choices(site, site, 51900)
	if len(opts) != 2 || !opts[0].Addr().Is6() || opts[0].Port() != 51900 {
		t.Fatal(opts)
	}
	cfg.PathPreference = []string{wgPathIPv4Direct}
	if got := cfg.choices(site, site, 51820); !slices.Equal(got, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:51820")}) {
		t.Fatal(got)
	}
	v6 := &wgSiteAdvert{Endpoints: site.Endpoints[1:]}
	if len(cfg.choices(v6, site, 51820)) != 0 {
		t.Fatal("no common family")
	}
	var c wgChoice
	if _, up := c.selectPath(cfg, opts[:1], wgPeerState{Endpoint: opts[0], LastHandshake: certNow.Add(-180 * time.Second)}, wgSense{}, certNow); up {
		t.Fatal("stale handshake")
	}
}
func TestWGControlFence(t *testing.T) {
	script := wgFence(ip("10.0.0.1"), []VRFConfig{{Name: "red", RD: "1:1", WG: &VRFWGConf{ListenPort: 1234, MSS: 1300}}, {Name: "blue", RD: "1:2", WG: &VRFWGConf{ListenPort: 1235, NoMSSClamp: true}}})
	for _, s := range []string{"iifname \"wg-ctl\" drop", "oifname \"wg-ctl\" drop", "ip saddr 10.0.0.1 tcp dport 179", "ip daddr 10.0.0.1 tcp sport 179", "size > 1300 tcp option maxseg size set 1300"} {
		if !strings.Contains(script, s) {
			t.Fatal(s)
		}
	}
	if strings.Contains(script, "wg-blue") {
		t.Fatal("MSS clamp disabled")
	}
}
func TestWGStartupGrace(t *testing.T) {
	key := [32]byte{42}
	d := &wgDeviceState{ListenPort: 51820, PublicKey: [32]byte{1}, HasKey: true, Peers: []wgPeerState{{PublicKey: key, AllowedIPs: []netip.Prefix{pfx("10.0.0.0/8")}}}}
	p := &wgPlan{name: "wg-red", port: 51820, inherited: map[[32]byte]bool{key: true}}
	ch, err := p.diff(d, nil, d.PublicKey)
	if err != nil || ch == nil || len(ch.Peers) != 1 || !ch.Peers[0].ReplaceIPs || ch.Peers[0].Remove || len(ch.Peers[0].AllowedIPs) > 0 {
		t.Fatal("expected old peer with no routes")
	}
	d.Peers[0].AllowedIPs = nil
	if ch, err = p.diff(d, nil, d.PublicKey); err != nil || ch != nil {
		t.Fatal("startup grace disturbed handshake")
	}
	p.inherited = nil
	if ch, err = p.diff(d, nil, d.PublicKey); err != nil || ch == nil || !ch.Peers[0].Remove {
		t.Fatal("unverified peer survived grace")
	}
}

func TestWGDynamicMeshRange(t *testing.T) {
	bg := &BGPConfig{ListenRanges: []ListenRange{{Prefix: "0.0.0.0/0", PeerGroup: "DISC"}, {Prefix: "10.255.0.0/16", PeerGroup: "VPN", Limit: 1}}}
	n, ok := bg.dynamicNeighbor(ip("10.255.1.1"), func(ListenRange) int { return 0 })
	if !ok || n.PeerGroup != "VPN" {
		t.Fatal(n)
	}
	if _, ok := bg.dynamicNeighbor(ip("10.255.1.1"), func(ListenRange) int { return 1 }); ok {
		t.Fatal("full VPN range fell through to DISC")
	}
}

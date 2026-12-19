package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDHCP6PDIOS(t *testing.T) {
	text := `router-id 192.0.2.1
vrf definition red
!
ipv6 local pool CUST 2001:db8:100::/48 56
ipv6 local pool FAR 2001:db8:300::/48 60
ipv6 dhcp database /tmp/dhcp6.json
ipv6 dhcp pool dl1
 prefix-delegation pool CUST lifetime 7200 3600
 prefix-delegation 2001:db8:200::/48 0003.0001.0200.0000.000b
!
ipv6 dhcp pool remote
 link-address 2001:db8:5::/64
 vrf red
 address range 2001:db8:5::100 2001:db8:5::1ff
 prefix-delegation pool FAR
!
ipv6 dhcp-relay option remote-id
interface dl1
 ipv6 address 2001:db8:f1::1/64
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	d := c.DHCP6
	if len(d.LocalPools) != 2 || d.LocalPools[0] != (IPv6LocalPool{"CUST", "2001:db8:100::/48", 56}) {
		t.Fatalf("local pools %+v", d.LocalPools)
	}
	p := d.Interfaces[0]
	if p.PDPool != "CUST" || p.PDValid != 7200 || p.PDPreferred != 3600 || len(p.PDStatic) != 1 || p.PDStatic[0].DUID != "0003000102000000000b" {
		t.Fatalf("pool %+v", p)
	}
	if r := d.Interfaces[1]; r.LinkAddress != "2001:db8:5::/64" || r.VRF != "red" || r.PDPool != "FAR" || r.RangeStart != "2001:db8:5::100" {
		t.Fatalf("relayed pool %+v", r)
	}
	if c.DHCPRelay == nil || !c.DHCPRelay.RemoteID6 {
		t.Fatal("remote-id not parsed")
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || !reflect.DeepEqual(back.DHCP6, c.DHCP6) || !reflect.DeepEqual(back.DHCPRelay, c.DHCPRelay) {
		t.Fatalf("%v:\n%s", err, renderIOS(c))
	}
	for _, bad := range []struct{ from, to string }{
		{"pool CUST lifetime 7200 3600", "pool NONE"},
		{"lifetime 7200 3600", "lifetime 3600 7200"},
		{"2001:db8:100::/48 56", "2001:db8:100::/48 40"},
		{"2001:db8:100::/48 56", "2001:db8:100::1/48 56"},
		{"2001:db8:300::/48 60", "2001:db8:100::/52 60"},   // overlapping local pools
		{"2001:db8:200::/48 0003", "2001:db8:5::/64 0003"}, // not global... still global: overlap test below
		{"prefix-delegation 2001:db8:200::/48 0003.0001.0200.0000.000b", "prefix-delegation 2001:db8:200::/48 xyz"},
		{"vrf red\n address", "vrf blue\n address"},
		{"address range 2001:db8:5::100 2001:db8:5::1ff", "address range 2001:db8:6::100 2001:db8:6::1ff"},
		{"link-address 2001:db8:5::/64", "link-address fe80::/64"},
	} {
		if bad.to == "2001:db8:5::/64 0003" {
			continue
		}
		if _, err := parseIOS(strings.Replace(text, bad.from, bad.to, 1)); err == nil {
			t.Errorf("accepted %q", bad.to)
		}
	}
	// a pool with only prefix delegation is valid; one with nothing is not
	pdOnly := strings.Replace(text, " link-address 2001:db8:5::/64\n vrf red\n address range 2001:db8:5::100 2001:db8:5::1ff\n", " link-address 2001:db8:5::/64\n", 1)
	if _, err := parseIOS(pdOnly); err != nil {
		t.Errorf("relayed PD-only pool: %v", err)
	}
	if _, err := parseIOS(strings.Replace(pdOnly, " prefix-delegation pool FAR\n", "", 1)); err == nil {
		t.Error("relayed pool with nothing to hand out accepted")
	}
	// vrf only on relayed pools
	if _, err := parseIOS(strings.Replace(text, " prefix-delegation pool CUST", " vrf red\n prefix-delegation pool CUST", 1)); err == nil {
		t.Error("vrf on an interface pool accepted")
	}
}

type pdRig struct {
	d   *dh6Server
	p   *dh6Pool
	ops []dh6RouteOp
}

func newPDRig(cfg *DHCP6Config) *pdRig {
	rig := &pdRig{}
	rig.d = &dh6Server{pools: map[string]*dh6Pool{}, pd: newDH6PDState(cfg),
		env: dh6Env{route: func(b dh6Binding, add bool) { rig.ops = append(rig.ops, dh6RouteOp{b, add}) },
			onLink: func(_ int, a netip.Addr) (string, bool) {
				return "core", a == netip.MustParseAddr("2001:db8:9::2")
			}}}
	for _, c := range cfg.Interfaces {
		duid := duidLL(mustMAC("02:00:00:00:00:01"))
		if c.relayed() {
			duid = dh6PoolDUID(c.Name)
		}
		p := newDH6Pool(c, duid)
		p.pd, p.vrf = rig.d.pd, c.VRF
		rig.d.pools[c.Name] = p
		if rig.p == nil {
			rig.p = p
		}
	}
	return rig
}

func pdClient(n byte) []byte {
	return duidLL(mustMAC("02:00:00:00:00:0" + string("0123456789abcdef"[n])))
}

func pdMsg(typ uint8, client, server []byte, id uint32, hints ...netip.Prefix) *dh6Msg {
	m := &dh6Msg{Type: typ, XID: 0x123456}
	m.add(o6ClientID, client)
	if server != nil {
		m.add(o6ServerID, server)
	}
	var g []dh6PDGrant
	for _, h := range hints {
		g = append(g, dh6PDGrant{prefix: h})
	}
	m.add(o6IAPD, encodeDH6IAPD(id, 0, 0, g, -1))
	return m
}

// exchange runs one message through the rig's first pool from peer fe80::N on dl1.
func (rig *pdRig) exchange(t *testing.T, m *dh6Msg, now time.Time, via string) (*iaPD, error) {
	t.Helper()
	rig.d.mu.Lock()
	r := rig.p.handleFrom(m, now, dh6Peer{netip.MustParseAddr(via), "dl1"})
	rig.d.applyRoutes()
	rig.d.mu.Unlock()
	if r == nil {
		t.Fatalf("no answer to %d", m.Type)
	}
	if m.Type == dh6Solicit && r.Type != dh6Advertise || m.Type != dh6Solicit && r.Type != dh6Reply {
		t.Fatalf("answer type %d to %d", r.Type, m.Type)
	}
	return parseIAPD(r.get(o6IAPD))
}

func (rig *pdRig) takeOps() []dh6RouteOp { o := rig.ops; rig.ops = nil; return o }

func TestDHCP6PDServer(t *testing.T) {
	a, b, c, e := pdClient(10), pdClient(11), pdClient(12), pdClient(14)
	cfg := &DHCP6Config{LocalPools: []IPv6LocalPool{{"CUST", "2001:db8:100::/55", 56}},
		Interfaces: []DHCP6IfaceConf{{Name: "dl1", PDPool: "CUST", PDValid: 7200, PDPreferred: 3600,
			PDStatic: []DHCP6PDStatic{{"2001:db8:200::/48", hex.EncodeToString(b)}}}}}
	rig := newPDRig(cfg)
	srv := rig.p.duid
	now := time.Now()

	// Solicit: an offer, no route
	ia, err := rig.exchange(t, pdMsg(dh6Solicit, a, nil, 1), now, "fe80::a")
	if err != nil || ia.Prefix.String() != "2001:db8:100::/56" || ia.Valid != 7200*time.Second || ia.Preferred != 3600*time.Second {
		t.Fatalf("advertise %+v %v", ia, err)
	}
	if ops := rig.takeOps(); len(ops) != 0 {
		t.Fatalf("route for an offer: %+v", ops)
	}
	// Request: bound, routed through the client's link-local address
	ia, err = rig.exchange(t, pdMsg(dh6Request, a, srv, 1, ia.Prefix), now, "fe80::a")
	if err != nil || ia.Prefix.String() != "2001:db8:100::/56" || ia.T1 != 1800*time.Second {
		t.Fatalf("reply %+v %v", ia, err)
	}
	ops := rig.takeOps()
	if len(ops) != 1 || !ops[0].add || ops[0].b.Via.String() != "fe80::a" || ops[0].b.Interface != "dl1" || ops[0].b.Prefix != ia.Prefix {
		t.Fatalf("route %+v", ops)
	}
	// the reserved client gets its prefix, the next one the second /56, the fourth none
	if ia, err := rig.exchange(t, pdMsg(dh6Request, b, srv, 1), now, "fe80::b"); err != nil || ia.Prefix.String() != "2001:db8:200::/48" {
		t.Fatalf("reservation %+v %v", ia, err)
	}
	if ia, err := rig.exchange(t, pdMsg(dh6Request, c, srv, 7), now, "fe80::c"); err != nil || ia.Prefix.String() != "2001:db8:100:100::/56" {
		t.Fatalf("second prefix %+v %v", ia, err)
	}
	if _, err := rig.exchange(t, pdMsg(dh6Request, e, srv, 1), now, "fe80::e"); err == nil || !strings.Contains(err.Error(), "status 6") {
		t.Fatalf("exhausted pool: %v", err)
	}
	rig.takeOps()
	// Renew: same prefix, no route change; from another address: the route moves
	if ia, err := rig.exchange(t, pdMsg(dh6Renew, a, srv, 1, netip.MustParsePrefix("2001:db8:100::/56")), now, "fe80::a"); err != nil || ia.Prefix.String() != "2001:db8:100::/56" {
		t.Fatalf("renew %+v %v", ia, err)
	}
	if ops := rig.takeOps(); len(ops) != 0 {
		t.Fatalf("renew changed routes %+v", ops)
	}
	rig.exchange(t, pdMsg(dh6Rebind, a, nil, 1, netip.MustParsePrefix("2001:db8:100::/56")), now, "fe80::aa")
	if ops := rig.takeOps(); len(ops) != 2 || ops[0].add || !ops[1].add || ops[1].b.Via.String() != "fe80::aa" {
		t.Fatalf("moved route %+v", ops)
	}
	// Renew of an unknown IA: NoBinding
	if _, err := rig.exchange(t, pdMsg(dh6Renew, e, srv, 1), now, "fe80::e"); !errors.Is(err, errDH6NoBinding) {
		t.Fatalf("renew without binding: %v", err)
	}
	// Release frees the prefix and its route; another client then gets it
	rig.d.mu.Lock()
	r := rig.p.handleFrom(pdMsg(dh6Release, c, srv, 7, netip.MustParsePrefix("2001:db8:100:100::/56")), now, dh6Peer{netip.MustParseAddr("fe80::c"), "dl1"})
	rig.d.applyRoutes()
	rig.d.mu.Unlock()
	if r == nil || r.Type != dh6Reply || !bytes.Equal(r.get(o6Status), []byte{0, 0}) {
		t.Fatalf("release %+v", r)
	}
	if ops := rig.takeOps(); len(ops) != 1 || ops[0].add || ops[0].b.Prefix.String() != "2001:db8:100:100::/56" {
		t.Fatalf("release route %+v", ops)
	}
	if ia, err := rig.exchange(t, pdMsg(dh6Request, e, srv, 1), now, "fe80::e"); err != nil || ia.Prefix.String() != "2001:db8:100:100::/56" {
		t.Fatalf("after release %+v %v", ia, err)
	}
	rig.takeOps()
	// Decline: the route goes and the prefix is held back
	rig.d.mu.Lock()
	rig.p.handleFrom(pdMsg(dh6Decline, e, srv, 1), now, dh6Peer{})
	rig.d.applyRoutes()
	rig.d.mu.Unlock()
	if ops := rig.takeOps(); len(ops) != 1 || ops[0].add {
		t.Fatalf("decline %+v", ops)
	}
	if _, err := rig.exchange(t, pdMsg(dh6Request, c, srv, 7), now, "fe80::c"); err == nil {
		t.Fatal("declined prefix handed out again")
	}
	// the bindings are shown; expiry removes them and their routes
	if got := rig.d.bindings(); len(got) != 3 || got[0].Prefix.String() != "2001:db8:100::/56" || got[0].Pool != "dl1" {
		t.Fatalf("bindings %+v", got)
	}
	rig.d.mu.Lock()
	rig.d.pd.expire(now.Add(7201 * time.Second))
	rig.d.applyRoutes()
	rig.d.mu.Unlock()
	if ops := rig.takeOps(); len(ops) != 2 || ops[0].add || ops[1].add {
		t.Fatalf("expiry %+v", ops)
	}
	st := rig.d.statistics()
	if st["pd-delegated"] != 4 || st["pd-released"] != 1 || st["pd-declined"] != 1 || st["pd-expired"] != 2 || st["pd-no-prefix"] < 1 {
		t.Fatalf("statistics %v", st)
	}
	// Rebind after the server lost the binding: a free hint is taken again
	if ia, err := rig.exchange(t, pdMsg(dh6Rebind, a, nil, 1, netip.MustParsePrefix("2001:db8:100:100::/56")), now, "fe80::a"); err != nil || ia.Prefix.String() != "2001:db8:100:100::/56" {
		t.Fatalf("rebind %+v %v", ia, err)
	}
}

// IA_NA and IA_PD in one message; a pool without delegation says NoPrefixAvail.
func TestDHCP6PDWithAddresses(t *testing.T) {
	p := dh6TestPool()
	m := dh6TestMsg(dh6Request, p, 1, netip.Addr{})
	m.add(o6IAPD, encodeDH6IAPD(9, 0, 0, nil, -1))
	r := p.handle(m, time.Now())
	if r == nil || r.get(o6IANA) == nil {
		t.Fatal("no IA_NA")
	}
	if _, err := parseIAPD(r.get(o6IAPD)); err == nil || !strings.Contains(err.Error(), "status 6") {
		t.Fatalf("IA_PD without delegation: %v", err)
	}
	// Confirm carries no IA_PD; a Confirm with only one is ignored
	if p.handle(pdMsg(dh6Confirm, pdClient(3), nil, 1), time.Now()) != nil {
		t.Fatal("confirm with IA_PD answered")
	}
	// two IA_PDs with the same IAID: malformed
	m = pdMsg(dh6Solicit, pdClient(3), nil, 1)
	m.add(o6IAPD, encodeDH6IAPD(1, 0, 0, nil, -1))
	if p.handle(m, time.Now()) != nil {
		t.Fatal("duplicate IAID answered")
	}
}

func relayForward(link, peer string, ifaceID string, inner []byte) []byte {
	b := []byte{dh6RelayForw, 0}
	l, p := netip.MustParseAddr(link).As16(), netip.MustParseAddr(peer).As16()
	b = append(b, l[:]...)
	b = append(b, p[:]...)
	return appendDH6Opts(b, []dh6Opt{{o6IfaceID, []byte(ifaceID)}, {o6RelayMsg, inner}})
}

func TestDHCP6PDRelayedRequests(t *testing.T) {
	cfg := &DHCP6Config{LocalPools: []IPv6LocalPool{{"FAR", "2001:db8:300::/48", 56}},
		Interfaces: []DHCP6IfaceConf{{Name: "remote", LinkAddress: "2001:db8:5::/64", PDPool: "FAR",
			RangeStart: "2001:db8:5::100", RangeEnd: "2001:db8:5::1ff"}}}
	rig := newPDRig(cfg)
	now := time.Now()
	sol := pdMsg(dh6Solicit, pdClient(5), nil, 3)
	sol.add(o6Rapid, []byte{})
	fwd := relayForward("2001:db8:5::1", "fe80::5", "acc", sol.encode())
	out := rig.d.handleRelayed(fwd, netip.MustParseAddr("2001:db8:9::2"), 4, "", now)
	chain, inner, err := parseDH6RelayChain(out, dh6RelayRepl)
	if err != nil || len(chain) != 1 || string(chain[0].ifaceID) != "acc" || chain[0].peer.String() != "fe80::5" {
		t.Fatalf("relay-reply %x %v", out, err)
	}
	m, err := parseDH6(inner)
	if err != nil || m.Type != dh6Reply || !bytes.Equal(m.get(o6ServerID), dh6PoolDUID("remote")) {
		t.Fatalf("reply %+v %v", m, err)
	}
	ia, err := parseIAPD(m.get(o6IAPD))
	if err != nil || ia.Prefix.String() != "2001:db8:300::/56" {
		t.Fatalf("delegation %+v %v", ia, err)
	}
	if ops := rig.takeOps(); len(ops) != 1 || ops[0].b.Via.String() != "2001:db8:9::2" || ops[0].b.Interface != "core" {
		t.Fatalf("route through the relay agent %+v", ops)
	}
	// IA_NA from the relayed pool's range
	req := &dh6Msg{Type: dh6Solicit, XID: 1}
	req.add(o6ClientID, pdClient(6))
	req.add(o6IANA, make([]byte, 12))
	out = rig.d.handleRelayed(relayForward("2001:db8:5::1", "fe80::6", "acc", req.encode()), netip.MustParseAddr("2001:db8:9::2"), 4, "", now)
	if _, inner, err := parseDH6RelayChain(out, dh6RelayRepl); err != nil || !bytes.Contains(inner, netip.MustParseAddr("2001:db8:5::100").AsSlice()) {
		t.Fatalf("relayed IA_NA %x %v", out, err)
	}
	// an agent that is not on a connected network: bound, but no route
	sol = pdMsg(dh6Solicit, pdClient(7), nil, 3)
	sol.add(o6Rapid, []byte{})
	if rig.d.handleRelayed(relayForward("2001:db8:5::1", "fe80::7", "acc", sol.encode()), netip.MustParseAddr("2001:db8:77::1"), 4, "", now) == nil {
		t.Fatal("no answer")
	}
	if ops := rig.takeOps(); len(ops) != 0 {
		t.Fatalf("route through a far agent %+v", ops)
	}
	// nested relays: the agent nearest the client selects the pool
	nested := relayForward("::", "2001:db8:5::1", "core2", relayForward("2001:db8:5::1", "fe80::8", "acc", pdMsg(dh6Solicit, pdClient(8), nil, 1).encode()))
	nested[1] = 1
	out = rig.d.handleRelayed(nested, netip.MustParseAddr("2001:db8:9::2"), 4, "", now)
	if chain, _, err := parseDH6RelayChain(out, dh6RelayRepl); err != nil || len(chain) != 2 || chain[0].hops != 1 || string(chain[1].ifaceID) != "acc" {
		t.Fatalf("nested %+v %v", chain, err)
	}
	// a link no pool serves, the wrong VRF, garbage
	if rig.d.handleRelayed(relayForward("2001:db8:6::1", "fe80::5", "acc", sol.encode()), netip.MustParseAddr("2001:db8:9::2"), 4, "", now) != nil ||
		rig.d.handleRelayed(fwd, netip.MustParseAddr("2001:db8:9::2"), 4, "red", now) != nil ||
		rig.d.handleRelayed(fwd[:40], netip.MustParseAddr("2001:db8:9::2"), 4, "", now) != nil {
		t.Fatal("answered")
	}
	if st := rig.d.statistics(); st["no-pool"] != 2 || st["malformed"] != 1 || st["relayed-replies"] != 4 {
		t.Fatalf("statistics %v", st)
	}
}

func TestDHCP6PDPersistenceAndReconfigure(t *testing.T) {
	cfg := &DHCP6Config{LocalPools: []IPv6LocalPool{{"CUST", "2001:db8:100::/48", 56}},
		Interfaces: []DHCP6IfaceConf{{Name: "dl1", PDPool: "CUST"}}}
	rig := newPDRig(cfg)
	rig.d.path = filepath.Join(t.TempDir(), "leases6.json")
	now := time.Now()
	rig.exchange(t, pdMsg(dh6Request, pdClient(1), rig.p.duid, 1), now, "fe80::1")
	rig.exchange(t, pdMsg(dh6Solicit, pdClient(2), nil, 1), now, "fe80::2") // an offer is not kept
	rig.d.mu.Lock()
	rig.d.save()
	rig.d.mu.Unlock()
	data, err := os.ReadFile(rig.d.path)
	if err != nil {
		t.Fatal(err)
	}
	// a new server: the delegation and its route come back
	rig2 := newPDRig(cfg)
	if err := json.Unmarshal(data, &rig2.d.pending); err != nil || len(rig2.d.pending) != 1 {
		t.Fatalf("lease file %s %v", data, err)
	}
	rig2.d.mu.Lock()
	rig2.d.restorePD(now)
	rig2.d.applyRoutes()
	rig2.d.mu.Unlock()
	if ops := rig2.takeOps(); len(ops) != 1 || !ops[0].add || ops[0].b.Prefix.String() != "2001:db8:100::/56" || ops[0].b.Via.String() != "fe80::1" {
		t.Fatalf("restored %+v", ops)
	}
	if len(rig2.d.pending) != 0 {
		t.Fatalf("pending %+v", rig2.d.pending)
	}
	// renewing after the restart keeps the prefix
	if ia, err := rig2.exchange(t, pdMsg(dh6Renew, pdClient(1), rig2.p.duid, 1, netip.MustParsePrefix("2001:db8:100::/56")), now, "fe80::1"); err != nil || ia.Prefix.String() != "2001:db8:100::/56" {
		t.Fatalf("renew after restart %+v %v", ia, err)
	}
	// a lifetime change is in place; moving the pool withdraws the delegation
	cfg2 := *cfg
	cfg2.Interfaces = []DHCP6IfaceConf{{Name: "dl1", PDPool: "CUST", PDValid: 600, PDPreferred: 300}}
	rig2.d.reconfigure(&cfg2, nil)
	if ops := rig2.takeOps(); len(ops) != 0 || len(rig2.d.bindings()) != 1 {
		t.Fatalf("lifetime change %+v", ops)
	}
	cfg2.LocalPools = []IPv6LocalPool{{"CUST", "2001:db8:400::/48", 56}}
	rig2.d.reconfigure(&cfg2, nil)
	if ops := rig2.takeOps(); len(ops) != 1 || ops[0].add || len(rig2.d.bindings()) != 0 {
		t.Fatalf("moved pool %+v", ops)
	}
	// renewing the old prefix: withdrawn (lifetime 0) and a new one granted
	rig2.d.mu.Lock()
	r := rig2.d.pools["dl1"].handleFrom(pdMsg(dh6Request, pdClient(1), rig2.d.pools["dl1"].duid, 1, netip.MustParsePrefix("2001:db8:100::/56")), now, dh6Peer{})
	rig2.d.mu.Unlock()
	g, _ := dh6PDGrants(r.get(o6IAPD))
	if len(g) != 1 || g[0].prefix.String() != "2001:db8:400::/56" {
		t.Fatalf("grants %+v", g)
	}
	// a stopped server removes every route it installed
	rig2.d.stop = make(chan struct{})
	rig2.takeOps()
	if got := rig2.d.close(); len(got) != 1 {
		t.Fatalf("handed over %+v", got)
	}
}

func TestDHCP6PDLocalPoolStatus(t *testing.T) {
	cfg := &DHCP6Config{LocalPools: []IPv6LocalPool{{"CUST", "2001:db8:100::/48", 56}},
		Interfaces: []DHCP6IfaceConf{{Name: "dl1", PDPool: "CUST"}}}
	rig := newPDRig(cfg)
	rig.d.localCfg = cfg.LocalPools
	rig.exchange(t, pdMsg(dh6Request, pdClient(1), rig.p.duid, 1), time.Now(), "fe80::1")
	if got := rig.d.localPools(); len(got) != 1 || got[0].Size != 256 || got[0].InUse != 1 || got[0].Free != 255 {
		t.Fatalf("%+v", got)
	}
	if n, err := rig.d.clear("2001:db8:100::/56"); err != nil || n != 1 || len(rig.d.bindings()) != 0 {
		t.Fatalf("clear %d %v", n, err)
	}
	if ops := rig.takeOps(); len(ops) != 2 || ops[1].add {
		t.Fatalf("clear route %+v", ops)
	}
}

func TestDHCP6PDCodecs(t *testing.T) {
	req, err := parseDH6PDReq(encodeDH6IAPD(5, 1, 2, []dh6PDGrant{{netip.MustParsePrefix("2001:db8::/56"), 0, 0}, {netip.MustParsePrefix("::/60"), 0, 0}}, -1))
	if err != nil || req.id != 5 || len(req.hints) != 2 || req.hints[1].Bits() != 60 {
		t.Fatalf("%+v %v", req, err)
	}
	for _, bad := range [][]byte{nil, make([]byte, 11), appendDH6Opts(make([]byte, 12), []dh6Opt{{o6IAPrefix, make([]byte, 24)}})} {
		if _, err := parseDH6PDReq(bad); err == nil {
			t.Errorf("accepted %x", bad)
		}
	}
	inner := (&dh6Msg{Type: dh6Solicit, XID: 1}).encode()
	two := relayForward("::", "2001:db8::1", "up", relayForward("2001:db8:5::1", "fe80::1", "acc", inner))
	chain, got, err := parseDH6RelayChain(two, dh6RelayForw)
	if err != nil || len(chain) != 2 || !bytes.Equal(got, inner) || dh6ClientLink(chain).String() != "2001:db8:5::1" {
		t.Fatalf("%+v %v", chain, err)
	}
	back, _, _ := parseDH6RelayChain(encodeDH6RelayReply(chain, inner), dh6RelayRepl)
	if len(back) != 2 || string(back[0].ifaceID) != "up" || back[1].peer.String() != "fe80::1" {
		t.Fatalf("reply chain %+v", back)
	}
	deep := inner
	for range dh6HopLimit + 2 {
		deep = relayForward("::", "::", "x", deep)
	}
	if _, _, err := parseDH6RelayChain(deep, dh6RelayForw); err == nil {
		t.Fatal("unbounded nesting accepted")
	}
	if _, _, err := parseDH6RelayChain(two[:33], dh6RelayForw); err == nil {
		t.Fatal("short header accepted")
	}
}

func TestDHCP6RelayPD(t *testing.T) {
	cfg := &DHCPRelayConfig{RemoteID6: true, Interfaces6: []DHCP6RelayIface{{Name: "acc", Servers: []DHCPRelayServer{{Address: "2001:db8::5"}}}}}
	r := newDHCPRelay(cfg, "relay1", func(string) string { return "red" })
	r.addr6 = func(string) (netip.Addr, int, error) { return netip.MustParseAddr("2001:db8:5::1"), 3, nil }
	type op struct {
		vrf, p, via, ifname string
		add                 bool
	}
	var ops []op
	r.route = func(vrf string, p netip.Prefix, via netip.Addr, ifname string, add bool) {
		ops = append(ops, op{vrf, p.String(), via.String(), ifname, add})
	}
	// the Remote-Id option goes into the Relay-forward
	fwd, err := r.forward6("acc", pdMsg(dh6Solicit, pdClient(1), nil, 1).encode(), netip.MustParseAddr("fe80::c"))
	chain, _, err2 := parseDH6RelayChain(fwd, dh6RelayForw)
	if err != nil || err2 != nil || !bytes.Equal(chain[0].remoteID, encodeDH6RemoteID(0, "relay1")) {
		t.Fatalf("remote-id %+v %v %v", chain, err, err2)
	}
	reply := func(valid uint32) []byte {
		m := &dh6Msg{Type: dh6Reply, XID: 1}
		m.add(o6IAPD, encodeDH6IAPD(1, 100, 160, []dh6PDGrant{{netip.MustParsePrefix("2001:db8:300::/56"), valid / 2, valid}}, -1))
		return m.encode()
	}
	now := time.Now()
	via := netip.MustParseAddr("fe80::c")
	r.learnPD("acc", via, reply(3600), now)
	r.learnPD("acc", via, reply(3600), now) // a renewal: no change
	if len(ops) != 1 || ops[0] != (op{"red", "2001:db8:300::/56", "fe80::c", "acc", true}) {
		t.Fatalf("learned %+v", ops)
	}
	if st := r.Status(); len(st.PD) != 1 || st.PD[0].Via != via {
		t.Fatalf("status %+v", st.PD)
	}
	// an Advertise is not a delegation; lifetime 0 withdraws it
	adv := reply(3600)
	adv[0] = dh6Advertise
	r.learnPD("acc", netip.MustParseAddr("fe80::d"), adv, now)
	r.learnPD("acc", via, reply(0), now)
	if len(ops) != 2 || ops[1].add {
		t.Fatalf("withdrawn %+v", ops)
	}
	// the client's Release takes the route away (only from that client)
	r.learnPD("acc", via, reply(3600), now)
	rel := pdMsg(dh6Release, pdClient(1), []byte{0, 1}, 1, netip.MustParsePrefix("2001:db8:300::/56")).encode()
	r.releasedPD(rel, netip.MustParseAddr("fe80::99"))
	r.releasedPD(rel, via.WithZone("acc")) // the socket reports the zone
	if len(ops) != 4 || ops[3].add {
		t.Fatalf("released %+v", ops)
	}
	// nested: a Relay-reply for an agent further down routes through that agent
	nested := encodeDH6RelayReply([]dh6RelayHop{{link: netip.MustParseAddr("2001:db8:6::1"), peer: netip.MustParseAddr("fe80::1")}}, reply(60))
	r.learnPD("acc", netip.MustParseAddr("2001:db8:5::9"), nested, now)
	if len(ops) != 5 || ops[4].via != "2001:db8:5::9" {
		t.Fatalf("nested %+v", ops)
	}
	r.expirePD(now.Add(61 * time.Second))
	r.learnPD("acc", via, reply(3600), now)
	r.dropAllPD()
	if len(ops) != 8 || ops[5].add || !ops[6].add || ops[7].add || len(r.Status().PD) != 0 {
		t.Fatalf("expiry and stop %+v", ops)
	}
	if c := r.Status().Counters; c["pd-routes6"] != 4 || c["pd-expired6"] != 1 || c["pd-released6"] != 1 || c["pd-withdrawn6"] != 1 {
		t.Fatalf("counters %v", c)
	}
	// hop limit counted
	deep := fwd
	deep[1] = dh6HopLimit
	if _, err := r.forward6("acc", deep, netip.MustParseAddr("2001:db8::1")); err == nil || r.Status().Counters["hop-limit6"] != 1 {
		t.Fatal("hop limit")
	}
}

func TestDHCP6PDUnitPlumbing(t *testing.T) {
	c := &Config{DHCP6: &DHCP6Config{LocalPools: []IPv6LocalPool{{"CUST", "2001:db8:100::/48", 56}},
		Interfaces: []DHCP6IfaceConf{{Name: "dl1", PDPool: "CUST"}, {Name: "far", LinkAddress: "2001:db8:5::/64", PDPool: "CUST"}}}}
	keys := dhcp6SocketKeys(c)
	if !reflect.DeepEqual(keys, []string{"if:dl1@", "vrf:"}) {
		t.Fatalf("keys %v", keys)
	}
	c2 := *c
	d2 := *c.DHCP6
	d2.Interfaces = []DHCP6IfaceConf{{Name: "dl1", PDPool: "CUST", PDValid: 600, PDPreferred: 300}, c.DHCP6.Interfaces[1]}
	c2.DHCP6 = &d2
	if why := dhcp6RestartReason(c, &c2); why != "" {
		t.Fatalf("lifetime change restarts: %s", why)
	}
	d2.Interfaces = append(d2.Interfaces, DHCP6IfaceConf{Name: "lan", RangeStart: "2001:db8:1::10", RangeEnd: "2001:db8:1::20"})
	if dhcp6RestartReason(c, &c2) == "" {
		t.Fatal("a new interface pool needs a restart")
	}
	// firewall: relayed requests from anywhere; VPP: the delegating port goes to the kernel
	s := strings.Join(controlPlaneRules(c), "\n")
	if !strings.Contains(s, `iifname { "dl1" } ip6 saddr fe80::/10 udp sport 546 udp dport 547`) || !strings.Contains(s, "meta nfproto ipv6 udp sport 547 udp dport 547") || strings.Contains(s, `"far"`) {
		t.Fatalf("firewall:\n%s", s)
	}
	vc, err := parseIOS("router-id 1.1.1.1\ndataplane vpp\n port eth1 dpdk 0000:00:08.0\n port eth2 dpdk 0000:00:09.0\n" +
		"ipv6 local pool CUST 2001:db8:100::/48 56\nipv6 dhcp pool eth1\n prefix-delegation pool CUST\n" +
		"ipv6 dhcp pool far\n link-address 2001:db8:5::/64\n prefix-delegation pool CUST\n")
	if err != nil {
		t.Fatal(err)
	}
	if modes := vppPortModes(vc); modes["eth1"] != "DHCPv6 prefix delegation" || modes["eth2"] != "" {
		t.Fatalf("vpp %v", modes)
	}
	// RA managed flag: only pools that hand out addresses
	d := &dh6Server{pools: map[string]*dh6Pool{"dl1": newDH6Pool(c.DHCP6.Interfaces[0], nil)}}
	if d.servesAddresses("dl1") {
		t.Fatal("PD-only pool sets the managed flag")
	}
}

// On VPP, a delegated prefix routed through a kernel-mode port (the delegating pool's)
// goes to the kernel through the door; one routed through a VPP port (a relay agent's
// address on an uplink) is VPP's.
func TestDHCP6PDVPPRoutes(t *testing.T) {
	d, f, _ := vppRig(t)
	p := netip.MustParsePrefix
	d.setIfaces(map[string]vppIfWant{"eth1": {Addrs: []netip.Prefix{p("2001:db8:9::1/64")}}, "eth2": {Kernel: "DHCPv6 prefix delegation", Addrs: []netip.Prefix{p("2001:db8:f1::1/64")}}})
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	tee := &vppTeeFIB{inner: orderFIB{&[]string{}}, dp: d}
	_ = tee.Replace(&Route{Prefix: p("2001:db8:100::/56"), NextHop: netip.MustParseAddr("fe80::a"), Ifindex: 6, Proto: protoDHCP6PD, Distance: 1})
	_ = tee.Replace(&Route{Prefix: p("2001:db8:300::/56"), NextHop: netip.MustParseAddr("2001:db8:9::2"), Ifindex: 5, Proto: protoDHCP6PD, Distance: 1})
	d.sync()
	if r := f.route(0, "2001:db8:100::/56"); r == nil || r.Paths[0].SwIfIndex != 11 {
		t.Errorf("delegated prefix on a kernel-mode port %+v", r)
	}
	if r := f.route(0, "2001:db8:300::/56"); r == nil || r.Paths[0].SwIfIndex != 1 || r.Paths[0].NextHop != netip.MustParseAddr("2001:db8:9::2") {
		t.Errorf("delegated prefix through a VPP port %+v", r)
	}
}

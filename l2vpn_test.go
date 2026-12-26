package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// l2vpnTestPE is a PE: an LDP router, a manager and a fake dataplane. The
// transport to every peer is label 30 out of ifindex 7.
type l2vpnTestPE struct {
	r  *ldpTestRouter
	m  *L2VPN
	dp *fakeL2DP
}

func newL2VPNTestPE(t *testing.T, bus *ldpTestBus, id string, l2 *L2VPNConfig) *l2vpnTestPE {
	t.Helper()
	r := newLDPTestRouter(t, bus, MPLSConfig{}, id, nil)
	cfg := &Config{MPLS: &MPLSConfig{Interfaces: []string{"eth0"}}, L2VPN: l2, routerID: netip.MustParseAddr(id)}
	dp := newFakeL2DP()
	m := newL2VPN(cfg, r.l, nil, nil, dp, slog.Default())
	m.transport = func(a netip.Addr) []PathNH { return []PathNH{{Addr: a, Ifindex: 7, Labels: []uint32{30}}} }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = m.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done; m.Stop() })
	return &l2vpnTestPE{r: r, m: m, dp: dp}
}

func (p *l2vpnTestPE) pw(id string) (L2VPNPWStatus, bool) {
	p.m.sync()
	for _, s := range p.m.Status(false).Pseudowires {
		if s.ID == id {
			return s, true
		}
	}
	return L2VPNPWStatus{}, false
}

func (p *l2vpnTestPE) plan(id string) l2PWPlan {
	p.m.mu.Lock()
	defer p.m.mu.Unlock()
	if w := p.m.pws[id]; w != nil {
		p.dp.mu.Lock()
		defer p.dp.mu.Unlock()
		return p.dp.pws[w.Name]
	}
	return l2PWPlan{}
}

func TestL2VPNXconnect(t *testing.T) {
	t.Parallel()
	bus := newLDPBus()
	xc := func(peer string) *L2VPNConfig {
		return &L2VPNConfig{Xconnects: []XconnectConfig{{Interface: "eth1.100", Peer: peer, VCID: 100}}}
	}
	a := newL2VPNTestPE(t, bus, "127.0.9.1", xc("127.0.9.2"))
	b := newL2VPNTestPE(t, bus, "127.0.9.2", xc("127.0.9.1"))
	ldpWait(t, "pseudowire up", func() bool {
		sa, _ := a.pw("xc:eth1.100")
		sb, _ := b.pw("xc:eth1.100")
		return sa.Up && sb.Up
	})
	sa, _ := a.pw("xc:eth1.100")
	sb, _ := b.pw("xc:eth1.100")
	if !sa.CW || sa.RemoteLabel != sb.LocalLabel || sa.Signal != "ldp-128" || sa.Type != "Ethernet" {
		t.Errorf("%+v", sa)
	}
	p := a.plan("xc:eth1.100")
	if !p.Up || p.Bridge != 0 || p.RxLabel != sa.LocalLabel || !slices.Equal(p.Tx.Labels, []uint32{30, sa.RemoteLabel}) ||
		p.Tx.OutIf != 7 || !p.Tx.CW || !p.Rx.CW || p.Tx.PushTCI != 0 {
		t.Errorf("plan %+v", p)
	}
	a.dp.mu.Lock() // the manager's goroutine writes them
	if a.dp.xc["eth1.100"] != sa.Device || !slices.Equal(a.dp.core, []string{"eth0"}) {
		t.Errorf("xc %v core %v", a.dp.xc, a.dp.core)
	}
	a.dp.mu.Unlock()

	// idle: the manager and LDP do not wake each other up in a loop
	n := a.m.syncs.Load()
	time.Sleep(time.Second)
	if d := a.m.syncs.Load() - n; d > 5 {
		t.Errorf("%d syncs in a second while idle", d)
	}

	// attachment circuit down: we signal a fault and stop sending
	a.dp.mu.Lock()
	a.dp.down["eth1.100"] = true
	a.dp.mu.Unlock()
	ldpWait(t, "remote fault", func() bool {
		s, _ := b.pw("xc:eth1.100")
		return !s.Up && strings.Contains(s.Reason, "remote fault")
	})
	if s, _ := a.pw("xc:eth1.100"); s.Up || a.plan("xc:eth1.100").Up {
		t.Errorf("a still up: %+v", s)
	}
	a.dp.mu.Lock()
	a.dp.down["eth1.100"] = false
	a.dp.mu.Unlock()
	ldpWait(t, "recovered", func() bool {
		sa, _ := a.pw("xc:eth1.100")
		sb, _ := b.pw("xc:eth1.100")
		return sa.Up && sb.Up
	})

	// no transport for a moment, then another path: it never goes down
	a.m.setTransport(func(netip.Addr) []PathNH { return nil })
	before := a.plan("xc:eth1.100")
	if s, _ := a.pw("xc:eth1.100"); !s.Up || !planEqual(a.plan("xc:eth1.100"), before) {
		t.Errorf("at once without transport: %+v", s)
	}
	a.m.setTransport(func(a netip.Addr) []PathNH { return []PathNH{{Addr: a, Ifindex: 8, Labels: []uint32{31}}} })
	since := sa.Since
	if s, _ := a.pw("xc:eth1.100"); !s.Up || a.plan("xc:eth1.100").Tx.OutIf != 8 {
		t.Errorf("on the other path: %+v", s)
	} else {
		since = s.Since
	}
	// none for longer: down with a reason, not sending, also when nothing else happens
	a.m.setTransport(func(netip.Addr) []PathNH { return nil })
	a.m.sync()
	start := time.Now()
	ldpWait(t, "down without transport", func() bool {
		a.dp.mu.Lock()
		defer a.dp.mu.Unlock()
		return !a.dp.pws[sa.Device].Up
	})
	if d := time.Since(start); d < pwPathHold/2 {
		t.Errorf("down after %v", d)
	}
	if s, _ := a.pw("xc:eth1.100"); s.Up || !strings.Contains(s.Reason, "no labelled path") || s.Since.Equal(since) {
		t.Errorf("without transport: %+v", s)
	}
	// and it comes back
	a.m.setTransport(func(a netip.Addr) []PathNH { return []PathNH{{Addr: a, Ifindex: 7}} })
	if s, _ := a.pw("xc:eth1.100"); !s.Up {
		t.Errorf("with transport again: %+v", s)
	}

	// tagged mode: the VLAN of the subinterface goes on the pseudowire
	cls := []PWClassConfig{{Name: "tagged", VCType: "vlan"}}
	for _, pe := range []*l2vpnTestPE{a, b} {
		peer := "127.0.9.2"
		if pe == b {
			peer = "127.0.9.1"
		}
		cfg := &Config{MPLS: &MPLSConfig{Interfaces: []string{"eth0"}}, routerID: pe.m.rid,
			L2VPN: &L2VPNConfig{Classes: cls, Xconnects: []XconnectConfig{{Interface: "eth1.100", Peer: peer, VCID: 100, Class: "tagged"}}}}
		pe.m.configure(cfg)
		pe.m.setTransport(func(a netip.Addr) []PathNH { return []PathNH{{Addr: a, Ifindex: 7}} })
	}
	ldpWait(t, "tagged pseudowire up", func() bool {
		sa, _ := a.pw("xc:eth1.100")
		sb, _ := b.pw("xc:eth1.100")
		return sa.Up && sb.Up && sa.Type == "Eth VLAN"
	})
	if p := a.plan("xc:eth1.100"); p.Tx.PushTCI != 100 || !p.Rx.PopVLAN || len(p.Tx.Labels) != 1 {
		t.Errorf("tagged plan %+v", p)
	}

	// removed: devices and cross-connect go
	a.m.configure(&Config{MPLS: &MPLSConfig{Interfaces: []string{"eth0"}}, routerID: a.m.rid, L2VPN: &L2VPNConfig{}})
	a.m.sync()
	if len(a.dp.pws) != 0 || len(a.dp.xc) != 0 || a.dp.core != nil {
		t.Errorf("left: %v %v %v", a.dp.pws, a.dp.xc, a.dp.core)
	}
}

// A manual VPLS instance uses its VPN ID with every peer: three PEs, a full
// mesh, split horizon ports in one bridge, and MAC withdrawal.
func TestL2VPNVPLSManual(t *testing.T) {
	t.Parallel()
	bus := newLDPBus()
	ids := []string{"127.0.10.1", "127.0.10.2", "127.0.10.3"}
	var pes []*l2vpnTestPE
	for _, id := range ids {
		v := VFIConfig{Name: "V1", VPNID: 200}
		for _, o := range ids {
			if o != id {
				v.Members = append(v.Members, VFIMember{Peer: o})
			}
		}
		cfg := &L2VPNConfig{VFIs: []VFIConfig{v}, BridgeDomains: []BridgeDomainConfig{{ID: 200, VFI: "V1", Interfaces: []string{"eth2"}}}}
		pes = append(pes, newL2VPNTestPE(t, bus, id, cfg))
	}
	ldpWait(t, "full mesh up", func() bool {
		for _, pe := range pes {
			for _, o := range ids {
				if o == pe.m.rid.String() {
					continue
				}
				if s, _ := pe.pw("vfi:V1:" + o); !s.Up {
					return false
				}
			}
		}
		return true
	})
	a := pes[0]
	p := a.plan("vfi:V1:127.0.10.2")
	if p.Bridge != 200 || !p.Up {
		t.Errorf("plan %+v", p)
	}
	if b := a.dp.bridges[200]; b.Aging != 300 || !slices.Equal(b.Interfaces, []string{"eth2"}) {
		t.Errorf("bridge %+v", b)
	}
	st := a.m.Status(false)
	if len(st.VFIs) != 1 || st.VFIs[0].PWsUp != 2 || st.VFIs[0].Mode != "manual" || st.VFIs[0].BridgeDomain != 200 {
		t.Errorf("vfi %+v", st.VFIs)
	}

	// the attachment circuit fails on a: the others flush the MACs a had learned
	// on it (the bridge's own address and MACs from pseudowires are not listed)
	a.dp.mu.Lock()
	a.dp.macs[200] = []L2VPNMAC{{MAC: "02:00:00:00:00:02", Port: "eth2"}, {MAC: "02:00:00:00:00:01", Port: "eth2"},
		{MAC: "02:00:00:00:00:aa", Port: "eth2", Local: true}, {MAC: "02:00:00:00:00:bb", Port: "l2pw0i"}}
	a.dp.mu.Unlock()
	a.m.sync() // remembers them
	a.dp.mu.Lock()
	a.dp.down["eth2"] = true
	a.dp.macs[200] = nil // the kernel forgets them with the link
	a.dp.mu.Unlock()
	a.m.sync()
	for _, pe := range pes[1:] {
		ldpWait(t, "MAC withdrawal at "+pe.m.rid.String(), func() bool {
			pe.m.sync()
			pe.dp.mu.Lock()
			defer pe.dp.mu.Unlock()
			return slices.Contains(pe.dp.flushes, "bd200 keep= [02:00:00:00:00:01 02:00:00:00:00:02]")
		})
	}
}

type fakeAlloc struct{ next uint32 }

func (f *fakeAlloc) AllocLabels(n int) (uint32, bool) {
	b := f.next
	f.next += uint32(n)
	return b, true
}
func (f *fakeAlloc) FreeLabels(uint32, int) {}

func vplsRemoteRoute(rd string, ve, vbo, vbs uint16, base uint32, nh string, comms ...uint64) (nlri, *vplsRemote) {
	r := &vplsRoute{VEID: ve, VBO: vbo, VBS: vbs, LabelBase: base}
	r.RD, _ = parseRD(rd)
	n, _ := r.nlri()
	return n, &vplsRemote{r: r, nh: netip.MustParseAddr(nh), comms: comms}
}

// BGP signalling (RFC 4761): label blocks and the labels they give.
func TestL2VPNBGPSignalling(t *testing.T) {
	cfg := &Config{BGP: &BGPConfig{ASN: 65000}, MPLS: &MPLSConfig{Interfaces: []string{"eth0"}}, routerID: netip.MustParseAddr("10.0.0.1"),
		L2VPN: &L2VPNConfig{VFIs: []VFIConfig{{Name: "V", VPNID: 300, Autodiscovery: "bgp", VEID: 1}},
			BridgeDomains: []BridgeDomainConfig{{ID: 300, VFI: "V"}}}}
	m := newL2VPN(cfg, nil, nil, nil, newFakeL2DP(), slog.Default())
	m.alloc = &fakeAlloc{next: 1000}
	rt := routeTarget(65000, 300)
	l2 := layer2Info(false, 1500)
	remote := map[nlri]*vplsRemote{}
	add := func(n nlri, r *vplsRemote) { remote[n] = r }
	add(vplsRemoteRoute("65000:300", 2, 1, 10, 5000, "10.0.0.2", rt, l2))
	// a remote VE outside our first block, whose own block covers us
	add(vplsRemoteRoute("65000:300", 15, 1, 10, 6000, "10.0.0.3", rt, l2))
	// another VPN: ignored
	add(vplsRemoteRoute("65000:999", 3, 1, 10, 7000, "10.0.0.4", routeTarget(65000, 999), l2))
	m.mu.Lock()
	pws, routes := m.want(remote)
	m.mu.Unlock()
	if len(pws) != 2 {
		t.Fatalf("pseudowires %v", pws)
	}
	p2, p15 := pws["vfi:V:ve2"], pws["vfi:V:ve15"]
	// our blocks: VBO 1 at 1000 (VE 1-10), VBO 11 at 1010 (VE 11-20)
	if p2.Reason != "" || p2.remoteLabel != 5000 || p2.localLabel != 1001 || p2.Peer.String() != "10.0.0.2" {
		t.Errorf("ve2 %+v", p2)
	}
	if p15.Reason != "" || p15.remoteLabel != 6000 || p15.localLabel != 1014 {
		t.Errorf("ve15 %+v", p15)
	}
	if len(routes) != 2 {
		t.Fatalf("routes %d", len(routes))
	}
	for n, r := range routes {
		vr, _ := decodeVPLSKey(n.EVPN, r.extra)
		if vr.VEID != 1 || vr.VBS != 10 || (vr.VBO == 1) != (vr.LabelBase == 1000) || r.attrs.NextHop != m.rid {
			t.Errorf("route %+v", vr)
		}
		if !slices.Contains(r.attrs.ExtCommunities, rt) || !slices.Contains(r.attrs.ExtCommunities, l2) {
			t.Errorf("communities %x", r.attrs.ExtCommunities)
		}
	}

	// a remote block that does not cover us yet; a VE ID collision; mismatches
	remote = map[nlri]*vplsRemote{}
	add(vplsRemoteRoute("65000:300", 25, 21, 10, 8000, "10.0.0.5", rt, l2))
	add(vplsRemoteRoute("65000:300", 1, 1, 10, 9000, "10.0.0.6", rt, l2))
	add(vplsRemoteRoute("65000:300", 4, 1, 10, 9100, "10.0.0.7", rt, layer2Info(true, 1500)))
	add(vplsRemoteRoute("65000:300", 5, 1, 10, 9200, "10.0.0.8", rt, layer2Info(false, 9000)))
	m.mu.Lock()
	pws, _ = m.want(remote)
	m.mu.Unlock()
	for id, want := range map[string]string{"vfi:V:ve25": "waiting for a label block covering VE 1", "vfi:V:ve1": "VE ID collision",
		"vfi:V:ve4": "control word mismatch", "vfi:V:ve5": "MTU mismatch: local 1500, remote 9000"} {
		if p := pws[id]; p == nil || !strings.Contains(p.Reason, want) {
			t.Errorf("%s: %+v, want %q", id, p, want)
		}
	}
	if m.blocks["V"][len(m.blocks["V"])-1].VBO != 21 {
		t.Errorf("no block for VE 25: %+v", m.blocks["V"])
	}
}

// BGP auto-discovery with LDP signalling (RFC 6074): an AD route per PE, and
// FEC 129 pseudowires to the PEs found.
func TestL2VPNBGPAD(t *testing.T) {
	cfg := &Config{BGP: &BGPConfig{ASN: 65000}, MPLS: &MPLSConfig{Interfaces: []string{"eth0"}}, routerID: netip.MustParseAddr("10.0.0.1"),
		L2VPN: &L2VPNConfig{VFIs: []VFIConfig{{Name: "V", VPNID: 400, Autodiscovery: "ldp"}},
			BridgeDomains: []BridgeDomainConfig{{ID: 400, VFI: "V"}}}}
	m := newL2VPN(cfg, nil, nil, nil, newFakeL2DP(), slog.Default())
	rt := routeTarget(65000, 400)
	ad := func(pe string, comms ...uint64) (nlri, *vplsRemote) {
		r := &vplsRoute{PE: netip.MustParseAddr(pe)}
		r.RD, _ = parseRD("65000:400")
		n, _ := r.nlri()
		return n, &vplsRemote{r: r, nh: r.PE, comms: comms}
	}
	remote := map[nlri]*vplsRemote{}
	n, r := ad("10.0.0.2", rt, l2vpnIDComm(rt))
	remote[n] = r
	n, r = ad("10.0.0.3", routeTarget(65000, 1))
	remote[n] = r
	m.mu.Lock()
	pws, routes := m.want(remote)
	m.mu.Unlock()
	if len(pws) != 1 {
		t.Fatalf("%v", pws)
	}
	p := pws["vfi:V:10.0.0.2"]
	f := p.spec.FEC
	if p.Signal != "ldp-129" || !f.Gen || f.AGIType != 1 || fmt.Sprintf("%x", f.AGI) != "000afde800000190" ||
		f.SAII.String() != "10.0.0.1" || f.TAII.String() != "10.0.0.2" || p.spec.GenParams.MTU != 1500 {
		t.Errorf("%+v %s", p, f.String())
	}
	if len(routes) != 1 {
		t.Fatal(routes)
	}
	for n, r := range routes {
		vr, _ := decodeVPLSKey(n.EVPN, r.extra)
		if !vr.ad() || vr.PE != m.rid || vr.RD.String() != "65000:400" {
			t.Errorf("%+v", vr)
		}
		if id, ok := l2vpnIDOf(r.attrs.ExtCommunities); !ok || id != rt {
			t.Errorf("vpls-id %x", r.attrs.ExtCommunities)
		}
	}
}

// setTransport replaces the transport lookup of a running manager (between passes).
func (l *L2VPN) setTransport(f func(netip.Addr) []PathNH) {
	l.syncMu.Lock()
	l.transport = f
	l.syncMu.Unlock()
}

// A port that is deleted and made again is a new device: what was attached to the old one, a
// cross-connect or the membership in a bridge domain, is set again.
func TestL2VPNPortRecreated(t *testing.T) {
	t.Parallel()
	dp := newFakeL2DP()
	dp.index = map[string]int{"eth1": 5, "eth2": 6}
	cfg := &Config{L2VPN: &L2VPNConfig{Xconnects: []XconnectConfig{{Interface: "eth1", Peer: "192.0.2.2", VCID: 100}},
		BridgeDomains: []BridgeDomainConfig{{ID: 10, Interfaces: []string{"eth2"}}}}}
	l := newL2VPN(cfg, nil, nil, nil, dp, slog.New(slog.DiscardHandler))
	set := func(what string, want bool) {
		t.Helper()
		l.sync()
		_, xc := dp.xc["eth1"]
		if _, bd := dp.bridges[10]; xc != want || bd != want {
			t.Errorf("%s: cross-connect set %v, bridge domain set %v, want %v", what, xc, bd, want)
		}
		clear(dp.xc)
		clear(dp.bridges)
	}
	set("at the start", true)
	set("nothing changed", false)
	dp.index = map[string]int{} // both ports are gone
	set("without the ports", false)
	dp.index = map[string]int{"eth1": 15, "eth2": 16}
	set("the ports are back", true)
	set("nothing changed again", false)
}

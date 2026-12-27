package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The L2VPN manager: from the configuration, the VPLS routes BGP selected and
// the pseudowire states LDP reports, it works out which pseudowires exist, their
// labels and transport, and programs the dataplane (l2vpn_dp.go). Each pass of
// sync computes everything again from those inputs, so a missed event costs at
// most the next pass (every few seconds).
//
// Signalling per kind of pseudowire:
//
//	xconnect                LDP FEC 128 (PW ID = VC ID)
//	vfi, manual members     LDP FEC 128 (PW ID = VPN ID), RFC 4762
//	vfi, autodiscovery ldp  BGP auto-discovery (RFC 6074) + LDP FEC 129
//	vfi, autodiscovery bgp  BGP label blocks (RFC 4761)
//	encapsulation l2tpv3    L2TPv3 control connections (l2tp_run.go), or none
//
// Lock order: L2VPN.mu is never held while calling LDP, BGP or the RIB, except
// that BGP calls onVPLS with its own lock held, which only takes remoteMu.
type L2VPN struct {
	log *slog.Logger
	ldp *LDP
	bgp *BGP
	rib *MainRIB
	dp  l2Dataplane
	// transport finds the labelled paths to a PE; alloc hands out VPLS label
	// blocks. The RIB and LDP, replaced in tests.
	transport func(netip.Addr) []PathNH
	alloc     labelAllocator
	// l2tp signals the L2TPv3 pseudowires; localAddr finds their local address
	l2tp      *l2tpRunner
	localAddr func(ifname string) (a netip.Addr, problem string)

	syncMu      sync.Mutex // one sync at a time
	mu          sync.Mutex
	cfg         *L2VPNConfig
	asn         uint32
	ifMTU       map[string]int // configured interface MTUs: a pw-ether's is its pseudowire's
	ifVRF       map[string]string
	host        string
	rid         netip.Addr
	core        []string
	pws         map[string]*l2pw // by l2pw.ID
	names       map[string]bool  // device names in use
	blocks      map[string][]*vplsBlock
	local       map[nlri]localRoute  // VPLS routes we originate, as last given to BGP
	acMACs      map[string][][6]byte // MACs learned on each attachment circuit, last pass
	acUp        map[string]bool
	acIdx       map[string]int // the device each attachment circuit was last seen as
	homes       *vppL2Homes    // what VPP carries
	bridges     map[int]l2BridgePlan
	xcs         map[string]string
	coreSet     bool
	coreApplied []string
	lastSync    time.Time
	errs        map[string]string // dataplane errors, by object

	gates   *bdGates     // what EVPN has in the same bridge domains (evpn_multisite_gate.go)
	foreign map[int]bool // bridge domains whose bridge EVPN makes

	remoteMu sync.Mutex
	remote   map[nlri]*vplsRemote // best VPLS paths from BGP

	kick  chan struct{}
	syncs atomic.Int64 // passes made, for tests
}

type labelAllocator interface {
	AllocLabels(n int) (uint32, bool)
	FreeLabels(base uint32, n int)
}

// vplsRemote is a VPLS route BGP selected.
type vplsRemote struct {
	r       *vplsRoute
	nh      netip.Addr
	comms   []uint64
	ours    bool
	learned time.Time
}

// vplsBlock is one label block we advertise for a VFI (BGP signalling).
type vplsBlock struct {
	VBO, VBS uint16
	Base     uint32
}

// l2pw is one pseudowire.
type l2pw struct {
	ID     string // "xc:<ac>", "vfi:<name>:<peer>" or "vfi:<name>:ve<id>"
	Name   string // devices <Name>o and <Name>i; for a pw-ether interface, the interface
	vpp    bool   // VPP carries it
	local  bool   // ends in the router: an xconnect on a pw-ether interface
	Kind   string // xconnect or vfi
	Owner  string // the attachment circuit or VFI
	Bridge int
	Peer   netip.Addr
	Signal string // ldp-128, ldp-129 or bgp
	VCID   uint32
	MTU    int

	spec  PWSpec // LDP
	ldpID string

	// BGP signalling
	RemoteVE    uint16
	localLabel  uint32
	remoteLabel uint32
	cw          bool

	// result of the last sync
	Up          bool
	Reason      string
	Since       time.Time
	CW          bool
	LocalLabel  uint32
	RemoteLabel uint32
	Transport   []uint32
	OutIf       string
	outIdx      int
	NextHop     netip.Addr
	Remote      PWState
	plan        l2PWPlan
	planned     bool
	lost        time.Time // since when it has no path and keeps the last one (keepPath)
	pushVLAN    uint16
	l2tp        *l2pwL2TP // nil: MPLS (l2tp_run.go)
}

func newL2VPN(cfg *Config, ldp *LDP, bgp *BGP, rib *MainRIB, dp l2Dataplane, log *slog.Logger) *L2VPN {
	l := &L2VPN{log: log, ldp: ldp, bgp: bgp, rib: rib, dp: dp,
		pws: map[string]*l2pw{}, names: map[string]bool{}, blocks: map[string][]*vplsBlock{},
		local: map[nlri]localRoute{}, acUp: map[string]bool{}, acIdx: map[string]int{}, bridges: map[int]l2BridgePlan{}, xcs: map[string]string{},
		errs: map[string]string{}, remote: map[nlri]*vplsRemote{}, kick: make(chan struct{}, 1), localAddr: localIPv4, gates: newBDGates()}
	l.l2tp = newL2TPRunner(log, l.Kick)
	if rib != nil {
		l.transport = rib.LiveTransport
	}
	if ldp != nil {
		l.alloc = ldp
	}
	l.configure(cfg)
	return l
}

// configure takes a new configuration; the next sync applies it.
func (l *L2VPN) configure(cfg *Config) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cfg = cfg.pseudowires()
	if l.cfg == nil {
		l.cfg = &L2VPNConfig{}
	}
	l.homes = cfg.vppL2Homes()
	l.foreign = map[int]bool{}
	for _, b := range l.cfg.BridgeDomains {
		if cfg.evpnBridge(b.ID) {
			l.foreign[b.ID] = true
		}
	}
	l.asn = 0
	if cfg.BGP != nil {
		l.asn = cfg.BGP.ASN
	}
	l.rid = l.cfg.routerIDOf(cfg)
	l.host = l2tpHostname(cfg)
	l.ifMTU, l.ifVRF = map[string]int{}, map[string]string{}
	for _, k := range l.cfg.Classes {
		if v := cfg.vrfOf(k.LocalInterface); k.LocalInterface != "" && v != "" {
			l.ifVRF[k.LocalInterface] = v
		}
	}
	for _, ic := range cfg.Interfaces {
		if ic.MTU != 0 {
			l.ifMTU[ic.Name] = ic.MTU
		}
	}
	l.core, l.coreSet = nil, false
	if cfg.MPLS != nil {
		l.core = slices.Clone(cfg.MPLS.Interfaces)
	}
	l.Kick()
}

// Kick asks for a sync soon.
func (l *L2VPN) Kick() {
	select {
	case l.kick <- struct{}{}:
	default:
	}
}

// onVPLS is BGP's hook. BGP's lock is held: only record and wake.
func (l *L2VPN) onVPLS(n nlri, best *bgpPath) {
	l.remoteMu.Lock()
	if best == nil {
		delete(l.remote, n)
	} else if r, err := decodeVPLSKey(n.EVPN, best.extra); err == nil {
		l.remote[n] = &vplsRemote{r: r, nh: best.Attrs.NextHop.Unmap(), comms: slices.Clone(best.Attrs.ExtCommunities),
			ours: best.src == nil, learned: time.Now()}
	}
	l.remoteMu.Unlock()
	l.Kick()
}

// Run syncs on every change until ctx ends, then removes what it created.
func (l *L2VPN) Run(ctx context.Context) error {
	var ribCh <-chan struct{}
	if l.rib != nil {
		ribCh = l.rib.Subscribe()
		defer l.rib.Unsubscribe(ribCh)
	}
	var pwCh <-chan struct{}
	if l.ldp != nil {
		pwCh = l.ldp.PWNotify()
	}
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	l2tpDone := make(chan struct{})
	go func() { defer close(l2tpDone); l.l2tp.Run(ctx) }()
	defer func() { <-l2tpDone }()
	l.sync()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-l.kick:
		case <-ribCh:
		case <-pwCh:
		case <-t.C:
		}
		l.sync()
	}
}

// Stop withdraws everything: routes, pseudowires and dataplane state.
func (l *L2VPN) Stop() {
	defer l.gates.attach(nil)
	l.l2tp.Close()
	if l.bgp != nil {
		l.mu.Lock()
		local := l.local
		l.local = map[nlri]localRoute{}
		l.mu.Unlock()
		for n := range local {
			l.bgp.RemoveLocal(n)
		}
	}
	if l.ldp != nil {
		l.ldp.SetPseudowires(nil)
	}
	if l.alloc != nil {
		l.mu.Lock()
		for _, bs := range l.blocks {
			for _, b := range bs {
				l.alloc.FreeLabels(b.Base, int(b.VBS))
			}
		}
		l.blocks = map[string][]*vplsBlock{}
		l.mu.Unlock()
	}
	if l.dp != nil {
		l.dp.Close()
	}
}

// ---------------------------------------------------------------- desired state

func (l *L2VPN) devName(id string) string {
	if p := l.pws[id]; p != nil {
		return p.Name
	}
	for n := 0; ; n++ {
		name := "l2pw" + strconv.Itoa(n)
		if !l.names[name] {
			l.names[name] = true
			return name
		}
	}
}

// vlanOf returns the VLAN ID of a dot1q subinterface name (eth0.100), or 0.
func vlanOf(ifname string) uint16 {
	_, v, ok := strings.Cut(ifname, ".")
	if !ok {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 4094 {
		return 0
	}
	return uint16(n)
}

func pwTypeOf(class PWClassConfig) uint16 {
	if class.VCType == "vlan" {
		return pwTypeEthVLAN
	}
	return pwTypeEth
}

func cwMode(s string) string {
	switch s {
	case "include":
		return pwCWInclude
	case "exclude":
		return pwCWExclude
	}
	return pwCWAuto
}

// want computes the pseudowires the configuration and BGP call for. Caller
// holds mu.
func (l *L2VPN) want(remote map[nlri]*vplsRemote) (map[string]*l2pw, map[nlri]localRoute) {
	out := map[string]*l2pw{}
	routes := map[nlri]localRoute{}
	add := func(p *l2pw) {
		switch old := l.pws[p.ID]; {
		case p.local:
			p.Name = p.Owner
		case old != nil && !old.local:
			p.Name = old.Name
		default:
			p.Name = l.devName(p.ID)
		}
		out[p.ID] = p
	}
	ldpSpec := func(p *l2pw, class PWClassConfig, fec pwFEC, mtu int) {
		fec.Type = pwTypeOf(class)
		p.spec = PWSpec{Peer: p.Peer, CW: cwMode(class.ControlWord), NoStatusTLV: class.NoStatusTLV}
		if p.vpp {
			p.spec.CW = pwCWExclude // VPP cannot add one
		}
		params := pwParams{MTU: uint16(mtu)}
		if fec.Gen {
			p.spec.GenParams = params
		} else {
			fec.Params = params
		}
		p.spec.FEC = fec
		p.ldpID = pwID(p.Peer, &p.spec.FEC)
	}
	for _, x := range l.cfg.Xconnects {
		class := l.cfg.class(x.Class)
		p := &l2pw{ID: "xc:" + x.Interface, Kind: "xconnect", Owner: x.Interface, Peer: netip.MustParseAddr(x.Peer),
			Signal: "ldp-128", VCID: x.VCID, MTU: x.mtu(), vpp: l.homes.ac(x.Interface)}
		if x.Encap == "l2tpv3" {
			l.setL2TP(p, class, x.Manual)
		} else {
			ldpSpec(p, class, pwFEC{ID: x.VCID, HasID: true}, p.MTU)
		}
		if p.spec.FEC.Type == pwTypeEthVLAN {
			p.pushVLAN = vlanOf(x.Interface)
		}
		if isPWEther(x.Interface) {
			p.local = true
			if x.MTU == 0 && l.ifMTU[x.Interface] != 0 {
				p.MTU = l.ifMTU[x.Interface]
				if !p.isL2TP() {
					ldpSpec(p, class, pwFEC{ID: x.VCID, HasID: true}, p.MTU)
				}
			}
		}
		add(p)
	}
	for i := range l.cfg.VFIs {
		v := &l.cfg.VFIs[i]
		if l.cfg.incomplete(v, l.asn != 0) != "" {
			continue
		}
		bd := l.cfg.bridgeOf(v.Name)
		bridge := 0
		if bd != nil {
			bridge = bd.ID
		}
		for _, m := range v.Members {
			class := l.cfg.class(m.Class)
			if class.ControlWord == "" {
				class.ControlWord = v.ControlWord
			}
			peer := netip.MustParseAddr(m.Peer)
			p := &l2pw{ID: "vfi:" + v.Name + ":" + m.Peer, Kind: "vfi", Owner: v.Name, Bridge: bridge, Peer: peer,
				Signal: "ldp-128", VCID: v.VPNID, MTU: v.mtu(), vpp: l.homes.bd(bridge)}
			if m.Encap == "l2tpv3" {
				l.setL2TP(p, class, nil)
			} else {
				ldpSpec(p, class, pwFEC{ID: v.VPNID, HasID: true}, p.MTU)
			}
			add(p)
		}
		switch v.Autodiscovery {
		case "ldp":
			l.wantAD(v, bridge, remote, routes, func(p *l2pw, agi []byte) {
				class := PWClassConfig{ControlWord: v.ControlWord}
				ldpSpec(p, class, pwFEC{Gen: true, AGIType: 1, AGI: agi, SAII: aiiAddr(l.rid), TAII: aiiAddr(p.Peer)}, p.MTU)
				add(p)
			})
		case "bgp":
			l.wantBGP(v, bridge, remote, routes, add)
		}
	}
	return out, routes
}

// snapshotACMACs records the MACs learned on each attachment circuit of a bridge
// domain that sends MAC withdrawals, for the withdrawal sent when it fails.
func (l *L2VPN) snapshotACMACs() {
	snap := map[string][][6]byte{}
	for _, b := range l.cfg.BridgeDomains {
		if b.NoMACWithdraw || b.VFI == "" || len(b.Interfaces) == 0 {
			continue
		}
		macs, err := l.dp.MACs(b.ID)
		if err != nil {
			continue
		}
		for _, m := range macs {
			hw, err := net.ParseMAC(m.MAC)
			if m.Local || err != nil || len(hw) != 6 || !slices.Contains(b.Interfaces, m.Port) {
				continue
			}
			snap[m.Port] = append(snap[m.Port], [6]byte(hw))
		}
	}
	l.acMACs = snap
}

// localRoute is a VPLS route we originate.
type localRoute struct {
	attrs *pathAttrs
	extra []byte
}

func (r localRoute) equal(o localRoute) bool {
	return bytes.Equal(r.extra, o.extra) && reflect.DeepEqual(r.attrs, o.attrs)
}

func (l *L2VPN) importRTs(v *VFIConfig) (imp, exp []uint64) {
	i, e := v.rts(l.asn)
	imp, _ = parseRTs(i)
	exp, _ = parseRTs(e)
	return
}

func vplsHasRT(comms, rts []uint64) bool {
	for _, c := range comms {
		if isRouteTarget(c) && slices.Contains(rts, c) {
			return true
		}
	}
	return false
}

// wantAD originates the RFC 6074 route of a VFI and finds its remote PEs.
func (l *L2VPN) wantAD(v *VFIConfig, bridge int, remote map[nlri]*vplsRemote, routes map[nlri]localRoute, add func(*l2pw, []byte)) {
	rd, _ := parseRD(v.rd(l.asn))
	imp, exp := l.importRTs(v)
	id, _ := parseRouteTarget(v.vplsID(l.asn))
	r := &vplsRoute{RD: rd, PE: l.rid}
	n, _ := r.nlri()
	routes[n] = localRoute{attrs: &pathAttrs{Origin: originIGP, NextHop: l.rid,
		ExtCommunities: append(slices.Clone(exp), l2vpnIDComm(id))}}
	peers := map[netip.Addr]bool{}
	for _, x := range remote {
		if x.ours || !x.r.ad() || x.r.PE == l.rid || !vplsHasRT(x.comms, imp) {
			continue
		}
		peers[x.r.PE] = true
	}
	for pe := range peers {
		p := &l2pw{ID: "vfi:" + v.Name + ":" + pe.String(), Kind: "vfi", Owner: v.Name, Bridge: bridge, Peer: pe,
			Signal: "ldp-129", VCID: v.VPNID, MTU: v.mtu(), vpp: l.homes.bd(bridge)}
		add(p, vplsAGI(id))
	}
}

// wantBGP originates the label blocks of a VFI (RFC 4761) and works out the
// pseudowire to each remote VE.
func (l *L2VPN) wantBGP(v *VFIConfig, bridge int, remote map[nlri]*vplsRemote, routes map[nlri]localRoute, add func(*l2pw)) {
	rd, _ := parseRD(v.rd(l.asn))
	imp, exp := l.importRTs(v)
	cw := v.ControlWord == "include"
	size := v.veRange()
	// remote VEs: every block of every matching route
	type ve struct {
		pe     netip.Addr
		blocks []*vplsRoute
		cw     bool
		mtu    int
		hasL2  bool
		encap  uint8
		dupPEs map[netip.Addr]bool
	}
	ves := map[uint16]*ve{}
	for _, x := range remote {
		if x.ours || x.r.ad() || !vplsHasRT(x.comms, imp) {
			continue
		}
		e := ves[x.r.VEID]
		if e == nil {
			e = &ve{pe: x.nh, dupPEs: map[netip.Addr]bool{}}
			ves[x.r.VEID] = e
		}
		e.dupPEs[x.nh] = true
		if x.nh.Less(e.pe) {
			e.pe = x.nh
		}
		e.blocks = append(e.blocks, x.r)
		if enc, c, m, ok := parseLayer2Info(x.comms); ok {
			e.hasL2, e.encap, e.cw, e.mtu = true, enc, c, m
		}
	}
	// our blocks: the one holding our own VE ID, and one for each remote VE
	needVBO := func(id uint16) uint16 { return (id-1)/size*size + 1 }
	need := map[uint16]bool{needVBO(v.VEID): true}
	for id := range ves {
		if id != v.VEID && id != 0 {
			need[needVBO(id)] = true
		}
	}
	have := l.blocks[v.Name]
	var keep []*vplsBlock
	for _, b := range have {
		if need[b.VBO] && b.VBS == size {
			keep = append(keep, b)
			delete(need, b.VBO)
		} else if l.alloc != nil {
			l.alloc.FreeLabels(b.Base, int(b.VBS))
		}
	}
	for _, vbo := range slices.Sorted(maps.Keys(need)) {
		if l.alloc == nil {
			break
		}
		base, ok := l.alloc.AllocLabels(int(size))
		if !ok {
			l.log.Warn("l2vpn: out of labels for a VPLS label block", "vfi", v.Name)
			continue
		}
		keep = append(keep, &vplsBlock{VBO: vbo, VBS: size, Base: base})
	}
	sort.Slice(keep, func(i, j int) bool { return keep[i].VBO < keep[j].VBO })
	l.blocks[v.Name] = keep
	for _, b := range keep {
		r := &vplsRoute{RD: rd, VEID: v.VEID, VBO: b.VBO, VBS: b.VBS, LabelBase: b.Base}
		n, extra := r.nlri()
		routes[n] = localRoute{extra: extra, attrs: &pathAttrs{Origin: originIGP, NextHop: l.rid,
			ExtCommunities: append(slices.Clone(exp), layer2Info(cw, v.mtu()))}}
	}
	for id, e := range ves {
		p := &l2pw{ID: fmt.Sprintf("vfi:%s:ve%d", v.Name, id), Kind: "vfi", Owner: v.Name, Bridge: bridge, Peer: e.pe,
			Signal: "bgp", VCID: v.VPNID, MTU: v.mtu(), RemoteVE: id, cw: cw, vpp: l.homes.bd(bridge)}
		switch {
		case id == v.VEID:
			p.Reason = "VE ID collision: " + e.pe.String() + " uses our VE ID"
		case len(e.dupPEs) > 1:
			p.Reason = "VE ID used by more than one PE"
		case e.hasL2 && e.encap != l2infoVPLS && e.encap != 0:
			p.Reason = fmt.Sprintf("remote encapsulation type %d is not VPLS", e.encap)
		case e.hasL2 && e.cw != cw:
			p.Reason = fmt.Sprintf("control word mismatch: local %s, remote %s", pwOnOff(cw), pwOnOff(e.cw))
		case e.hasL2 && e.mtu != 0 && e.mtu != v.mtu():
			p.Reason = fmt.Sprintf("MTU mismatch: local %d, remote %d", v.mtu(), e.mtu)
		}
		for _, b := range keep {
			if id >= b.VBO && uint32(id) < uint32(b.VBO)+uint32(b.VBS) {
				p.localLabel = b.Base + uint32(id-b.VBO)
			}
		}
		for _, r := range e.blocks {
			if r.covers(v.VEID) {
				p.remoteLabel = r.labelFor(v.VEID)
			}
		}
		if p.Reason == "" && p.remoteLabel == 0 {
			p.Reason = fmt.Sprintf("waiting for a label block covering VE %d", v.VEID)
		}
		if p.Reason == "" && p.localLabel == 0 {
			p.Reason = "no local label block"
		}
		add(p)
	}
}

// ---------------------------------------------------------------- sync

func (l *L2VPN) sync() {
	l.syncMu.Lock()
	defer l.syncMu.Unlock()
	l.syncs.Add(1)
	l.remoteMu.Lock()
	remote := make(map[nlri]*vplsRemote, len(l.remote))
	for n, x := range l.remote {
		remote[n] = x
	}
	l.remoteMu.Unlock()
	gates, ready := l.gates.view(), map[int]map[netip.Addr]bool{}
	defer func() {
		for id := range gates {
			for _, p := range l.pws {
				if p.Bridge == id && l.errs["pw "+p.ID] != "" {
					delete(gates, id) // it may still forward
					break
				}
			}
		}
		l.gates.done(gates, ready)
	}()

	l.mu.Lock()
	// attachment circuits
	acs := map[string]bool{}
	for _, x := range l.cfg.Xconnects {
		acs[x.Interface] = true
	}
	for _, b := range l.cfg.BridgeDomains {
		for _, n := range b.Interfaces {
			acs[n] = true
		}
	}
	var wentDown []string
	moved := map[string]bool{}
	for n := range acs {
		up := l.dp.ACUp(n)
		if was, ok := l.acUp[n]; ok && was && !up {
			wentDown = append(wentDown, n)
		}
		l.acUp[n] = up
		// a port that was deleted and made again is another device, with nothing of ours on it
		if i := l.dp.ACIndex(n); i != 0 {
			if was, ok := l.acIdx[n]; ok && was != i {
				moved[n] = true
				l.log.Info("l2vpn: the attachment circuit is a new device", "interface", n)
			}
			l.acIdx[n] = i
		}
	}
	for n := range l.acUp {
		if !acs[n] {
			delete(l.acUp, n)
			delete(l.acIdx, n)
		}
	}
	want, routes := l.want(remote)
	specs := map[string]PWSpec{}
	for _, p := range want {
		if !p.isLDP() {
			continue
		}
		if p.Kind == "xconnect" && !l.acUp[p.Owner] {
			p.spec.Status = pwStatusACRxFault | pwStatusACTxFault
		}
		if p.Kind == "vfi" && gates[p.Bridge].why(p.Peer) != "" {
			p.spec.Status = pwStatusNotForwarding
		}
		specs[p.ldpID] = p.spec
	}
	l2tpWants, l2tpReserved := l.l2tpWants(want)
	rid, host := l.rid, l.host
	oldLocal := l.local
	l.local = routes
	l.mu.Unlock()

	// signalling, without our lock
	if l.ldp != nil {
		l.ldp.SetPseudowires(specs)
	}
	l.l2tp.Set(l2tpWants, l2tpReserved, rid, host)
	l2tpStates, l2tpErrs := l.l2tp.States()
	if l.bgp != nil {
		// only what changed: setting a route makes BGP select and advertise
		// it again and call onVPLS, which would start another pass
		for n, r := range routes {
			if old, ok := oldLocal[n]; !ok || !old.equal(r) {
				l.bgp.SetLocal(n, r.attrs, r.extra)
			}
		}
		for n := range oldLocal {
			if _, ok := routes[n]; !ok {
				l.bgp.RemoveLocal(n)
			}
		}
	}
	var states map[string]PWState
	if l.ldp != nil {
		states = l.ldp.PWStates()
	}
	transport := map[netip.Addr][]PathNH{}
	for _, p := range want {
		if _, ok := transport[p.Peer]; !ok && l.transport != nil && !p.isL2TP() {
			transport[p.Peer] = l.transport(p.Peer)
		}
	}
	var flushes []MACFlush
	if l.ldp != nil {
		flushes = l.ldp.TakeMACFlushes()
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	// cross-connects that go or change are undone before their pseudowire is
	xcs := map[string]string{}
	for _, x := range l.cfg.Xconnects {
		if p := want["xc:"+x.Interface]; p != nil && !p.local { // a pw-ether needs none
			xcs[x.Interface] = p.Name
		}
	}
	for ac, pw := range l.xcs {
		if xcs[ac] != pw {
			_ = l.dp.DelXconnect(ac)
			delete(l.xcs, ac)
		}
	}
	// pseudowires
	for id, old := range l.pws {
		if _, ok := want[id]; !ok {
			if err := l.dp.DelPW(old.Name); err != nil {
				l.log.Warn("l2vpn: remove pseudowire", "pw", id, "err", err)
			}
			delete(l.names, old.Name)
		}
	}
	for id, p := range want {
		old := l.pws[id]
		if p.isL2TP() {
			l.resolveL2TP(p, l2tpStates, l2tpErrs)
		} else {
			l.resolve(p, states, transport[p.Peer])
			l.keepPath(p, old, now)
		}
		if p.Kind == "vfi" && p.Bridge != 0 {
			why := gates[p.Bridge].why(p.Peer)
			if !gates[p.Bridge].pes[p.Peer] {
				if ready[p.Bridge] == nil {
					ready[p.Bridge] = map[netip.Addr]bool{}
				}
				ready[p.Bridge][p.Peer] = p.lost.IsZero() && (p.Up || why != "" && p.RemoteLabel != 0 && p.outIdx != 0)
			}
			if why != "" {
				p.Up, p.Reason = false, why
			}
		}
		if old != nil {
			p.planned, p.plan = old.planned, old.plan
			p.Since = old.Since
			if old.Up != p.Up {
				p.Since = now
			}
			if p.Up && !old.Up && p.isLDP() && old.Reason == (bdGate{closed: true}).why(p.Peer) {
				// this gateway has taken over: what the peer knows of the other one is wrong
				// (an empty list: all but those learned from here, RFC 4762 section 6.1.1)
				go l.ldp.SendMACWithdraw(p.ldpID, nil)
			}
		} else {
			p.Since = now
		}
		plan := l.planPW(p)
		if !p.planned || !planEqual(plan, p.plan) {
			if err := l.dp.SetPW(plan); err != nil {
				l.errs["pw "+id] = err.Error()
				l.log.Warn("l2vpn: program pseudowire", "pw", id, "err", err)
			} else {
				delete(l.errs, "pw "+id)
				p.plan, p.planned = plan, true
			}
		}
		if old != nil && old.Up != p.Up {
			l.log.Info("l2vpn: pseudowire "+map[bool]string{true: "up", false: "down"}[p.Up], "pw", id, "peer", p.Peer, "reason", p.Reason)
		}
	}
	l.pws = want
	// bridge domains
	bds := map[int]l2BridgePlan{}
	for _, b := range l.cfg.BridgeDomains {
		if l.foreign[b.ID] {
			continue
		}
		bds[b.ID] = l2BridgePlan{VPP: l.homes.bd(b.ID), ID: b.ID, Interfaces: slices.Clone(b.Interfaces), Aging: b.aging()}
	}
	for id := range l.bridges {
		if _, ok := bds[id]; !ok {
			if err := l.dp.DelBridge(id); err != nil {
				l.log.Warn("l2vpn: remove bridge-domain", "id", id, "err", err)
			}
		}
	}
	for id, b := range bds {
		again := slices.ContainsFunc(b.Interfaces, func(n string) bool { return moved[n] })
		if old, ok := l.bridges[id]; ok && !again && old.VPP == b.VPP && old.Aging == b.Aging && slices.Equal(old.Interfaces, b.Interfaces) {
			continue
		}
		if err := l.dp.SetBridge(b); err != nil {
			l.errs[fmt.Sprintf("bridge-domain %d", id)] = err.Error()
			l.log.Warn("l2vpn: program bridge-domain", "id", id, "err", err)
			delete(bds, id) // try again next time
		} else {
			delete(l.errs, fmt.Sprintf("bridge-domain %d", id))
		}
	}
	l.bridges = bds
	// cross-connects
	for ac, pw := range xcs {
		if l.xcs[ac] == pw && !moved[ac] {
			continue
		}
		if err := l.dp.SetXconnect(ac, pw); err != nil {
			l.errs["xconnect "+ac] = err.Error()
			l.log.Warn("l2vpn: cross-connect", "interface", ac, "err", err)
			delete(xcs, ac)
		} else {
			delete(l.errs, "xconnect "+ac)
		}
	}
	l.xcs = xcs
	core := l.core
	if !slices.ContainsFunc(slices.Collect(maps.Values(l.pws)), func(p *l2pw) bool { return !p.isL2TP() }) {
		core = nil // no pseudowires over MPLS: leave the core interfaces alone
	}
	// SetCore is idempotent and cheap, so it runs on every pass while there
	// are pseudowires: a VLAN subinterface created on a core interface later
	// moves its decapsulation from XDP to tc. A failure is logged when it
	// changes, not on every pass.
	if len(core) > 0 || !l.coreSet || !slices.Equal(core, l.coreApplied) {
		if err := l.dp.SetCore(core); err != nil {
			if l.errs["core"] != err.Error() {
				l.log.Warn("l2vpn: decapsulation on core interfaces", "err", err)
			}
			l.errs["core"] = err.Error()
		} else {
			delete(l.errs, "core")
		}
		l.coreSet, l.coreApplied = true, slices.Clone(core)
	}
	// MAC withdrawal received (RFC 4762 section 6.1)
	for _, f := range flushes {
		for _, p := range l.pws {
			if p.ldpID != f.Key || p.Bridge == 0 {
				continue
			}
			var macs []net.HardwareAddr
			keep := ""
			if len(f.MACs) == 0 {
				keep = p.Name + "i" // all but those learned from the sender
			}
			for _, m := range f.MACs {
				macs = append(macs, net.HardwareAddr(m[:]))
			}
			if err := l.dp.FlushMACs(p.Bridge, keep, macs); err != nil {
				l.log.Warn("l2vpn: MAC flush", "bridge-domain", p.Bridge, "err", err)
			}
			l.log.Info("l2vpn: MAC withdrawal received", "pw", p.ID, "peer", f.Peer, "macs", len(f.MACs))
		}
	}
	// MAC withdrawal sent when an attachment circuit fails. It lists the MACs
	// learned on that circuit, as last seen: the kernel forgets them as the link
	// goes down. (An empty list would mean the opposite, "flush all but those
	// learned from me", RFC 4762 section 6.1.1, and the peers would keep them.)
	for _, ac := range wentDown {
		for _, b := range l.cfg.BridgeDomains {
			if !slices.Contains(b.Interfaces, ac) || b.NoMACWithdraw || b.VFI == "" {
				continue
			}
			macs := l.acMACs[ac]
			if len(macs) == 0 {
				continue
			}
			for _, p := range l.pws {
				if p.Owner == b.VFI && p.isLDP() && p.Up {
					go l.ldp.SendMACWithdraw(p.ldpID, macs)
				}
			}
			l.log.Info("l2vpn: attachment circuit down, MAC withdrawal sent (LDP pseudowires)", "interface", ac, "bridge-domain", b.ID, "macs", len(macs))
		}
	}
	l.snapshotACMACs()
	l.lastSync = now
}

// resolve fills in a pseudowire's labels, transport and state. Caller holds mu.
func (l *L2VPN) resolve(p *l2pw, states map[string]PWState, paths []PathNH) {
	if p.Signal == "bgp" {
		p.LocalLabel, p.RemoteLabel, p.CW = p.localLabel, p.remoteLabel, p.cw
		p.Up = p.Reason == ""
	} else {
		st, ok := states[p.ldpID]
		p.Remote = st
		switch {
		case !ok:
			p.Reason = "not signalled (no labels left?)"
		default:
			p.LocalLabel, p.RemoteLabel, p.CW = st.LocalLabel, st.RemoteLabel, st.CW
			p.Up, p.Reason = st.Up, st.Reason
		}
	}
	p.Transport, p.OutIf, p.outIdx, p.NextHop = nil, "", 0, netip.Addr{}
	var path *PathNH
	for i := range paths {
		if paths[i].Ifindex != 0 && paths[i].Addr.Is4() {
			path = &paths[i]
			break
		}
	}
	if path == nil {
		if p.Up {
			p.Up, p.Reason = false, pwNoPath
		}
		return
	}
	p.Transport, p.NextHop = slices.Clone(path.Labels), path.Addr
	p.OutIf, p.outIdx = ifnameOf(path.Ifindex), path.Ifindex
	if p.Kind == "xconnect" && !l.acUp[p.Owner] && p.Up {
		p.Up, p.Reason = false, "attachment circuit down"
	}
}

const (
	pwNoPath = "no labelled path to the peer"
	// pwPathHold is how long a pseudowire that lost its path stays up. When a link fails, the
	// routing protocol needs a moment for another path. What is sent meanwhile is lost either
	// way, but a pseudowire that goes down costs more: the bridge forgets the MACs behind it,
	// and a pw-ether interface loses its carrier.
	pwPathHold = time.Second
)

// keepPath leaves a pseudowire that was up on its last path for pwPathHold. Caller holds mu.
func (l *L2VPN) keepPath(p, old *l2pw, now time.Time) {
	if p.Up || p.Reason != pwNoPath || old == nil || !old.Up || old.outIdx == 0 || p.Kind == "xconnect" && !l.acUp[p.Owner] {
		return
	}
	since := old.lost
	if since.IsZero() {
		since = now
		time.AfterFunc(pwPathHold, l.Kick)
	}
	if now.Sub(since) >= pwPathHold {
		return
	}
	p.Up, p.Reason, p.lost = true, "", since
	p.Transport, p.NextHop, p.OutIf, p.outIdx = old.Transport, old.NextHop, old.OutIf, old.outIdx
}

// ifnameOf names an interface index ("" if unknown).
func ifnameOf(idx int) string {
	if i, err := net.InterfaceByIndex(idx); err == nil {
		return i.Name
	}
	return ""
}

// planPW is the dataplane state of a pseudowire. Caller holds mu.
func (l *L2VPN) planPW(p *l2pw) l2PWPlan {
	plan := l2PWPlan{VPP: p.vpp, Name: p.Name, Local: p.local, Bridge: p.Bridge, MTU: p.MTU, RxLabel: p.LocalLabel}
	if p.isL2TP() {
		plan.RxLabel = 0
		p.planL2TP(&plan)
		return plan
	}
	vlanPW := p.spec.FEC.Type == pwTypeEthVLAN && p.pushVLAN != 0
	plan.Rx = pwRxValue{CW: p.CW, PopVLAN: vlanPW}
	if p.Up && p.RemoteLabel != 0 && len(p.Transport) < pwMaxLabels {
		plan.Up = true
		plan.Tx = pwTxValue{OutIf: uint32(p.outIdx), NextHop: p.NextHop, CW: p.CW,
			Labels: append(slices.Clone(p.Transport), p.RemoteLabel)}
		if vlanPW {
			plan.Tx.PushTCI = p.pushVLAN
		}
	}
	return plan
}

func planEqual(a, b l2PWPlan) bool {
	return a.VPP == b.VPP && a.Name == b.Name && a.Local == b.Local && a.Bridge == b.Bridge && a.MTU == b.MTU && a.RxLabel == b.RxLabel && a.Rx == b.Rx &&
		a.Up == b.Up && a.Tx.OutIf == b.Tx.OutIf && a.Tx.NextHop == b.Tx.NextHop && slices.Equal(a.Tx.Labels, b.Tx.Labels) &&
		l2tpPlanEqual(a.L2TP, b.L2TP) && a.Tx.CW == b.Tx.CW && a.Tx.PushTCI == b.Tx.PushTCI && a.Tx.TTL == b.Tx.TTL
}

// ---------------------------------------------------------------- status

// L2VPNStatus is what "show l2vpn" displays.
type L2VPNStatus struct {
	RouterID      string              `json:"router_id"`
	Pseudowires   []L2VPNPWStatus     `json:"pseudowires"`
	VFIs          []L2VPNVFIStatus    `json:"vfis,omitempty"`
	BridgeDomains []L2VPNBridgeStatus `json:"bridge_domains,omitempty"`
	Errors        map[string]string   `json:"errors,omitempty"`
	Routes        []L2VPNRouteStatus  `json:"bgp_routes,omitempty"`
	LastSync      time.Time           `json:"last_sync"`
	L2TPTunnels   []L2TPTunnelStatus  `json:"l2tp_tunnels,omitempty"`
}

type L2VPNPWStatus struct {
	ID           string             `json:"id"`
	Kind         string             `json:"kind"`
	Owner        string             `json:"owner"` // attachment circuit or VFI
	BridgeDomain int                `json:"bridge_domain,omitempty"`
	Peer         string             `json:"peer"`
	Signal       string             `json:"signalling"`
	VCID         uint32             `json:"vc_id"`
	RemoteVE     uint16             `json:"remote_ve,omitempty"`
	Device       string             `json:"device"`
	Up           bool               `json:"up"`
	Reason       string             `json:"reason,omitempty"`
	Since        time.Time          `json:"since"`
	LocalLabel   uint32             `json:"local_label,omitempty"`
	RemoteLabel  uint32             `json:"remote_label,omitempty"`
	CW           bool               `json:"control_word"`
	MTU          int                `json:"mtu"`
	Type         string             `json:"pw_type"`
	Transport    []uint32           `json:"transport_labels,omitempty"`
	OutIf        string             `json:"out_interface,omitempty"`
	NextHop      string             `json:"next_hop,omitempty"`
	LocalStatus  string             `json:"local_status,omitempty"`
	RemoteStatus string             `json:"remote_status,omitempty"`
	RemoteMTU    uint16             `json:"remote_mtu,omitempty"`
	RemoteType   string             `json:"remote_pw_type,omitempty"`
	RemoteDesc   string             `json:"remote_description,omitempty"`
	RemoteVCCV   string             `json:"remote_vccv,omitempty"`
	StatusTLV    bool               `json:"remote_status_tlv,omitempty"`
	Released     string             `json:"released,omitempty"`
	FEC          string             `json:"fec,omitempty"`
	Counters     *l2PWCounters      `json:"counters,omitempty"`
	Encap        string             `json:"encapsulation"` // mpls or l2tpv3
	L2TP         *L2TPSessionStatus `json:"l2tp,omitempty"`
}

type L2VPNVFIStatus struct {
	Name         string   `json:"name"`
	VPNID        uint32   `json:"vpn_id"`
	Mode         string   `json:"mode"` // manual (LDP), bgp-ad-ldp, bgp
	BridgeDomain int      `json:"bridge_domain,omitempty"`
	RD           string   `json:"rd,omitempty"`
	ImportRT     []string `json:"import_rt,omitempty"`
	ExportRT     []string `json:"export_rt,omitempty"`
	VPLSID       string   `json:"vpls_id,omitempty"`
	VEID         uint16   `json:"ve_id,omitempty"`
	VERange      uint16   `json:"ve_range,omitempty"`
	Blocks       []string `json:"label_blocks,omitempty"` // "VBO/VBS base-last"
	PWsUp, PWs   int
	Incomplete   string `json:"incomplete,omitempty"` // why the VFI is down: no vpn id, no bridge-domain, ...
}

type L2VPNBridgeStatus struct {
	ID          int             `json:"id"`
	Device      string          `json:"device"`
	Interfaces  []L2VPNACStatus `json:"interfaces,omitempty"`
	VFI         string          `json:"vfi,omitempty"`
	Aging       int             `json:"mac_aging"`
	MACs        []L2VPNMAC      `json:"macs,omitempty"`
	MACWithdraw bool            `json:"mac_withdraw"`
}

type L2VPNACStatus struct {
	Name string `json:"name"`
	Up   bool   `json:"up"`
}

// L2VPNRouteStatus is one VPLS route in BGP.
type L2VPNRouteStatus struct {
	Route   string `json:"route"`
	NextHop string `json:"next_hop"`
	Local   bool   `json:"local"`
	Labels  string `json:"labels,omitempty"`
	Comms   string `json:"communities,omitempty"`
}

func (l *L2VPN) Status(withMACs bool) L2VPNStatus {
	l.remoteMu.Lock()
	var routes []L2VPNRouteStatus
	for _, x := range l.remote {
		rs := L2VPNRouteStatus{Route: x.r.String(), NextHop: x.nh.String(), Local: x.ours, Comms: extCommsText(x.comms)}
		if x.r.VBS > 0 {
			rs.Labels = fmt.Sprintf("%d-%d", x.r.LabelBase, x.r.LabelBase+uint32(x.r.VBS)-1)
		}
		routes = append(routes, rs)
	}
	l.remoteMu.Unlock()
	sort.Slice(routes, func(i, j int) bool { return routes[i].Route < routes[j].Route })
	tunnels := l.l2tp.eng.Tunnels()

	l.mu.Lock()
	defer l.mu.Unlock()
	st := L2VPNStatus{RouterID: l.rid.String(), Routes: routes, LastSync: l.lastSync, L2TPTunnels: tunnels}
	if len(l.errs) > 0 {
		st.Errors = map[string]string{}
		for k, v := range l.errs {
			st.Errors[k] = v
		}
	}
	for _, p := range l.pws {
		ps := L2VPNPWStatus{ID: p.ID, Kind: p.Kind, Owner: p.Owner, BridgeDomain: p.Bridge, Peer: p.Peer.String(),
			Signal: p.Signal, VCID: p.VCID, RemoteVE: p.RemoteVE, Device: p.Name, Up: p.Up, Reason: p.Reason, Since: p.Since,
			LocalLabel: p.LocalLabel, RemoteLabel: p.RemoteLabel, CW: p.CW, MTU: p.MTU, Transport: p.Transport,
			OutIf: p.OutIf, Type: pwTypeName(pwTypeEth), Encap: "mpls"}
		if p.NextHop.IsValid() {
			ps.NextHop = p.NextHop.String()
		}
		if p.isL2TP() {
			ps.Type = pwTypeName(p.spec.FEC.Type)
			p.statusL2TP(&ps)
		} else if p.Signal != "bgp" {
			ps.Type = pwTypeName(p.spec.FEC.Type)
			ps.FEC = p.spec.FEC.String()
			r := p.Remote
			ps.LocalStatus = pwStatusText(r.LocalStatus)
			if r.HasRemote {
				ps.RemoteStatus = pwStatusText(r.RemoteStatus)
				ps.RemoteMTU, ps.RemoteDesc, ps.RemoteVCCV, ps.StatusTLV = r.RemoteMTU, r.RemoteDesc, r.RemoteVCCV, r.RemoteStatusTLV
				ps.RemoteType = pwTypeName(r.RemoteType)
			}
			ps.Released = r.Released
		}
		if c, ok := l.dp.Counters(p.Name); ok {
			ps.Counters = &c
		}
		st.Pseudowires = append(st.Pseudowires, ps)
	}
	sort.Slice(st.Pseudowires, func(i, j int) bool { return st.Pseudowires[i].ID < st.Pseudowires[j].ID })
	for i := range l.cfg.VFIs {
		v := &l.cfg.VFIs[i]
		vs := L2VPNVFIStatus{Name: v.Name, VPNID: v.VPNID, Mode: "manual", Incomplete: l.cfg.incomplete(v, l.asn != 0)}
		if b := l.cfg.bridgeOf(v.Name); b != nil {
			vs.BridgeDomain = b.ID
		}
		if v.Autodiscovery != "" {
			vs.Mode = map[string]string{"ldp": "bgp-ad-ldp", "bgp": "bgp"}[v.Autodiscovery]
			vs.RD = v.rd(l.asn)
			vs.ImportRT, vs.ExportRT = v.rts(l.asn)
		}
		if v.Autodiscovery == "ldp" {
			vs.VPLSID = v.vplsID(l.asn)
		}
		if v.Autodiscovery == "bgp" {
			vs.VEID, vs.VERange = v.VEID, v.veRange()
			for _, b := range l.blocks[v.Name] {
				vs.Blocks = append(vs.Blocks, fmt.Sprintf("%d/%d %d-%d", b.VBO, b.VBS, b.Base, b.Base+uint32(b.VBS)-1))
			}
		}
		for _, p := range l.pws {
			if p.Kind == "vfi" && p.Owner == v.Name {
				vs.PWs++
				if p.Up {
					vs.PWsUp++
				}
			}
		}
		st.VFIs = append(st.VFIs, vs)
	}
	for _, b := range l.cfg.BridgeDomains {
		bs := L2VPNBridgeStatus{ID: b.ID, Device: l2BridgeName(b.ID), VFI: b.VFI, Aging: b.aging(), MACWithdraw: !b.NoMACWithdraw}
		for _, n := range b.Interfaces {
			bs.Interfaces = append(bs.Interfaces, L2VPNACStatus{Name: n, Up: l.acUp[n]})
		}
		if withMACs {
			macs, _ := l.dp.MACs(b.ID)
			for i := range macs {
				for _, p := range l.pws {
					if macs[i].Port == p.Name+"i" {
						macs[i].Port = "pw " + p.Peer.String()
					}
				}
			}
			bs.MACs = macs
		}
		st.BridgeDomains = append(st.BridgeDomains, bs)
	}
	return st
}

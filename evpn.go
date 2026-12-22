package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// ============================================================================
// EVPN / VXLAN (RFC 7432 + RFC 8365), VLAN-based service, ingress replication.
//
// Per VNI we originate one IMET (type 3) route with a PMSI tunnel attribute,
// and one MAC (type 2) route per MAC learned on a local bridge port. Remote
// routes whose route target matches are programmed into the VXLAN FDB:
// type 3 -> flood-list entry (00:00:00:00:00:00 dst VTEP), type 2 -> MAC entry.
// ============================================================================

type EVPNConfig struct {
	VTEP string        `json:"vtep_ip"`
	VNIs []EVPNVNIConf `json:"vnis"`
}

type EVPNVNIConf struct {
	VNI         uint32     `json:"vni"`
	RouteTarget string     `json:"route_target"` // import + export; default ASN:VNI
	ImportRT    []string   `json:"import_rt"`
	ExportRT    []string   `json:"export_rt"`
	Bridge      string     `json:"bridge"`
	VXLAN       string     `json:"vxlan"`
	Ports       []IfaceRef `json:"ports"`
}

type IfaceRef struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// evpnDataplane programs the kernel bridge/VXLAN devices.
type evpnDataplane interface {
	EnsureVNI(v *evpnVNI, vtep netip.Addr) error
	LocalMACs(v *evpnVNI) ([]net.HardwareAddr, error)
	AddRemoteMAC(v *evpnVNI, mac net.HardwareAddr, vtep netip.Addr) error
	DelRemoteMAC(v *evpnVNI, mac net.HardwareAddr, vtep netip.Addr) error
	AddFlood(v *evpnVNI, vtep netip.Addr) error
	DelFlood(v *evpnVNI, vtep netip.Addr) error
}

// evpnPortKeeper is a dataplane whose access ports are the kernel's: it puts those that were
// deleted and recreated back into their VNI's bridge.
type evpnPortKeeper interface{ KeepPorts(vnis []*evpnVNI) }

type evpnVNI struct {
	vni       uint32
	rd        routeDist
	importRT  map[uint64]bool
	exportRT  []uint64
	bridge    string
	vxlan     string
	ports     []string
	vxIdx     int
	brIdx     int
	local     map[string]nlri // MAC -> advertised type-2 route
	remoteMAC map[string]netip.Addr
	floods    map[netip.Addr]int
}

type evpnProg struct {
	vni  uint32
	kind uint8
	mac  string
	vtep netip.Addr
}

type evpnEvent struct {
	n    nlri
	best *bgpPath
}

type EVPN struct {
	cfg  *EVPNConfig
	bgp  *BGP
	dp   evpnDataplane
	vtep netip.Addr
	log  *slog.Logger

	mu    sync.Mutex
	vnis  map[uint32]*evpnVNI
	progs map[nlri]evpnProg
	macRf map[evpnProg]int

	qmu   sync.Mutex
	queue []evpnEvent
	qsig  chan struct{}
}

func newEVPN(cfg *EVPNConfig, b *BGP, routerID netip.Addr, dp evpnDataplane) (*EVPN, error) {
	vtep, err := netip.ParseAddr(cfg.VTEP)
	if err != nil || !vtep.Is4() {
		return nil, fmt.Errorf("evpn.vtep_ip must be an IPv4 address, got %q", cfg.VTEP)
	}
	e := &EVPN{cfg: cfg, bgp: b, dp: dp, vtep: vtep, log: slog.With("proto", "evpn"),
		vnis: map[uint32]*evpnVNI{}, progs: map[nlri]evpnProg{}, macRf: map[evpnProg]int{}, qsig: make(chan struct{}, 1)}
	for _, vc := range cfg.VNIs {
		if vc.VNI == 0 || vc.VNI > 0xffffff {
			return nil, fmt.Errorf("evpn: bad vni %d", vc.VNI)
		}
		v := &evpnVNI{vni: vc.VNI, rd: rdIP(routerID, uint16(vc.VNI)), importRT: map[uint64]bool{},
			bridge: vc.Bridge, vxlan: vc.VXLAN, local: map[string]nlri{}, remoteMAC: map[string]netip.Addr{}, floods: map[netip.Addr]int{}}
		if v.bridge == "" {
			v.bridge = fmt.Sprintf("br%d", vc.VNI)
		}
		if v.vxlan == "" {
			v.vxlan = fmt.Sprintf("vxlan%d", vc.VNI)
		}
		def := vc.RouteTarget
		if def == "" {
			def = fmt.Sprintf("%d:%d", b.cfg.ASN, vc.VNI)
		}
		imps, exps := vc.ImportRT, vc.ExportRT
		if len(imps) == 0 {
			imps = []string{def}
		}
		if len(exps) == 0 {
			exps = []string{def}
		}
		for _, s := range imps {
			rt, err := parseRouteTarget(s)
			if err != nil {
				return nil, err
			}
			v.importRT[rt] = true
		}
		for _, s := range exps {
			rt, err := parseRouteTarget(s)
			if err != nil {
				return nil, err
			}
			v.exportRT = append(v.exportRT, rt)
		}
		for _, p := range vc.Ports {
			if p.Name != "" {
				v.ports = append(v.ports, p.Name)
				continue
			}
			info, err := resolveIface("", p.Address)
			if err != nil {
				return nil, fmt.Errorf("evpn vni %d port: %w", vc.VNI, err)
			}
			v.ports = append(v.ports, info.Name)
		}
		e.vnis[vc.VNI] = v
	}
	b.onEVPN = e.enqueue
	return e, nil
}

// enqueue is called by BGP with its lock held: never block.
func (e *EVPN) enqueue(n nlri, best *bgpPath) {
	e.qmu.Lock()
	e.queue = append(e.queue, evpnEvent{n, best})
	e.qmu.Unlock()
	select {
	case e.qsig <- struct{}{}:
	default:
	}
}

func (e *EVPN) Run(ctx context.Context) error {
	e.mu.Lock()
	for _, v := range e.sortedVNIs() {
		if err := e.dp.EnsureVNI(v, e.vtep); err != nil {
			e.mu.Unlock()
			return fmt.Errorf("evpn vni %d: %w", v.vni, err)
		}
		e.log.Info("vni up", "vni", v.vni, "rd", v.rd, "bridge", v.bridge, "vxlan", v.vxlan, "ports", v.ports)
		e.bgp.SetLocal(e.imetNLRI(v), e.attrs(v, true), nil)
	}
	e.mu.Unlock()
	keep, _ := e.dp.(evpnPortKeeper)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	e.pollLocal()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			if keep != nil {
				keep.KeepPorts(e.sortedVNIs())
			}
			e.pollLocal()
		case <-e.qsig:
			e.qmu.Lock()
			q := e.queue
			e.queue = nil
			e.qmu.Unlock()
			e.mu.Lock()
			for _, ev := range q {
				e.process(ev)
			}
			e.mu.Unlock()
		}
	}
}

func (e *EVPN) sortedVNIs() []*evpnVNI {
	var vs []*evpnVNI
	for _, v := range e.vnis {
		vs = append(vs, v)
	}
	sort.Slice(vs, func(i, j int) bool { return vs[i].vni < vs[j].vni })
	return vs
}

func (e *EVPN) imetNLRI(v *evpnVNI) nlri {
	n, _ := (&evpnRoute{Type: evpnIMET, RD: v.rd, IP: e.vtep}).nlri()
	return n
}

func (e *EVPN) attrs(v *evpnVNI, imet bool) *pathAttrs {
	a := &pathAttrs{Origin: originIGP, NextHop: e.vtep, ExtCommunities: append(append([]uint64(nil), v.exportRT...), encapVXLAN())}
	if imet {
		a.PMSI = pmsiIngressReplication(v.vni, e.vtep)
	}
	return a
}

// pollLocal advertises MACs learned on local bridge ports and withdraws aged ones.
func (e *EVPN) pollLocal() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, v := range e.sortedVNIs() {
		macs, err := e.dp.LocalMACs(v)
		if err != nil {
			e.log.Warn("fdb read", "vni", v.vni, "err", err)
			continue
		}
		seen := map[string]bool{}
		for _, m := range macs {
			k := m.String()
			if _, remote := v.remoteMAC[k]; remote {
				continue
			}
			seen[k] = true
			if _, ok := v.local[k]; ok {
				continue
			}
			r := &evpnRoute{Type: evpnMACIP, RD: v.rd, MAC: m, Labels: []uint32{v.vni}}
			n, extra := r.nlri()
			v.local[k] = n
			e.log.Info("local mac learned", "vni", v.vni, "mac", k)
			e.bgp.SetLocal(n, e.attrs(v, false), extra)
		}
		for k, n := range v.local {
			if !seen[k] {
				delete(v.local, k)
				e.log.Info("local mac aged out", "vni", v.vni, "mac", k)
				e.bgp.RemoveLocal(n)
			}
		}
	}
}

// resolve decides what (if anything) a remote EVPN route should program.
func (e *EVPN) resolve(n nlri, best *bgpPath) *evpnProg {
	r, err := evpnFromKey(n.EVPN, best.extra)
	if err != nil {
		return nil
	}
	vtep := best.Attrs.NextHop
	var vni uint32
	switch r.Type {
	case evpnIMET:
		p := best.Attrs.PMSI
		if len(p) < 5 || p[1] != tunnelIngressR {
			return nil
		}
		vni = readLabel(p[2:5])
		if len(p) == 9 {
			vtep = addr4(p[5:9])
		}
	case evpnMACIP:
		if len(r.Labels) == 0 {
			return nil
		}
		vni = r.Labels[0]
	default:
		return nil
	}
	v := e.vnis[vni]
	if v == nil || !vtep.IsValid() || vtep == e.vtep {
		return nil
	}
	match := false
	for _, c := range best.Attrs.ExtCommunities {
		if isRouteTarget(c) && v.importRT[c] {
			match = true
		}
	}
	if !match {
		return nil
	}
	p := &evpnProg{vni: vni, kind: r.Type, vtep: vtep}
	if r.Type == evpnMACIP {
		p.mac = r.MAC.String()
	}
	return p
}

func (e *EVPN) process(ev evpnEvent) {
	var want *evpnProg
	if ev.best != nil && ev.best.src != nil {
		want = e.resolve(ev.n, ev.best)
	}
	old, had := e.progs[ev.n]
	if had && (want == nil || *want != old) {
		e.unprogram(old)
		delete(e.progs, ev.n)
	}
	if want != nil && (!had || *want != old) {
		e.program(*want)
		e.progs[ev.n] = *want
	}
}

func (e *EVPN) program(p evpnProg) {
	v := e.vnis[p.vni]
	switch p.kind {
	case evpnIMET:
		v.floods[p.vtep]++
		if v.floods[p.vtep] == 1 {
			e.log.Info("remote vtep added", "vni", p.vni, "vtep", p.vtep)
			if err := e.dp.AddFlood(v, p.vtep); err != nil {
				e.log.Warn("flood add", "err", err)
			}
		}
	case evpnMACIP:
		e.macRf[p]++
		if e.macRf[p] == 1 {
			mac, _ := net.ParseMAC(p.mac)
			v.remoteMAC[p.mac] = p.vtep
			e.log.Info("remote mac installed", "vni", p.vni, "mac", p.mac, "vtep", p.vtep)
			if err := e.dp.AddRemoteMAC(v, mac, p.vtep); err != nil {
				e.log.Warn("fdb add", "err", err)
			}
		}
	}
}

func (e *EVPN) unprogram(p evpnProg) {
	v := e.vnis[p.vni]
	switch p.kind {
	case evpnIMET:
		v.floods[p.vtep]--
		if v.floods[p.vtep] <= 0 {
			delete(v.floods, p.vtep)
			e.log.Info("remote vtep removed", "vni", p.vni, "vtep", p.vtep)
			if err := e.dp.DelFlood(v, p.vtep); err != nil {
				e.log.Warn("flood del", "err", err)
			}
		}
	case evpnMACIP:
		e.macRf[p]--
		if e.macRf[p] <= 0 {
			delete(e.macRf, p)
			if v.remoteMAC[p.mac] == p.vtep {
				delete(v.remoteMAC, p.mac)
			}
			mac, _ := net.ParseMAC(p.mac)
			e.log.Info("remote mac removed", "vni", p.vni, "mac", p.mac, "vtep", p.vtep)
			if err := e.dp.DelRemoteMAC(v, mac, p.vtep); err != nil {
				e.log.Warn("fdb del", "err", err)
			}
		}
	}
}

// ---------------------------------------------------------------- status

type EVPNVNIStatus struct {
	VNI         uint32            `json:"vni"`
	RD          string            `json:"rd"`
	ImportRT    []string          `json:"import_rt"`
	ExportRT    []string          `json:"export_rt"`
	Bridge      string            `json:"bridge"`
	VXLAN       string            `json:"vxlan"`
	LocalMACs   []string          `json:"local_macs"`
	RemoteMACs  map[string]string `json:"remote_macs"`
	RemoteVTEPs []string          `json:"remote_vteps"`
}

func (e *EVPN) Status() []EVPNVNIStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []EVPNVNIStatus
	for _, v := range e.sortedVNIs() {
		st := EVPNVNIStatus{VNI: v.vni, RD: v.rd.String(), Bridge: v.bridge, VXLAN: v.vxlan, RemoteMACs: map[string]string{}}
		for rt := range v.importRT {
			st.ImportRT = append(st.ImportRT, extCommString(rt))
		}
		sort.Strings(st.ImportRT)
		for _, rt := range v.exportRT {
			st.ExportRT = append(st.ExportRT, extCommString(rt))
		}
		for m := range v.local {
			st.LocalMACs = append(st.LocalMACs, m)
		}
		sort.Strings(st.LocalMACs)
		for m, vt := range v.remoteMAC {
			st.RemoteMACs[m] = vt.String()
		}
		for vt := range v.floods {
			st.RemoteVTEPs = append(st.RemoteVTEPs, vt.String())
		}
		sort.Strings(st.RemoteVTEPs)
		out = append(out, st)
	}
	return out
}

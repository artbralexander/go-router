package main

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// MultisiteStatus is /api/evpn/multisite: the bridge domains that join a VNI to MPLS or to a
// VNI of another fabric.
type MultisiteStatus struct {
	Site     uint64          `json:"site,omitempty"`
	ESI      string          `json:"esi,omitempty"`
	FarESI   string          `json:"fabric_esi,omitempty"` // the segment of the gateways between fabrics
	Ready    bool            `json:"ready"`                // BGP has its routes, the gateway may take a role
	Gateways []string        `json:"gateways,omitempty"`
	Lease    int             `json:"lease_ms,omitempty"` // how long it would join the sides without its daemon
	LeaseWhy string          `json:"lease_reason,omitempty"`
	Domains  []MultisiteBD   `json:"bridge_domains"`
	Idle     []MultisiteIdle `json:"idle,omitempty"`
}

type MultisiteIdle struct {
	BD  int    `json:"bridge_domain"`
	VNI uint32 `json:"vni"`
	Why string `json:"why"`
}

type MultisiteBD struct {
	BD       int            `json:"bridge_domain"`
	VNI      uint32         `json:"vni"`
	FarVNI   uint32         `json:"stitched_vni,omitempty"` // of the other fabric
	EVI      uint32         `json:"evpn_instance,omitempty"`
	PWs      bool           `json:"pseudowires"`
	Forwards bool           `json:"forwards"`
	Since    time.Time      `json:"since"`
	Reason   string         `json:"reason"`
	Elected  string         `json:"elected,omitempty"`
	VTEPs    int            `json:"vteps"`
	PEs      int            `json:"pes"`
	FarVTEPs int            `json:"stitched_vteps,omitempty"`
	MACs     []MultisiteMAC `json:"macs,omitempty"`
	MTU      int            `json:"vxlan_mtu,omitempty"`
	MPLSMTU  int            `json:"mpls_mtu,omitempty"`
	FarMTU   int            `json:"stitched_mtu,omitempty"`
	Error    string         `json:"error,omitempty"`
	Warnings []string       `json:"warnings,omitempty"`
}

// MultisiteMAC is an address and the side it is on.
type MultisiteMAC struct {
	MAC    string `json:"mac"`
	Side   string `json:"side"` // vxlan, mpls, pseudowire, other-fabric or local
	Via    string `json:"via"`
	Seq    uint32 `json:"seq"`
	Sticky bool   `json:"sticky,omitempty"`
	Frozen bool   `json:"frozen,omitempty"` // it kept changing sides
}

// MultisiteStatus describes the gateways of a running instance.
func (e *EVPN) MultisiteStatus() MultisiteStatus {
	st := e.multisiteStatus()
	if e.far == nil {
		return st
	}
	f := e.far.multisiteStatus()
	st.FarESI = f.ESI
	if len(st.Domains) == 0 { // no gateway toward MPLS
		f.FarESI, f.ESI = f.ESI, ""
		st = f
	} else {
		st.Domains = append(st.Domains, f.Domains...)
		for _, g := range f.Gateways {
			st.Gateways = appendUnique(st.Gateways, g)
		}
		if st.Ready = st.Ready && f.Ready; f.Lease > 0 && (st.Lease == 0 || f.Lease < st.Lease) {
			st.Lease, st.LeaseWhy = f.Lease, f.LeaseWhy
		}
	}
	slices.SortFunc(st.Domains, func(a, b MultisiteBD) int { return a.BD - b.BD })
	return st
}

func (e *EVPN) multisiteStatus() MultisiteStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.ms
	st := MultisiteStatus{Site: s.site, Ready: s.ready, Domains: []MultisiteBD{}}
	if s.site != 0 {
		st.ESI = s.esi.String()
	}
	if l := e.mh.leaseEnd.Load(); l != nil && s.leased.Load() {
		st.Lease, st.LeaseWhy = int(max(time.Until(l.t), 1)/time.Millisecond), l.why
	}
	for _, a := range sortedAddrs(s.peers) {
		st.Gateways = append(st.Gateways, a.String())
	}
	for _, g := range s.roles() {
		st.Domains = append(st.Domains, g.status())
	}
	slices.SortFunc(st.Domains, func(a, b MultisiteBD) int { return a.BD - b.BD })
	return st
}

func (g *evpnGW) status() MultisiteBD {
	b := MultisiteBD{BD: g.plan.BD, VNI: g.plan.VNI, EVI: g.plan.EVI, PWs: g.plan.PWs, Forwards: g.open && g.xon,
		Since: g.since, Reason: g.why, Error: g.err, VTEPs: len(g.xv.floods)}
	if g.winner.IsValid() {
		b.Elected = g.winner.String()
	}
	if g.stitched() {
		b.VNI, b.FarVNI, b.VTEPs, b.FarVTEPs = g.plan.Home, g.plan.VNI, 0, len(g.xv.floods)
		if g.mv != nil {
			b.VTEPs = len(g.mv.floods)
		}
	} else if g.mv != nil {
		b.PEs = len(g.mv.mpls.tx)
	}
	if g.warning != "" {
		b.Warnings = append(b.Warnings, g.warning)
	}
	if dp := g.x.ms.dp; dp != nil && g.joined {
		b.MTU, b.MPLSMTU = dp.SideMTU(g.xv)
		if g.stitched() {
			b.MTU, b.FarMTU, b.MPLSMTU = b.MPLSMTU, b.MTU, 0
			if b.MTU > 0 && b.FarMTU > 0 && b.MTU != b.FarMTU {
				b.Warnings = append(b.Warnings, fmt.Sprintf("the fabrics have different MTUs (vni %d: %d, vni %d: %d): frames longer than %d bytes do not cross", b.VNI, b.MTU, b.FarVNI, b.FarMTU, min(b.MTU, b.FarMTU)))
			}
		}
		if b.MTU > 0 && b.MPLSMTU > 0 && b.MTU != b.MPLSMTU {
			b.Warnings = append(b.Warnings, fmt.Sprintf("the sides have different MTUs (vxlan %d, mpls %d): frames longer than %d bytes do not cross", b.MTU, b.MPLSMTU, min(b.MTU, b.MPLSMTU)))
		}
	}
	if g.joint() {
		b.MACs = g.macStatus()
	}
	return b
}

func (g *evpnGW) macStatus() (out []MultisiteMAC) {
	now := g.x.now()
	sideX, sideM := "vxlan", "mpls"
	if g.stitched() {
		sideX, sideM = "other-fabric", "vxlan"
	}
	for _, mac := range g.allMACs() {
		m := MultisiteMAC{MAC: mac}
		remote := func(side string, r *evpnProg) {
			m.Side, m.Via, m.Seq, m.Sticky = side, r.vtep.String(), r.seq, r.sticky
		}
		if l := g.mv.local[mac]; l != nil {
			m.Side, m.Via, m.Seq, m.Sticky = "local", l.port, l.seq, l.static
		} else if p := g.mv.pw[mac]; p != nil {
			m.Side, m.Via, m.Seq = "pseudowire", p.port, p.seq
		} else if side, ok := g.side[mac]; !ok {
			continue
		} else if side == gwSideX {
			if r := g.x.bestRoute(g.xv, mac); r != nil {
				remote(sideX, r)
			}
		} else if r := g.m.bestRoute(g.mv, mac); r != nil {
			remote(sideM, r)
		}
		if m.Side == "" {
			continue
		}
		if d := g.xv.moves[mac]; d != nil {
			m.Frozen = now.Before(d.frozen)
		}
		out = append(out, m)
	}
	return out
}

func multisiteStatus(e *EVPN, c *Config) MultisiteStatus {
	st := MultisiteStatus{Domains: []MultisiteBD{}}
	if e != nil {
		st = e.MultisiteStatus()
	} else if c.EVPN != nil && c.EVPN.Site != 0 {
		st.Site, st.ESI = c.EVPN.Site, multisiteESI(c.EVPN.Site).String()
	}
	if c.EVPN != nil {
		_, idle := c.stitches()
		for _, v := range c.EVPN.VNIs { // the others follow with their bridge domains
			if why := idle[v.VNI]; why != "" && c.bridgeOfVNI(v.VNI) == nil {
				st.Idle = append(st.Idle, MultisiteIdle{0, v.VNI, "stitching: " + why})
			}
		}
	}
	if c.L2VPN == nil {
		return st
	}
	for i := range c.L2VPN.BridgeDomains {
		if b := &c.L2VPN.BridgeDomains[i]; b.VNI != 0 {
			if why := c.multisiteIdle(b); why != "" {
				st.Idle = append(st.Idle, MultisiteIdle{b.ID, b.VNI, why})
			}
		}
	}
	return st
}

func (r *Router) registerMultisiteAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/evpn/multisite", func(w http.ResponseWriter, _ *http.Request) {
		apiJSON(w, multisiteStatus(r.evpn, r.config()))
	})
}

// ---------------------------------------------------------------- show evpn multisite

func multisiteShowNode() *cliNode {
	return kw("multisite", "Bridge domains that join a VNI to MPLS or to another fabric",
		kw("mac", "MAC addresses and the side they are on").do(func(c *cliCtx, _ []string) error { return c.showMultisite(true) }),
	).do(func(c *cliCtx, _ []string) error { return c.showMultisite(false) })
}

func (c *cliCtx) showMultisite(macs bool) error {
	var st MultisiteStatus
	if err := c.get("/api/evpn/multisite", &st); err != nil {
		return err
	}
	if len(st.Domains)+len(st.Idle) == 0 && st.Site == 0 {
		fmt.Fprintln(c.out, "% No bridge-domain with a VNI")
		return nil
	}
	if macs {
		w := c.tab()
		fmt.Fprintln(w, "BD\tMAC address\tSide\tVia\tSeq\tFlags")
		for _, b := range st.Domains {
			for _, m := range b.MACs {
				var fl []string
				if m.Sticky {
					fl = append(fl, "sticky")
				}
				if m.Frozen {
					fl = append(fl, "duplicate")
				}
				fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%d\t%s\n", b.BD, m.MAC, m.Side, m.Via, m.Seq, orStr(strings.Join(fl, ", "), "-"))
			}
		}
		return w.Flush()
	}
	if st.Site == 0 {
		fmt.Fprintln(c.out, "Site: none (this router must be the only one between the two sides)")
	} else {
		state := "ready"
		if !st.Ready {
			state = "waiting for BGP"
		}
		segs := st.ESI
		if st.FarESI != "" {
			segs = strings.TrimPrefix(st.ESI+", between fabrics "+st.FarESI, ", between fabrics ")
		}
		fmt.Fprintf(c.out, "Site: %d, segment %s, %s\nOther gateways: %s\n", st.Site, segs, state, orStr(strings.Join(st.Gateways, ", "), "none"))
		if st.Lease > 0 {
			fmt.Fprintf(c.out, "If this daemon stood still, this router would stop joining the sides in %.1fs (%s)\n", float64(st.Lease)/1000, st.LeaseWhy)
		}
	}
	for _, b := range st.Domains {
		role := "standby"
		if b.Forwards {
			role = "forwards"
		}
		mpls := []string{}
		if b.EVI != 0 {
			mpls = append(mpls, fmt.Sprintf("evpn-instance %d", b.EVI))
		}
		if b.PWs {
			mpls = append(mpls, "pseudowires")
		}
		if b.FarVNI != 0 {
			mpls = append(mpls, fmt.Sprintf("vni %d of the other fabric", b.FarVNI))
		}
		fmt.Fprintf(c.out, "\nBridge-domain %d: vni %d - %s\n", b.BD, b.VNI, orStr(strings.Join(mpls, ", "), "no MPLS side"))
		fmt.Fprintf(c.out, "  Role: %s for %s (%s)\n", role, time.Since(b.Since).Truncate(time.Second), orStr(b.Reason, "-"))
		if b.Elected != "" {
			fmt.Fprintf(c.out, "  Elected gateway: %s\n", b.Elected)
		}
		switch {
		case b.FarVNI != 0:
			fmt.Fprintf(c.out, "  VTEPs: %d, in the other fabric: %d, MAC addresses: %d\n", b.VTEPs, b.FarVTEPs, len(b.MACs))
			if b.MTU > 0 {
				fmt.Fprintf(c.out, "  MTU: %d, in the other fabric: %d\n", b.MTU, b.FarMTU)
			}
		default:
			fmt.Fprintf(c.out, "  VTEPs: %d, PEs: %d, MAC addresses: %d\n", b.VTEPs, b.PEs, len(b.MACs))
		}
		if b.MTU > 0 && b.FarVNI == 0 {
			fmt.Fprintf(c.out, "  MTU: vxlan %d, mpls %d\n", b.MTU, b.MPLSMTU)
		}
		if b.Error != "" {
			fmt.Fprintf(c.out, "  Not joined: %s\n", b.Error)
		}
		for _, w := range b.Warnings {
			fmt.Fprintf(c.out, "%% Warning: %s\n", w)
		}
	}
	for _, i := range st.Idle {
		bd := ""
		if i.BD != 0 {
			bd = fmt.Sprintf("Bridge-domain %d: ", i.BD)
		}
		fmt.Fprintf(c.out, "\n%svni %d - idle: %s\n", bd, i.VNI, i.Why)
	}
	return nil
}

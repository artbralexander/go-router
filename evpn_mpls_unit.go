package main

import (
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The unit, the API and the show commands of EVPN over MPLS (evpn_mpls.go).

func (r *Router) evpnMPLSUnit() *unit {
	type base struct {
		PE, ID netip.Addr
		ASN    uint32
		SRv6   bool
	}
	of := func(c *Config) *base {
		if p, _ := planEVPNMPLS(c); p != nil {
			return &base{p.PE, p.ID, p.ASN, p.SRv6}
		}
		return nil
	}
	return &unit{name: "evpn-mpls", class: classProtocol, deps: []string{"bgp", "srv6"},
		spec: func(c *Config) any {
			p := runPlanEVPNMPLS(c)
			if p == nil {
				return nil
			}
			return struct {
				P   *evMPLSPlan
				MH  mhPlan
				IRB irbPlan
				Mob mobilityPlan
			}{p, planMHMPLS(c), planIRBMPLS(c), planMobility(c).limits()}
		},
		restart: func(old, new *Config) string {
			if a, b := of(old), of(new); a == nil || b == nil || *a != *b {
				return "the PE address, the AS or the encapsulation changed"
			}
			return ""
		},
		update: func(_, c *Config) error {
			if e := r.evpnMPLS; e != nil {
				back := r.evisLeaveVPP(e, c)
				e.SetPlan(runPlanEVPNMPLS(c), planMHMPLS(c))
				pairGateways(r.evpn, e) // evpn_multisite.go
				if back {               // the kernel's bridge is a new device
					if _, err := r.ensureSVIs(c); err != nil {
						slog.Warn("evpn over mpls", "err", err)
					}
					if err := r.applyIfaces(c); err != nil {
						slog.Warn("evpn over mpls: interfaces of bridge domains", "err", err)
					}
				}
				e.SetIRB(planIRBMPLS(c)) // after the instances: evpn_mpls_l3.go
				e.SetMobility(planMobility(c).limits())
				r.bgp.ReplayEVPN()
			}
			return nil
		},
		start: func(c *Config) error {
			ev, err := r.l2share.openEVPN()
			var dp evpnDataplane
			if err == nil {
				if dp, err = newEVPNMPLSKernel(ev, r.vppdp); err != nil {
					ev.Close()
				}
			}
			if err != nil {
				return r.optional("evpn-mpls", fmt.Errorf("evpn over mpls: %w", err))
			}
			p := runPlanEVPNMPLS(c)
			e := newEVPNMPLS(p, r.bgp, dp, ev, r.labels.For(labelOwnerEVPN))
			e.mpls.transport = r.mrib.LiveTransport
			e.mpls.subscribe = func() (<-chan struct{}, func()) {
				ch := r.mrib.Subscribe()
				return ch, func() { r.mrib.Unsubscribe(ch) }
			}
			e.mpls.core = r.evpnCore
			if x := e.mpls.sr; x != nil {
				e.mpls.core = func() []string { return nil } // the SR domain is the runtime's (srv6.go)
				r.evpnOverSRv6(x)
			}
			e.mh.setPlan(planMHMPLS(c))
			e.irb.plan, e.irb.local = planIRBMPLS(c), r.st.hosts
			e.mobil = planMobility(c).limits()
			e.mh.watch = (&leaseWatch{r: r, mpls: true}).end
			e.mh.speaks, e.mh.starting = r.speaksMPLS(c), routerStarting.Load()
			// opening the dataplane removed the bridges of an earlier one
			if made, err := r.ensureSVIs(c); err != nil {
				slog.Warn("evpn over mpls", "err", err)
			} else if made {
				if err := r.applyIfaces(c); err != nil {
					slog.Warn("evpn over mpls: interfaces of bridge domains", "err", err)
				}
			}
			r.shareEVPN(e, r.evpn)
			r.evpnMPLS = e
			pairGateways(r.evpn, e)
			r.onStop("evpn-mpls", func() {
				r.srv6EVPN.Store(nil)
				e.Withdraw(nil)
				if next := r.target; next != nil {
					if p, _ := planEVPNMPLS(next); p == nil {
						e.mh.releaseLinks()
					}
				}
				r.evpnMPLS = nil
			})
			r.launch("evpn-mpls", "evpn over mpls", e.Run)
			r.bgp.ReplayEVPN()
			return nil
		}}
}

// shareEVPN gives an instance that is about to start the lock of the one that runs already:
// a gateway changes both at once.
func (r *Router) shareEVPN(e, runs *EVPN) {
	e.gates = r.gates
	if runs != nil {
		e.mu = runs.mu
	}
}

// evisLeaveVPP: an instance with an interface moves from VPP to the kernel.
func (r *Router) evisLeaveVPP(e *EVPN, c *Config) bool {
	mirrors := vppL2Mirrors(c)
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, v := range e.vnis {
		if x := &v.mpls.plan; x.VPP && x.Routed && !slices.Contains(mirrors, l2BridgeName(x.Bridge)) {
			return true
		}
	}
	return false
}

// evpnCore are the interfaces labelled frames arrive on now.
func (r *Router) evpnCore() []string {
	c := r.config()
	if c == nil || c.BGP == nil {
		return nil
	}
	out := c.evpnMPLSCore()
	if l := r.mplsBGPIfs.Load(); l != nil {
		for _, n := range *l {
			out = appendUnique(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// mhStatus is /api/evpn/es: the segments of both encapsulations.
func (r *Router) mhStatus() (MHStatus, bool) {
	switch v, m := r.evpn, r.evpnMPLS; {
	case v == nil && m == nil:
		return MHStatus{}, false
	case m == nil:
		return v.MHStatus(), true
	case v == nil:
		return m.MHStatus(), true
	default:
		a, b := v.MHStatus(), m.MHStatus()
		a.Segments, a.Groups, a.Idle = append(a.Segments, b.Segments...), append(a.Groups, b.Groups...), append(slices.Clone(a.Idle), b.Idle...)
		a.Hold, a.Error = orStr(a.Hold, b.Hold), orStr(a.Error, b.Error)
		maps.Copy(a.Uplinks, b.Uplinks)
		return a, true
	}
}

func (r *Router) registerEVPNMPLSAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/evpn/mpls", func(w http.ResponseWriter, _ *http.Request) {
		c := r.config()
		if c.EVPN == nil || len(c.EVPN.Instances) == 0 {
			http.Error(w, "evpn over mpls or srv6 not configured", 404)
			return
		}
		apiJSON(w, evpnMPLSStatus(r.evpnMPLS, c))
	})
}

// ---------------------------------------------------------------- show l2vpn evpn

func l2vpnEVPNShowNode() *cliNode {
	evi := func(id int, detail bool) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			n := id
			if n < 0 {
				n = atoi(a[0])
			}
			return c.showEVI(n, detail)
		}
	}
	return kw("evpn", "EVPN",
		esShowNode("ethernet-segment"), // cli_evpn_mh.go
		evpnMcastShowNode(),
		kw("summary", "Summary of EVPN over MPLS or SRv6").do(func(c *cliCtx, _ []string) error { return c.showEVPNSummary() }),
		kw("evi", "EVPN instances over MPLS or SRv6",
			kw("all", "All instances", kw("detail", "Labels or SIDs, PEs and counters").do(evi(0, true))).do(evi(0, false)),
			kw("detail", "Labels or SIDs, PEs and counters").do(evi(0, true)),
			param("<1-65535>", "Instance", kw("detail", "Labels or SIDs, PEs and counters").do(evi(-1, true))).do(evi(-1, false)),
		).do(evi(0, false)),
		kw("vc", "Point-to-point services").do(func(c *cliCtx, _ []string) error { return c.showEVPNServices() }),
		kw("mac", "MAC addresses of the instances over MPLS or SRv6",
			kw("evi", "One instance", param("<1-65535>", "Instance").do(func(c *cliCtx, a []string) error { return c.showEVIMACs(atoi(a[0])) })),
		).do(func(c *cliCtx, _ []string) error { return c.showEVIMACs(0) }),
	)
}

func (c *cliCtx) withEVPNMPLS(f func(st *EVPNMPLSStatus)) error {
	var st EVPNMPLSStatus
	if err := c.get("/api/evpn/mpls", &st); err != nil {
		if strings.Contains(err.Error(), "not configured") {
			fmt.Fprintln(c.out, "% No EVPN instances over MPLS or SRv6")
			return nil
		}
		return err
	}
	f(&st)
	return nil
}

func labelOrSID(srv6 bool, label uint32, sid string) string {
	if srv6 {
		return orStr(sid, "-")
	}
	return strconv.Itoa(int(label))
}

func (c *cliCtx) showEVPNSummary() error {
	return c.withEVPNMPLS(func(st *EVPNMPLSStatus) {
		up, macs, local := 0, 0, 0
		pes := map[string]bool{}
		for _, i := range st.Instances {
			up += int(b2i(i.Up))
			macs += len(i.MACs)
			for _, m := range i.MACs {
				local += int(b2i(m.Local))
			}
			for _, p := range i.Peers {
				pes[p.PE] = true
			}
		}
		fmt.Fprintf(c.out, "L2VPN EVPN over %s\n  PE address: %s\n  EVPN Instances: %d (%d up)\n  Remote PEs: %d\n  MAC addresses: %d local, %d remote\n  Ethernet Segments: %d\n",
			map[bool]string{true: "SRv6", false: "MPLS"}[st.Encap == evEncapSRv6], orStr(st.PE, "-"), len(st.Instances), up, len(pes), local, macs-local, len(st.Segments.Segments))
		fmt.Fprintf(c.out, "  Core interfaces: %s\n", orStr(strings.Join(st.Core, ", "), "none"))
		for _, k := range slices.Sorted(maps.Keys(st.Errors)) {
			fmt.Fprintf(c.out, "%% %s: %s\n", k, st.Errors[k])
		}
	})
}

func (c *cliCtx) showEVI(id int, detail bool) error {
	return c.withEVPNMPLS(func(st *EVPNMPLSStatus) {
		found := false
		w := c.tab()
		srv6 := st.Encap == evEncapSRv6
		if !detail {
			what := map[bool]string{true: "SID", false: "label"}[srv6]
			fmt.Fprintf(w, "EVI\tBD\tState\tRD\tUnicast %s\tFlood %s\tPEs\tMACs\n", what, what)
		}
		for _, i := range st.Instances {
			if id != 0 && int(i.ID) != id {
				continue
			}
			found = true
			if !detail {
				if !i.Up {
					fmt.Fprintf(w, "%d\t-\tidle\t-\t-\t-\t-\t-\n", i.ID)
					continue
				}
				if i.PointToPoint {
					fmt.Fprintf(w, "%d\t-\tup\t%s\t-\t-\t%d services\t-\n", i.ID, i.RD, len(i.Services))
					continue
				}
				uni, bum := labelOrSID(srv6, i.Label, i.SID), labelOrSID(srv6, i.FloodLabel, i.FloodSID)
				fmt.Fprintf(w, "%d\t%d\tup\t%s\t%s\t%s\t%d\t%d\n", i.ID, i.BridgeDomain, i.RD, uni, bum, len(i.Peers), len(i.MACs))
				continue
			}
			fmt.Fprintf(c.out, "EVPN instance:       %d (%s)\n", i.ID, map[bool]string{true: "Point to Point", false: "VLAN Based"}[i.PointToPoint])
			if !i.Up {
				fmt.Fprintf(c.out, "  State:             idle: %s\n", i.Reason)
				c.showServices(i.Services)
				continue
			}
			fmt.Fprintf(c.out, "  State:             up\n  Encapsulation:     %s\n  RD:                %s\n  Import-RTs:        %s\n  Export-RTs:        %s\n",
				orStr(st.Encap, "mpls"), i.RD, strings.Join(i.ImportRT, " "), strings.Join(i.ExportRT, " "))
			if i.PointToPoint {
				fmt.Fprintf(c.out, "  Control-Word:      %s\n", map[bool]string{true: "enabled", false: "disabled"}[i.ControlWord])
				c.showServices(i.Services)
				continue
			}
			fmt.Fprintf(c.out, "  Control-Word:      %s\n  Bridge Domain:     %d\n  Interfaces:        %s\n  Per-EVI %s %s (unicast), %s (flooded)\n",
				map[bool]string{true: "enabled", false: "disabled"}[i.ControlWord], i.BridgeDomain, orStr(strings.Join(i.Interfaces, ", "), "none"),
				map[bool]string{true: "SID:      ", false: "Label:    "}[srv6], labelOrSID(srv6, i.Label, i.SID), labelOrSID(srv6, i.FloodLabel, i.FloodSID))
			cnt := func(name string, x l2PWCounters) {
				fmt.Fprintf(c.out, "  %-18s sent %s packets %s bytes, received %d packets %d bytes, dropped %d out %d in\n", name+":", x.sent(x.TxPackets), x.sent(x.TxBytes), x.RxPackets, x.RxBytes, x.TxDropped+x.TxNoNeigh, x.RxDropped)
			}
			cnt("Known unicast", i.Unicast)
			cnt("Flooded", i.Flooded)
			for _, p := range i.Peers {
				fmt.Fprintf(c.out, "  PE %s: flood %s %s", p.PE, map[bool]string{true: "SID", false: "label"}[srv6], labelOrSID(srv6, p.Label, p.SID))
				if p.ControlWord {
					fmt.Fprint(c.out, ", control word")
				}
				if !p.Up {
					fmt.Fprintf(c.out, ", down: %s\n", p.Reason)
					continue
				}
				if srv6 {
					fmt.Fprintf(c.out, ", via %s %s, %s packets sent\n", p.NextHop, p.Interface, p.Counters.sent(p.Counters.TxPackets))
					continue
				}
				ls := []string{}
				for _, l := range p.Transport {
					ls = append(ls, strconv.Itoa(int(l)))
				}
				fmt.Fprintf(c.out, ", via %s %s, transport labels %s, %s packets sent\n", p.NextHop, p.Interface, orStr(strings.Join(ls, "/"), "none"), p.Counters.sent(p.Counters.TxPackets))
			}
		}
		w.Flush()
		if !detail {
			for _, i := range st.Instances {
				if !i.Up && (id == 0 || int(i.ID) == id) {
					fmt.Fprintf(c.out, "EVPN instance %d is idle: %s\n", i.ID, i.Reason)
				}
			}
		}
		if !found {
			fmt.Fprintln(c.out, "% No such EVPN instance")
		}
	})
}

func (c *cliCtx) showEVIMACs(id int) error {
	return c.withEVPNMPLS(func(st *EVPNMPLSStatus) {
		w := c.tab()
		fmt.Fprintf(w, "MAC Address\tEVI\tBD\tESI\tSeq\tNext Hop(s)\t%s(s)\n", map[bool]string{true: "SID", false: "Label"}[st.Encap == evEncapSRv6])
		for _, i := range st.Instances {
			if id != 0 && int(i.ID) != id {
				continue
			}
			for _, m := range i.MACs {
				ls := slices.Clone(m.SIDs)
				for _, l := range m.Labels {
					ls = append(ls, strconv.Itoa(int(l)))
				}
				nh := strings.Join(m.PEs, ", ")
				if m.Local {
					nh = m.Port
				}
				fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%d\t%s\t%s\n", m.MAC, i.ID, i.BridgeDomain, orStr(m.ESI, "-"), m.Seq, orStr(nh, "-"), strings.Join(ls, ", "))
			}
		}
		w.Flush()
	})
}

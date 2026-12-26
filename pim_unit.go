package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
)

// Multicast routing instances: one per routing table and address family, each with a
// kernel multicast table of its own, whose number is the VRF's routing table. The units
// "pim" and "pim vrf NAME" run them and change them in place.

// pimRunning holds the running instances. Written by the units while the reconciler
// holds stateMu, read by the API under its read lock.
type pimRunning map[string]*PIM // by VRF; "" is the default table

func (m pimRunning) any() bool { return len(m) > 0 }

func (c *Config) validatePIM(in pimInstance) error {
	err := in.C.validate()
	if in.VRF == "" {
		return err
	}
	for _, i := range in.C.Interfaces {
		if err == nil {
			err = c.checkIGPIface("pim", in.VRF, i.Name, i.Address)
		}
	}
	if err != nil {
		return fmt.Errorf("vrf %s: %w", in.VRF, err)
	}
	return nil
}

func (c *Config) pimConf(v6 bool, vrf string) *PIMConfig {
	if v6 {
		return c.pim6Conf(vrf)
	}
	if vrf == "" {
		return c.PIM
	}
	if v := c.vrfConf(vrf); v != nil {
		return v.PIM
	}
	return nil
}

func (r *Router) pimUnits(vrfs []string) (out []*unit) {
	for _, vrf := range vrfs {
		out = append(out, r.pimUnit(false, vrf), r.pimUnit(true, vrf))
	}
	return out
}

// pimKey names an instance in pimRunning.
func pimKey(v6 bool, vrf string) string {
	if v6 {
		return "ipv6/" + vrf
	}
	return vrf
}

func (r *Router) pimUnit(v6 bool, vrf string) *unit {
	name, key, openDP := "pim", pimKey(v6, vrf), newMrouteDP
	if v6 {
		name, openDP = "pim6", newMroute6DP
	}
	u := &unit{class: classProtocol}
	if vrf != "" {
		name += " vrf " + vrf
		u.deps = []string{"vrf " + vrf}
	}
	u.name = name
	u.spec = func(c *Config) any {
		pc, lists := c.pimResolved(c.pimConf(v6, vrf), v6)
		if pc == nil {
			return nil
		}
		return struct {
			P     *PIMConfig
			Lists map[string][]PIMRange `json:"group_lists,omitempty"`
			ID    netip.Addr
			Allow []*mcastList `json:"filters,omitempty"`
		}{pc, lists, c.routerID, pc.filters()}
	}
	u.start = func(c *Config) error {
		rib, table := r.mrib, uint32(0)
		if vrf != "" {
			var err error
			if rib, err = r.vrfRIBFor(vrf); err != nil {
				return err
			}
			table = c.vrfTable(vrf)
		}
		pc, lists := c.pimResolved(c.pimConf(v6, vrf), v6)
		pimListWarnings(vrf, lists)
		if !v6 {
			pimVRFWarnings(c, vrf, pc)
		}
		dp, err := openDP(table, vrf)
		var p *PIM
		if err == nil {
			if p, err = newPIMIn(v6, vrf, pc, c.routerID, rib); err != nil {
				dp.Close()
			}
		}
		if err != nil {
			return r.optional(name, fmt.Errorf("%s: %w", name, err))
		}
		p.lookup = func(a netip.Addr) (Route, bool) { return r.pimRPF(vrf, rib, a) }
		if !v6 {
			p.msdp.net = tcpMSDP{vrf}
			p.msdp.bgp = func(rp netip.Addr) msdpBGPPath { return r.msdpBGP(vrf, rib, rp) }
		}
		if r.pims == nil {
			r.pims = pimRunning{}
		}
		r.pims[key] = p
		r.mvPIMs.set(key, p) // mvpn_unit.go
		r.onStop(name, func() { delete(r.pims, key); r.mvPIMs.set(key, nil) })
		r.launch(name, name, func(ctx context.Context) error { return p.Run(ctx, dp) })
		return nil
	}
	u.restart = func(_, _ *Config) string {
		if r.pims[key] == nil {
			return "not running"
		}
		return ""
	}
	u.update = func(_, c *Config) error {
		pc, lists := c.pimResolved(c.pimConf(v6, vrf), v6)
		pimListWarnings(vrf, lists)
		return r.pims[key].Reconfigure(pc, c.routerID)
	}
	return u
}

func pimListWarnings(vrf string, lists map[string][]PIMRange) {
	for l, rs := range lists {
		if len(rs) == 0 {
			slog.Warn("group list has no multicast ranges: its RP serves no group", "proto", "pim", "list", l, "vrf", vrf)
		}
	}
}

// pimVRFWarnings: a VRF member that runs in the default instance, as before there were
// instances in VRFs.
func pimVRFWarnings(c *Config, vrf string, pc *PIMConfig) {
	if vrf != "" {
		return
	}
	var refs [][2]string
	for _, i := range pc.Interfaces {
		refs = append(refs, [2]string{i.Name, i.Address})
	}
	warnDefaultIGPInVRF(c, "pim", refs)
}

func newPIMIn(v6 bool, vrf string, cfg *PIMConfig, rid netip.Addr, mrib *MainRIB) (*PIM, error) {
	p, err := newPIMAF(v6, cfg, rid, mrib)
	if err != nil || vrf == "" {
		return p, err
	}
	p.vrf, p.log = vrf, p.log.With("vrf", vrf)
	p.onlyIfaces(func(n string) bool { return n == vrf || ifaceMaster(n) == vrf })
	return p, nil
}

// pimRPF resolves the reverse path for PIM: the BGP multicast table first (default VRF),
// then the unicast routing table.
func (r *Router) pimRPF(vrf string, rib *MainRIB, a netip.Addr) (Route, bool) {
	if b := r.bgpRef.Load(); b != nil && vrf == "" {
		if nh, ok := b.mcastRPF(a); ok {
			if rt, ok := rib.Lookup(nh); ok {
				if !rt.NextHop.IsValid() || rt.NextHop.IsUnspecified() {
					rt.NextHop = nh // the BGP next hop is on-link
				}
				return rt, true
			}
		}
	}
	return rib.Lookup(a)
}

// registerPIMAPI serves /api/pim and, for IPv6, /api/pim6.
func (r *Router) registerPIMAPI(mux *apiMux) {
	for _, v6 := range []bool{false, true} {
		path := "/api/pim"
		if v6 {
			path = "/api/pim6"
		}
		serve := func(what string, answer func(p *PIM, w http.ResponseWriter, req *http.Request) any) {
			mux.HandleFunc(path+what, func(w http.ResponseWriter, req *http.Request) {
				vrf := req.URL.Query().Get("vrf")
				p := r.pims[pimKey(v6, vrf)]
				if p == nil {
					http.Error(w, igpNotConfigured(path[len("/api/"):], vrf), 404)
					return
				}
				if a := answer(p, w, req); a != nil {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(a)
				}
			})
		}
		serve("", func(p *PIM, _ http.ResponseWriter, _ *http.Request) any { return p.Status() })
		serve("/rpf", func(p *PIM, w http.ResponseWriter, req *http.Request) any {
			a, err := netip.ParseAddr(req.URL.Query().Get("address"))
			if err != nil || a.IsMulticast() || a.Is6() != p.v6 {
				http.Error(w, "address: a unicast address is needed", 400)
				return nil
			}
			return p.rpfStatus(a)
		})
		serve("/rp-hash", func(p *PIM, w http.ResponseWriter, req *http.Request) any {
			g, err := netip.ParseAddr(req.URL.Query().Get("group"))
			if err != nil || !g.IsMulticast() || g.Is6() != p.v6 {
				http.Error(w, "group: a multicast address is needed", 400)
				return nil
			}
			return p.groupRP(g)
		})
	}
}

// pimIfaceNames lists the interfaces of every instance.
func (c *Config) pimIfaceNames() (out []string) {
	for _, in := range append(c.pimInstances(), c.pim6Instances()...) {
		for _, i := range in.C.Interfaces {
			if !slices.Contains(out, i.Name) {
				out = append(out, i.Name)
			}
		}
	}
	return out
}

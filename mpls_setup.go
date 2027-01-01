package main

import (
	"fmt"
	"log/slog"
	"os/exec"
	"slices"
	"strconv"
)

// enableMPLS loads the kernel's MPLS modules and sizes the label table. It
// reports whether labelled packets can be forwarded.
func enableMPLS() bool {
	if !mplsAvailable() {
		for _, m := range []string{"mpls_router", "mpls_iptunnel"} {
			_ = exec.Command("modprobe", m).Run()
		}
	}
	if !mplsAvailable() {
		return false
	}
	if err := writeSysctl("net/mpls/platform_labels", strconv.Itoa(mplsLabelMax)); err != nil {
		slog.Warn("sysctl", "key", "net/mpls/platform_labels", "err", err)
		return false
	}
	return true
}

// startMPLS creates LDP. It runs before the VRFs, so their labels are reserved
// and their routes find transport labels; after the mpls-kernel unit, which
// opens the kernel's label table (mpls_bgp.go). The returned function stops it.
func (r *Router) startMPLS(cfg *Config) (func(), error) {
	mc := cfg.MPLS
	if mc == nil {
		return func() {}, nil
	}
	nw := newLDPNet()
	if nw == nil {
		return nil, fmt.Errorf("mpls: LDP needs Linux")
	}
	var dp mplsDataplane
	if r.mplsOn.Load() {
		// the mpls-kernel unit opened the kernel's table (mpls_bgp.go); every
		// backend programs it through the mirror
		dp = mplsFwdLDP{r.mfwd}
		ttl := "1"
		if mc.NoPropagateTTL {
			ttl = "0"
			if err := writeSysctl("net/mpls/default_ttl", "255"); err != nil {
				slog.Warn("sysctl", "key", "net/mpls/default_ttl", "err", err)
			}
		}
		if err := writeSysctl("net/mpls/ip_ttl_propagate", ttl); err != nil {
			slog.Warn("sysctl", "key", "net/mpls/ip_ttl_propagate", "err", err)
		}
		if mc.ExplicitNull {
			// the kernel pops label 0 by sending the packet through lo: it must take
			// the labels underneath, and reverse path filtering would drop it there
			for _, k := range [][2]string{{"net/mpls/conf/lo/input", "1"}, {"net/ipv4/conf/lo/rp_filter", "0"}} {
				if err := writeSysctl(k[0], k[1]); err != nil {
					slog.Warn("sysctl", "key", k[0], "err", err)
				}
			}
		}
	} else {
		slog.Warn("kernel MPLS routing not available (CONFIG_MPLS_ROUTING): labels are distributed but nothing is forwarded", "proto", "ldp")
	}
	vpnLabels := map[uint32]string{}
	for i := range cfg.VRFs {
		var asn uint32
		if cfg.BGP != nil {
			asn = cfg.BGP.ASN
		}
		p, err := cfg.VRFs[i].params(asn, cfg.routerID)
		if err != nil {
			return nil, fmt.Errorf("vrf %s: %w", cfg.VRFs[i].Name, err)
		}
		r.labels.Reserve(labelOwnerVRF(cfg.VRFs[i].Name), p.label) // until the VRFs reserve their own
		if p.vpn {
			vpnLabels[p.label] = cfg.VRFs[i].Name
		}
	}
	r.ldp = newLDP(mc, cfg.routerID, r.mrib, nw, dp, r.labels)
	l := r.ldp
	l.sr = r.sr // segment routing: labels for neighbors without LDP (sr_unit.go)
	r.sr.setLDP(l)
	l.setAllocation(compileLDPAlloc(cfg)) // before the first computation (ldp_label.go)
	if h := takeLiveLDP(); h != nil {     // of the process before a live upgrade (ldp_live.go)
		l.adopt(h, compileLDPProt(cfg))
		r.mrib.Relabel() // a route may have changed since newLDP without its label
	}
	stop := r.super.start(r.ctx, "ldp", l.Run)
	stopTTL := func() {}
	if dp != nil {
		stopResponder, err := startTTLResponder(func(n string) bool { return slices.Contains(mc.Interfaces, n) },
			mc.lsrID(cfg.routerID), r.labelInstalled, vpnLabels, &r.ttlReplies) // sr_unit.go
		if err != nil {
			slog.Warn("no ICMP time exceeded for labelled packets: traceroute will not show this hop", "proto", "mpls", "err", err)
		} else {
			stopTTL = stopResponder
		}
	}
	return func() { stopTTL(); stop() }, nil
}

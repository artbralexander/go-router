package main

// Routes leaked between local VRFs (vrfleak.go) in the importing VRF's BGP
// (protocols area), as FRR's and IOS's VRF-to-VRF import does: a route that is in
// the source VRF's BGP table (learned from its neighbors, or originated by its
// redistribute or network statements) is imported into the importing VRF's BGP
// as a path with the source path's attributes: AS path, origin, MED, local
// preference, standard, extended and large communities, plus the source's export
// route targets. The export and import maps run on those attributes, so their set
// clauses change what the importing VRF's neighbors receive.
//
// The imported path carries its source VRF (vpnImport.SrcVRF), the origin-VRF
// marker: it is never leaked again (no A -> B -> A, no A -> B -> C), and its
// forwarding entry is the "leak" route of the RIB (the source's gateway, on-link),
// not a BGP route.

import (
	"maps"
	"net/netip"
)

// leakKey is the import key of a path leaked from VRF src.
func leakKey(src string) string { return "vrf-leak " + src }

// leakBGPPath is one path the leaker imported into a VRF's BGP.
type leakBGPPath struct {
	key   string
	src   string
	attrs *pathAttrs
	fp    string // fingerprint of the attributes: unchanged paths are not set again
}

func attrsFingerprint(a *pathAttrs) string {
	return string(encodeAttrs(a, true, false)) + "|" + a.NextHop.String()
}

// leakBGPIn is what the leaker imported into one VRF's BGP instance.
type leakBGPIn struct {
	b     *BGP
	paths map[netip.Prefix]leakBGPPath
}

// bgpBests returns the best IPv4/IPv6 unicast paths of b that may be leaked:
// imported paths (VPN, EVPN, other leaks) are left out.
func bgpBests(b *BGP) map[netip.Prefix]*pathAttrs {
	out := map[netip.Prefix]*pathAttrs{}
	if b == nil {
		return out
	}
	b.eachBest(func(n nlri, best *bgpPath) {
		if (n.Fam == famIPv4 || n.Fam == famIPv6) && best.importKey == "" {
			out[n.Prefix] = best.Attrs.clone()
		}
	})
	return out
}

// syncBGP makes the leaked paths in dst's BGP instance b match want.
func (l *vrfLeaker) syncBGP(dst string, b *BGP, want map[netip.Prefix]leakBGPPath) {
	st := l.bgpIn[dst]
	if st != nil && st.b != b {
		if st.b != nil {
			for p, x := range st.paths {
				st.b.RemoveImported(prefixNLRI(p), x.key)
			}
		}
		st = nil
	}
	if b == nil {
		delete(l.bgpIn, dst)
		return
	}
	if st == nil {
		st = &leakBGPIn{b: b, paths: map[netip.Prefix]leakBGPPath{}}
		l.bgpIn[dst] = st
	}
	for p, x := range st.paths {
		if w, ok := want[p]; !ok || w.key != x.key {
			b.RemoveImported(prefixNLRI(p), x.key)
			delete(st.paths, p)
		}
	}
	for p, w := range want {
		if x, ok := st.paths[p]; ok && x.fp == w.fp {
			continue
		}
		b.SetImported(prefixNLRI(p), w.key, w.attrs, &vpnImport{From: "vrf " + w.src, SrcVRF: w.src, PE: w.attrs.NextHop})
		st.paths[p] = w
	}
}

// dropBGP removes every path the leaker imported.
func (l *vrfLeaker) dropBGP() {
	for dst := range l.bgpIn {
		l.syncBGP(dst, nil, nil)
	}
}

// publishVRFBGP records (b != nil) or forgets a VRF's BGP instance for vrfBGPOf.
func (r *Router) publishVRFBGP(name string, b *BGP) {
	r.rtg.mu.Lock()
	defer r.rtg.mu.Unlock()
	next := map[string]*BGP{}
	if cur := r.rtg.bgps.Load(); cur != nil {
		next = maps.Clone(*cur)
	}
	if b == nil {
		delete(next, name)
	} else {
		next[name] = b
	}
	r.rtg.bgps.Store(&next)
}

// vrfBGPOf returns a VRF's BGP instance, or nil.
func (r *Router) vrfBGPOf(name string) *BGP {
	if m := r.rtg.bgps.Load(); m != nil {
		return (*m)[name]
	}
	return nil
}

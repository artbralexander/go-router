package main

// Routes leaked between local VRFs (vrfleak.go) in the importing VRF's BGP
// (protocols area). As on IOS, a VRF that imports another VRF's route target
// takes the routes of that VRF's BGP table into its own: they are advertised to
// the importing VRF's BGP neighbors. A leaked route counts as being in the source
// VRF's BGP table when the source learned it by BGP, or its BGP originates it
// (redistribute PROTO, or a network statement for the prefix). The importing
// VRF originates the route itself (origin incomplete, MED from the metric): the
// source's AS path and communities are not carried over.

import (
	"net/netip"
	"slices"
)

// leakBGPSrc is what a source VRF's BGP originates.
type leakBGPSrc struct {
	Redist   []string `json:"r,omitempty"`
	Networks []string `json:"n,omitempty"` // canonical prefixes
}

// leakBGPSources lists the BGP origination settings of every VRF with BGP.
func leakBGPSources(c *Config) map[string]leakBGPSrc {
	out := map[string]leakBGPSrc{}
	for _, v := range c.VRFs {
		if v.BGP == nil {
			continue
		}
		s := leakBGPSrc{Redist: slices.Clone(v.BGP.Redistribute)}
		for _, n := range v.BGP.Networks {
			if p, err := netip.ParsePrefix(n); err == nil {
				s.Networks = append(s.Networks, p.Masked().String())
			} else if a, err := netip.ParseAddr(n); err == nil {
				s.Networks = append(s.Networks, netip.PrefixFrom(a, a.BitLen()).String())
			}
		}
		out[v.Name] = s
	}
	return out
}

// has reports whether the source VRF's BGP table holds r.
func (s leakBGPSrc) has(r Route) bool {
	return r.Proto == "bgp" || slices.Contains(s.Redist, r.Proto) || slices.Contains(s.Networks, r.Prefix.String())
}

// addLeakedBGP adds the leaked routes of a VRF's RIB that came from another
// VRF's BGP table to the routes its BGP originates.
func addLeakedBGP(m *MainRIB, set map[netip.Prefix]Route) {
	for p, r := range m.RedistSet("bgp", []string{"leak"}) {
		if _, ok := set[p]; !ok && r.LeakBGP {
			set[p] = r
		}
	}
}

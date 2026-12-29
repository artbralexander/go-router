package main

// How "configure terminal" treats OSPF lines whose spelling differs from the one the
// router shows: "area 1" and "area 0.0.0.1" are the same area, a range may have a mask or
// a length. A typed line takes the shown spelling before it is compared with the
// configuration, so that it replaces, and "no" finds, the line it means.

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// ospfSpelling returns the canonical tokens of a line of mode in the shown spelling.
func ospfSpelling(mode string, t []string) []string {
	out := slices.Clone(t)
	area := func(i int) {
		if i < len(out) {
			if v, err := strconv.ParseUint(out[i], 10, 32); err == nil {
				out[i] = u32ToAddr(uint32(v)).String()
			}
		}
	}
	at := func(i int, w string) bool { return i < len(out) && out[i] == w }
	// one prefix token at i in place of an address and a mask
	length := func(i int) {
		if i+1 < len(out) && !strings.Contains(out[i], "/") {
			if p, _, err := prefixArgs(out[i:]); err == nil {
				out = slices.Replace(out, i, i+2, p.String())
			}
		}
	}
	switch mode {
	case modeIf:
		if (at(0, "ip") || at(0, "ipv6")) && at(1, "ospf") && at(3, "area") {
			area(4)
		}
		if at(0, "ip") && at(1, "ospf") && at(2, "multi-area") {
			area(3)
		}
		if at(0, "ospfv3") && at(3, "area") { // in the shown order already (ospfv3Spelling)
			area(4)
		}
	case modeOSPF, modeOSPF6, modeOSPFv3, modeOSPFv3AF:
		switch {
		case at(0, "network") && at(3, "area"):
			area(4)
		case at(0, "fast-reroute") && at(3, "area"): // igp_frr.go
			area(4)
		case at(0, "mpls") && at(1, "traffic-eng") && at(2, "area"): // ios_te.go
			area(3)
		case at(0, "area"):
			area(1)
			if mode == modeOSPF && at(2, "range") {
				length(3)
			} else if mode == modeOSPF && at(2, "nssa") && at(3, "range") {
				length(4)
			}
		case at(0, "summary-address") && len(out) > 1 && strings.Contains(out[1], "/"):
			if p, err := netip.ParsePrefix(out[1]); err == nil && p.Addr().Is4() {
				p = p.Masked()
				out = slices.Replace(out, 1, 2, p.Addr().String(), maskString(p.Bits()))
			}
		}
	}
	return out
}

// negateAreaOptions handles "no area A stub|nssa OPTION...": as on IOS the options go and
// the area keeps its type; "no area A stub|nssa" ends that. It returns whether it did.
func negateAreaOptions(mode string, t []string, list []*cfgLine) bool {
	if !slices.Contains([]string{modeOSPF, modeOSPF6, modeOSPFv3, modeOSPFv3AF}, mode) || len(t) < 4 || t[0] != "area" || t[2] != "stub" && t[2] != "nssa" ||
		t[3] == "translate" || t[3] == "range" {
		return false
	}
	valued := func(w string) bool { return w == "metric" || w == "metric-type" }
	done := false
	for _, l := range list {
		have := strings.Fields(l.text)
		if len(have) < 4 || !tokensHavePrefix(l.text, t[:3]) || have[3] == "translate" || have[3] == "range" {
			continue
		}
		keep := slices.Clone(have[:3])
		for i := 3; i < len(have); i++ {
			n := 1
			if valued(have[i]) {
				n = 2
			}
			gone := slices.Contains(t[3:], have[i]) ||
				valued(have[i]) && slices.Contains(t[3:], "default-information-originate") // they belong to it
			if !gone {
				keep = append(keep, have[i:min(i+n, len(have))]...)
			}
			i += n - 1
		}
		if len(keep) < len(have) {
			l.text, done = strings.Join(keep, " "), true
		}
	}
	return done
}

package main

import (
	"net/netip"
	"time"
)

// Which rendezvous point serves a group: static ones, and those learned from the
// bootstrap router (pim_bsr.go) and Auto-RP (pim_autorp.go).

type pimRP struct {
	addr     netip.Addr
	group    netip.Prefix
	override bool // preferred over a learned RP
}

func (c *PIMConfig) allGroups() netip.Prefix { return netip.MustParsePrefix("224.0.0.0/4") }

func (c *PIMConfig) staticRPs() []pimRP {
	var out []pimRP
	for _, r := range c.RPs {
		g := c.allGroups()
		if r.Group != "" {
			g = netip.MustParsePrefix(r.Group).Masked()
		}
		out = append(out, pimRP{addr: netip.MustParseAddr(r.Address), group: g})
	}
	return out
}

// staticRP is the configured RP with the longest matching group range.
func (p *PIM) staticRP(g netip.Addr, override bool) (netip.Addr, bool) {
	best, bits := netip.Addr{}, -1
	for _, r := range p.rps {
		if r.override == override && r.group.Contains(g) && r.group.Bits() > bits {
			best, bits = r.addr, r.group.Bits()
		}
	}
	return best, bits >= 0
}

// rpFor returns the RP for a group.
func (p *PIM) rpFor(g netip.Addr) (netip.Addr, bool) {
	return p.staticRP(g, false)
}

type PIMRPStatus struct {
	RP    string `json:"rp"`
	Group string `json:"group"`
}

func (p *PIM) rpStatus(time.Time) (out []PIMRPStatus) {
	for _, r := range p.rps {
		out = append(out, PIMRPStatus{RP: r.addr.String(), Group: r.group.String()})
	}
	return out
}

func (p *PIM) isDense(netip.Addr) bool { return false }

func (p *PIM) denseEntry(*pimSG) (mfcEntry, bool) { return mfcEntry{}, false }

func (p *PIM) anycastRegister(netip.Addr, netip.Addr, *pimRegisterMsg) bool { return false }

package main

// LDP-IGP synchronization (RFC 5443) for IS-IS: "mpls ldp sync" under router isis, as for
// OSPFv2 (ldp_igp_sync.go, which has the state LDP publishes and the interface and global
// commands). A link that waits for LDP is announced with the largest metric that still
// counts, 16777214 (63 with narrow metrics), so it carries traffic only when there is no
// other way. The metric of the IPv6 topology stays: LDP's labels are for IPv4.

import "time"

// circMetric is the metric of circuit c in the standard topology.
func (s *ISIS) circMetric(c *isisCircuit) uint32 {
	if s.ldps.max[c.ifc.Name] {
		return isisMaxLinkMetric - 1
	}
	return c.metric
}

func (s *ISIS) ldpSyncWanted(c *isisCircuit, now time.Time) (bool, string) {
	if !s.cfg.LDPSync || c.passive {
		return false, ""
	}
	return s.ldps.wanted(c.ifc.Name, now)
}

func (s *ISIS) ldpSyncTick(now time.Time) {
	waits := map[string]bool{}
	for _, c := range s.circuits {
		if on, _ := s.ldpSyncWanted(c, now); on {
			waits[c.ifc.Name] = true
		}
	}
	if s.ldps.change(waits, s.log) {
		s.markDirty()
	}
}

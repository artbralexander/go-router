package main

import (
	"fmt"
	"strings"
)

// showNeighborGR prints the graceful restart part of "show bgp neighbors".
func (c *cliCtx) showNeighborGR(g *BGPNeighborGR) {
	if g == nil {
		return
	}
	fams := func(fs []string) string {
		if len(fs) == 0 {
			return "none"
		}
		out := make([]string, len(fs))
		for i, f := range fs {
			out[i] = famTitle[f]
			if out[i] == "" {
				out[i] = f
			}
		}
		return strings.Join(out, ", ")
	}
	fmt.Fprintln(c.out, "  Graceful restart:")
	if g.Advertised {
		fmt.Fprintf(c.out, "    Local: advertised, restart time %d s, restart bit %s, forwarding kept for %s\n",
			g.RestartTime, onOff(g.RestartBitSent), fams(g.ForwardingSent))
	} else {
		fmt.Fprintln(c.out, "    Local: not advertised")
	}
	if g.Received {
		fmt.Fprintf(c.out, "    Neighbor: advertised, restart time %d s, restart bit %s, forwarding kept for %s\n",
			g.PeerRestartTime, onOff(g.PeerRestarted), fams(g.PeerForwarding))
		if g.Notification {
			fmt.Fprintln(c.out, "    Notification support (RFC 8538): negotiated")
		}
	} else if g.Advertised {
		fmt.Fprintln(c.out, "    Neighbor: not advertised (its routes are flushed when the session ends)")
	}
	if g.LLGRAdvertised || g.LLGRReceived { // bgp_llgr.go
		l := "    Long-lived graceful restart: local "
		if g.LLGRAdvertised {
			l += fmt.Sprintf("stale time %d s", g.LLGRStaleTime)
		} else {
			l += "not advertised"
		}
		if g.LLGRReceived {
			l += fmt.Sprintf(", neighbor stale time %d s", g.PeerLLGRStaleTime)
		} else {
			l += ", neighbor not advertised"
		}
		fmt.Fprintln(c.out, l)
	}
	if len(g.LLGRFamilies) > 0 {
		fmt.Fprintf(c.out, "    Long-lived stale routes kept: %d, families %s, expire in %s\n", g.LLGRRoutes, fams(g.LLGRFamilies), g.LLGRExpiresIn)
	}
	if len(g.EORReceived) > 0 {
		fmt.Fprintf(c.out, "    End-of-RIB received: %s\n", fams(g.EORReceived))
	}
	if g.EORDeferred {
		fmt.Fprintln(c.out, "    End-of-RIB to the neighbor: deferred until the restart converges")
	}
	if len(g.StaleFamilies) > 0 {
		fmt.Fprintf(c.out, "    Stale routes kept (helper): %d, families %s\n", g.StaleRoutes, fams(g.StaleFamilies))
	}
	if r := g.Router; r != nil && r.Restarted {
		if r.Converged {
			fmt.Fprintf(c.out, "    This router restarted: converged after %s (%s), %d stale kernel routes deleted\n",
				r.ConvergedAfter, r.Reason, r.Swept)
			if r.WaitingForPath > 0 {
				fmt.Fprintf(c.out, "    %d kernel routes from before wait for a path to their next hop, at most until select-defer-time (%d s after the start)\n",
					r.WaitingForPath, r.SelectDeferSeconds)
			}
		} else {
			fmt.Fprintf(c.out, "    This router restarted: waiting for End-of-RIB (%d instances, select-defer-time %d s), %d kernel routes from before not yet refreshed\n",
				r.Waiting, r.SelectDeferSeconds, r.StaleKernelRoutes)
		}
	}
}

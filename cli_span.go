package main

// show monitor (span.go).

import (
	"fmt"
	"strings"
)

// monitorShowNode is all of "show monitor": the capture points have their place there too.
func monitorShowNode() *cliNode {
	show := func(match func(s *MonitorStatus, a []string) bool, detail bool) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			return c.showMonitor(func(s *MonitorStatus) bool { return match(s, a) }, detail)
		}
	}
	all := func(*MonitorStatus, []string) bool { return true }
	byID := func(s *MonitorStatus, a []string) bool { return s.ID == atoi(a[0]) }
	byType := func(t string) func(*MonitorStatus, []string) bool {
		return func(s *MonitorStatus, _ []string) bool { return s.Type == t }
	}
	which := func(n *cliNode, m func(*MonitorStatus, []string) bool) *cliNode {
		return n.with(kw("detail", "With the counters of each destination").do(show(m, true))).do(show(m, false))
	}
	return which(kw("monitor", "Port mirroring sessions, packet captures",
		captureShowNode(),
		kw("session", "Mirroring session",
			which(param("<1-66>", "Session number"), byID),
			which(kw("all", "All sessions"), all),
			which(kw("local", "Local sessions"), byType("")),
			which(kw(spanERSource, "ERSPAN source sessions"), byType(spanERSource)),
			which(kw(spanERDest, "ERSPAN destination sessions"), byType(spanERDest)),
		)), all)
}

func (c *cliCtx) showMonitor(match func(*MonitorStatus) bool, detail bool) error {
	var st []MonitorStatus
	if err := c.get("/api/monitor", &st); err != nil {
		return err
	}
	w := c.out
	n := 0
	for i := range st {
		s := &st[i]
		if !match(s) {
			continue
		}
		n++
		line := func(label, v string) { fmt.Fprintf(w, "%-23s: %s\n", label, v) }
		fmt.Fprintf(w, "Session %d\n---------\n", s.ID)
		line("Type", map[string]string{"": "Local Session", spanERSource: "ERSPAN Source Session", spanERDest: "ERSPAN Destination Session"}[s.Type])
		if s.Description != "" {
			line("Description", s.Description)
		}
		if s.Type != "" {
			line("Status", map[bool]string{true: "Admin Enabled", false: "Admin Disabled"}[s.NoShutdown])
		}
		if s.Up {
			line("Operation", "up")
		} else {
			line("Operation", "down ("+s.Reason+")")
		}
		for _, kind := range []struct {
			title string
			name  func(MonitorSource) string
		}{
			{"Source Ports", func(x MonitorSource) string { return x.Interface }},
			{"Source VLANs", func(x MonitorSource) string {
				if x.VLAN == 0 {
					return ""
				}
				return fmt.Sprint(x.VLAN)
			}},
		} {
			by := map[string][]string{}
			for _, x := range s.Sources {
				if v := kind.name(x); v != "" {
					by[x.Direction] = append(by[x.Direction], v)
				}
			}
			if len(by) == 0 {
				continue
			}
			fmt.Fprintf(w, "%-23s:\n", kind.title)
			for _, d := range [][2]string{{"rx", "RX Only"}, {"tx", "TX Only"}, {"", "Both"}} {
				if len(by[d[0]]) > 0 {
					line("    "+d[1], strings.Join(by[d[0]], ","))
				}
			}
		}
		if s.FilterVLAN != "" {
			line("Filter VLANs", s.FilterVLAN)
		}
		var native, repl []string
		for _, d := range s.Destinations {
			if d.Replicate {
				repl = append(repl, d.Interface)
			} else {
				native = append(native, d.Interface)
			}
		}
		if len(native) > 0 {
			line("Destination Ports", strings.Join(native, ","))
			if s.Type == "" {
				line("    Encapsulation", "Native")
				line("          Ingress", "Disabled")
			}
		}
		if len(repl) > 0 {
			line("Destination Ports", strings.Join(repl, ","))
			line("    Encapsulation", "Replicate")
			line("          Ingress", "Disabled")
		}
		if s.Type != "" {
			e := s.er()
			or := func(v string) string {
				if v == "" {
					return "not set"
				}
				return v
			}
			if s.Type == spanERSource {
				line("Destination IP Address", or(e.Address))
				line("Origin IP Address", or(e.Origin))
				line("MTU", fmt.Sprint(orInt(e.MTU, 1500)))
				line("IP TTL", fmt.Sprint(orInt(e.TTL, 255)))
				line("IP DSCP", fmt.Sprint(e.DSCP))
				line("Header type", map[bool]string{true: "III", false: "II"}[e.HeaderType == 3])
			} else {
				line("Source IP Address", or(e.Address))
			}
			line("ERSPAN ID", fmt.Sprint(e.ID))
			if e.VRF != "" {
				line("VRF", e.VRF)
			}
		}
		for _, m := range s.Missing {
			line("Not copied", m)
		}
		if detail {
			for _, x := range s.Copies {
				line("Copies to "+x.Destination, fmt.Sprintf("%d frames, %d bytes, %d failed", x.Packets, x.Bytes, x.Failed))
				if x.Refused > 0 {
					line("Dropped on "+x.Destination, fmt.Sprintf("%d frames that are not copies", x.Refused))
				}
			}
		}
		fmt.Fprintln(w)
	}
	if n == 0 {
		fmt.Fprintln(w, "No SPAN configuration is present in the system for the given session.")
	}
	return nil
}

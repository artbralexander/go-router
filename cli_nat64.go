package main

// "show nat64 translations" and "show nat64 statistics".

import (
	"fmt"
	"time"
)

func nat64ShowNode() *cliNode {
	return kw("nat64", "NAT64 information",
		kw("translations", "IPv6 hosts and the IPv4 addresses they are translated to").do(func(c *cliCtx, _ []string) error { return c.showNAT64(false) }),
		kw("statistics", "NAT64 devices, fast path and counters").do(func(c *cliCtx, _ []string) error { return c.showNAT64(true) }),
		mapShowNode(modeMAPT, "MAP-T domains and interfaces"), mapShowNode(modeMAPE, "MAP-E domains and interfaces"), // map_config.go
	)
}

func (c *cliCtx) showNAT64(stats bool) error {
	var st []NAT64Status
	if err := c.get("/api/nat64", &st); err != nil {
		return err
	}
	if len(st) == 0 {
		fmt.Fprintln(c.out, "NAT64 is not translating (no complete nat64 configuration)")
		return nil
	}
	vrf := func(v string) string {
		if v == "" {
			return "default"
		}
		return v
	}
	if !stats {
		w := c.tab()
		fmt.Fprintln(w, "VRF\tIPv6 host\tIPv4 address\tType\tAge\tIdle")
		for _, s := range st {
			for _, b := range s.Bindings {
				typ, age, idle := "dynamic", (time.Duration(b.Age) * time.Second).String(), (time.Duration(b.Idle) * time.Second).String()
				if b.Static {
					typ, age, idle = "static", "-", "-"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", vrf(s.VRF), b.IPv6, b.IPv4, typ, age, idle)
			}
		}
		return w.Flush()
	}
	for i, s := range st {
		if i > 0 {
			fmt.Fprintln(c.out)
		}
		out := s.Outside
		if out == "" {
			out = "none (static mappings only)"
		}
		fmt.Fprintf(c.out, "VRF %s, device %s\n", vrf(s.VRF), s.Device)
		fmt.Fprintf(c.out, "  Prefix %s, internal range %s\n", s.Prefix, s.Range)
		if s.List != "" {
			fmt.Fprintf(c.out, "  Access list %s, overload to %s\n", s.List, out)
		} else {
			fmt.Fprintf(c.out, "  Overload: %s\n", out)
		}
		fmt.Fprintf(c.out, "  Kernel fast path: %s\n", s.FastPath)
		dyn := 0
		for _, b := range s.Bindings {
			if !b.Static {
				dyn++
			}
		}
		fmt.Fprintf(c.out, "  Bindings: %d dynamic, %d static\n", dyn, len(s.Bindings)-dyn)
		k := s.Counters
		fmt.Fprintf(c.out, "  User space: IPv6->IPv4 %d of %d, IPv4->IPv6 %d of %d\n", k["ipv4_out"], k["ipv6_in"], k["ipv6_out"], k["ipv4_in"])
		if _, ok := k["fast_ipv6_to_ipv4"]; ok {
			fmt.Fprintf(c.out, "  Kernel:     IPv6->IPv4 %d, IPv4->IPv6 %d\n", k["fast_ipv6_to_ipv4"], k["fast_ipv4_to_ipv6"])
		}
		fmt.Fprintf(c.out, "  Dropped %d: access list %d, no binding %d, range exhausted %d\n", k["dropped"], k["denied"], k["no_binding"], k["exhausted"])
	}
	return nil
}

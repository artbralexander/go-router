package main

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// "show fabric forwarding anycast-gateway" (NX-OS), "show evpn arp-cache", "show evpn
// duplicate" and "clear evpn dup-addr" (FRR), from /api/evpn/irb.

func fabricShowNode() *cliNode {
	return kw("fabric", "VXLAN fabric",
		kw("forwarding", "Forwarding of the fabric",
			kw("anycast-gateway", "Anycast gateways and learning of host addresses per VNI").do(func(c *cliCtx, _ []string) error { return c.showGateways() })))
}

func arpCacheShowNode() *cliNode {
	return kw("arp-cache", "Addresses of the hosts in the VNIs, here and behind other VTEPs",
		kw("vni", "VNI",
			param("<1-16777215>", "VNI").do(func(c *cliCtx, a []string) error { return c.showARPCache(a[0]) }),
			kw("all", "All VNIs").do(func(c *cliCtx, _ []string) error { return c.showARPCache("") })),
	).do(func(c *cliCtx, _ []string) error { return c.showARPCache("") })
}

func evpnDuplicateShowNode() *cliNode {
	return kw("duplicate", "MAC and IP addresses that keep moving").do(func(c *cliCtx, _ []string) error { return c.showEVPNDuplicates() })
}

func evpnClearNode() *cliNode {
	clearAddr := func(c *cliCtx, vni, addr string) error {
		q := url.Values{"vni": {vni}}
		if addr != "" {
			if m, err := net.ParseMAC(addr); err == nil {
				addr = m.String()
			} else if a, err := netip.ParseAddr(addr); err == nil {
				addr = a.String()
			}
			q.Set("address", addr)
		}
		return c.postShow("/api/evpn/duplicates/clear?"+q.Encode(), func(r map[string]int) {
			fmt.Fprintf(c.out, "%d duplicate addresses cleared\n", r["cleared"])
		})
	}
	return kw("evpn", "EVPN",
		kw("dup-addr", "Let MAC and IP addresses found to be duplicates move again",
			kw("vni", "VNI",
				kw("all", "All VNIs").do(func(c *cliCtx, _ []string) error { return clearAddr(c, "0", "") }),
				param("<1-16777215>", "VNI",
					kw("mac", "One MAC address", param("H.H.H", "MAC address").do(func(c *cliCtx, a []string) error { return clearAddr(c, a[0], a[1]) })),
					kw("ip", "One IP address", param("ADDR", "IPv4 or IPv6 address").do(func(c *cliCtx, a []string) error { return clearAddr(c, a[0], a[1]) })),
				).do(func(c *cliCtx, a []string) error { return clearAddr(c, a[0], "") }))))
}

func (c *cliCtx) irbStatus() (st IRBStatus, err error) { return st, c.get("/api/evpn/irb", &st) }

func (c *cliCtx) showGateways() error {
	st, err := c.irbStatus()
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Anycast gateway MAC: %s\n", orStr(ciscoMAC(st.GatewayMAC), "none"))
	onOff := map[bool]string{true: "yes", false: "no"}
	w := c.tab()
	fmt.Fprintln(w, "VNI\tInterface\tVRF\tL3VNI\tAnycast\tIP learning\tARP suppression\tLocal\tRemote\tAddresses")
	for _, v := range st.VNIs {
		l3, local := "-", 0
		if v.L3VNI != 0 {
			l3 = fmt.Sprint(v.L3VNI)
		}
		for _, h := range v.Hosts {
			if h.Local {
				local++
			}
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\n", v.VNI, v.Bridge, orStr(v.VRF, "default"), l3, onOff[v.Gateway], onOff[v.Learn],
			onOff[v.Suppress], local, len(v.Hosts)-local, orStr(strings.Join(v.Addresses, ", "), "-"))
	}
	w.Flush()
	for _, v := range st.VNIs {
		switch {
		case v.DefGW:
			fmt.Fprintf(c.out, "VNI %d: the addresses are advertised as the default gateway of other VTEPs\n", v.VNI)
		case v.Advertise:
			fmt.Fprintf(c.out, "VNI %d: the addresses are advertised to other VTEPs\n", v.VNI)
		}
	}
	for _, i := range st.Idle {
		what := "interface " + i.Interface
		if i.Interface == "" {
			what = fmt.Sprintf("VNI %d", i.VNI)
		}
		fmt.Fprintf(c.out, "%% %s: %s\n", what, i.Why)
	}
	return nil
}

func (c *cliCtx) showARPCache(vni string) error {
	st, err := c.irbStatus()
	if err != nil {
		return err
	}
	found := false
	for _, v := range st.VNIs {
		if vni != "" && vni != strconv.Itoa(int(v.VNI)) {
			continue
		}
		found = true
		fmt.Fprintf(c.out, "\nVNI %d, addresses (local and remote): %d\n", v.VNI, len(v.Hosts))
		if len(v.Hosts) == 0 {
			continue
		}
		w := c.tab()
		fmt.Fprintln(w, "Address\tMAC\tType\tPort/VTEP\tSequence\tFlags")
		for _, h := range v.Hosts {
			kind, where := "remote", h.VTEP
			if h.Local {
				kind, where = "local", orStr(h.Port, "-")
			}
			if h.ESI != "" {
				where += " (" + h.ESI + ")"
			}
			var f []string
			for _, x := range []struct {
				on   bool
				name string
			}{{h.Proxy, "proxy"}, {h.Router, "router"}, {h.Sticky, "sticky"}, {!h.Neighbor, "not installed"}} {
				if x.on {
					f = append(f, x.name)
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n", h.IP, h.MAC, kind, where, h.Seq, orStr(strings.Join(f, ", "), "-"))
		}
		w.Flush()
	}
	if !found && vni != "" {
		fmt.Fprintf(c.out, "%% VNI %s is not configured\n", vni)
	}
	return nil
}

func (c *cliCtx) showEVPNDuplicates() error {
	st, err := c.irbStatus()
	if err != nil {
		return err
	}
	w := c.tab()
	n := 0
	for _, v := range st.VNIs {
		for _, d := range v.Duplicates {
			if n++; n == 1 {
				fmt.Fprintln(w, "VNI\tAddress\tMoves\tState")
			}
			state := fmt.Sprintf("followed (a duplicate after more than %d moves in %s)", d.Limit, time.Duration(d.Window)*time.Second)
			switch {
			case d.Held:
				state = "duplicate: not followed until cleared"
			case d.Frozen > 0:
				state = "duplicate: not followed for " + (time.Duration(d.Frozen) * time.Second).String()
			}
			fmt.Fprintf(w, "%d\t%s\t%d\t%s\n", v.VNI, d.Address, d.Moves, state)
		}
	}
	w.Flush()
	if n == 0 {
		fmt.Fprintln(c.out, "No address has moved lately")
	}
	return nil
}

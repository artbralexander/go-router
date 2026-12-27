package main

import (
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// orderConnected gives the kernel's connected routes in table the order of connectedBefore, for
// the subnets that several interfaces have. The routes of the RIB through such a subnet name
// their interface (Route.shared), but the subnet's own hosts, a BGP neighbor say, are reached
// through the first of the kernel's equal routes: that of the address set first. A route that
// has to go back is removed and appended; the ones before it carry the traffic meanwhile.
func orderConnected(run func(...string) ([]byte, error), table uint32, shared map[netip.Prefix]bool) {
	for p := range shared {
		fam := "-4"
		if p.Addr().Is6() {
			fam = "-6"
		}
		tab := strconv.FormatUint(uint64(table), 10)
		out, err := run("ip", "-j", fam, "route", "show", "exact", p.String(), "table", tab, "proto", "kernel")
		if err != nil {
			slog.Debug("connected routes of the kernel not read", "prefix", p, "err", err)
			continue
		}
		var have []kernelConn
		if len(strings.TrimSpace(string(out))) > 0 && json.Unmarshal(out, &have) != nil {
			continue
		}
		for _, r := range connMoves(have) {
			args := r.args(p, tab)
			if _, err := run(append([]string{"ip", fam, "route", "del"}, args...)...); err != nil {
				continue // it has just gone
			}
			if r.Expires > 0 {
				args = append(args, "expires", strconv.Itoa(r.Expires))
			}
			if fam == "-4" {
				args = append(args, ipMTUArgs(r.Dev)...)
			}
			if _, err := run(append([]string{"ip", fam, "route", "append"}, args...)...); err != nil {
				slog.Warn("connected route not written again", "prefix", p, "interface", r.Dev, "err", err)
			}
		}
	}
}

// kernelConn is a connected route as "ip -j route" prints it.
type kernelConn struct {
	Dev     string `json:"dev"`
	Scope   string `json:"scope"`
	Src     string `json:"prefsrc"`
	Metric  int    `json:"metric"`
	Expires int    `json:"expires"`
	Gateway string `json:"gateway"`
}

func (r kernelConn) args(p netip.Prefix, table string) []string {
	a := []string{p.String(), "dev", r.Dev, "table", table, "proto", "kernel"}
	if r.Scope != "" {
		a = append(a, "scope", r.Scope)
	}
	if r.Src != "" {
		a = append(a, "src", r.Src)
	}
	if r.Metric != 0 {
		a = append(a, "metric", strconv.Itoa(r.Metric))
	}
	return a
}

// connMoves returns the routes of have to take out and append, in this order, to get them into
// the order of connectedBefore. Routes with different metrics are somebody's intention and stay.
func connMoves(have []kernelConn) []kernelConn {
	at := map[string]int{}
	for i, r := range have {
		if _, twice := at[r.Dev]; twice || r.Gateway != "" || r.Metric != have[0].Metric {
			return nil
		}
		at[r.Dev] = i
	}
	want := slices.Clone(have)
	slices.SortFunc(want, func(a, b kernelConn) int {
		if connectedBefore(a.Dev, b.Dev) {
			return -1
		}
		return 1
	})
	stay, last := 0, -1 // the first ones that are in order already
	for stay < len(want) && at[want[stay].Dev] > last {
		last = at[want[stay].Dev]
		stay++
	}
	return want[stay:]
}

// connectedBack is called when the RIB has ordered its own route for p out of the kernel because
// an interface has the subnet again. The kernel keys an IPv4 route by table, prefix and metric:
// a route of a protocol for p that was written after the interface came up, but before the RIB
// saw it, has taken the place of the kernel's connected route, and the kernel does not write
// that again. This looks once the delete is done, in the queue of the writes. (IPv6 connected
// routes have a metric of their own.) Caller holds mu.
func (m *MainRIB) connectedBack(p netip.Prefix) {
	f := lateOf(m.fib)
	if f == nil || f.table == 0 || !p.Addr().Is4() || p.Bits() == 32 {
		return
	}
	keep := m.connected
	_ = f.w.do(p, false, func() error {
		if !grExiting.Load() {
			restoreConnected(execRunner, f.table, p, interfacesIn(p, keep))
		}
		return nil
	})
}

// interfacesIn lists the interfaces of a table that are up and have an address in the subnet p.
func interfacesIn(p netip.Prefix, keep func(string) bool) (out []string) {
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || keep != nil && !keep(ifc.Name) {
			continue
		}
		addrs, _ := ifc.Addrs()
		if slices.ContainsFunc(addrs, func(a net.Addr) bool {
			n, err := netip.ParsePrefix(a.String())
			return err == nil && n.Masked() == p
		}) {
			out = append(out, ifc.Name)
		}
	}
	return out
}

// restoreConnected writes the connected routes for p that the kernel should have through devs
// and has not.
func restoreConnected(run func(...string) ([]byte, error), table uint32, p netip.Prefix, devs []string) {
	tab := strconv.FormatUint(uint64(table), 10)
	var have []kernelConn
	out, err := run("ip", "-j", "-4", "route", "show", "exact", p.String(), "table", tab, "proto", "kernel")
	if err != nil || len(strings.TrimSpace(string(out))) > 0 && json.Unmarshal(out, &have) != nil {
		slog.Debug("connected routes of the kernel not read", "prefix", p, "err", err)
		return
	}
	for _, dev := range devs {
		if slices.ContainsFunc(have, func(r kernelConn) bool { return r.Dev == dev }) {
			continue
		}
		var links []struct {
			Addrs []struct {
				Local     string `json:"local"`
				Bits      int    `json:"prefixlen"`
				NoRoute   bool   `json:"noprefixroute"`
				Metric    int    `json:"metric"`
				Secondary bool   `json:"secondary"`
			} `json:"addr_info"`
		}
		out, err := run("ip", "-j", "-4", "addr", "show", "dev", dev)
		if err != nil || json.Unmarshal(out, &links) != nil {
			continue // it has just gone
		}
		for _, l := range links {
			for _, a := range l.Addrs {
				ip, err := netip.ParseAddr(a.Local)
				if err != nil || a.NoRoute || a.Secondary || netip.PrefixFrom(ip, a.Bits).Masked() != p {
					continue
				}
				r := kernelConn{Dev: dev, Scope: "link", Src: a.Local, Metric: a.Metric}
				args := append([]string{"ip", "-4", "route", "append"}, r.args(p, tab)...)
				if out, err := run(append(args, ipMTUArgs(dev)...)...); err != nil {
					slog.Warn("connected route not written again", "prefix", p, "interface", dev, "err", err, "output", strings.TrimSpace(string(out)))
				} else {
					slog.Info("connected route written again: another route had taken its place", "prefix", p, "interface", dev)
				}
			}
		}
	}
}

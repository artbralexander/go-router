package main

import (
	"encoding/json"
	"log/slog"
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

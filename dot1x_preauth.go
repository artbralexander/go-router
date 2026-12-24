package main

// The access list of an open port ("authentication open" with "ip access-group NAME in" or
// "ipv6 traffic-filter NAME in"): it says what hosts may do before they log in, and a list
// the RADIUS server gives to a host takes its place for that host and address family.
//
// The port's list stays where port access lists are (table bridge bgprouter, fw_bridge.go).
// Its chain starts with a set of the hosts that have a list of their own, which this file
// keeps in step with the sessions. A host that is missing in the set is held to both
// lists, so an error here never lets more through.

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
)

// dot1xOwnSets are the sets of table bridge bgprouter, per address family.
var dot1xOwnSets = [2]string{"dot1x4", "dot1x6"}

// dot1xOwnLists are the hosts with lists of their own, as set elements per family.
type dot1xOwnLists struct {
	mu    sync.Mutex // after fwMu
	hosts [2][]string
	have  [2]bool // the set is in the loaded ruleset
	run   func(script string) error
}

var dot1xOwn = &dot1xOwnLists{run: func(s string) error { return runNft(s) }}

func dot1xOwnElement(port string, mac [6]byte) string {
	return nftQuote(port) + " . " + guardHWText(mac)
}

// dot1xOpenPorts are the ports whose access list is for hosts without one of their own.
func dot1xOpenPorts(c *Config) map[string]bool {
	var out map[string]bool // nil without any: a compiled configuration equals a parsed one
	for _, n := range dot1xEnforced(c) {
		if p := c.Dot1x.port(n); p != nil && p.Open {
			if out == nil {
				out = map[string]bool{}
			}
			out[n] = true
		}
	}
	return out
}

// script brings the loaded sets to hosts.
func (o *dot1xOwnLists) script(flush bool) string {
	var b strings.Builder
	for i, name := range dot1xOwnSets {
		if !o.have[i] {
			continue
		}
		if flush {
			fmt.Fprintf(&b, "flush set bridge bgprouter %s\n", name)
		}
		if len(o.hosts[i]) > 0 {
			fmt.Fprintf(&b, "add element bridge bgprouter %s { %s }\n", name, strings.Join(o.hosts[i], ", "))
		}
	}
	return b.String()
}

// set makes hosts the ones with lists of their own.
func (o *dot1xOwnLists) set(hosts [2][]string) error {
	for i := range hosts {
		slices.Sort(hosts[i])
	}
	fwMu.Lock()
	defer fwMu.Unlock()
	o.mu.Lock()
	defer o.mu.Unlock()
	if slices.Equal(hosts[0], o.hosts[0]) && slices.Equal(hosts[1], o.hosts[1]) {
		return nil
	}
	old := o.hosts
	o.hosts = hosts
	if s := o.script(true); s != "" {
		if err := o.run(s); err != nil {
			o.hosts = old
			return fmt.Errorf("hosts with their own access list: %w", err)
		}
	}
	return nil
}

// keep adds the hosts to a firewall ruleset about to be loaded. fwMu is held.
func (o *dot1xOwnLists) keep(script string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	for i, name := range dot1xOwnSets {
		o.have[i] = strings.Contains(script, "  set "+name+" {")
	}
	add := o.script(false)
	if add != "" && !strings.HasSuffix(script, "\n") {
		script += "\n"
	}
	return script + add
}

// noFirewall notes that the ruleset is gone. fwMu is held.
func (o *dot1xOwnLists) noFirewall() {
	o.mu.Lock()
	o.have = [2]bool{}
	o.mu.Unlock()
}

// loadACLs puts the servers' lists into the kernel, and tells the ports' lists which hosts
// have one. A host leaves the port's list only after its own is in place, and is back
// under it before its own goes.
func (d *dot1xRuntime) loadACLs(script string, own [2][]string) error {
	for i := range own {
		slices.Sort(own[i])
	}
	same := func(a, b [2][]string) bool { return slices.Equal(a[0], b[0]) && slices.Equal(a[1], b[1]) }
	if script != d.acls {
		var both [2][]string
		for i := range own {
			for _, h := range d.own[i] {
				if slices.Contains(own[i], h) {
					both[i] = append(both[i], h)
				}
			}
		}
		if !same(both, d.own) {
			if err := d.be.OwnLists(both); err != nil {
				return err
			}
			d.own = both
		}
		if err := d.be.LoadACLs(script); err != nil {
			return err
		}
		d.acls = script
	}
	if same(own, d.own) {
		return nil
	}
	if err := d.be.OwnLists(own); err != nil {
		// they are held to both lists: too little passes, not too much
		slog.Warn("dot1x: the port's access list still applies to hosts with their own", "err", err)
		return nil
	}
	d.own = own
	return nil
}

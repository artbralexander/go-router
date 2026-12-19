package main

import (
	"log/slog"
	"maps"
	"net/netip"
	"strings"
	"time"
)

// DHCPv6 prefix delegation on more than one multi-WAN uplink.
//
// Every WAN client with "ipv6 dhcp client pd" asks for its own prefix, and every
// LAN interface with "ipv6 address dhcp-pd subnet-id N" takes subnet N of each of
// them, so LAN hosts autoconfigure one address per uplink. Three things keep the
// prefixes apart:
//
//   - source routing: packets from an uplink's delegated prefix leave through
//     that uplink (rules 600+N and 610+N, the IPv6 twins of the rules for the
//     uplink's IPv4 address), since the provider drops packets from another
//     provider's prefix;
//   - deprecation: while an uplink is down, router advertisements carry its LAN
//     prefixes with preferred lifetime 0 and a valid lifetime of at most two
//     hours, so hosts open new connections from the other uplinks' prefixes;
//   - recovery: when the uplink is healthy again, the prefixes are advertised
//     with their delegated lifetimes and become preferred again.
//
// The DHCPv6 server's address pool follows the first WAN interface's prefix
// only: a pool takes one delegated prefix.

// pdDeprecatedValid caps the valid lifetime advertised for a deprecated prefix.
// Hosts do not shorten a valid lifetime below two hours from an unauthenticated
// RA (RFC 4862 5.5.3 e), so a longer one would only be ignored.
const pdDeprecatedValid = 2 * time.Hour

// mwanPDRules route packets from an uplink's delegated prefix: more specific
// routes of the main table first (the LANs), then the uplink's own table.
func mwanPDRules(u mwanUp, main uint32) []mwanRule {
	if !u.PD6.IsValid() {
		return nil
	}
	return []mwanRule{
		{V6: true, Prio: mwanPrioFrom + u.N, From: u.PD6, Table: main, Suppress: true},
		{V6: true, Prio: mwanPrioFromT + u.N, From: u.PD6, Table: u.table()},
	}
}

// pdDeprecate works out which uplinks' delegated prefixes are to be deprecated
// and tells the router when that changes (m.mu held).
func (m *mwanManager) pdDeprecate(ups []mwanUp) {
	down := map[string]bool{}
	for _, u := range ups {
		if u.PD6.IsValid() && !u.Healthy {
			down[u.Interface] = true
		}
	}
	if maps.Equal(down, m.pdDown) {
		return
	}
	for _, u := range ups {
		switch {
		case down[u.Interface] && !m.pdDown[u.Interface]:
			slog.Warn("multi-wan: LAN prefixes of a failed uplink deprecated", "uplink", u.Name, "prefix", u.PD6)
		case !down[u.Interface] && m.pdDown[u.Interface]:
			slog.Info("multi-wan: LAN prefixes of an uplink preferred again", "uplink", u.Name, "prefix", u.PD6)
		}
	}
	m.pdDown = down
	if m.onPDDown != nil {
		m.onPDDown(maps.Clone(down))
	}
}

// pdLifetimes are the lifetimes advertised for a LAN prefix: those delegated, or
// while its uplink is down, deprecated with a short valid lifetime.
func pdLifetimes(valid, pref time.Duration, down bool) (time.Duration, time.Duration) {
	if down && valid > 0 {
		return min(valid, pdDeprecatedValid), 0
	}
	return valid, pref
}

// delegatedFrom takes the prefixes delegated through WAN interface src to the LAN
// services, and remembers them for a service that starts again. server: the
// DHCPv6 server's pools follow them too (the first WAN interface only).
func (r *Router) delegatedFrom(src string, server bool) func(string, netip.Prefix, time.Duration, time.Duration) {
	return func(name string, prefix netip.Prefix, valid, pref time.Duration) {
		at := time.Now()
		deliver := func() {
			r.svcMu.Lock()
			dh, ra, down := r.dhcp6, r.ra, r.st.pdDown[src]
			r.svcMu.Unlock()
			left := func(d time.Duration) time.Duration {
				if d >= 1<<32*time.Second-time.Hour {
					return d
				}
				return max(d-time.Since(at), 0)
			}
			v, p := pdLifetimes(left(valid), left(pref), down)
			if dh != nil && server {
				dh.setPrefix(name, prefix, v, p)
			}
			if ra != nil {
				ra.SetPrefix(name, prefix, v, p)
			}
		}
		key := src + " " + name + " " + prefix.String()
		r.setService(func() {
			if valid > 0 {
				r.st.pd[key] = deliver
			} else {
				delete(r.st.pd, key)
			}
		})
		deliver()
		if m := r.haState().mwan; m != nil {
			m.poke() // source routing for a new prefix
		}
	}
}

// forgetPD drops the prefixes of a WAN client that stopped.
func (r *Router) forgetPD(src string) {
	r.setService(func() {
		maps.DeleteFunc(r.st.pd, func(k string, _ func()) bool { return strings.HasPrefix(k, src+" ") })
		delete(r.st.pdDown, src)
	})
}

// setPDDown records which uplinks are down and advertises their LAN prefixes again.
func (r *Router) setPDDown(down map[string]bool) {
	r.setService(func() { r.st.pdDown = down })
	r.replayPD()
}

// pdPrefixOf is the prefix delegated through a WAN interface, if any.
func (r *Router) pdPrefixOf(iface string) netip.Prefix {
	w := r.wanOf(iface)
	if w == nil {
		return netip.Prefix{}
	}
	p, _ := netip.ParsePrefix(w.Status().Delegated)
	return p
}

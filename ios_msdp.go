package main

import (
	"fmt"
	"net/netip"
	"slices"
)

// IOS text of msdp.go: "ip msdp [vrf NAME] ...".

func msdpGlobal() *cliNode {
	name := param("WORD", "VRF name", msdpLines(2)...)
	name.vrfArg = true
	return kw("msdp", "MSDP: exchange active sources with other RPs", append(msdpLines(0), kw("vrf", "Settings of a VRF's instance", name))...)
}

func msdpLines(skip int) []*cliNode {
	cmd := func(f func(m *MSDPConfig, t []string) error) func(*iosB, []string) error {
		return pimCmd(func(c *PIMConfig, t []string) error {
			if c.MSDP == nil {
				c.MSDP = &MSDPConfig{}
			}
			return f(c.MSDP, t)
		})
	}
	// a line about the peer in token n, which may come before "ip msdp peer"
	peer := func(n int, f func(x *MSDPPeer, t []string)) func(*iosB, []string) error {
		return cmd(func(m *MSDPConfig, t []string) error { f(m.peer(t[n]), t); return nil })
	}
	addr := func(next ...*cliNode) *cliNode { return param("A.B.C.D", "Peer address", next...) }
	declare := peer(1, func(x *MSDPPeer, t []string) {
		x.Undeclared, x.Source, x.RemoteAS = false, "", 0
		for t = t[2:]; len(t) >= 2; t = t[2:] {
			if t[0] == "connect-source" {
				x.Source = t[1]
			} else {
				x.RemoteAS = uint32(atoi(t[1]))
			}
		}
	})
	as := func() *cliNode {
		return kw("remote-as", "AS of the peer, for the RPF check", param("<1-4294967295>", "AS number").set(declare).key(skip+4))
	}
	filter := func(dir string, set func(x *MSDPPeer, acl string)) *cliNode {
		return kw(dir, "Sources "+map[string]string{"in": "taken from", "out": "told to"}[dir]+" a peer",
			addr(kw("list", "Extended access list with source and group", param("WORD", "Access list").
				set(peer(2, func(x *MSDPPeer, t []string) { set(x, t[4]) })).key(skip+5))))
	}
	return []*cliNode{
		kw("peer", "Configure an MSDP peer", addr(
			kw("connect-source", "Interface whose address the session uses", interfaceParam("Interface", as()).set(declare).key(skip+4)), as()).
			set(declare).key(skip+4)),
		kw("description", "Describe a peer", addr(param("LINE", "Text").
			set(peer(1, func(x *MSDPPeer, t []string) { x.Description = t[2] })).key(skip+4))),
		kw("mesh-group", "Peers that all have sessions with each other", param("WORD", "Name of the group",
			addr().set(peer(2, func(x *MSDPPeer, t []string) { x.MeshGroup = t[1] })).many())),
		kw("password", "TCP MD5 password", kw("peer", "Of a peer", addr(param("WORD", "Password").
			set(peer(2, func(x *MSDPPeer, t []string) { x.Password = t[3] })).key(skip+5)))),
		kw("sa-filter", "Filter sources", filter("in", func(x *MSDPPeer, l string) { x.FilterIn = l }), filter("out", func(x *MSDPPeer, l string) { x.FilterOut = l })),
		kw("sa-limit", "Most sources a peer may announce", addr(param("<1-20000>", "Sources").
			set(peer(1, func(x *MSDPPeer, t []string) { x.SALimit = atoi(t[2]) })).key(skip+4))),
		kw("keepalive", "Keepalive and hold time of a session", addr(param("<1-60>", "Keepalive interval in seconds (60)", param("<2-75>", "Hold time in seconds (75)").
			set(peer(1, func(x *MSDPPeer, t []string) { x.Keepalive, x.Hold = atoi(t[2]), atoi(t[3]) })).key(skip+4)))),
		kw("default-peer", "Take all sources of a peer, without RPF check", addr().set(peer(1, func(x *MSDPPeer, _ []string) { x.Default = true })).many()),
		kw("shutdown", "Take a peer out of service", addr().set(peer(1, func(x *MSDPPeer, _ []string) { x.Shutdown = true })).many()),
		kw("originator-id", "Interface whose address is the RP address in our messages",
			interfaceParam("Interface").set(cmd(func(m *MSDPConfig, t []string) error { m.Originator = t[1]; return nil })).key(skip+3)),
		kw("timer", "Time between connection attempts",
			param("<1-60>", "Seconds (30)").set(cmd(func(m *MSDPConfig, t []string) error { m.Retry = atoi(t[1]); return nil }))),
	}
}

// peer finds the settings of an address, new ones for an address without them.
func (m *MSDPConfig) peer(addr string) *MSDPPeer {
	a := netip.MustParseAddr(addr).String()
	i := slices.IndexFunc(m.Peers, func(x MSDPPeer) bool { return x.Address == a })
	if i < 0 {
		m.Peers, i = append(m.Peers, MSDPPeer{Address: a, Undeclared: true}), len(m.Peers)
	}
	return &m.Peers[i]
}

func renderMSDP(m *MSDPConfig, head string, w func(string, ...any)) {
	if m == nil {
		return
	}
	for _, x := range m.Peers {
		a := x.Address
		if !x.Undeclared {
			s := head + " peer " + a
			if x.Source != "" {
				s += " connect-source " + x.Source
			}
			if x.RemoteAS != 0 {
				s += fmt.Sprintf(" remote-as %d", x.RemoteAS)
			}
			w("%s", s)
		}
		if x.Description != "" {
			w("%s description %s %s", head, a, x.Description)
		}
		if x.Password != "" {
			w("%s password peer %s %s", head, a, x.Password)
		}
		if x.MeshGroup != "" {
			w("%s mesh-group %s %s", head, x.MeshGroup, a)
		}
		if x.FilterIn != "" {
			w("%s sa-filter in %s list %s", head, a, x.FilterIn)
		}
		if x.FilterOut != "" {
			w("%s sa-filter out %s list %s", head, a, x.FilterOut)
		}
		if x.SALimit != 0 {
			w("%s sa-limit %s %d", head, a, x.SALimit)
		}
		if x.Hold != 0 {
			w("%s keepalive %s %d %d", head, a, x.Keepalive, x.Hold)
		}
		if x.Default {
			w("%s default-peer %s", head, a)
		}
		if x.Shutdown {
			w("%s shutdown %s", head, a)
		}
	}
	if m.Originator != "" {
		w("%s originator-id %s", head, m.Originator)
	}
	if m.Retry != 0 {
		w("%s timer %d", head, m.Retry)
	}
}

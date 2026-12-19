package main

// ============================================================================
// SYN proxy (VyOS "firewall ... synproxy"; IOS has "ip tcp intercept", a
// global list-driven feature, but the access-list entry is where this firewall
// decides what to permit, so the proxy is an entry option):
//
//	ip access-list extended FROM-WAN
//	 10 permit tcp any host 192.0.2.10 eq 443 synproxy mss 1460 wscale 7
//	interface eth0
//	 ip access-group FROM-WAN in
//
// The router answers the client's SYN itself with a SYN cookie, and opens the
// connection to the server only when the client's ACK proves the handshake is
// real. A SYN flood therefore never reaches the server and creates no
// connection-tracking state.
//
// nftables needs three parts, all generated here:
//
//   - in the inbound access-list chain (prerouting, priority raw, before
//     connection tracking): the entry's matches plus "tcp flags syn" get
//     "notrack", so the SYN creates no state;
//   - in the input and forward chains, before "ct state invalid drop": the
//     entry's matches on packets from that interface in state untracked (the
//     SYN) or invalid (the client's ACK, which conntrack has never seen) go to
//     "synproxy mss N wscale N timestamp sack-perm";
//   - net.netfilter.nf_conntrack_tcp_loose = 0 while any bound list has such an
//     entry, so that the client's ACK is invalid instead of starting a tracked
//     connection mid-stream (ctApply saves and restores the old value).
//
// Limits: inbound access groups only (not outbound, zone classes, NAT, policy
// routing or QoS lists), TCP permit entries, no interface in a VRF (the proxy's
// own packets are routed in the main table). The flowtable and the XDP
// classifier leave such interfaces to nftables, because a proxied connection
// needs sequence-number translation on every packet. On VPP, an access group
// already keeps the interface in kernel mode.
// ============================================================================

import (
	"fmt"
	"strings"
	"sync"
)

// ACLSynProxy is "synproxy [mss N] [wscale N]"; zero means the default.
type ACLSynProxy struct {
	MSS    int  `json:"mss,omitempty"`
	WScale *int `json:"wscale,omitempty"`
}

const (
	synproxyMSS4   = 1460
	synproxyMSS6   = 1440
	synproxyWScale = 7
)

// aceSynProxy checks the option on an entry.
func aceSynProxy(r *aclRule, e ACE) error {
	s := e.SynProxy
	if s == nil {
		return nil
	}
	switch {
	case e.Action != "permit":
		return fmt.Errorf("synproxy is for permit entries")
	case e.Protocol != "tcp":
		return fmt.Errorf("synproxy needs protocol tcp")
	case e.Established || e.TCPFlags != "":
		return fmt.Errorf("synproxy cannot be combined with TCP flag matches")
	case e.ConnLimit != nil:
		return fmt.Errorf("synproxy cannot be combined with connection-limit: the SYN is not tracked")
	case e.AddToGroup != "":
		return fmt.Errorf("synproxy cannot be combined with add-to-group")
	case s.MSS != 0 && (s.MSS < 536 || s.MSS > 65495):
		return fmt.Errorf("synproxy mss %d: 536-65495", s.MSS)
	case s.WScale != nil && (*s.WScale < 0 || *s.WScale > 14):
		return fmt.Errorf("synproxy wscale %d: 0-14", *s.WScale)
	}
	c := *s
	r.SynProxy = &c
	return nil
}

func (s *ACLSynProxy) text() string {
	out := "synproxy"
	if s.MSS != 0 {
		out += fmt.Sprintf(" mss %d", s.MSS)
	}
	if s.WScale != nil {
		out += fmt.Sprintf(" wscale %d", *s.WScale)
	}
	return out
}

// nft is the synproxy statement.
func (s *ACLSynProxy) nft(v6 bool) string {
	mss, ws := synproxyMSS4, synproxyWScale
	if v6 {
		mss = synproxyMSS6
	}
	if s.MSS != 0 {
		mss = s.MSS
	}
	if s.WScale != nil {
		ws = *s.WScale
	}
	return fmt.Sprintf("synproxy mss %d wscale %d timestamp sack-perm", mss, ws)
}

// parseACESynProxy reads "synproxy [mss N] [wscale N]" at t[*i].
func parseACESynProxy(e *ACE, t []string, i *int) error {
	s := &ACLSynProxy{}
	for *i+1 < len(t) {
		w := t[*i+1]
		if w != "mss" && w != "wscale" {
			break
		}
		if *i+2 >= len(t) {
			return fmt.Errorf("synproxy %s needs a value", w)
		}
		var n int
		if _, err := fmt.Sscan(t[*i+2], &n); err != nil {
			return fmt.Errorf("synproxy %s: bad number %q", w, t[*i+2])
		}
		if w == "mss" {
			s.MSS = n
		} else {
			s.WScale = &n
		}
		*i += 2
	}
	e.SynProxy = s
	return nil
}

// synproxyCheckBinding rejects a list with a synproxy entry where it cannot work.
func synproxyCheckBinding(prog *aclProg, g AccessGroup, vrfOf func(string) string) error {
	if prog == nil || !prog.hasSynProxy() {
		return nil
	}
	if g.Direction == "out" {
		return fmt.Errorf("access list %s on %s out: synproxy works on inbound access groups only", g.List, g.Interface)
	}
	if vrfOf != nil {
		if v := vrfOf(g.Interface); v != "" {
			return fmt.Errorf("access list %s on %s: synproxy is not supported on an interface in a VRF (%s)", g.List, g.Interface, v)
		}
	}
	return nil
}

func (p *aclProg) hasSynProxy() bool {
	if p == nil {
		return false
	}
	for _, r := range p.Rules {
		if r.SynProxy != nil {
			return true
		}
	}
	return false
}

// hasSynProxy says whether any bound list proxies SYNs.
func (p *fwPolicy) hasSynProxy() bool {
	if p == nil {
		return false
	}
	for _, b := range p.Bindings {
		if !b.Out && b.Prog.hasSynProxy() {
			return true
		}
	}
	return false
}

// synproxySysctls are the connection-tracking settings the proxy needs.
func synproxySysctls(c *Config) map[string]string {
	if c == nil || c.Firewall == nil || bindObjectGroups(c) != nil {
		return nil
	}
	p, err := buildFWPolicy(c.Firewall, nil)
	if err != nil || !p.hasSynProxy() {
		return nil
	}
	return map[string]string{"nf_conntrack_tcp_loose": "0"}
}

// synproxyMatch are the entry's matches, one per alternative, without its
// limits, log or verdict.
func synproxyMatch(p *aclProg, i int) []string {
	parts := nftACLParts(p, i)
	var out []string
	for _, a := range ruleAlts(&p.Rules[i], p.V6) {
		out = append(out, strings.TrimSpace(strings.Join(parts, " ")+" "+a))
	}
	return out
}

// synproxyNotrack are the rules of the access-list chain, before entry i's own,
// that keep its SYNs out of connection tracking (only in the firewall's own
// chains: keyPfx is empty).
func synproxyNotrack(p *aclProg, i int, keyPfx string) []string {
	if p.Rules[i].SynProxy == nil || keyPfx != "" {
		return nil
	}
	var out []string
	for _, m := range synproxyMatch(p, i) {
		out = append(out, m+" tcp flags & (fin | syn | rst | ack) == syn notrack")
	}
	return out
}

// synproxyRules are the rules of the input and forward chains that hand the
// untracked SYNs and the clients' ACKs to the proxy.
func synproxyRules(p *fwPolicy, opts fwCompileOpts) []string {
	if p == nil || opts.NoSynProxy {
		return nil
	}
	var out []string
	for _, b := range p.Bindings {
		if b.Out || b.Prog == nil {
			continue
		}
		fam := map[bool]string{false: "ipv4", true: "ipv6"}[b.V6]
		for i, r := range b.Prog.Rules {
			if r.SynProxy == nil {
				continue
			}
			for _, m := range synproxyMatch(b.Prog, i) {
				out = append(out, fmt.Sprintf("iifname %s meta nfproto %s %s ct state invalid,untracked counter %s comment %s",
					nftQuote(b.Iface), fam, m, r.SynProxy.nft(b.V6), nftQuote("synproxy "+b.Prog.ruleKey(i))))
			}
		}
	}
	return out
}

// synproxyGrammar is the access-list entry option.
func synproxyGrammar(leaf func(*cliNode) *cliNode) *cliNode {
	ws := kw("wscale", "Window scale the router offers the client", leaf(param("<0-14>", "Window scale (default 7)")))
	mss := kw("mss", "Maximum segment size the router offers the client",
		leaf(param("<536-65495>", "Bytes (default 1460, IPv6 1440)", ws)))
	return leaf(kw("synproxy", "Answer the SYN at the router; open the connection to the server after the handshake", mss, ws))
}

// dropSynProxy turns synproxy entries into plain permits, for a kernel without
// nft synproxy.
func (p *fwPolicy) dropSynProxy() {
	for _, b := range p.Bindings {
		if b.Prog == nil {
			continue
		}
		for i := range b.Prog.Rules {
			b.Prog.Rules[i].SynProxy = nil
		}
	}
}

var (
	synproxyMu      sync.Mutex
	synproxyRefused string // why the last load runs without the proxy
)

// synproxySetNote records, after a load, whether the proxy is active.
func synproxySetNote(pol *fwPolicy, opts fwCompileOpts, err error) {
	if err != nil {
		return
	}
	synproxyMu.Lock()
	defer synproxyMu.Unlock()
	synproxyRefused = ""
	if opts.NoSynProxy {
		synproxyRefused = "SYN proxy not active: the kernel has no nft synproxy"
	}
}

// synproxyNote is what show access-lists adds to a synproxy entry.
func synproxyNote() string {
	synproxyMu.Lock()
	defer synproxyMu.Unlock()
	return synproxyRefused
}

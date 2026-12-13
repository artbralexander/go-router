package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

const (
	mdnsCap     = 241
	mdnsVersion = "MDNS2"
	mdnsType    = 241
	mdnsMax     = bgpMaxLen - bgpHeaderLen - 9
	mdnsHops    = 16
)

type MDNSGroup struct {
	RD         string   `json:"rd"`
	Interfaces []string `json:"interfaces"`
	Peers      []string `json:"peers,omitempty"`
}

func mdnsMember(b *iosB, t []string) error {
	for i := range b.c.MDNS {
		if b.c.MDNS[i].RD == b.mdnsRD {
			return b.c.MDNS[i].add(t)
		}
	}
	b.c.MDNS = append(b.c.MDNS, MDNSGroup{RD: b.mdnsRD})
	return b.c.MDNS[len(b.c.MDNS)-1].add(t)
}
func (g *MDNSGroup) add(t []string) error {
	if t[0] == "interface" {
		g.Interfaces = appendUnique(g.Interfaces, t[1])
	} else {
		g.Peers = appendUnique(g.Peers, t[1])
	}
	return nil
}

func (g MDNSGroup) all() bool { return len(g.Peers) == 1 && g.Peers[0] == "all" }

func validateMDNS(c *Config) error {
	if len(c.MDNS) > 0 && c.BGP == nil {
		return fmt.Errorf("address-family mdns requires router bgp")
	}
	seen := map[routeDist]bool{}
	links := map[string]bool{}
	for _, g := range c.MDNS {
		rd, err := parseRD(g.RD)
		if err != nil {
			return err
		}
		if seen[rd] || (!g.all() && (len(g.Interfaces) == 0 || len(g.Interfaces)+len(g.Peers) < 2)) {
			return fmt.Errorf("RD %s must be unique and have neighbor all activate or a local interface and another member", g.RD)
		}
		seen[rd] = true
		for _, n := range g.Interfaces {
			if validIfname(n) != nil || links[n] || c.vrfOf(n) != "" {
				return fmt.Errorf("need a unique default VRF interface, got %q", n)
			}
			links[n] = true
		}
		if g.all() {
			continue
		}
		peers := map[netip.Addr]bool{}
		for _, s := range g.Peers {
			a, err := netip.ParseAddr(s)
			if err != nil || peers[a] || !slices.ContainsFunc(c.BGP.Neighbors, func(n NeighborConfig) bool { p, e := netip.ParseAddr(n.Address); return e == nil && p == a }) {
				return fmt.Errorf("need a unique configured BGP neighbor, got %q", s)
			}
			peers[a] = true
		}
	}
	return nil
}

type mdnsPacket struct {
	rd   routeDist
	link string // empty for BGP imports
	data []byte
	v6   bool
	from *Peer
	hops byte
}
type mdnsRelay struct {
	speakers []*BGP
	wildcard bool
	groups   map[routeDist]MDNSGroup
	imports  map[netip.Addr]map[routeDist]bool
	in       chan mdnsPacket
}

func newMDNS(groups []MDNSGroup) *mdnsRelay {
	if len(groups) == 0 {
		return nil
	}
	m := &mdnsRelay{groups: map[routeDist]MDNSGroup{}, imports: map[netip.Addr]map[routeDist]bool{}, in: make(chan mdnsPacket, 128)}
	for _, g := range groups {
		rd, _ := parseRD(g.RD)
		m.groups[rd] = g
		if g.all() {
			m.wildcard = true
			continue
		}
		for _, s := range g.Peers {
			a := netip.MustParseAddr(s)
			if m.imports[a] == nil {
				m.imports[a] = map[routeDist]bool{}
			}
			m.imports[a][rd] = true
		}
	}
	return m
}

func (m *mdnsRelay) attach(b *BGP) {
	if m != nil {
		b.mdns = m
		m.speakers = append(m.speakers, b)
	}
}
func (m *mdnsRelay) enabled(p *Peer) bool {
	return m != nil && (m.wildcard || (p.bgp.vrf == "" && m.imports[p.addr] != nil))
}
func (m *mdnsRelay) receive(p *Peer, b []byte) {
	if len(b) < 9 {
		return
	}
	rd := routeDist(b[:8])
	hops := b[8] & 127
	if hops >= mdnsHops {
		return
	}
	if m.groups[rd].all() || (p.bgp.vrf == "" && m.imports[p.addr][rd]) {
		m.offer(mdnsPacket{rd: rd, from: p, v6: b[8]&128 != 0, hops: hops, data: b[9:]})
	}
}
func (m *mdnsRelay) offer(p mdnsPacket) {
	d := p.data
	if len(d) < 12 || len(d) > mdnsMax || d[2]&0x78 != 0 {
		return
	}
	select {
	case m.in <- p:
	default:
	}
}

// Never let discovery traffic build a backlog behind routing updates.
func (p *Peer) sendMDNS(msg []byte) {
	if p == nil {
		return
	}
	p.mu.Lock()
	s := p.est
	p.mu.Unlock()
	if s == nil || !s.mdns {
		return
	}
	s.qmu.Lock()
	defer s.qmu.Unlock()
	if len(s.queue) >= 16 {
		return
	}
	s.queue = append(s.queue, msg)
	select {
	case s.qsig <- struct{}{}:
	default:
	}
}

func (m *mdnsRelay) forward(p mdnsPacket, local func(string, bool, []byte), remote func(*Peer, []byte)) {
	g := m.groups[p.rd]
	for _, n := range g.Interfaces {
		if n != p.link {
			local(n, p.v6, p.data)
		}
	}
	if len(g.Peers) == 0 || p.hops == 0 || (p.from != nil && !g.all()) {
		return
	}
	flags := p.hops - 1
	if p.v6 {
		flags |= 128
	}
	msg := bgpMessage(mdnsType, append(append(p.rd[:], flags), p.data...))
	for _, b := range m.speakers {
		if g.all() {
			for _, peer := range b.peerMap() {
				if peer != p.from {
					remote(peer, msg)
				}
			}
		} else if b.vrf == "" {
			for _, addr := range g.Peers {
				if peer := b.peerAt(netip.MustParseAddr(addr)); peer != nil {
					remote(peer, msg)
				}
			}
		}
	}
}

type mdnsLink struct {
	name string
	v6   bool
}

func (l mdnsLink) addr() *net.UDPAddr {
	if l.v6 {
		return &net.UDPAddr{IP: net.ParseIP("ff02::fb"), Zone: l.name, Port: 5353}
	}
	return &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
}

func (m *mdnsRelay) read(ctx context.Context, c *net.UDPConn, rd routeDist, l mdnsLink, errs chan<- error) {
	buf := make([]byte, mdnsMax+1)
	for {
		size, src, err := c.ReadFromUDP(buf)
		if err != nil {
			select {
			case errs <- err:
			case <-ctx.Done():
			}
			return
		}
		if src.Port == 5353 {
			m.offer(mdnsPacket{rd: rd, link: l.name, v6: l.v6, hops: mdnsHops, data: slices.Clone(buf[:size])})
		}
	}
}
func (m *mdnsRelay) run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	links := map[mdnsLink]*net.UDPConn{}
	errs := make(chan error)
	for rd, g := range m.groups {
		for _, n := range g.Interfaces {
			for _, v6 := range []bool{false, true} {
				l := mdnsLink{n, v6}
				c, err := openMDNS(l)
				if err != nil && v6 && errors.Is(err, syscall.EAFNOSUPPORT) {
					continue
				}
				if err != nil {
					return fmt.Errorf("mdns %s: %w", n, err)
				}
				defer c.Close()
				links[l] = c
				go m.read(ctx, c, rd, l, errs)
			}
		}
	}
	local := func(n string, v6 bool, d []byte) {
		l := mdnsLink{n, v6}
		if c := links[l]; c != nil {
			c.WriteToUDP(d, l.addr())
		}
	}
	// Bound both duplicate state and fan-out per RD.
	type digest struct {
		v6   bool
		hash [32]byte
	}
	type recent struct {
		start  time.Time
		hashes map[digest]bool
	}
	cache := map[routeDist]recent{}
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errs:
			return fmt.Errorf("mdns: %w", err)
		case p := <-m.in:
			r := cache[p.rd]
			if time.Since(r.start) >= time.Second {
				r = recent{time.Now(), map[digest]bool{}}
				cache[p.rd] = r
			}
			key := digest{p.v6, sha256.Sum256(p.data)}
			if r.hashes[key] || len(r.hashes) >= 100 {
				continue
			}
			r.hashes[key] = true
			m.forward(p, local, (*Peer).sendMDNS)
		}
	}
}

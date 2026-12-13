package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"
)

const (
	mdnsCap     = 241
	mdnsVersion = "MDNS1"
	mdnsType    = 241
	mdnsMax     = bgpMaxLen - bgpHeaderLen - 8
)

type MDNSGroup struct {
	RD         string   `json:"rd"`
	Interfaces []string `json:"interfaces"`
	Peers      []string `json:"peers,omitempty"`
}

func mdnsMember(b *iosB, t []string) error {
	for i := range b.c.MDNS {
		if b.c.MDNS[i].RD == t[2] {
			return b.c.MDNS[i].add(t)
		}
	}
	b.c.MDNS = append(b.c.MDNS, MDNSGroup{RD: t[2]})
	return b.c.MDNS[len(b.c.MDNS)-1].add(t)
}
func (g *MDNSGroup) add(t []string) error {
	if t[3] == "interface" {
		g.Interfaces = appendUnique(g.Interfaces, t[4])
	} else {
		g.Peers = appendUnique(g.Peers, t[4])
	}
	return nil
}

func validateMDNS(c *Config) error {
	seen := map[routeDist]bool{}
	links := map[string]bool{}
	for _, g := range c.MDNS {
		rd, err := parseRD(g.RD)
		if err != nil {
			return err
		}
		if seen[rd] || len(g.Interfaces) == 0 || len(g.Interfaces)+len(g.Peers) < 2 {
			return fmt.Errorf("RD %s must be unique and have a local interface and another member", g.RD)
		}
		seen[rd] = true
		for _, n := range g.Interfaces {
			if validIfname(n) != nil || links[n] || c.vrfOf(n) != "" {
				return fmt.Errorf("need a unique default VRF interface, got %q", n)
			}
			links[n] = true
		}
		peers := map[netip.Addr]bool{}
		for _, s := range g.Peers {
			a, err := netip.ParseAddr(s)
			if err != nil || peers[a] || c.BGP == nil || !slices.ContainsFunc(c.BGP.Neighbors, func(n NeighborConfig) bool { p, e := netip.ParseAddr(n.Address); return e == nil && p == a }) {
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
}
type mdnsRelay struct {
	groups  map[routeDist]MDNSGroup
	imports map[netip.Addr]map[routeDist]bool
	in      chan mdnsPacket
}

func newMDNS(groups []MDNSGroup) *mdnsRelay {
	if len(groups) == 0 {
		return nil
	}
	m := &mdnsRelay{map[routeDist]MDNSGroup{}, map[netip.Addr]map[routeDist]bool{}, make(chan mdnsPacket, 128)}
	for _, g := range groups {
		rd, _ := parseRD(g.RD)
		m.groups[rd] = g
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
func (m *mdnsRelay) enabled(a netip.Addr) bool { return m != nil && m.imports[a] != nil }
func (m *mdnsRelay) receive(a netip.Addr, b []byte) {
	if len(b) < 8 {
		return
	}
	rd := routeDist(b[:8])
	if m.imports[a][rd] {
		m.offer(mdnsPacket{rd, "", b[8:]})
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
func (b *BGP) sendMDNS(a netip.Addr, msg []byte) {
	p := b.peerAt(a)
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

func (m *mdnsRelay) forward(p mdnsPacket, local func(string, []byte), remote func(netip.Addr, []byte)) {
	g := m.groups[p.rd]
	for _, n := range g.Interfaces {
		if n != p.link {
			local(n, p.data)
		}
	}
	if p.link == "" || len(g.Peers) == 0 {
		return
	}
	msg := bgpMessage(mdnsType, append(p.rd[:], p.data...))
	for _, s := range g.Peers {
		remote(netip.MustParseAddr(s), msg)
	}
}

var mdnsAddr = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

func (m *mdnsRelay) read(ctx context.Context, c *net.UDPConn, rd routeDist, n string, errs chan<- error) {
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
			m.offer(mdnsPacket{rd, n, slices.Clone(buf[:size])})
		}
	}
}
func (m *mdnsRelay) run(ctx context.Context, b *BGP) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	links := map[string]*net.UDPConn{}
	errs := make(chan error)
	for rd, g := range m.groups {
		for _, n := range g.Interfaces {
			c, err := openMDNS(n)
			if err != nil {
				return fmt.Errorf("mdns %s: %w", n, err)
			}
			defer c.Close()
			links[n] = c
			go m.read(ctx, c, rd, n, errs)
		}
	}
	local := func(n string, d []byte) { links[n].WriteToUDP(d, mdnsAddr) }
	// Bound both duplicate state and fan-out per RD.
	type recent struct {
		start  time.Time
		hashes map[[32]byte]bool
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
				r = recent{time.Now(), map[[32]byte]bool{}}
				cache[p.rd] = r
			}
			key := sha256.Sum256(p.data)
			if r.hashes[key] || len(r.hashes) >= 100 {
				continue
			}
			r.hashes[key] = true
			m.forward(p, local, b.sendMDNS)
		}
	}
}

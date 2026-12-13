package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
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
	// mdnsActiveGroups is how many groups can carry traffic in one second.
	mdnsActiveGroups = 256
)

// maxMDNSGroup is the highest "mdns group" number.
const maxMDNSGroup = 65535

// mdnsActive reports whether any session is asked to carry mDNS.
func (bg *BGPConfig) mdnsActive() bool {
	if bg == nil {
		return false
	}
	for _, g := range bg.PeerGroups {
		if g.MDNS {
			return true
		}
	}
	return bg.MDNSAll || slices.ContainsFunc(bg.Neighbors, func(n NeighborConfig) bool { return n.MDNS })
}

func validateMDNS(c *Config) error {
	for _, ic := range c.Interfaces {
		switch {
		case ic.MDNSGroup == 0:
		case ic.MDNSGroup < 0 || ic.MDNSGroup > maxMDNSGroup:
			return fmt.Errorf("interface %s: group must be 1-%d, got %d", ic.Name, maxMDNSGroup, ic.MDNSGroup)
		case validIfname(ic.Name) != nil || c.vrfOf(ic.Name) != "":
			return fmt.Errorf("interface %s: mdns runs on default VRF interfaces only", ic.Name)
		}
	}
	return nil
}

type mdnsPacket struct {
	group uint16
	link  string // empty for BGP imports
	data  []byte
	v6    bool
	from  *Peer
	hops  byte
}
type mdnsRelay struct {
	speakers []*BGP
	all      bool              // "neighbor all activate"
	links    map[string]uint16 // interface -> group
	in       chan mdnsPacket
}

// newMDNS returns nil when the configuration neither reflects nor relays mDNS.
func newMDNS(c *Config) *mdnsRelay {
	m := &mdnsRelay{links: map[string]uint16{}, in: make(chan mdnsPacket, 128)}
	for _, ic := range c.Interfaces {
		if ic.MDNSGroup != 0 {
			m.links[ic.Name] = uint16(ic.MDNSGroup)
		}
	}
	if len(m.links) == 0 && !c.BGP.mdnsActive() {
		return nil
	}
	m.all = c.BGP != nil && c.BGP.MDNSAll
	return m
}

func (m *mdnsRelay) attach(b *BGP) {
	if m != nil {
		b.mdns = m
		m.speakers = append(m.speakers, b)
	}
}
func (m *mdnsRelay) enabled(p *Peer) bool {
	return m != nil && (m.all || p.cfg.MDNS)
}

// The wire carries the group in eight bytes, then a byte holding the address
// family and the remaining hops.
func (m *mdnsRelay) receive(p *Peer, b []byte) {
	if len(b) < 9 || !m.enabled(p) {
		return
	}
	group := binary.BigEndian.Uint64(b)
	hops := b[8] & 127
	if group == 0 || group > maxMDNSGroup || hops >= mdnsHops {
		return
	}
	m.offer(mdnsPacket{group: uint16(group), from: p, v6: b[8]&128 != 0, hops: hops, data: b[9:]})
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
	for n, group := range m.links {
		if group == p.group && n != p.link {
			local(n, p.v6, p.data)
		}
	}
	if p.hops == 0 {
		return
	}
	flags := p.hops - 1
	if p.v6 {
		flags |= 128
	}
	msg := bgpMessage(mdnsType, append(append(binary.BigEndian.AppendUint64(nil, uint64(p.group)), flags), p.data...))
	for _, b := range m.speakers {
		for _, peer := range b.peerMap() {
			if peer != p.from && m.enabled(peer) {
				remote(peer, msg)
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

func (m *mdnsRelay) read(ctx context.Context, c *net.UDPConn, group uint16, l mdnsLink, errs chan<- error) {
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
			m.offer(mdnsPacket{group: group, link: l.name, v6: l.v6, hops: mdnsHops, data: slices.Clone(buf[:size])})
		}
	}
}
func (m *mdnsRelay) run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	links := map[mdnsLink]*net.UDPConn{}
	errs := make(chan error)
	for n, group := range m.links {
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
			go m.read(ctx, c, group, l, errs)
		}
	}
	local := func(n string, v6 bool, d []byte) {
		l := mdnsLink{n, v6}
		if c := links[l]; c != nil {
			c.WriteToUDP(d, l.addr())
		}
	}
	// Bound duplicate state and fan-out per group, and the number of groups:
	// a transit router accepts any group number from its peers.
	type digest struct {
		v6   bool
		hash [32]byte
	}
	type recent struct {
		start  time.Time
		hashes map[digest]bool
	}
	cache := map[uint16]recent{}
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errs:
			return fmt.Errorf("mdns: %w", err)
		case p := <-m.in:
			r, known := cache[p.group]
			if !known && len(cache) >= mdnsActiveGroups {
				maps.DeleteFunc(cache, func(_ uint16, r recent) bool { return time.Since(r.start) >= time.Second })
				if len(cache) >= mdnsActiveGroups {
					continue
				}
			}
			if time.Since(r.start) >= time.Second {
				r = recent{time.Now(), map[digest]bool{}}
				cache[p.group] = r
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

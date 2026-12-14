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
	"strings"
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

// mdnsServiceList returns a service list by name, creating it.
func (b *iosB) mdnsServiceList(name string) *MDNSServiceList {
	for i := range b.c.MDNSLists {
		if b.c.MDNSLists[i].Name == name {
			return &b.c.MDNSLists[i]
		}
	}
	b.c.MDNSLists = append(b.c.MDNSLists, MDNSServiceList{Name: name})
	return &b.c.MDNSLists[len(b.c.MDNSLists)-1]
}

// mdnsMatch is "match WORD" in a service list.
func mdnsMatch(b *iosB, t []string) error {
	word := strings.ToLower(t[1])
	if _, err := mdnsMatchTypes(word); err != nil {
		return err
	}
	l := b.mdnsServiceList(b.mdnsList)
	l.Match = appendUnique(l.Match, word)
	return nil
}

func validateMDNS(c *Config) error {
	lists := map[string]bool{}
	for _, l := range c.MDNSLists {
		if l.Name == "" || lists[l.Name] {
			return fmt.Errorf("service-list names must be unique and not empty, got %q", l.Name)
		}
		lists[l.Name] = true
		for _, word := range l.Match {
			if _, err := mdnsMatchTypes(word); err != nil {
				return fmt.Errorf("service-list %s: %w", l.Name, err)
			}
		}
	}
	defined := func(where string, names ...[]string) error {
		for _, n := range slices.Concat(names...) {
			if !lists[n] {
				return fmt.Errorf("%s: service-list %q is not defined", where, n)
			}
		}
		return nil
	}
	if bg := c.BGP; bg != nil {
		for name, g := range bg.PeerGroups {
			if err := defined("peer-group "+name, g.MDNSIn, g.MDNSOut); err != nil {
				return err
			}
		}
		for _, n := range bg.Neighbors {
			if err := defined("neighbor "+n.Address, n.MDNSIn, n.MDNSOut); err != nil {
				return err
			}
		}
	}
	for _, ic := range c.Interfaces {
		if err := defined("interface "+ic.Name, ic.MDNSIn, ic.MDNSOut); err != nil {
			return err
		}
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
	// service lists and where they apply to interfaces
	lists    map[string]mdnsAllow
	ifaceIn  map[string][]string
	ifaceOut map[string][]string
	hosts    map[mdnsHost]map[string]time.Time // services of each host
	in       chan mdnsPacket
}

// newMDNS returns nil when the configuration neither reflects nor relays mDNS.
func newMDNS(c *Config) *mdnsRelay {
	m := &mdnsRelay{links: map[string]uint16{}, in: make(chan mdnsPacket, 128),
		lists: map[string]mdnsAllow{}, ifaceIn: map[string][]string{}, ifaceOut: map[string][]string{},
		hosts: map[mdnsHost]map[string]time.Time{}}
	for _, l := range c.MDNSLists {
		a := mdnsAllow{}
		for _, word := range l.Match {
			types, _ := mdnsMatchTypes(word) // validated
			for _, t := range types {
				a[t] = true
			}
		}
		m.lists[l.Name] = a
	}
	for _, ic := range c.Interfaces {
		m.ifaceIn[ic.Name], m.ifaceOut[ic.Name] = ic.MDNSIn, ic.MDNSOut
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
		b.mdns.Store(m)
		m.speakers = append(m.speakers, b)
	}
}

// detach unhooks a relay that is stopping from its BGP instances.
func (m *mdnsRelay) detach() {
	for _, b := range m.speakers {
		b.mdns.CompareAndSwap(m, nil)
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
		if group != p.group || n == p.link {
			continue
		}
		if d := m.filter(p.group, p.data, m.allow(m.ifaceOut[n])); d != nil {
			local(n, p.v6, d)
		}
	}
	if p.hops == 0 {
		return
	}
	flags := p.hops - 1
	if p.v6 {
		flags |= 128
	}
	head := append(binary.BigEndian.AppendUint64(nil, uint64(p.group)), flags)
	for _, b := range m.speakers {
		for _, peer := range b.peerMap() {
			if peer == p.from || !m.enabled(peer) {
				continue
			}
			if d := m.filter(p.group, p.data, m.allow(peer.cfg.MDNSOut)); d != nil {
				remote(peer, bgpMessage(mdnsType, slices.Concat(head, d)))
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
			// filter first, so a copy that was cut down does not hide a fuller one
			if !m.admit(&p) {
				continue
			}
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

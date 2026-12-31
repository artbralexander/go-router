package main

// The engine of application recognition: it is given the first packets of connections
// (nbar_linux.go), keeps the little state that is needed to read them (nbar_msg.go) and
// says which application each connection belongs to. See docs/nbar.md.
//
// Everything here can be driven by strangers, so every table has a limit in total and
// one per host, and a connection for which there is no room is judged by the packet at
// hand alone. What is not recognised, for whatever reason, is "unknown", never a guess.
//
// Server names are personal data. They are compared and forgotten: no status, log line,
// file or metric has one. The only way to see them is "monitor nbar", which shows them
// to an administrator while it runs (nbarWatch).

import (
	"cmp"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	nbarMaxFlows     = 4096 // connections with a half-read opening
	nbarFlowsPerHost = 64
	nbarFlowTimeout  = 10 * time.Second
	// packets with data after which a connection is given up
	nbarGiveUpTCP = 5
	nbarGiveUpUDP = 4

	nbarSeenTTL    = time.Hour
	nbarSeenHost   = 256 // remembered servers per host
	nbarAskedMin   = time.Minute
	nbarAskedMax   = time.Hour
	nbarRetryMax   = 1024
	nbarRetryTimes = 4
	nbarRetryEvery = 50 * time.Millisecond
	nbarWatchMax   = 4 // "monitor nbar" at the same time
)

// nbarConn identifies a connection, by its original direction.
type nbarConn struct {
	Src, Dst     netip.Addr
	SPort, DPort uint16
	Proto        uint8
	Zone         uint16
}

func nbarConnOf(e *CTEntry) nbarConn {
	return nbarConn{Src: e.Original.Src, Dst: e.Original.Dst, SPort: e.Original.SPort, DPort: e.Original.DPort,
		Proto: uint8(e.ProtoNum), Zone: e.Zone}
}

// nbarHost is what limits count by: an IPv4 address, or an IPv6 host's /64, because a
// host has as many addresses there as it likes.
func nbarHost(a netip.Addr) netip.Addr {
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return a
}

// nbarFlow is a connection being read.
type nbarFlow struct {
	began   time.Time
	packets int
	base    uint32 // TCP sequence number of the first byte
	stream  *nbarStream
	quic    *nbarQUIC
}

// nbarLearned is what a host was seen to reach at an address and port (port 0: the
// answer of the router's DNS server).
type nbarLearnKey struct {
	Src, Dst netip.Addr
	Proto    uint8
	Port     uint16
}

type nbarLearned struct {
	app int
	end time.Time
}

// nbarKernel is what the engine does to the kernel; the tests have their own.
type nbarKernel interface {
	// setApp writes the application into a connection's label. gone is true when the
	// kernel does not have the connection (yet).
	setApp(c nbarConn, app int) (gone bool, err error)
	// learn changes the maps that policy routing expects applications from; flush empties
	// them first
	learn(flush bool, del []nbarLearnKey, add map[nbarLearnKey]int) error
}

type nbarRetry struct { // a label to write
	c    nbarConn
	app  int
	left int
}

// NBARCounters are the engine's own counters.
type NBARCounters struct {
	Packets    uint64 `json:"packets"`            // looked at
	Unreadable uint64 `json:"unreadable"`         // no TCP or UDP packet of a connection
	Recognised uint64 `json:"recognised"`         // connections with an application
	Unknown    uint64 `json:"unknown"`            // connections looked at and not recognised
	NoRoom     uint64 `json:"no_room"`            // judged by one packet, because of a limit
	Lost       uint64 `json:"lost"`               // packets the kernel could not hand over in time
	OverHost   uint64 `json:"over_host_limit"`    // packets not copied: one host opens too much
	OverTotal  uint64 `json:"over_total_limit"`   // packets not copied: all hosts together
	NotWritten uint64 `json:"labels_not_written"` // the connection was gone
	Following  int    `json:"connections_in_progress"`
	Remembered int    `json:"servers_remembered"` // for policy routing
}

// NBARName is one line of "monitor nbar".
type NBARName struct {
	Time        time.Time `json:"time"`
	Client      string    `json:"client"`
	Server      string    `json:"server"`
	Protocol    string    `json:"protocol"`
	Application string    `json:"application"`
	Name        string    `json:"name,omitempty"`
}

type nbarEngine struct {
	mu     sync.Mutex
	k      nbarKernel
	log    *slog.Logger
	table  *nbarTable
	learns map[int]bool // the applications policy routing asks for; empty: nothing is remembered
	flows  map[nbarConn]*nbarFlow
	hosts  map[netip.Addr]int
	seen   map[nbarLearnKey]nbarLearned
	seenBy map[netip.Addr]int
	del    []nbarLearnKey
	add    map[nbarLearnKey]int
	resync bool
	retry  []nbarRetry
	count  NBARCounters
	watch  map[chan NBARName]bool
}

func newNBAREngine(k nbarKernel) *nbarEngine {
	return &nbarEngine{k: k, log: slog.With("proto", "nbar"), table: newNBARTable(nil), flows: map[nbarConn]*nbarFlow{}, hosts: map[netip.Addr]int{},
		seen: map[nbarLearnKey]nbarLearned{}, seenBy: map[netip.Addr]int{}, add: map[nbarLearnKey]int{}, watch: map[chan NBARName]bool{}}
}

// configure takes a configuration whose table is in the kernel already: its maps are
// empty after a load, so what is remembered is written again.
func (g *nbarEngine) configure(c *Config) {
	g.mu.Lock()
	defer g.mu.Unlock()
	old := g.table
	g.table = newNBARTable(c.nbarConfig())
	g.learns = map[int]bool{}
	for _, id := range nbarIDsOf(c, nbarPBRApps(c)) {
		g.learns[id] = true
	}
	for k, l := range g.seen {
		if len(g.learns) == 0 || old.names[l.app] != g.table.names[l.app] {
			g.forget(k)
		}
	}
	g.resync = true
	g.flush()
}

// packet judges one copied packet of a connection.
func (g *nbarEngine) packet(b []byte, e *CTEntry, now time.Time) {
	p, err := parseNbarPacket(b)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.count.Packets++
	if err != nil || int(p.Proto) != e.ProtoNum {
		g.count.Unreadable++
		return
	}
	if len(p.Payload) == 0 {
		return
	}
	c := nbarConnOf(e)
	// the client's packets have the source port of the original direction; NAT changes
	// neither side's port on the way out, and on the way in only the server's
	client := p.Src == c.Src && p.SPort == c.SPort
	f := g.flows[c]
	kept := f != nil
	if f == nil {
		f = &nbarFlow{began: now}
	}
	f.packets++
	app, name, done := g.judge(f, &p, c, client)
	if done {
		g.drop(c)
		g.decided(c, app, name, now)
		return
	}
	if kept {
		return
	}
	h := nbarHost(c.Src)
	if len(g.flows) >= nbarMaxFlows || g.hosts[h] >= nbarFlowsPerHost {
		g.count.NoRoom++
		return // the next packet starts afresh; without one the connection stays unknown
	}
	g.flows[c] = f
	g.hosts[h]++
}

func (g *nbarEngine) drop(c nbarConn) {
	if _, ok := g.flows[c]; !ok {
		return
	}
	delete(g.flows, c)
	h := nbarHost(c.Src)
	if g.hosts[h]--; g.hosts[h] <= 0 {
		delete(g.hosts, h)
	}
}

// judge looks at a packet; done when there is nothing more to learn from the next one.
func (g *nbarEngine) judge(f *nbarFlow, p *nbarPacket, c nbarConn, client bool) (app int, name string, done bool) {
	byPort := g.table.ports[nbarPort{c.Proto, c.DPort}]
	custom := byPort >= nbarCustomFirst
	id := func(s string) int { return g.table.ids[s] }
	// a server name that is in the table, or else the general protocol; a custom
	// application by port is more exact than the general protocol
	named := func(host, general string) (int, string, bool) {
		if a := g.table.server(host); a != 0 {
			return a, host, true
		}
		if custom {
			return byPort, host, true
		}
		return id(general), host, true
	}
	giveUp := nbarGiveUpTCP
	if c.Proto == 17 {
		giveUp = nbarGiveUpUDP
	}
	last := f.packets >= giveUp
	if c.Proto == 17 {
		if client && len(p.Payload) > 0 && p.Payload[0]&0xc0 == 0xc0 || f.quic != nil {
			if !client {
				return 0, "", false
			}
			if f.quic == nil {
				f.quic = &nbarQUIC{}
			}
			h, v := f.quic.datagram(p.Payload)
			switch {
			case v == nbarYes:
				if slices.Contains(h.ALPN, "doq") {
					return id("dns"), h.Name, true
				}
				return named(h.Name, "quic")
			case v == nbarMore && !last:
				return 0, "", false
			case v == nbarMore:
				return named("", "quic")
			}
			if f.quic.keys == nil {
				f.quic = nil // it only looked like QUIC
			} else if !last {
				return 0, "", false
			} else {
				return named("", "quic")
			}
		}
		if custom {
			return byPort, "", true
		}
		if s := nbarUDPOpening(p.Payload); s != "" {
			return id(s), "", true
		}
		if byPort != 0 {
			return byPort, "", true
		}
		return nbarUnknown, "", last
	}
	if !client {
		if s := nbarTCPOpening(p.Payload, false); s != "" && !custom {
			return id(s), "", true
		}
		// the server speaks first, or the client's opening was not copied
		if byPort != 0 && f.stream == nil && byPort != id("ssl") && byPort != id("http") {
			return byPort, "", true
		}
		return g.orPort(byPort), "", last
	}
	if f.stream == nil {
		f.stream, f.base = &nbarStream{}, p.Seq
	}
	off := int(int32(p.Seq - f.base))
	if off < 0 && off > -nbarMaxHello { // an earlier piece that came late
		old := f.stream
		f.stream, f.base = &nbarStream{}, p.Seq
		for _, x := range old.pieces {
			f.stream.put(x[0]-off, old.buf[x[0]:x[1]])
		}
		off = 0
	}
	f.stream.put(off, p.Payload)
	b := f.stream.head()
	if hs, v := parseTLSRecords(b); v != nbarNo {
		h, hv := nbarHello{}, nbarMore
		if v == nbarYes {
			h, hv = parseClientHello(hs)
		}
		switch {
		case hv == nbarMore && !last:
			return 0, "", false
		case hv == nbarYes && g.table.server(h.Name) == 0 && !custom && byPort != 0 && byPort != id("http"):
			return byPort, h.Name, true // IMAP, LDAP and others over TLS
		case hv != nbarNo:
			return named(h.Name, "ssl")
		}
	}
	if host, v := parseNbarHTTP(b); v == nbarYes || v == nbarMore && last {
		return named(host, "http")
	} else if v == nbarMore {
		return 0, "", false
	}
	if custom {
		return byPort, "", true
	}
	if s := nbarTCPOpening(b, true); s != "" {
		return id(s), "", true
	}
	// a port of HTTP or HTTPS with something else on it is unknown
	if byPort != 0 && byPort != id("ssl") && byPort != id("http") {
		return byPort, "", true
	}
	return nbarUnknown, "", last
}

func (g *nbarEngine) orPort(byPort int) int {
	if byPort == 0 {
		return nbarUnknown
	}
	return byPort
}

// decided writes the result to the connection and remembers the server.
func (g *nbarEngine) decided(c nbarConn, app int, name string, now time.Time) {
	if app == nbarUnknown || app == 0 {
		app = nbarUnknown
		g.count.Unknown++
	} else {
		g.count.Recognised++
	}
	g.write(nbarRetry{c, app, nbarRetryTimes})
	if len(g.learns) > 0 && app != nbarUnknown {
		_, asked := g.seen[nbarLearnKey{Src: c.Src, Dst: c.Dst}]
		k := nbarLearnKey{c.Src, c.Dst, c.Proto, c.DPort}
		// an application nobody asks for matters only where the DNS answer said another
		if _, had := g.seen[k]; g.learns[app] || asked || had {
			g.remember(k, app, now.Add(nbarSeenTTL))
			g.flush()
		}
	}
	if len(g.watch) > 0 {
		n := NBARName{Time: now, Client: c.Src.String(), Server: netip.AddrPortFrom(c.Dst, c.DPort).String(),
			Protocol: map[uint8]string{6: "tcp", 17: "udp"}[c.Proto], Application: g.table.name(app), Name: name}
		for ch := range g.watch {
			select {
			case ch <- n:
			default: // a slow terminal misses lines
			}
		}
	}
}

func (g *nbarEngine) write(r nbarRetry) {
	gone, err := g.k.setApp(r.c, r.app)
	switch {
	case err == nil && !gone:
	case gone && r.left > 0 && len(g.retry) < nbarRetryMax:
		// the first packet of a connection is copied before the kernel has the connection
		// in its table
		r.left--
		g.retry = append(g.retry, r)
	default:
		g.count.NotWritten++
	}
}

// ---------------------------------------------------------------- servers remembered

func (g *nbarEngine) remember(k nbarLearnKey, app int, end time.Time) {
	if l, ok := g.seen[k]; ok {
		if l.app != app {
			g.del = append(g.del, k)
			g.add[k] = app
		}
		g.seen[k] = nbarLearned{app, end}
		return
	}
	h := nbarHost(k.Src)
	if len(g.seen) >= nbarLearnMax || g.seenBy[h] >= nbarSeenHost {
		return
	}
	g.seen[k] = nbarLearned{app, end}
	g.seenBy[h]++
	g.add[k] = app
}

func (g *nbarEngine) forget(k nbarLearnKey) {
	if _, ok := g.seen[k]; !ok {
		return
	}
	delete(g.seen, k)
	h := nbarHost(k.Src)
	if g.seenBy[h]--; g.seenBy[h] <= 0 {
		delete(g.seenBy, h)
	}
	if _, fresh := g.add[k]; !fresh || slices.Contains(g.del, k) {
		if !slices.Contains(g.del, k) {
			g.del = append(g.del, k)
		}
	}
	delete(g.add, k)
}

// flush sends the changes to the kernel; when one is refused the maps are written anew.
func (g *nbarEngine) flush() {
	if !g.resync && len(g.del)+len(g.add) == 0 {
		return
	}
	if !g.resync && g.k.learn(false, g.del, g.add) == nil {
		g.del, g.add = nil, map[nbarLearnKey]int{}
		return
	}
	g.del, g.add, g.resync = nil, map[nbarLearnKey]int{}, false
	if len(g.learns) == 0 {
		return // there are no maps
	}
	all := map[nbarLearnKey]int{}
	for k, l := range g.seen {
		all[k] = l.app
	}
	if err := g.k.learn(true, nil, all); err != nil {
		g.log.Warn("the servers policy routing expects applications from cannot be written", "err", err)
	}
}

// answered takes an answer of the router's DNS server: what the client connects to next.
func (g *nbarEngine) answered(client netip.Addr, names []string, addrs []netip.Addr, ttl time.Duration, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.learns) == 0 {
		return
	}
	app := 0
	for _, n := range names { // the name that was asked says more than where it is hosted
		if app = g.table.server(n); app != 0 {
			break
		}
	}
	if !g.learns[app] {
		return
	}
	end := now.Add(min(max(ttl, nbarAskedMin), nbarAskedMax))
	for _, a := range addrs[:min(len(addrs), 16)] {
		if a.Is4() == client.Is4() {
			g.remember(nbarLearnKey{Src: client, Dst: a}, app, end)
		}
	}
	g.flush()
}

// again repeats labels for connections the kernel did not have yet.
func (g *nbarEngine) again() {
	g.mu.Lock()
	defer g.mu.Unlock()
	rs := g.retry
	g.retry = nil
	for _, r := range rs {
		g.write(r)
	}
}

// tick ends what is too old; once a second.
func (g *nbarEngine) tick(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for c, f := range g.flows {
		if now.Sub(f.began) < nbarFlowTimeout {
			continue
		}
		g.drop(c)
		// a ClientHello whose end never came, or a server that never answered
		app := g.orPort(g.table.ports[nbarPort{c.Proto, c.DPort}])
		if f.quic != nil && f.quic.keys != nil {
			app = g.table.ids["quic"]
		} else if c.Proto == 6 && (app == g.table.ids["ssl"] || app == g.table.ids["http"]) {
			app = nbarUnknown
		}
		g.decided(c, app, "", now)
	}
	for k, l := range g.seen {
		if now.After(l.end) {
			g.forget(k)
		}
	}
	g.flush()
}

func (g *nbarEngine) counters() NBARCounters {
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.count
	c.Following, c.Remembered = len(g.flows), len(g.seen)
	return c
}

func (g *nbarEngine) lost(n uint64) {
	g.mu.Lock()
	g.count.Lost += n
	g.mu.Unlock()
}

// follow gives the server names from now on, for "monitor nbar"; nil when enough are
// watching already.
func (g *nbarEngine) follow() (<-chan NBARName, func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.watch) >= nbarWatchMax {
		return nil, nil
	}
	ch := make(chan NBARName, 256)
	g.watch[ch] = true
	return ch, func() {
		g.mu.Lock()
		delete(g.watch, ch)
		g.mu.Unlock()
	}
}

// ---------------------------------------------------------------- statistics

// NBARCount is an application's traffic on an interface.
type NBARCount struct {
	Application string `json:"application"`
	Custom      bool   `json:"custom,omitempty"`
	InPackets   uint64 `json:"in_packets"`
	InBytes     uint64 `json:"in_bytes"`
	OutPackets  uint64 `json:"out_packets"`
	OutBytes    uint64 `json:"out_bytes"`
	InBps       uint64 `json:"in_bps"` // over the last minutes
	OutBps      uint64 `json:"out_bps"`
}

// nbarStats keeps the counts of the interfaces with protocol discovery over reloads of
// the table, which start the kernel's counters from zero.
type nbarStats struct {
	mu   sync.Mutex
	ifs  []string
	name map[int]string
	last map[string][2]uint64 // kernel counter -> packets, bytes at the last reading
	sum  map[nbarStatKey]*nbarStat
	read time.Time
}

type nbarStatKey struct {
	iface, app string
	out        bool
}

type nbarStat struct {
	packets, bytes uint64
	fresh          uint64 // bytes since the last rate
	bps            float64
}

const nbarRateEvery = 30 * time.Second

func (s *nbarStats) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ifs, s.name, s.last, s.sum, s.read = nil, nil, nil, nil, time.Time{}
}

// loaded says that the kernel has a new table for these interfaces.
func (s *nbarStats) loaded(c *Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ifs = slices.Clone(c.NBAR.discovery())
	s.name = newNBARTable(c.nbarConfig()).names
	s.last = map[string][2]uint64{}
	if s.sum == nil {
		s.sum = map[nbarStatKey]*nbarStat{}
	}
	for k := range s.sum {
		if !slices.Contains(s.ifs, k.iface) {
			delete(s.sum, k)
		}
	}
}

// take adds what the kernel's counters gained since the last reading.
func (s *nbarStats) take(cs map[string][2]uint64, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, iface := range s.ifs {
		for id, app := range s.name {
			for _, dir := range []string{"in", "out"} {
				n := nbarCounter(dir, i, id)
				v, ok := cs[n]
				if !ok {
					continue
				}
				old := s.last[n]
				s.last[n] = v
				if v[0] < old[0] {
					old = [2]uint64{}
				}
				if v == old {
					continue
				}
				k := nbarStatKey{iface, app, dir == "out"}
				x := s.sum[k]
				if x == nil {
					x = &nbarStat{}
					s.sum[k] = x
				}
				x.packets += v[0] - old[0]
				x.bytes += v[1] - old[1]
				x.fresh += v[1] - old[1]
			}
		}
	}
	if d := now.Sub(s.read); d >= nbarRateEvery {
		for _, x := range s.sum {
			rate := float64(x.fresh) * 8 / d.Seconds()
			if s.read.IsZero() {
				rate = 0
			}
			x.bps += (rate - x.bps) * min(1, d.Seconds()/300) // over five minutes, as IOS
			x.fresh = 0
		}
		s.read = now
	}
}

// clear starts the counts of an interface ("" all) again, and returns how many there were.
func (s *nbarStats) clear(iface string) (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.sum {
		if iface == "" || k.iface == iface {
			delete(s.sum, k)
			n++
		}
	}
	return n
}

// NBARInterface is one interface in "show ip nbar protocol-discovery".
type NBARInterface struct {
	Interface    string      `json:"interface"`
	Applications []NBARCount `json:"applications"` // the most traffic first
}

func (s *nbarStats) list(t *nbarTable) []NBARInterface {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []NBARInterface{}
	for _, iface := range s.ifs {
		by := map[string]*NBARCount{}
		for k, x := range s.sum {
			if k.iface != iface {
				continue
			}
			n := by[k.app]
			if n == nil {
				n = &NBARCount{Application: k.app, Custom: t.custom[k.app]}
				by[k.app] = n
			}
			if k.out {
				n.OutPackets, n.OutBytes, n.OutBps = x.packets, x.bytes, uint64(x.bps)
			} else {
				n.InPackets, n.InBytes, n.InBps = x.packets, x.bytes, uint64(x.bps)
			}
		}
		i := NBARInterface{Interface: iface, Applications: []NBARCount{}}
		for _, n := range by {
			i.Applications = append(i.Applications, *n)
		}
		slices.SortFunc(i.Applications, func(a, b NBARCount) int {
			return cmp.Or(cmp.Compare(b.InBytes+b.OutBytes, a.InBytes+a.OutBytes), cmp.Compare(a.Application, b.Application))
		})
		out = append(out, i)
	}
	return out
}

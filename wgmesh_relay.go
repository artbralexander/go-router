package main

// The relay and rendezvous of an anchor for sites behind NAT (docs/wg-mesh-internals.md,
// "Sites behind NAT"). No I/O and no clock here: wgmesh_nat_run.go has the sockets.
//
// A WireGuard packet does not say for whom it is, so the port of the relay that it is sent to
// must. Every device of a site has one of the relay's ports for each of its peers. Different
// devices use the same ports: a packet belongs to the pair registered under its port and its
// source address. So the number of ports limits the peers of one device, not of the relay.

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"hash/fnv"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	defaultRelayPort  = 52000 // the first port is the rendezvous too
	defaultRelayPorts = 64

	relayIdle     = 65 * time.Second // a site that has not repeated its Bind is gone
	relayCutAfter = 250 * time.Millisecond
	relaySpacing  = 10 * time.Second // between two attempts of a pair
	relayAttempt  = 5 * time.Second  // sites take up an attempt that is younger
	relayRepeat   = 300 * time.Millisecond
	relayCookie   = 60 * time.Second // a cookie is good for one to two of these
)

// mnDevice is a WireGuard device of a site: its listen port, and what it has in common with
// the devices it may talk to.
type mnDevice struct {
	Port   uint16
	Groups []uint64
}

// The groups. Which VRFs exchange routes only the sites know: an advertisement says what a site
// exports, not what it imports. The relay need not know it either. Nobody is told
// anything of the other site before both have asked for the pair, and WireGuard decides who talks.
const (
	mnControl = 0 // wg-ctl
	mnOverlay = 1 // the devices of VRFs
)

type mnRelaySite struct {
	ID      netip.Addr
	Key     [32]byte
	Devices []mnDevice
}

// mnLimits: 0 is no limit. Rates are of forwarded traffic, in octets and packets a second.
type mnLimits struct {
	PairBytes, SiteBytes, TotalBytes       float64
	PairPackets, SitePackets, TotalPackets float64
	SitePairs, Pairs                       int
}

func defaultRelayLimits() mnLimits {
	return mnLimits{PairBytes: 12.5e6, SiteBytes: 25e6, TotalBytes: 50e6, PairPackets: 20e3, SitePackets: 40e3, TotalPackets: 80e3, SitePairs: 256, Pairs: 4096}
}

// mnRelayConf is what the worker gives the relay: the enrolled sites whose certificates are
// valid now, and the devices that their certificates allow.
type mnRelayConf struct {
	Priv      secretKey
	Pub       [32]byte
	Sites     []mnRelaySite
	FirstPort uint16
	Ports     int
	Forward   bool // false: rendezvous only
	Limits    mnLimits
	VRF       string       // of the underlay
	Addrs     []netip.Addr // where it listens
}

type mnBucket struct {
	tokens float64
	at     time.Time
}

// has fills the bucket and tells whether n are in it; the caller takes them.
func (b *mnBucket) has(now time.Time, n, rate, burst float64) bool {
	if rate <= 0 {
		return true
	}
	if b.at.IsZero() {
		b.tokens = burst
	} else if d := now.Sub(b.at).Seconds(); d > 0 {
		b.tokens = min(burst, b.tokens+d*rate)
	}
	b.at = now
	return b.tokens >= n
}

// mnRate is a limit of octets and packets with bursts of a fifth of a second.
type mnRate struct{ bytes, packets mnBucket }

func (r *mnRate) has(now time.Time, n int, bytes, packets float64) bool {
	return r.bytes.has(now, float64(n), bytes, max(bytes/5, 65536)) && r.packets.has(now, 1, packets, max(packets/5, 32))
}

func (r *mnRate) take(n int) { r.bytes.tokens -= float64(n); r.packets.tokens-- }

type mnDevKey struct {
	site netip.Addr
	port uint16
}

func (a mnDevKey) compare(b mnDevKey) int {
	return cmp.Or(a.site.Compare(b.site), cmp.Compare(a.port, b.port))
}

type relaySite struct {
	mnRelaySite
	send, recv mnDir
	rate       mnRate
	control    mnBucket // Binds
	pairs      int
}

// relayEnd is one device of a pair as the relay knows it.
type relayEnd struct {
	dev     mnDevKey
	site    *relaySite
	at      time.Time // of its last Bind; zero: not bound
	txn     uint64
	flags   byte
	port    uint16         // where it sends what is for the other end
	addr    netip.AddrPort // its mapping toward that port
	seen    netip.AddrPort // its mapping toward the rendezvous
	local   []netip.AddrPort
	refused byte
	acked   uint64
	packets uint64
	bytes   uint64
}

func (e *relayEnd) bound() bool { return !e.at.IsZero() }

// ready: everything is known that an attempt needs.
func (e *relayEnd) ready() bool { return e.bound() && (e.port == 0 || e.addr.IsValid()) }

// public is the mapping that the other end is told first.
func (e *relayEnd) public() netip.AddrPort {
	if e.addr.IsValid() {
		return e.addr
	}
	return e.seen
}

type relayPair struct {
	ends    [2]relayEnd
	rate    mnRate
	attempt uint64
	started time.Time
	pushed  time.Time
	cut     time.Time // both ends use the direct path: forward nothing from then on
	dropped uint64
}

type relayFlow struct {
	port uint16
	from netip.AddrPort
}

type relayHalf struct {
	p *relayPair
	i int
}

type relayPairKey [2]mnDevKey

type mnRelay struct {
	mu      sync.Mutex
	conf    *mnRelayConf
	sites   map[netip.Addr]*relaySite
	ids     map[mnKeyID]*relaySite
	pairs   map[relayPairKey]*relayPair
	flows   map[relayFlow]relayHalf
	ports   map[mnDevKey]map[uint16]*relayPair // the ports a device uses
	total   mnRate
	secrets [2][32]byte
	secret  time.Time
	counts  map[string]uint64
	packets uint64 // forwarded
	bytes   uint64

	send func(port uint16, to netip.AddrPort, b []byte)
	rnd  func() uint64
}

func newMNRelay(send func(uint16, netip.AddrPort, []byte)) *mnRelay {
	r := &mnRelay{sites: map[netip.Addr]*relaySite{}, ids: map[mnKeyID]*relaySite{}, pairs: map[relayPairKey]*relayPair{},
		flows: map[relayFlow]relayHalf{}, ports: map[mnDevKey]map[uint16]*relayPair{}, counts: map[string]uint64{}, send: send, rnd: mnRandom}
	_, _ = rand.Read(r.secrets[0][:])
	_, _ = rand.Read(r.secrets[1][:])
	return r
}

// mnRandom is a random number that is not 0.
func mnRandom() uint64 {
	var b [8]byte
	for {
		_, _ = rand.Read(b[:])
		if v := binary.BigEndian.Uint64(b[:]); v != 0 {
			return v
		}
	}
}

// configure takes the sites of now. A site that is gone, or whose certificate has expired or
// was revoked, and a pair that has nothing in common any more, are cut off at once.
func (r *mnRelay) configure(c *mnRelayConf) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old, was := r.sites, r.conf
	r.conf = c
	r.sites, r.ids = map[netip.Addr]*relaySite{}, map[mnKeyID]*relaySite{}
	if c != nil {
		for _, s := range c.Sites {
			n := old[s.ID]
			if n == nil {
				n = &relaySite{}
			}
			// a site with a new key is the same site: its pairs go on
			if n.recv.aead == nil || n.Key != s.Key || was == nil || was.Pub != c.Pub {
				var err error
				if n.send, n.recv, err = mnPairKeys(c.Priv, c.Pub, s.Key); err != nil {
					continue
				}
			}
			n.mnRelaySite = s
			r.sites[s.ID], r.ids[n.recv.id] = n, n
		}
	}
	for k, p := range r.pairs {
		a, b := r.sites[k[0].site], r.sites[k[1].site]
		same := was != nil && c != nil && was.FirstPort == c.FirstPort && was.Ports == c.Ports && was.Forward == c.Forward
		if !same || a == nil || b == nil || a != p.ends[0].site || b != p.ends[1].site || !mnShare(a, k[0].port, b, k[1].port) {
			r.drop(k, p)
		}
	}
	for _, s := range r.sites {
		s.pairs = 0
	}
	for k := range r.pairs {
		r.sites[k[0].site].pairs++
		r.sites[k[1].site].pairs++
	}
}

func mnShare(a *relaySite, aPort uint16, b *relaySite, bPort uint16) bool {
	for _, x := range a.Devices {
		for _, y := range b.Devices {
			if x.Port == aPort && y.Port == bPort && slices.ContainsFunc(x.Groups, func(g uint64) bool { return slices.Contains(y.Groups, g) }) {
				return true
			}
		}
	}
	return false
}

func (r *mnRelay) drop(k relayPairKey, p *relayPair) {
	for i := range p.ends {
		r.unbind(p, i)
		p.ends[i].site.pairs--
	}
	delete(r.pairs, k)
}

// unbind forgets an end and gives its port back.
func (r *mnRelay) unbind(p *relayPair, i int) {
	e := &p.ends[i]
	if e.addr.IsValid() {
		delete(r.flows, relayFlow{e.port, e.addr})
	}
	if e.port != 0 {
		delete(r.ports[e.dev], e.port)
		if len(r.ports[e.dev]) == 0 {
			delete(r.ports, e.dev)
		}
	}
	*e = relayEnd{dev: e.dev, site: e.site, packets: e.packets, bytes: e.bytes, txn: e.txn}
}

// assign gives a device a port for its peer: the same after a restart, when it is free. The
// rendezvous comes last, because a mapping toward another port shows what the NAT does.
func (r *mnRelay) assign(e *relayEnd, p *relayPair, peer mnDevKey) byte {
	c := r.conf
	if !c.Forward {
		return mnRelayOff
	}
	used := r.ports[e.dev]
	h := fnv.New32a()
	h.Write(peer.site.AsSlice())
	h.Write([]byte{byte(peer.port >> 8), byte(peer.port)})
	n := c.Ports - 1
	for i := range n {
		port := c.FirstPort + 1 + uint16((int(h.Sum32()%uint32(n))+i)%n)
		if used[port] == nil {
			e.port = port
			break
		}
	}
	if e.port == 0 && used[c.FirstPort] == nil {
		e.port = c.FirstPort
	}
	if e.port == 0 {
		return mnNoPort
	}
	if used == nil {
		used = map[uint16]*relayPair{}
		r.ports[e.dev] = used
	}
	used[e.port] = p
	return mnOK
}

func (r *mnRelay) cookie(from netip.AddrPort, id mnKeyID, now time.Time) (cur, last [16]byte) {
	if d := now.Sub(r.secret); d >= relayCookie {
		if r.secrets[1] = r.secrets[0]; d >= 2*relayCookie {
			_, _ = rand.Read(r.secrets[1][:])
		}
		_, _ = rand.Read(r.secrets[0][:])
		r.secret = now
	}
	msg := append(mnAP(nil, from), id[:]...)
	for i, out := range []*[16]byte{&cur, &last} {
		m := hmac.New(sha256.New, r.secrets[i][:])
		m.Write(msg)
		copy(out[:], m.Sum(nil))
	}
	return
}

// input takes a datagram that arrived on one of the relay's ports. A WireGuard packet of a
// registered pair is to be sent on from port out to the address to.
func (r *mnRelay) input(port uint16, from netip.AddrPort, b []byte, now time.Time) (out uint16, to netip.AddrPort, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.conf == nil {
		return
	}
	if mnKind(b) == mnBind && len(b) == mnRelayLen {
		r.counts[r.bind(port, from, b, now)]++
		return
	}
	if !wgPacket(b) {
		r.counts["malformed"]++
		return
	}
	h, found := r.flows[relayFlow{port, from}]
	if !found {
		r.counts["unknown source"]++
		return
	}
	p, e, o := h.p, &h.p.ends[h.i], &h.p.ends[1-h.i]
	l := &r.conf.Limits
	switch {
	case !o.addr.IsValid():
		r.counts["other site absent"]++
	case !p.cut.IsZero() && !now.Before(p.cut):
		r.counts["direct"]++
	case !p.rate.has(now, len(b), l.PairBytes, l.PairPackets), !e.site.rate.has(now, len(b), l.SiteBytes, l.SitePackets), !r.total.has(now, len(b), l.TotalBytes, l.TotalPackets):
		p.dropped++
		r.counts["rate limit"]++
	default:
		p.rate.take(len(b))
		e.site.rate.take(len(b))
		r.total.take(len(b))
		e.packets++
		e.bytes += uint64(len(b))
		r.packets++
		r.bytes += uint64(len(b))
		return o.port, o.addr, true
	}
	return
}

// bind takes a Bind and returns the result for the counters. What is not sealed by an
// enrolled site is not answered.
func (r *mnRelay) bind(port uint16, from netip.AddrPort, b []byte, now time.Time) string {
	s := r.ids[mnKeyID(b[4:12])]
	if s == nil {
		return "unknown site"
	}
	plain, err := s.recv.open(b)
	if err != nil {
		return "forged"
	}
	m, err := parseMNRequest(plain)
	if err != nil {
		return "malformed"
	}
	if !s.control.has(now, 1, 100, 1000) {
		return "too many binds"
	}
	s.control.tokens--
	cur, last := r.cookie(from, s.recv.id, now)
	if !hmac.Equal(m.Cookie[:], cur[:]) && !hmac.Equal(m.Cookie[:], last[:]) {
		r.send(port, from, s.send.seal(mnChallenge, mnCookie{m.Txn, cur}.bytes(), mnRelayPad))
		return "challenged"
	}
	refuse := func(code byte) {
		r.send(port, from, s.send.seal(mnStatus, mnState{Txn: m.Txn, Refused: code, Port: m.Port, Peer: m.Peer, PeerPort: m.PeerPort, Seen: from}.bytes(), mnRelayPad))
	}
	o := r.sites[m.Peer]
	if o == nil || o == s || !mnShare(s, m.Port, o, m.PeerPort) {
		refuse(mnNotAllowed)
		return "not allowed"
	}
	k, i := relayPairKey{{s.ID, m.Port}, {o.ID, m.PeerPort}}, 0
	if k[0].compare(k[1]) > 0 {
		k[0], k[1], i = k[1], k[0], 1
	}
	p := r.pairs[k]
	if p == nil {
		if l := r.conf.Limits; l.Pairs > 0 && len(r.pairs) >= l.Pairs || l.SitePairs > 0 && s.pairs >= l.SitePairs {
			refuse(mnFull)
			return "full"
		}
		p = &relayPair{}
		p.ends[i], p.ends[1-i] = relayEnd{dev: k[i], site: s}, relayEnd{dev: k[1-i], site: o}
		s.pairs++
		o.pairs++
		r.pairs[k] = p
	}
	e, other := &p.ends[i], &p.ends[1-i]
	if m.Txn <= e.txn && e.bound() {
		return "replayed"
	}
	if e.port == 0 {
		e.refused = r.assign(e, p, other.dev)
	}
	before := p.relayed()
	told := e.flags & (mnDirect | mnVaries | mnNever) // what the other site hears of it
	e.at, e.txn, e.flags, e.local, e.acked = now, m.Txn, m.Flags, m.Local, m.Attempt
	if p.attempt != 0 && now.Sub(p.started) < relaySpacing {
		e.flags &^= mnWant // it does not know yet that the attempt it asks for has begun
	}
	if port == e.port && e.addr != from {
		if e.addr.IsValid() {
			delete(r.flows, relayFlow{e.port, e.addr})
		}
		e.addr = from
		// The NAT has given the address to somebody else than before: he has proven it now.
		if h, ok := r.flows[relayFlow{port, from}]; ok {
			h.p.ends[h.i].addr = netip.AddrPort{}
		}
		r.flows[relayFlow{port, from}] = relayHalf{p, i}
	}
	if port == r.conf.FirstPort {
		e.seen = from
	}
	switch both := p.ends[0].flags & p.ends[1].flags & mnDirect; {
	case both == 0:
		p.cut = time.Time{}
	case p.cut.IsZero():
		p.cut = now.Add(relayCutAfter)
	}
	fresh := r.attempt(p, now)
	r.status(p, i, port, from, m.Txn, now)
	if !fresh && (p.relayed() != before || e.flags&(mnDirect|mnVaries|mnNever) != told) {
		r.push(p, 1-i, now)
	}
	return "bound"
}

// relayed: packets can pass in both directions.
func (p *relayPair) relayed() bool { return p.ends[0].addr.IsValid() && p.ends[1].addr.IsValid() }

// attempt starts one at both ends at the same time, when one of them wants it. All attempts
// start here, also those after a failure: sites never try alone while an anchor answers.
func (r *mnRelay) attempt(p *relayPair, now time.Time) bool {
	a, b := &p.ends[0], &p.ends[1]
	if (a.flags|b.flags)&mnWant == 0 || (a.flags|b.flags)&mnNever != 0 || !a.ready() || !b.ready() || !p.started.IsZero() && now.Sub(p.started) < relaySpacing {
		return false
	}
	a.flags &^= mnWant
	b.flags &^= mnWant
	p.attempt, p.started = r.rnd(), now
	r.counts["attempts"]++
	r.push(p, 0, now)
	r.push(p, 1, now)
	p.pushed = now
	return true
}

func (r *mnRelay) push(p *relayPair, i int, now time.Time) {
	e := &p.ends[i]
	switch {
	case e.addr.IsValid():
		r.status(p, i, e.port, e.addr, 0, now)
	case e.bound() && e.seen.IsValid():
		r.status(p, i, r.conf.FirstPort, e.seen, 0, now)
	}
}

func (r *mnRelay) status(p *relayPair, i int, port uint16, to netip.AddrPort, txn uint64, now time.Time) {
	e, o := &p.ends[i], &p.ends[1-i]
	m := mnState{Txn: txn, Flags: o.flags & (mnVaries | mnDirect | mnNever), Refused: e.refused, Port: e.dev.port, Peer: o.dev.site, PeerPort: o.dev.port, RelayPort: e.port, Seen: to}
	if p.relayed() {
		m.Flags |= mnBound
	}
	if age := now.Sub(p.started); p.attempt != 0 && age < relayAttempt && (e.flags|o.flags)&mnNever == 0 {
		m.Attempt, m.Age = p.attempt, uint32(age.Milliseconds())
		add := func(a netip.AddrPort) {
			if a.IsValid() && a.Addr().Is4() == to.Addr().Is4() && !slices.Contains(m.Candidates, a) {
				m.Candidates = append(m.Candidates, a)
			}
		}
		add(o.public())
		if o.public().Addr() == e.public().Addr() { // behind the same NAT
			for _, a := range o.local {
				add(a)
			}
		}
		add(o.seen)
	}
	r.send(port, to, e.site.send.seal(mnStatus, m.bytes(), mnRelayPad))
}

// tick forgets sites that are silent and repeats the start of an attempt to an end that has
// not confirmed it.
func (r *mnRelay) tick(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, p := range r.pairs {
		for i := range p.ends {
			if e := &p.ends[i]; e.bound() && now.Sub(e.at) >= relayIdle {
				r.unbind(p, i)
				p.cut = time.Time{}
				r.push(p, 1-i, now)
			}
		}
		if !p.ends[0].bound() && !p.ends[1].bound() {
			r.drop(k, p)
			continue
		}
		if p.attempt != 0 && now.Sub(p.started) < relayAttempt/2 && now.Sub(p.pushed) >= relayRepeat {
			p.pushed = now
			for i := range p.ends {
				if p.ends[i].acked != p.attempt {
					r.push(p, i, now)
				}
			}
		}
		r.attempt(p, now) // one that had to wait
	}
}

// relayPairStatus is a pair for show commands and metrics.
type relayPairStatus struct {
	SiteA, SiteB         netip.Addr
	PortA, PortB         uint16 // listen ports of the devices
	SeenA, SeenB         netip.AddrPort
	RelayPortA           uint16
	RelayPortB           uint16
	State                string // waiting, relaying, direct
	PacketsAB, PacketsBA uint64
	BytesAB, BytesBA     uint64
	Dropped              uint64
}

type relayStatus struct {
	Forward        bool
	Sites          int
	Pairs          []relayPairStatus
	Counts         map[string]uint64 // messages and dropped packets by result
	Packets, Bytes uint64            // forwarded since the relay started
}

func (r *mnRelay) status4show() relayStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := relayStatus{Forward: r.conf != nil && r.conf.Forward, Sites: len(r.sites), Counts: map[string]uint64{}, Packets: r.packets, Bytes: r.bytes}
	for k, v := range r.counts {
		s.Counts[k] = v
	}
	for k, p := range r.pairs {
		a, b := &p.ends[0], &p.ends[1]
		q := relayPairStatus{SiteA: k[0].site, SiteB: k[1].site, PortA: k[0].port, PortB: k[1].port, SeenA: a.public(), SeenB: b.public(),
			RelayPortA: a.port, RelayPortB: b.port, State: "waiting", PacketsAB: a.packets, PacketsBA: b.packets, BytesAB: a.bytes, BytesBA: b.bytes, Dropped: p.dropped}
		if p.relayed() {
			q.State = "relaying"
		}
		if !p.cut.IsZero() {
			q.State = "direct"
		}
		s.Pairs = append(s.Pairs, q)
	}
	slices.SortFunc(s.Pairs, func(a, b relayPairStatus) int {
		return cmp.Or(a.SiteA.Compare(b.SiteA), cmp.Compare(a.PortA, b.PortA), a.SiteB.Compare(b.SiteB), cmp.Compare(a.PortB, b.PortB))
	})
	return s
}

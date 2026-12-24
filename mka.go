package main

// MACsec Key Agreement (IEEE 802.1X-2020 clause 9): who else holds the connectivity
// association key (CAK), which of them is the key server, and the secure association
// keys (SAK) it hands out. One mkaPort per interface, under its owner's lock, driven by
// receive and tick; it reaches the kernel through macsecSecY and the wire through send.
// Portable: mka_test.go runs whole LANs of ports in simulated time.
//
// A port has one participant per CAK: the keys of the key chain that are valid now, those
// of the fallback chain, or the key of an 802.1X session. All of them keep contact with
// their peers all the time; the key server takes the SAK from one, the principal. So a
// new key of the chain takes over without a gap: both sides know that it works before the
// first frame depends on it.
//
// A new SAK never interrupts traffic either: every member installs it for receiving and
// says so, then the key server sends with it, then the others do, and the old one goes
// away a little later.

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"fmt"
	"slices"
	"time"
)

const (
	mkaHello      = 2 * time.Second
	mkaLife       = 6 * time.Second // a member that is silent for longer has left
	mkaRetire     = 3 * time.Second // the old SAK still receives for this long
	mkaPNLimit    = 0xc0000000      // a packet number this high asks for a new SAK
	mkaCapability = 2               // integrity and confidentiality, offset 0 only (Linux)
)

// macsecSecY is what the protocol needs of the MACsec device of a port.
type macsecSecY interface {
	// Suite prepares the device for a cipher suite. It may forget every key.
	Suite(suite uint64, encrypt bool) error
	AddPeer(sci macsecSCI) error
	DelPeer(sci macsecSCI) error
	AddRx(sci macsecSCI, an byte, ki mkaKI, sak []byte) error
	DelRx(sci macsecSCI, an byte) error
	AddTx(an byte, ki mkaKI, sak []byte) error
	UseTx(an byte) error // send with this one
	DelTx(an byte) error
	// PN is the highest packet number used with a key, sent or received
	PN(an byte) (uint64, error)
	// Open lets data pass (encrypted); closed, a port that must be secure passes none
	Open(open bool) error
}

// mkaPolicy is a resolved "mka policy".
type mkaPolicy struct {
	Priority     byte
	Suite        uint64
	Rekey        time.Duration // 0: only when needed
	ICVIndicator bool
}

// mkaCA is one connectivity association key.
type mkaCA struct {
	CKN, CAK []byte
	Fallback bool
	Start    time.Time // of its lifetime: the newest key is preferred
	EAP      bool      // from 802.1X: the authenticator is the key server
	Login    string    // the 802.1X session it belongs to
	Name     string    // for show
}

func (c mkaCA) same(o mkaCA) bool {
	return bytes.Equal(c.CKN, o.CKN) && bytes.Equal(c.CAK, o.CAK) && c.EAP == o.EAP
}

type mkaPeer struct {
	mkaPeerID
	sci      macsecSCI
	mac      [6]byte
	priority byte
	server   bool
	cap      byte
	desired  bool
	live     bool
	sure     bool // it has this port among its live peers: it can use a key
	until    time.Time
	use      *mkaSAKUse
}

type mkaSent struct {
	mn uint32
	at time.Time
}

type mkaPart struct {
	ca       mkaCA
	kek, ick []byte
	mi       mkaMI
	mn       uint32
	sent     []mkaSent // the last PDUs, to judge how fresh a peer's view of us is
	peers    map[mkaMI]*mkaPeer
	next     time.Time
	soon     bool // something changed: do not wait for the next hello
	server   *mkaPeer
	isServer bool
}

// mkaSA is a SAK in the kernel.
type mkaSA struct {
	AN      byte
	KI      mkaKI
	sak     []byte
	suite   uint64
	encrypt bool
	tx      bool
	born    time.Time
	txSince time.Time
	part    *mkaPart
	members map[mkaMI]bool // key server: who got it
}

// mkaStats are counters for show.
type mkaStats struct {
	Sent        uint64 `json:"mkpdu_sent"`
	Received    uint64 `json:"mkpdu_received"`
	BadICV      uint64 `json:"bad_icv"`
	UnknownCKN  uint64 `json:"unknown_ckn"`
	Malformed   uint64 `json:"malformed"`
	Replayed    uint64 `json:"replayed"`
	SAKMade     uint64 `json:"sak_generated"`
	SAKReceived uint64 `json:"sak_received"`
	SAKRejected uint64 `json:"sak_rejected"`
}

type mkaPort struct {
	name   string
	sci    macsecSCI
	mac    [6]byte
	policy mkaPolicy
	dp     macsecSecY
	send   func(pdu []byte) error
	random func([]byte) // crypto/rand, except in tests
	log    func(msg string, args ...any)

	parts       []*mkaPart
	latest, old *mkaSA
	rx          map[macsecSCI]bool // secure channels in the kernel
	lastAN      byte
	kn          uint32
	rekey       bool
	retry       time.Time // key server: no new SAK before
	open        bool
	since       time.Time // of open
	nextPN      time.Time
	pn          uint64
	problem     string
	stats       mkaStats
}

func newMKAPort(name string, mac [6]byte, policy mkaPolicy, dp macsecSecY, send func([]byte) error) *mkaPort {
	p := &mkaPort{name: name, mac: mac, policy: policy, dp: dp, send: send, rx: map[macsecSCI]bool{}, lastAN: 3,
		random: func(b []byte) { _, _ = rand.Read(b) }, log: func(string, ...any) {}}
	copy(p.sci[:], mac[:])
	p.sci[7] = 1
	return p
}

// setKeys gives the port the keys that are valid now. Participants whose key stays are
// not touched.
func (p *mkaPort) setKeys(cas []mkaCA, now time.Time) {
	var parts []*mkaPart
	for _, ca := range cas {
		if slices.ContainsFunc(parts, func(x *mkaPart) bool { return bytes.Equal(x.ca.CKN, ca.CKN) }) {
			continue // a CKN names one key
		}
		if i := slices.IndexFunc(p.parts, func(x *mkaPart) bool { return x.ca.same(ca) }); i >= 0 {
			p.parts[i].ca = ca
			parts = append(parts, p.parts[i])
			continue
		}
		kek, ick, err := mkaKeys(ca.CAK, ca.CKN)
		if err != nil {
			p.problem = err.Error()
			continue
		}
		part := &mkaPart{ca: ca, kek: kek, ick: ick, peers: map[mkaMI]*mkaPeer{}, next: now}
		p.random(part.mi[:])
		parts = append(parts, part)
	}
	p.parts = parts
	p.settle(now)
}

// reset forgets every peer and SAK: the link went down.
func (p *mkaPort) reset(now time.Time) {
	for _, x := range p.parts {
		p.random(x.mi[:])
		x.mn, x.sent, x.peers, x.next = 0, nil, map[mkaMI]*mkaPeer{}, now
	}
	p.retry = time.Time{}
	p.settle(now)
}

// ---------------------------------------------------------------- receiving

func (p *mkaPort) receive(pdu []byte, dst, src [6]byte, now time.Time) {
	f, err := parseEAPOL(pdu)
	if err != nil || f.Type != eapolMKA {
		return
	}
	m, err := parseMKPDU(f.Body)
	if err != nil {
		p.stats.Malformed++
		return
	}
	i := slices.IndexFunc(p.parts, func(x *mkaPart) bool { return bytes.Equal(x.ca.CKN, m.CKN) })
	if i < 0 {
		p.stats.UnknownCKN++
		return
	}
	x := p.parts[i]
	if !mkaCheck(x.ick, pdu, dst, src) {
		p.stats.BadICV++
		return
	}
	if m.SCI == p.sci {
		return // our own, reflected
	}
	if m.MI == x.mi { // somebody drew the same number
		p.random(x.mi[:])
		x.mn, x.sent, x.soon = 0, nil, true
		return
	}
	peer := x.peers[m.MI]
	if peer != nil && m.MN <= peer.MN {
		p.stats.Replayed++
		return
	}
	p.stats.Received++
	in := func(l []mkaPeerID) bool {
		return slices.ContainsFunc(l, func(id mkaPeerID) bool {
			return id.MI == x.mi && slices.ContainsFunc(x.sent, func(s mkaSent) bool { return s.mn == id.MN && now.Sub(s.at) < mkaLife })
		})
	}
	sure := in(m.Live)
	sees := sure || in(m.Potent)
	if peer == nil {
		if len(x.peers) >= mkaMaxPeers {
			return
		}
		peer = &mkaPeer{until: now.Add(mkaLife)}
		x.peers[m.MI] = peer
		x.soon = true
	}
	peer.mkaPeerID, peer.sci, peer.mac = mkaPeerID{m.MI, m.MN}, m.SCI, src
	peer.priority, peer.server, peer.cap, peer.desired, peer.use = m.Priority, m.KeyServer, m.Capability, m.MACsecDesired, m.Use
	peer.sure = sure
	if sees {
		if !peer.live {
			x.soon = true
			p.log("mka: peer is live", "interface", p.name, "peer", m.SCI.String(), "key", x.ca.Name)
			for mi, o := range x.peers { // the same device before it started again
				if o != peer && o.sci == peer.sci {
					delete(x.peers, mi)
				}
			}
		}
		peer.live = true
	}
	if sees || !peer.live {
		peer.until = now.Add(mkaLife)
	}
	p.elect(x)
	if x.server == peer && m.Dist != nil {
		p.takeSAK(x, m, now)
	}
	p.settle(now)
}

// elect finds the key server of a participant: the lowest priority, then the lowest SCI,
// of the live members. With an EAP key it is the authenticator, which is this router.
func (p *mkaPort) elect(x *mkaPart) {
	x.server, x.isServer = nil, p.policy.Priority != mkaNeverServer || x.ca.EAP
	if x.ca.EAP {
		return
	}
	prio, sci := p.policy.Priority, p.sci
	for _, o := range x.peers {
		if !o.live || o.priority == mkaNeverServer {
			continue
		}
		if !x.isServer && x.server == nil || cmp.Or(cmp.Compare(o.priority, prio), bytes.Compare(o.sci[:], sci[:])) < 0 {
			x.server, x.isServer = o, false
			prio, sci = o.priority, o.sci
		}
	}
}

// takeSAK installs what the key server sent.
func (p *mkaPort) takeSAK(x *mkaPart, m *mkaPDU, now time.Time) {
	d := m.Dist
	reject := func(why string) {
		if p.problem != why {
			p.log("mka: key refused", "interface", p.name, "from", m.SCI.String(), "err", why)
		}
		p.problem = why
		p.stats.SAKRejected++
	}
	if d.Plain {
		reject("the key server wants no MACsec")
		return
	}
	ki := mkaKI{m.MI, d.KN}
	if p.latest != nil && p.latest.KI == ki || p.old != nil && p.old.KI == ki {
		return
	}
	n, ok := map[uint64]int{macsecGCM128: 16, macsecGCM256: 32}[d.Suite]
	switch {
	case !ok:
		reject(fmt.Sprintf("the key server wants cipher suite %016x, which is not supported here", d.Suite))
		return
	case d.ConfOffset > 1:
		reject("the key server wants a confidentiality offset, which Linux does not have")
		return
	}
	sak, err := aesKeyUnwrap(x.kek, d.Wrapped)
	if err != nil || len(sak) != n {
		reject("the distributed key cannot be decrypted")
		return
	}
	p.stats.SAKReceived++
	p.install(&mkaSA{AN: d.AN, KI: ki, sak: sak, suite: d.Suite, encrypt: d.ConfOffset != 0, born: now, part: x})
}

// ---------------------------------------------------------------- keys in the kernel

func (p *mkaPort) try(what string, err error) bool {
	if err == nil {
		return true
	}
	s := what + ": " + err.Error()
	if p.problem != s {
		p.log("macsec: the kernel refused", "interface", p.name, "err", s)
	}
	p.problem = s
	return false
}

func (p *mkaPort) drop(sa *mkaSA) {
	if sa == nil {
		return
	}
	for sci := range p.rx {
		_ = p.dp.DelRx(sci, sa.AN)
	}
	_ = p.dp.DelTx(sa.AN)
}

// install makes a SAK the latest: it receives from now on, and sends when useTx says so.
func (p *mkaPort) install(sa *mkaSA) {
	p.problem = ""
	if l := p.latest; l != nil && (l.suite != sa.suite || l.encrypt != sa.encrypt || l.AN == sa.AN) {
		p.clearKeys() // cannot live side by side
	}
	if p.latest == nil {
		if !p.try("cipher suite", p.dp.Suite(sa.suite, sa.encrypt)) {
			return
		}
		p.rx = map[macsecSCI]bool{}
	}
	if l := p.latest; l == nil || l.tx {
		p.drop(p.old)
		p.old = l
	} else { // the latest never sent: the one before it goes on until the new one does
		p.drop(l)
		if p.old != nil && p.old.AN == sa.AN {
			p.drop(p.old)
			p.old = nil
		}
	}
	p.latest, p.lastAN = sa, sa.AN
	ok := p.try("transmit key", p.dp.AddTx(sa.AN, sa.KI, sa.sak))
	for sci := range p.rx {
		ok = p.try("receive key", p.dp.AddRx(sci, sa.AN, sa.KI, sa.sak)) && ok
	}
	if !ok {
		why := p.problem
		p.clearKeys()
		p.problem = why
		return
	}
	sa.part.soon = true
}

// clearKeys removes every SAK. Data stops.
func (p *mkaPort) clearKeys() {
	p.drop(p.old)
	p.drop(p.latest)
	p.old, p.latest = nil, nil
	for sci := range p.rx {
		_ = p.dp.DelPeer(sci)
	}
	p.rx = map[macsecSCI]bool{}
	p.setOpen(false, time.Time{})
}

func (p *mkaPort) setOpen(open bool, now time.Time) {
	if p.open == open {
		return
	}
	if !p.try("port", p.dp.Open(open)) && open {
		return
	}
	p.open, p.since = open, now
	if open {
		p.log("macsec: link secured", "interface", p.name, "cipher", macsecSuiteName(p.latest.suite))
	} else {
		p.log("macsec: link not secured", "interface", p.name)
	}
}

func (x *mkaPart) live() (out []*mkaPeer) {
	for _, o := range x.peers {
		if o.live {
			out = append(out, o)
		}
	}
	slices.SortFunc(out, func(a, b *mkaPeer) int { return bytes.Compare(a.sci[:], b.sci[:]) })
	return out
}

// sure counts the live members that have this port among their live peers.
func (x *mkaPart) sure() (n int) {
	for _, o := range x.peers {
		if o.live && o.sure {
			n++
		}
	}
	return n
}

// principal is the participant the key server takes the SAK from: the one that reaches
// the most members, then a key of the chain before a fallback key, then the newest.
//
// While the one in use has members, another counts only those that are sure. A member that
// has this port as a potential peer only may never get further: wpa_supplicant cannot make
// the channel of a new key while its old key has one for the same peer.
func (p *mkaPort) principal() *mkaPart {
	var best, used *mkaPart
	if p.latest != nil && slices.Contains(p.parts, p.latest.part) && len(p.latest.part.live()) > 0 {
		used = p.latest.part
	}
	n := 0
	for _, x := range p.parts {
		l := len(x.live())
		if used != nil && x != used {
			l = x.sure()
		}
		if l == 0 {
			continue
		}
		b := func(v bool) int {
			if v {
				return 1
			}
			return 0
		}
		if best == nil || cmp.Or(cmp.Compare(l, n), cmp.Compare(b(best.ca.Fallback), b(x.ca.Fallback)),
			x.ca.Start.Compare(best.ca.Start), bytes.Compare(x.ca.CKN, best.ca.CKN)) > 0 {
			best, n = x, l
		}
	}
	return best
}

// settle derives everything from the peers as they are now: channels, a new SAK, who
// sends with which, and the PDUs that tell.
func (p *mkaPort) settle(now time.Time) {
	scis := map[macsecSCI]bool{}
	for _, x := range p.parts {
		for mi, o := range x.peers {
			if !now.Before(o.until) {
				if o.live {
					p.log("mka: peer is gone", "interface", p.name, "peer", o.sci.String(), "key", x.ca.Name)
				}
				delete(x.peers, mi)
			} else if o.live {
				scis[o.sci] = true
			}
		}
		p.elect(x)
	}
	if len(scis) == 0 && (p.latest != nil || len(p.rx) > 0) {
		p.clearKeys()
	}

	x := p.principal()
	if x != nil && x.isServer && !now.Before(p.retry) {
		if p.serve(x, now); p.latest == nil {
			p.retry = now.Add(mkaLife) // the kernel refused
		}
	}
	if p.latest != nil {
		p.channels(scis)
	}
	if l := p.latest; l != nil && !l.tx && p.mayTx(now) {
		if p.try("transmit key", p.dp.UseTx(l.AN)) {
			l.tx, l.txSince, l.part.soon = true, now, true
		}
	}
	if p.old != nil && p.latest.tx && now.Sub(p.latest.txSince) >= mkaRetire {
		p.drop(p.old)
		p.old, p.latest.part.soon = nil, true
	}
	p.setOpen(p.latest != nil && (p.latest.tx || p.old != nil && p.old.tx), now)
	for _, x := range p.parts {
		if x.soon || !now.Before(x.next) {
			p.transmit(x, now)
		}
	}
}

// channels keeps one secure channel per live member.
func (p *mkaPort) channels(want map[macsecSCI]bool) {
	for sci := range p.rx {
		if !want[sci] {
			_ = p.dp.DelPeer(sci)
			delete(p.rx, sci)
		}
	}
	for sci := range want {
		if p.rx[sci] || !p.try("receive channel", p.dp.AddPeer(sci)) {
			continue
		}
		p.rx[sci] = true
		for _, sa := range []*mkaSA{p.old, p.latest} {
			if sa != nil {
				p.try("receive key", p.dp.AddRx(sci, sa.AN, sa.KI, sa.sak))
			}
		}
	}
}

// serve is the key server's part: a new SAK when one is needed.
func (p *mkaPort) serve(x *mkaPart, now time.Time) {
	live := x.live()
	for _, o := range live {
		if !o.desired || o.cap < mkaCapability {
			p.problem = "peer " + o.sci.String() + " does not do MACsec with encryption"
			return
		}
	}
	l := p.latest
	need := l == nil || l.part != x || l.KI.MI != x.mi || l.suite != p.policy.Suite || p.rekey || p.pn >= mkaPNLimit ||
		p.policy.Rekey > 0 && now.Sub(l.born) >= p.policy.Rekey ||
		slices.ContainsFunc(live, func(o *mkaPeer) bool { return !l.members[o.MI] })
	if !need || l != nil && !(l.tx && p.old == nil) && now.Sub(l.born) < mkaLife {
		return // one at a time
	}
	p.kn++
	sa := &mkaSA{AN: (p.lastAN + 1) & 3, KI: mkaKI{x.mi, p.kn}, suite: p.policy.Suite, encrypt: true, born: now, part: x, members: map[mkaMI]bool{}}
	n := 16
	if sa.suite == macsecGCM256 {
		n = 32
	}
	sa.sak = make([]byte, n)
	p.random(sa.sak)
	for _, o := range live {
		sa.members[o.MI] = true
	}
	p.rekey, p.pn = false, 0
	p.stats.SAKMade++
	p.install(sa)
}

// has tells whether a peer receives with the latest SAK.
func (p *mkaPort) has(o *mkaPeer) bool {
	return p.latest != nil && o.use != nil && !o.use.Empty && o.use.Latest == p.latest.KI && o.use.LatestRX
}

// mayTx tells whether the members can read what is sent with the latest SAK.
func (p *mkaPort) mayTx(now time.Time) bool {
	l := p.latest
	if !l.part.isServer {
		s := l.part.server
		return s != nil && s.use != nil && s.use.Latest == l.KI && s.use.LatestTX
	}
	all, some := true, false
	for _, o := range l.part.live() {
		if p.has(o) {
			some = true
		} else {
			all = false
		}
	}
	return some && (all || now.Sub(l.born) >= mkaLife)
}

// ---------------------------------------------------------------- sending

func (p *mkaPort) transmit(x *mkaPart, now time.Time) {
	x.soon, x.next = false, now.Add(mkaHello)
	x.mn++
	if x.mn == 0 { // a new life, or old PDUs could be replayed
		p.random(x.mi[:])
		x.mn, x.sent = 1, nil
	}
	m := mkaPDU{Version: mkaVersion, Priority: p.policy.Priority, KeyServer: x.isServer, MACsecDesired: true, Capability: mkaCapability,
		SCI: p.sci, MI: x.mi, MN: x.mn, CKN: x.ca.CKN, ICVIndicator: p.policy.ICVIndicator}
	for _, o := range x.peers {
		if o.live {
			m.Live = append(m.Live, o.mkaPeerID)
		} else {
			m.Potent = append(m.Potent, o.mkaPeerID)
		}
	}
	if l := p.latest; l != nil && l.part == x {
		m.Use = &mkaSAKUse{LatestAN: l.AN, Latest: l.KI, LatestTX: l.tx, LatestRX: true, LatestLowPN: 1}
		if o := p.old; o != nil {
			m.Use.OldAN, m.Use.Old, m.Use.OldTX, m.Use.OldRX, m.Use.OldLowPN = o.AN, o.KI, o.tx, true, 1
		}
		if x.isServer && l.KI.MI == x.mi && slices.ContainsFunc(x.live(), func(o *mkaPeer) bool { return !p.has(o) }) {
			if w, err := aesKeyWrap(x.kek, l.sak); err == nil {
				m.Dist = &mkaDistSAK{AN: l.AN, ConfOffset: 1, KN: l.KI.KN, Suite: l.suite, Wrapped: w}
			}
		}
	}
	x.sent = append(x.sent, mkaSent{x.mn, now})
	if len(x.sent) > 32 {
		x.sent = slices.Delete(x.sent, 0, 1)
	}
	b, err := m.marshal(x.ick, paeGroup, p.mac)
	if err == nil {
		err = p.send(b)
	}
	if err != nil {
		p.problem = "sending: " + err.Error()
		return
	}
	p.stats.Sent++
}

// tick is to be called a few times a second.
func (p *mkaPort) tick(now time.Time) {
	if p.latest != nil && !now.Before(p.nextPN) {
		p.nextPN = now.Add(time.Second)
		if pn, err := p.dp.PN(p.latest.AN); err == nil {
			p.pn = pn
		}
	}
	p.settle(now)
}

func macsecSuiteName(s uint64) string {
	switch s {
	case macsecGCM128:
		return "GCM-AES-128"
	case macsecGCM256:
		return "GCM-AES-256"
	}
	return fmt.Sprintf("%016x", s)
}

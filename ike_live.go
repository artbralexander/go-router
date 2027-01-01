package main

// The IKEv2 engine across "reload live" (docs/live-upgrade.md, docs/ipsec.md "Live
// upgrade"): handOver writes down every SA with all that its next message depends on,
// takeOver goes on with it in another process. ipsec_live.go has the rest of the router's
// side.
//
// Two rules keep this safe. A message ID, and the counter that is the nonce of AES-GCM, is
// never used twice under a key: handOver stops the engine for good, so nothing is sent
// after the counters were read, and a request without an answer is sent again byte for
// byte. And the kernel's ESP SAs and policies are not touched, neither by the process that
// ends nor by the one that begins, so the sequence numbers go on by themselves and no
// packet finds a moment without a policy. What does not go on (a changed configuration, an
// SA the kernel has lost) is taken down by takeOver, outbound SA before policy, as always.
//
// What is half done: an exchange with a request of ours goes on, with what the request
// offered; one that the peer began is complete, or the peer repeats it. An IKE SA that has
// no keys yet, or waits for a person's password, begins again.

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"net/netip"
	"reflect"
	"slices"
	"time"
)

const (
	liveIKEGapMax = 5 * time.Minute // more between two processes is a step of the clock
	// The source address of a tunnel may come late: a DHCP client or PPPoE interface is set up
	// by the new process while the engine runs already.
	liveIKELocalWait = time.Minute
)

// liveT is a point in time relative to the handover, in nanoseconds; 0 is "never".
type liveT int64

type liveClock struct{ base time.Time }

func (c liveClock) out(t time.Time) liveT {
	if t.IsZero() {
		return 0
	}
	if d := t.Sub(c.base); d != 0 {
		return liveT(d)
	}
	return 1
}

func (c liveClock) in(v liveT) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return c.base.Add(time.Duration(v))
}

// clockOf is the clock for reading what was written at a given time.
func liveClockSince(at, now time.Time) liveClock {
	return liveClock{now.Add(-min(max(now.Sub(at), 0), liveIKEGapMax))}
}

// The keys are plain here: secretBytes would write "redacted". The file is the router's
// own, readable by nobody else and removed before it is used (takeLiveHandover).
type (
	liveIKE struct {
		At      time.Time
		Secret  [2][]byte
		SecAt   liveT
		ReqSeq  uint32
		ConnSeq uint64
		Outs    uint64
		Stats   ikeStats
		Conns   []liveIKEConn
		Maps    []liveCMap
		Doomed  []liveDoomed
	}
	liveID struct {
		Type uint8
		Data []byte
	}
	liveIKEConn struct {
		Name      string // in the engine; that of a template's has a number
		Tmpl      string `json:",omitempty"`
		Key       []byte // of the configuration, a template's for its connections
		If, VRF   string
		Remote    netip.Addr
		Local     netip.Addr
		Life      ikeLife
		Policies  *ipsecPolicies `json:",omitempty"`
		Next      liveT
		Fails     int
		LastErr   string
		ErrAt     liveT
		UpCount   int
		Reqid     uint32
		Host      netip.Addr
		Peers     map[string]map[netip.Addr]bool `json:",omitempty"`
		Tentative bool
		Peer      liveID
		Unwanted  liveT
		Client    *liveClient `json:",omitempty"`
		Pool      *livePool   `json:",omitempty"`
		SAs       []liveSA
	}
	liveClient struct {
		User               []byte
		Hosts              []netip.Addr
		Until, Bare        liveT
		Radius             bool
		Grant              vpnGrant
		Idle               time.Duration
		Active             liveT
		Peak               uint64
		Past               [2]espUsage
		AcctID, AcctList   string
		AcctSince, AcctWas liveT
		AcctEvery          time.Duration
	}
	livePool struct {
		Last  []livePoolLast
		Next4 int
		Next6 uint64
		Named map[string]*livePool
		Owner map[netip.Addr][]byte
	}
	livePoolLast struct {
		Who   []byte
		Hosts []netip.Addr
	}
	liveSA struct {
		Initiator           bool
		State               string
		SPIi, SPIr          ikeSPI
		Local, Remote       netip.AddrPort
		NATLocal, NATRemote bool
		Frag, Mobike        bool
		Trying              *livePath `json:",omitempty"`
		Moves               int
		SigHashes           []uint16
		Suite               ikeSuite
		Keys                [7][]byte // as ikeKeys
		OutSeq              uint64    // the last nonce sent with
		Ni, Nr              []byte
		InitMsg, PeerInit   []byte
		Offer               *liveOffer `json:",omitempty"` // of IKE_AUTH
		PSK                 *[2][]byte `json:",omitempty"`
		PeerID              liveID
		PeerAuth            string
		Certs               [][]byte
		Recheck             bool
		RecheckAt           liveT
		Created             liveT
		RekeyAt, ExpireAt   liveT
		Heard, Sent, PollAt liveT
		OutAtHeard          uint64
		NextOut, NextIn     uint32
		Pending             *liveIKERequest `json:",omitempty"`
		Doing               *liveIKETask    `json:",omitempty"`
		Tasks               []liveIKETask
		LastResp            [][]byte
		Children            []liveChild
		Ghosts              []liveGhost // children that are gone and still referred to
		ChildNext           liveT
		ChildFails          int
		SentBefore          uint64
		Replaces, Successor ikeSPI // by our SPI
		UnusedAt            liveT
		Authed              bool
		MinNonce            []byte
	}
	livePath struct {
		Remote              netip.AddrPort
		NATLocal, NATRemote bool
	}
	liveIKERequest struct {
		ID         uint32
		Exchange   uint8
		Dgrams     [][]byte
		Tries, Max int
		Every      time.Duration
		At         liveT
	}
	liveIKETask struct {
		Kind   string
		Child  uint32
		Group  uint16
		After  liveT
		Tries  int
		SPI    uint32
		Report bool
		Flow   uint32
		// of the one under way
		Offer  *liveOffer `json:",omitempty"`
		Rekey  *liveRekey `json:",omitempty"`
		To     *livePath  `json:",omitempty"`
		Secret []byte     `json:",omitempty"`
	}
	liveRekey struct {
		SPI   ikeSPI
		Ni    []byte
		DH    *liveDH
		Offer []ikeProposal
	}
	liveDH struct {
		Group           uint16
		Public, Private []byte
	}
	liveOffer struct {
		SPI            uint32
		Offer          []ikeProposal
		V4, V6         bool
		Ni             []byte
		DH             *liveDH `json:",omitempty"`
		Old            uint32
		GRE, Transport bool
		Me, Peer       netip.Addr
		Port           uint16
		Access         bool
		TSi, TSr       []ikeTS
		Flow           uint32
		Box            cmapBox
	}
	liveGhost struct{ SPI, ByPeer uint32 }
	liveChild struct {
		SPIIn, SPIOut              uint32
		Suite                      ikeSuite
		KeyIn, KeyOut              [2][]byte
		V4, V6, HasIn, HasOut      bool
		Replaces, ByPeer           uint32
		Transport                  bool
		Host                       netip.Addr
		Replaced, Closing          bool
		MinNonce                   []byte
		Life                       time.Duration
		Created, RekeyAt, ExpireAt liveT
		OutNo                      uint64
		In, Out                    espUsage
		Flow                       uint32
		Box                        cmapBox
		Active                     liveT
		LastPackets                uint64
	}
	liveDoomed struct {
		Conn  string
		Dst   netip.Addr
		SPI   uint32
		At    liveT
		OutNo uint64
		Flow  uint32
	}
	liveCMap struct {
		Name    string
		Key     []byte
		Current []int
		Flows   []liveFlow
		Peers   []liveFlow
	}
	liveFlow struct {
		Reqid         uint32
		Of            int // Peers: index of the list's flow
		Box           cmapBox
		Owner         string
		Want, Next    liveT
		Packet, Asked cmapPkt
		Fails         int
	}
)

// Names, because the numbers may change between versions.
var (
	liveTaskNames = map[int]string{taskAlive: "alive", taskRekeyIKE: "rekey-ike", taskDeleteIKE: "delete-ike", taskNewChild: "new-child",
		taskRekeyChild: "rekey-child", taskDeleteChild: "delete-child", taskPath: "path"}
	errLiveSA = errors.New("the handover of the SA is not complete")
)

// liveKey identifies the settings of a connection or map for the next version: only what is
// set counts, by its name, so that a version with more settings finds the same.
func liveKey(v any, skip ...string) []byte {
	h := sha256.New()
	liveKeyOf(h, reflect.ValueOf(v), skip)
	return h.Sum(nil)
}

func liveKeyOf(h hash.Hash, v reflect.Value, skip []string) {
	if s, ok := v.Interface().(fmt.Stringer); ok && v.Type().PkgPath() == "net/netip" {
		fmt.Fprintf(h, "%q", s)
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		fmt.Fprint(h, "{")
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if v.Field(i).IsZero() || slices.Contains(skip, f.Name) {
				continue
			}
			fmt.Fprintf(h, "%s:", f.Name)
			liveKeyOf(h, v.Field(i), skip)
		}
		fmt.Fprint(h, "}")
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			liveKeyOf(h, v.Elem(), skip)
		}
	case reflect.Slice, reflect.Array:
		fmt.Fprintf(h, "[%d ", v.Len())
		for i := range v.Len() {
			liveKeyOf(h, v.Index(i), skip)
			fmt.Fprint(h, ",")
		}
		fmt.Fprint(h, "]")
	case reflect.String:
		fmt.Fprintf(h, "%q", v.String())
	default: // no maps: those of ikeAccessNames are skipped
		fmt.Fprintf(h, "%v", v)
	}
}

func liveConnKey(c *ikeConnConf) []byte { return liveKey(*c, "Life", "ikeAccessNames") }

// ikeCertsOf are the peer's CERT payloads.
func ikeCertsOf(ps []ikePayload) (out [][]byte) {
	for _, p := range ps {
		if p.Type == ikePCert {
			out = append(out, bytes.Clone(p.Body))
		}
	}
	return out
}

// ikeRechecker is a certificate store that can ask later whether a peer's certificate has
// been revoked, knowing only what the peer sent when it logged in.
type ikeRechecker interface {
	recheck(trustpoint string, id ikeID, certs [][]byte, at time.Time) func() error
}

func (pkiCertStore) recheck(name string, id ikeID, certs [][]byte, at time.Time) func() error {
	var chains [][]*x509.Certificate
	return func() error {
		if chains == nil { // the trustpoints may come after the engine
			roots, err := pkiRoots(name)
			if err != nil {
				return err
			}
			var ps []ikePayload
			for _, c := range certs {
				ps = append(ps, ikePayload{Type: ikePCert, Body: c})
			}
			if chains, err = verifyIKECert(roots, id, ps, at); err != nil {
				return err
			}
		}
		return pkiRevoked(name, chains)
	}
}

// ---------------------------------------------------------------- the process that ends

// handOver stops the engine and describes it. It returns with the engine's lock held, and
// nobody gets it any more: what was written down here must stay true until the process is
// replaced.
func (e *ikeEngine) handOver() *liveIKE {
	e.mu.Lock()
	now := e.env.Now()
	k := liveClock{now}
	h := &liveIKE{At: now, Secret: [2][]byte{bytes.Clone(e.secret[0][:]), bytes.Clone(e.secret[1][:])}, SecAt: k.out(e.secAt),
		ReqSeq: e.reqSeq, ConnSeq: e.connSeq, Outs: e.outs, Stats: e.stats}
	names := map[*ikeConn]string{}
	for name, c := range e.conns {
		names[c] = name
	}
	for name, c := range e.conns {
		if c.conf.GKM.on() || c.conf.Port != 0 {
			continue // an L2TP peer dials again, and makes its SA with that
		}
		l := k.conn(name, c)
		if c.tmpl != nil {
			l.Tmpl, l.Key = names[c.tmpl], liveConnKey(&c.tmpl.conf)
			if len(l.SAs) == 0 && !slices.ContainsFunc(e.doomed, func(d doomedSA) bool { return d.conn == c }) {
				continue // NHRP asks again for those it wants
			}
		}
		h.Conns = append(h.Conns, l)
	}
	for _, d := range e.doomed {
		if c := &d.conn.conf; !c.GKM.on() && c.Port == 0 {
			h.Doomed = append(h.Doomed, liveDoomed{names[d.conn], d.dst, d.spi, k.out(d.at), d.outNo, liveFlowID(d.flow)})
		}
	}
	for _, m := range e.maps {
		l := liveCMap{Name: m.conf.Name, Key: liveKey(m.conf), Current: m.current}
		for _, f := range m.flows {
			l.Flows = append(l.Flows, k.flow(f, 0, ""))
		}
		for _, p := range m.peers {
			l.Peers = append(l.Peers, k.flow(p, slices.Index(m.flows, p.of), names[p.owner]))
		}
		h.Maps = append(h.Maps, l)
	}
	return h
}

func liveFlowID(f *cmapFlow) uint32 {
	if f == nil {
		return 0
	}
	return f.reqid
}

func (k liveClock) flow(f *cmapFlow, of int, owner string) liveFlow {
	return liveFlow{Reqid: f.reqid, Of: of, Box: f.box, Owner: owner, Want: k.out(f.want), Next: k.out(f.next), Packet: f.packet, Asked: f.asked, Fails: f.fails}
}

func (k liveClock) conn(name string, c *ikeConn) liveIKEConn {
	l := liveIKEConn{Name: name, Key: liveConnKey(&c.conf), If: c.conf.Name, VRF: c.conf.VRF, Remote: c.conf.Remote, Local: c.local, Life: c.conf.Life,
		Policies: c.policies, Next: k.out(c.next), Fails: c.fails, LastErr: c.lastErr, ErrAt: k.out(c.errAt), UpCount: c.upCount, Reqid: c.reqid,
		Host: c.host, Peers: c.peers, Tentative: c.tentative, Peer: liveID{c.peer.Type, []byte(c.peer.Data)}, Unwanted: k.out(c.unwanted)}
	if x := c.client; x != nil {
		l.Client = &liveClient{[]byte(x.User), x.Hosts, k.out(x.Until), k.out(x.bare), x.Radius, x.Grant, x.Idle, k.out(x.active), x.peak, x.past,
			x.acct.ID, x.acct.List, k.out(x.acct.Since), k.out(x.acct.Last), x.acct.Every}
	}
	if c.conf.Dynamic && c.conf.Access != nil {
		l.Pool = c.pool.live()
	}
	for _, sa := range c.sas {
		if sa.goesOn() {
			l.SAs = append(l.SAs, k.sa(sa))
		}
	}
	return l
}

// goesOn says which IKE SAs are handed over. The others begin again, with new keys.
func (sa *ikeSA) goesOn() bool {
	switch sa.state {
	case saUp, saReplaced, saClosing:
		return true
	case saAuthSent:
		return sa.parked == nil // waits for news of a certificate, and has no request out
	case saAuthWait:
		return sa.eap == nil
	}
	return false
}

func (p *ikeAddrPool) live() *livePool {
	l := &livePool{Next4: p.next4, Next6: p.next6}
	for who, h := range p.last {
		l.Last = append(l.Last, livePoolLast{[]byte(who), h})
	}
	for name, x := range p.named {
		if l.Named == nil {
			l.Named = map[string]*livePool{}
		}
		l.Named[name] = x.live()
	}
	for a, who := range p.owner {
		if l.Owner == nil {
			l.Owner = map[netip.Addr][]byte{}
		}
		l.Owner[a] = []byte(who)
	}
	return l
}

func livePathOf(p ikePath) *livePath { return &livePath{p.remote, p.natLocal, p.natRemote} }

func (k liveClock) sa(sa *ikeSA) liveSA {
	l := liveSA{Initiator: sa.initiator, State: saStateNames[sa.state], SPIi: sa.spiI, SPIr: sa.spiR, Local: sa.local, Remote: sa.remote,
		NATLocal: sa.natLocal, NATRemote: sa.natRemote, Frag: sa.frag, Mobike: sa.mobike, Moves: sa.moves, SigHashes: sa.sigHashes, Suite: sa.suite,
		Keys:   [7][]byte{sa.keys.D, sa.keys.Ai, sa.keys.Ar, sa.keys.Ei, sa.keys.Er, sa.keys.Pi, sa.keys.Pr},
		OutSeq: sa.out.seq, Ni: sa.ni, Nr: sa.nr, InitMsg: sa.initMsg, PeerInit: sa.peerInit,
		PeerID: liveID{sa.peerID.Type, []byte(sa.peerID.Data)}, PeerAuth: sa.peerAuth, Certs: sa.certs, Recheck: sa.recheck != nil, RecheckAt: k.out(sa.recheckAt),
		Created: k.out(sa.created), RekeyAt: k.out(sa.rekeyAt), ExpireAt: k.out(sa.expireAt), Heard: k.out(sa.heard), Sent: k.out(sa.sent), PollAt: k.out(sa.pollAt),
		OutAtHeard: sa.outAtHeard, NextOut: sa.nextOut, NextIn: sa.nextIn, LastResp: sa.lastResp,
		ChildNext: k.out(sa.childNext), ChildFails: sa.childFails, SentBefore: sa.sentBefore, UnusedAt: k.out(sa.unusedAt), Authed: sa.authed, MinNonce: sa.minNonce}
	if sa.trying != nil {
		l.Trying = livePathOf(*sa.trying)
	}
	if sa.psk != nil {
		l.PSK = &[2][]byte{sa.psk[0], sa.psk[1]}
	}
	if sa.replaces != nil {
		l.Replaces = sa.replaces.ourSPI()
	}
	if sa.successor != nil {
		l.Successor = sa.successor.ourSPI()
	}
	if sa.state == saAuthWait && sa.parked != nil {
		l.NextIn-- // its request has no answer yet: the peer sends it again
	}
	// a child that is not among the SA's own
	ghost := func(ch *childSA) uint32 {
		if ch == nil {
			return 0
		}
		if !slices.Contains(sa.children, ch) && !slices.ContainsFunc(l.Ghosts, func(g liveGhost) bool { return g.SPI == ch.spiIn }) {
			l.Ghosts = append(l.Ghosts, liveGhost{ch.spiIn, liveChildID(ch.byPeer)})
		}
		return ch.spiIn
	}
	task := func(t *ikeTask, doing bool) liveIKETask {
		x := liveIKETask{Kind: liveTaskNames[t.kind], Child: ghost(t.child), Group: t.group, After: k.out(t.after), Tries: t.tries, SPI: t.spiIn, Report: t.report, Flow: liveFlowID(t.flow)}
		if !doing {
			return x
		}
		if t.offer != nil {
			x.Offer = liveOfferOf(t.offer, ghost(t.offer.old))
		}
		if r := t.rekey; r != nil {
			x.Rekey = &liveRekey{r.spi, r.ni, liveDHOf(r.dh), r.offer}
		}
		if t.test != nil {
			x.To, x.Secret = livePathOf(t.test.to), t.test.secret
		}
		return x
	}
	if r := sa.pending; r != nil {
		l.Pending = &liveIKERequest{r.id, r.exchange, r.dgrams, r.tries, r.max, r.every, k.out(r.at)}
		if sa.doing != nil {
			x := task(sa.doing, true)
			l.Doing = &x
		}
	}
	for _, t := range sa.tasks {
		l.Tasks = append(l.Tasks, task(t, false))
	}
	if sa.authOffer != nil {
		l.Offer = liveOfferOf(sa.authOffer, 0)
	}
	for _, c := range sa.children {
		l.Children = append(l.Children, liveChild{SPIIn: c.spiIn, SPIOut: c.spiOut, Suite: c.suite, KeyIn: [2][]byte{c.keyIn[0], c.keyIn[1]}, KeyOut: [2][]byte{c.keyOut[0], c.keyOut[1]},
			V4: c.v4, V6: c.v6, HasIn: c.hasIn, HasOut: c.hasOut, Replaces: liveChildID(c.replaces), ByPeer: liveChildID(c.byPeer), Transport: c.transport, Host: c.host,
			Replaced: c.replaced, Closing: c.closing, MinNonce: c.minNonce, Life: c.life, Created: k.out(c.created), RekeyAt: k.out(c.rekeyAt), ExpireAt: k.out(c.expireAt),
			OutNo: c.outNo, In: c.in, Out: c.out, Flow: liveFlowID(c.flow), Box: c.box, Active: k.out(c.active), LastPackets: c.lastPackets})
	}
	return l
}

func liveChildID(c *childSA) uint32 {
	if c == nil {
		return 0
	}
	return c.spiIn
}

func liveDHOf(d *ikeDH) *liveDH {
	switch {
	case d == nil:
		return nil
	case d.ec != nil:
		return &liveDH{d.Group, d.Public, d.ec.Bytes()}
	case d.x != nil:
		return &liveDH{d.Group, d.Public, d.x.Bytes()}
	}
	return nil
}

func (l *liveDH) dh() (*ikeDH, error) {
	if l == nil {
		return nil, nil
	}
	d := &ikeDH{Group: l.Group, Public: l.Public}
	if c := ecdhCurve(l.Group); c != nil {
		var err error
		d.ec, err = c.NewPrivateKey(l.Private)
		return d, err
	}
	if modpPrime(l.Group) == nil || len(l.Private) == 0 {
		return nil, errLiveSA
	}
	d.x = new(big.Int).SetBytes(l.Private)
	return d, nil
}

func liveOfferOf(x *childOffer, old uint32) *liveOffer {
	return &liveOffer{x.spi, x.offer, x.v4, x.v6, x.ni, liveDHOf(x.dh), old, x.gre, x.transport, x.me, x.peer, x.port, x.access, x.tsi, x.tsr, liveFlowID(x.flow), x.box}
}

// ---------------------------------------------------------------- the process that begins

// espID is an ESP SA in the kernel.
type espID struct {
	Dst netip.Addr
	SPI uint32
}

// kernelSAs are the ESP SAs that the handover accounts for.
func (h *liveIKE) kernelSAs() map[espID]bool {
	out := map[espID]bool{}
	for _, c := range h.Conns {
		for _, sa := range c.SAs {
			for _, ch := range sa.Children {
				if ch.HasIn {
					out[espID{sa.Local.Addr(), ch.SPIIn}] = true
				}
				if ch.HasOut {
					out[espID{sa.Remote.Addr(), ch.SPIOut}] = true
				}
			}
		}
	}
	for _, d := range h.Doomed {
		out[espID{d.Dst, d.SPI}] = true
	}
	return out
}

// liveTaker is the state of one takeOver.
type liveTaker struct {
	e     *ikeEngine
	k     liveClock
	now   time.Time
	flows map[uint32]*cmapFlow
	conns map[string]*ikeConn // adopted
}

// takeOver configures a new engine and goes on with the SAs of another. The caller holds
// the engine's lock, and the sockets are open. It returns how many IKE SAs go on, and how
// many end.
func (e *ikeEngine) takeOver(h *liveIKE, list []ikeConnConf, g ikeGlobals, maps []cmapConf) (on, ended int) {
	now := e.env.Now()
	x := &liveTaker{e: e, k: liveClockSince(h.At, now), now: now, flows: map[uint32]*cmapFlow{}, conns: map[string]*ikeConn{}}
	e.reqSeq, e.connSeq, e.outs, e.stats = h.ReqSeq, h.ConnSeq, h.Outs, h.Stats
	for i := range e.secret {
		copy(e.secret[i][:], h.Secret[i])
	}
	e.secAt = x.k.in(h.SecAt)
	e.mapped = e.mapped || len(h.Maps) > 0
	e.configure(list, g)
	e.configureMaps(maps)
	taken := map[string]bool{}
	for _, l := range h.Maps {
		taken[l.Name] = x.takeMap(l)
	}
	var left []liveIKEConn
	for _, tmpl := range []bool{false, true} { // the templates before what was made from them
		for _, l := range h.Conns {
			if (l.Tmpl != "") != tmpl {
				continue
			}
			c := e.conns[l.Name]
			if tmpl {
				if c = nil; x.conns[l.Tmpl] != nil {
					t := x.conns[l.Tmpl]
					c = &ikeConn{conf: t.conf, tmpl: t, cmap: t.cmap}
					c.conf.Dynamic, c.conf.Remote = false, l.Remote
				}
			} else if c != nil && (!bytes.Equal(liveConnKey(&c.conf), l.Key) || c.conf.CMap != "" && !taken[c.conf.CMap]) {
				c = nil
			}
			if c == nil {
				left = append(left, l)
				continue
			}
			e.conns[l.Name], x.conns[l.Name] = c, c
			x.fill(c, l)
		}
	}
	for _, l := range h.Maps {
		if taken[l.Name] {
			x.takePeers(l)
		}
	}
	for _, l := range h.Conns {
		c := x.conns[l.Name]
		if c == nil {
			continue
		}
		for _, s := range l.SAs {
			sa, err := x.sa(c, s)
			if err != nil {
				e.log(c).Warn("live upgrade: an ike sa ends", "err", err)
				x.end(c, s)
				ended++
				continue
			}
			c.sas = append(c.sas, sa)
			on++
		}
		if c.conf.Life != l.Life {
			c.newLife()
		}
	}
	for _, l := range h.Conns {
		for _, s := range l.SAs {
			if sa := e.sas[s.own()]; sa != nil {
				sa.replaces, sa.successor = e.sas[s.Replaces], e.sas[s.Successor]
			}
		}
	}
	for _, d := range h.Doomed {
		if c := x.conns[d.Conn]; c != nil {
			e.doomed = append(e.doomed, doomedSA{c, d.Dst, d.SPI, x.k.in(d.At), d.OutNo, x.flows[d.Flow]})
		} else {
			_ = e.env.Kernel.DelSA(d.Dst, d.SPI)
		}
	}
	// these had settings that are not in the configuration any more
	for _, l := range left {
		c := &ikeConn{conf: ikeConnConf{Name: l.If, VRF: l.VRF, Remote: l.Remote}, local: l.Local, peer: ikeID{l.Peer.Type, string(l.Peer.Data)}}
		c.client = x.client(l.Client)
		for _, s := range l.SAs {
			x.end(c, s)
			ended++
		}
		if l.Policies != nil {
			_ = e.env.Kernel.DelPolicies(*l.Policies)
		}
		e.clientDown(c, ikeWhyReconfigured)
	}
	for _, c := range x.conns {
		for _, sa := range slices.Clone(c.sas) {
			for _, ch := range slices.Clone(sa.children) {
				ch.stillThere()
			}
		}
		e.syncPolicies(c)
		e.changed(c)
	}
	e.syncMaps(now, true)
	e.syncHosts()
	return on, ended
}

func (l *liveSA) own() ikeSPI {
	if l.Initiator {
		return l.SPIi
	}
	return l.SPIr
}

// fill gives a connection what it had.
func (x *liveTaker) fill(c *ikeConn, l liveIKEConn) {
	k := x.k
	c.local, c.policies, c.next, c.fails, c.lastErr, c.errAt, c.upCount = l.Local, l.Policies, k.in(l.Next), l.Fails, l.LastErr, k.in(l.ErrAt), l.UpCount
	c.reqid, c.host, c.peers, c.tentative, c.peer, c.unwanted = l.Reqid, l.Host, l.Peers, l.Tentative, ikeID{l.Peer.Type, string(l.Peer.Data)}, k.in(l.Unwanted)
	c.client, c.liveUntil = x.client(l.Client), x.now.Add(liveIKELocalWait)
	if l.Pool != nil {
		c.pool = *l.Pool.pool()
	}
}

func (x *liveTaker) client(l *liveClient) *ikeClient {
	if l == nil {
		return nil
	}
	k := x.k
	return &ikeClient{User: string(l.User), Hosts: l.Hosts, Until: k.in(l.Until), bare: k.in(l.Bare), Radius: l.Radius, Grant: l.Grant, Idle: l.Idle,
		active: k.in(l.Active), peak: l.Peak, past: l.Past,
		acct: vpnSession{ID: l.AcctID, List: l.AcctList, Since: k.in(l.AcctSince), Last: k.in(l.AcctWas), Every: l.AcctEvery}}
}

func (l *livePool) pool() *ikeAddrPool {
	p := &ikeAddrPool{last: map[string][]netip.Addr{}, next4: l.Next4, next6: l.Next6}
	for _, w := range l.Last {
		p.last[string(w.Who)] = w.Hosts
	}
	for name, n := range l.Named {
		if p.named == nil {
			p.named = map[string]*ikeAddrPool{}
		}
		p.named[name] = n.pool()
	}
	for a, who := range l.Owner {
		if p.owner == nil {
			p.owner = map[netip.Addr]string{}
		}
		p.owner[a] = string(who)
	}
	return p
}

// takeMap goes on with the flows of a crypto map that has not changed at all.
func (x *liveTaker) takeMap(l liveCMap) bool {
	e := x.e
	i := slices.IndexFunc(e.maps, func(m *cmapState) bool { return m.conf.Name == l.Name })
	if i < 0 || len(e.maps[i].flows) != len(l.Flows) || !bytes.Equal(liveKey(e.maps[i].conf), l.Key) {
		return false
	}
	m := e.maps[i]
	for j, f := range m.flows {
		delete(e.reqids, f.reqid)
		x.flow(f, l.Flows[j])
	}
	for j := range m.current {
		if j < len(l.Current) {
			m.current[j] = l.Current[j]
		}
	}
	return true
}

func (x *liveTaker) flow(f *cmapFlow, l liveFlow) {
	f.reqid, f.want, f.next, f.packet, f.asked, f.fails = l.Reqid, x.k.in(l.Want), x.k.in(l.Next), l.Packet, l.Asked, l.Fails
	x.e.reqids[f.reqid], x.flows[f.reqid] = f, f
}

// takePeers adds the flows of a dynamic map's peers, whose connections are there by now.
func (x *liveTaker) takePeers(l liveCMap) {
	m := x.e.maps[slices.IndexFunc(x.e.maps, func(m *cmapState) bool { return m.conf.Name == l.Name })]
	for _, p := range l.Peers {
		if c := x.conns[p.Owner]; c != nil && p.Of >= 0 && p.Of < len(m.flows) {
			f := &cmapFlow{m: m, entry: m.flows[p.Of].entry, box: p.Box, of: m.flows[p.Of], owner: c}
			x.flow(f, p)
			m.peers = append(m.peers, f)
		}
	}
}

// end takes down an IKE SA that does not go on: its ESP SAs, and a word to the peer.
func (x *liveTaker) end(c *ikeConn, l liveSA) {
	for _, ch := range l.Children {
		if ch.HasOut {
			x.e.delSA(c, l.Remote.Addr(), ch.SPIOut, true)
		}
		if ch.HasIn {
			x.e.delSA(c, l.Local.Addr(), ch.SPIIn, false)
		}
	}
	l.Children, l.Tasks, l.Doing, l.Offer = nil, nil, nil, nil
	if sa, err := x.sa(c, l); err == nil {
		sa.goodbye()
		sa.keys.wipe()
		delete(x.e.sas, sa.ourSPI())
	}
}

// sa makes an IKE SA from its description. An error leaves nothing behind.
func (x *liveTaker) sa(c *ikeConn, l liveSA) (*ikeSA, error) {
	e, k := x.e, x.k
	state := slices.Index(saStateNames[:], l.State)
	if state <= saInitSent || state >= saDead || e.sas[l.own()] != nil || l.own() == (ikeSPI{}) || !l.Local.IsValid() || !l.Remote.IsValid() {
		return nil, errLiveSA
	}
	s := l.Suite
	for _, n := range []struct{ have, want int }{{len(l.Keys[1]), integKeyLen(s.Integ)}, {len(l.Keys[2]), integKeyLen(s.Integ)},
		{len(l.Keys[3]), s.Encr.keyLen()}, {len(l.Keys[4]), s.Encr.keyLen()}} {
		if n.have != n.want || s.Encr.keyLen() == 0 {
			return nil, errLiveSA
		}
	}
	sa := &ikeSA{e: e, conn: c, initiator: l.Initiator, state: state, spiI: l.SPIi, spiR: l.SPIr, local: l.Local, remote: l.Remote,
		natLocal: l.NATLocal, natRemote: l.NATRemote, frag: l.Frag, mobike: l.Mobike, moves: l.Moves, sigHashes: l.SigHashes, suite: s,
		keys: ikeKeys{D: l.Keys[0], Ai: l.Keys[1], Ar: l.Keys[2], Ei: l.Keys[3], Er: l.Keys[4], Pi: l.Keys[5], Pr: l.Keys[6]},
		ni:   l.Ni, nr: l.Nr, initMsg: l.InitMsg, peerInit: l.PeerInit, peerID: ikeID{l.PeerID.Type, string(l.PeerID.Data)}, peerAuth: l.PeerAuth,
		certs: l.Certs, recheckAt: k.in(l.RecheckAt), created: k.in(l.Created), rekeyAt: k.in(l.RekeyAt), expireAt: k.in(l.ExpireAt),
		heard: k.in(l.Heard), sent: k.in(l.Sent), pollAt: k.in(l.PollAt), outAtHeard: l.OutAtHeard, nextOut: l.NextOut, nextIn: l.NextIn, lastResp: l.LastResp,
		childNext: k.in(l.ChildNext), childFails: l.ChildFails, sentBefore: l.SentBefore, unusedAt: k.in(l.UnusedAt), authed: l.Authed, minNonce: l.MinNonce}
	i, err1 := newSKCipher(s, sa.keys.Ei, sa.keys.Ai)
	r, err2 := newSKCipher(s, sa.keys.Er, sa.keys.Ar)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	if sa.out, sa.in = i, r; !sa.initiator {
		sa.out, sa.in = r, i
	}
	sa.out.seq = l.OutSeq
	if store, ok := e.certs.(ikeRechecker); ok && l.Recheck {
		sa.recheck = store.recheck(c.conf.TrustPoint, sa.peerID, l.Certs, sa.created)
	}
	if l.Trying != nil {
		sa.trying = &ikePath{l.Trying.Remote, l.Trying.NATLocal, l.Trying.NATRemote}
	}
	if l.PSK != nil {
		sa.psk = &[2]secretBytes{l.PSK[0], l.PSK[1]}
	}
	byID := map[uint32]*childSA{}
	for _, ch := range l.Children {
		n := &childSA{sa: sa, spiIn: ch.SPIIn, spiOut: ch.SPIOut, suite: ch.Suite, keyIn: [2]secretBytes{ch.KeyIn[0], ch.KeyIn[1]}, keyOut: [2]secretBytes{ch.KeyOut[0], ch.KeyOut[1]},
			v4: ch.V4, v6: ch.V6, hasIn: ch.HasIn, hasOut: ch.HasOut, transport: ch.Transport, host: ch.Host, replaced: ch.Replaced, closing: ch.Closing, minNonce: ch.MinNonce,
			life: ch.Life, created: k.in(ch.Created), rekeyAt: k.in(ch.RekeyAt), expireAt: k.in(ch.ExpireAt), outNo: ch.OutNo, in: ch.In, out: ch.Out,
			flow: x.flows[ch.Flow], box: ch.Box, active: k.in(ch.Active), lastPackets: ch.LastPackets}
		byID[n.spiIn] = n
		if ch.Flow != 0 && n.flow == nil { // its access list entry went a moment before the upgrade
			return nil, errLiveSA
		}
		sa.children = append(sa.children, n)
	}
	for _, g := range l.Ghosts {
		byID[g.SPI] = &childSA{sa: sa, spiIn: g.SPI, byPeer: byID[g.ByPeer]}
	}
	for i, ch := range l.Children {
		sa.children[i].replaces, sa.children[i].byPeer = byID[ch.Replaces], byID[ch.ByPeer]
	}
	offer := func(o *liveOffer) (*childOffer, error) {
		if o == nil {
			return nil, nil
		}
		dh, err := o.DH.dh()
		if err == nil && o.Flow != 0 && x.flows[o.Flow] == nil {
			err = errLiveSA
		}
		return &childOffer{spi: o.SPI, offer: o.Offer, v4: o.V4, v6: o.V6, ni: o.Ni, dh: dh, old: byID[o.Old], gre: o.GRE, transport: o.Transport, me: o.Me, peer: o.Peer,
			port: o.Port, access: o.Access, tsi: o.TSi, tsr: o.TSr, flow: x.flows[o.Flow], box: o.Box}, err
	}
	task := func(t liveIKETask) (*ikeTask, error) {
		n := &ikeTask{kind: -1, child: byID[t.Child], group: t.Group, after: k.in(t.After), tries: t.Tries, spiIn: t.SPI, report: t.Report, flow: x.flows[t.Flow]}
		for kind, name := range liveTaskNames {
			if name == t.Kind {
				n.kind = kind
			}
		}
		var err error
		if n.offer, err = offer(t.Offer); err != nil {
			return nil, err
		}
		if r := t.Rekey; r != nil {
			dh, err := r.DH.dh()
			if err != nil || dh == nil {
				return nil, errLiveSA
			}
			n.rekey = &ikeRekeying{r.SPI, r.Ni, dh, r.Offer}
		}
		if t.To != nil {
			n.test = &ikePathTest{ikePath{t.To.Remote, t.To.NATLocal, t.To.NATRemote}, t.Secret}
		}
		if n.kind < 0 || t.Flow != 0 && n.flow == nil {
			return nil, errLiveSA
		}
		return n, nil
	}
	for _, t := range l.Tasks {
		if n, err := task(t); err == nil { // one that is not known is left out
			sa.tasks = append(sa.tasks, n)
		}
	}
	var err error
	if sa.authOffer, err = offer(l.Offer); err != nil {
		return nil, err
	}
	if p := l.Pending; p != nil {
		sa.pending = &ikeRequest{id: p.ID, exchange: p.Exchange, dgrams: p.Dgrams, tries: p.Tries, max: p.Max, every: p.Every, at: k.in(p.At)}
		switch {
		case l.Doing != nil:
			if sa.doing, err = task(*l.Doing); err != nil {
				return nil, err
			}
			if d := sa.doing; (d.kind == taskNewChild || d.kind == taskRekeyChild) && d.offer == nil || d.kind == taskRekeyIKE && d.rekey == nil || d.kind == taskPath && d.test == nil {
				return nil, errLiveSA
			}
			sa.pending.done = sa.answer(sa.doing)
		case state == saAuthSent && sa.authOffer != nil:
			sa.pending.done = func(ps []ikePayload) { sa.authResponse(ps, sa.authOffer) }
		default: // the SA ends: only that its window is closed matters
			sa.pending.done = func([]ikePayload) {}
		}
	} else if state == saAuthSent {
		return nil, errLiveSA
	}
	e.sas[sa.ourSPI()] = sa
	return sa, nil
}

// stillThere looks whether the kernel has the child's SAs. Without one of them the pair is
// of no use, and the engine asks for another.
func (ch *childSA) stillThere() {
	sa := ch.sa
	k, gone := sa.e.env.Kernel, false
	if ch.hasIn {
		if _, err := k.Usage(sa.local.Addr(), ch.spiIn); err != nil {
			ch.hasIn, gone = false, true
		}
	}
	if ch.hasOut {
		if _, err := k.Usage(sa.remote.Addr(), ch.spiOut); err != nil {
			ch.hasOut, gone = false, true
		}
	}
	if gone {
		sa.closeChild(ch, "the kernel does not have it any more")
	}
}

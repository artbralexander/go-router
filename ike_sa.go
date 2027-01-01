package main

// The IKEv2 engine (RFC 7296): connections, IKE SAs and their exchanges. It is driven
// from outside, by Input for each datagram and Tick for the passing of time, and acts
// through ikeEnv, so the tests run two engines against each other over a simulated
// network and clock. ipsec_run.go gives it sockets and the kernel. Child SAs and
// CREATE_CHILD_SA are in ike_child.go.
//
// One lock guards everything. Kernel calls are made with it held (they are short and
// must happen in order); nothing the engine calls may call back into it.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	ikePort     = 500
	ikeNATTPort = 4500

	ikeRecheck        = 5 * time.Minute  // whether the peer's certificate is revoked
	ikeRecheckSoon    = 10 * time.Second // again, while the answer is being fetched
	ikeParkTime       = 25 * time.Second // an initiator waits this long for the answer about a certificate
	ikeHalfOpenTime   = 30 * time.Second // a responder waits this long for IKE_AUTH
	ikeHalfOpenMax    = 32               // per connection: beyond it, new attempts are dropped
	ikeCookieAt       = 6                // half-open SAs from which a cookie is asked for
	ikeTries          = 7                // transmissions of a request before the peer is dead
	ikeDPDTries       = 5
	ikeTempRetry      = 5 * time.Second // after TEMPORARY_FAILURE
	ikeOldInbound     = 5 * time.Second // a replaced inbound SA stays this long for late packets
	ikeRekeyedWait    = 2 * time.Minute // a replaced IKE SA stays this long: more than the peer's tries of the request take (86 s)
	ikeNATKeepalive   = 20 * time.Second
	ikeUsagePoll      = 5 * time.Second
	ikeRequestTimeout = 2 * time.Second
)

// ikePacket is a datagram with where it came from or goes to. Local.Port tells the two
// sockets apart; on 4500 the data is without the non-ESP marker.
type ikePacket struct {
	VRF           string
	Local, Remote netip.AddrPort
	Data          []byte
	Keepalive     bool // send the one-byte NAT keepalive instead
}

type ikeEnv struct {
	Now    func() time.Time
	Rand   io.Reader
	Send   func(ikePacket)
	Local  func(c *ikeConnConf) (netip.Addr, error) // the tunnel source's address now
	Kernel ipsecKernel
	// Changed says that a GRE tunnel's peers became reachable or stopped being so. It is
	// called with the engine's lock held: it must not call back.
	Changed func(tunnel string)
	// EAP begins a conversation with a client of a Virtual-Template (ike_access.go).
	EAP func(eapPeer) eapSession
	// Account takes an accounting record of a client, Hosts the clients' addresses that
	// need routes (vpn_acct.go, vpn_user.go). Both are called with the engine's lock held.
	Account func(vpnRecord)
	Hosts   func([]accessRoute)
	Log     *slog.Logger
	// Ordered makes the engine take its connections in the order of their names, not of a
	// map, so that a simulation with a seed can be repeated.
	Ordered bool
}

// ikeIDMatch is one "match identity remote" line.
type ikeIDMatch struct {
	Any bool
	ID  ikeID
	Net netip.Prefix // address with a mask
	Dom string       // "fqdn domain example.com": any name below it
}

func (m ikeIDMatch) match(id ikeID) bool {
	switch {
	case m.Any:
		return true
	case m.Net.IsValid():
		a, ok := netip.AddrFromSlice([]byte(id.Data))
		return ok && (id.Type == ikeIDIPv4 || id.Type == ikeIDIPv6) && m.Net.Contains(a)
	case m.Dom != "":
		return id.Type == ikeIDFQDN && len(id.Data) > len(m.Dom)+1 && eqFold(id.Data[len(id.Data)-len(m.Dom)-1:], "."+m.Dom)
	case id.Type != m.ID.Type:
		return false
	case id.Type == ikeIDFQDN || id.Type == ikeIDEmail:
		return eqFold(id.Data, m.ID.Data)
	}
	return id == m.ID
}

func eqFold(a, b string) bool {
	low := func(c byte) byte {
		if c >= 'A' && c <= 'Z' {
			return c + 32
		}
		return c
	}
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if low(a[i]) != low(b[i]) {
			return false
		}
	}
	return true
}

const (
	ikeAuthPSK = "pre-share"
	ikeAuthRSA = "rsa-sig"
	ikeAuthEC  = "ecdsa-sig"
)

// ikeConnConf is one protected tunnel, resolved from the configuration.
type ikeConnConf struct {
	Name     string // the tunnel interface
	IfID     uint32
	VRF      string // front door
	Source   string // address or interface
	Remote   netip.Addr
	V4, V6   bool // IP versions carried inside
	Disabled bool // "shutdown"
	Passive  bool // "responder-only"

	LocalID               ikeID // Type 0: the source address
	RemoteIDs             []ikeIDMatch
	AuthLocal, AuthRemote string
	PSKLocal, PSKRemote   secretBytes
	TrustPoint            string

	IKE        []ikePropConf
	ESP        []ikePropConf
	PFS        uint16
	ForceEncap bool
	Mobike     bool
	Replay     int
	ClearDF    bool

	// a protected GRE tunnel (ike_gre.go)
	GRE           bool
	Port          uint16   // not GRE but UDP to this port of the LNS: L2TP (vpdn.go)
	Transport     bool     // ask for and accept transport mode
	NeedTransport bool     // and accept nothing else
	Keys          []uint32 // GRE keys, one per tunnel
	Also          []string // further tunnels, "shared"
	Dynamic       bool     // multipoint: a template, without Remote
	Ring          []ikeRingKey

	Access *ikeAccess // a Virtual-Template: Dynamic, for remote access (ike_access.go)
	Outer6 bool       // of a Virtual-Template or a dynamic crypto map: peers come over IPv6

	GKM gkmConn // a GETVPN key server's, or a member's (gkm.go)

	CMap string // the crypto map (cmapConf.Name) whose peer this is (ike_cmap.go)

	Life ikeLife
}

// ikeLife are the settings a running connection takes over without a new negotiation.
type ikeLife struct {
	IKE, Child  time.Duration
	ChildBytes  uint64
	DPD, DPDTry time.Duration
	OnDemand    bool
}

// ikeGlobals are the settings of all connections.
type ikeGlobals struct {
	CookieAt  int
	Keepalive time.Duration
	FragSize  int // largest UDP payload, 0: fragmentation off
}

type ikeConn struct {
	conf     ikeConnConf
	key      string // the settings whose change needs a new negotiation
	local    netip.Addr
	localErr string
	sas      []*ikeSA
	policies *ipsecPolicies // installed
	next     time.Time
	fails    int
	lastErr  string
	errAt    time.Time
	upCount  int
	checked  time.Time

	// GRE (ike_gre.go)
	reqid     uint32
	host      netip.Addr                     // the peer's address in the GRE packets
	peers     map[string]map[netip.Addr]bool // of a template: what each tunnel's NHRP wants
	tmpl      *ikeConn                       // the template this came from
	tentative bool                           // the peer has not authenticated yet
	liveUntil time.Time                      // taken over: its source address may be late (ike_live.go)
	peer      ikeID
	unwanted  time.Time

	client *ikeClient  // of a Virtual-Template, once authenticated (ike_access.go)
	pool   ikeAddrPool // of a Virtual-Template itself

	cmap *cmapState // the crypto map whose peer this is (ike_cmap.go)
}

const (
	saInitSent = iota // initiator: IKE_SA_INIT sent
	saAuthSent        // initiator: IKE_AUTH sent
	saAuthWait        // responder: waiting for IKE_AUTH
	saUp              // authenticated
	saReplaced        // rekeyed: the children moved to its successor
	saClosing         // delete sent
	saDead
)

var saStateNames = [...]string{"INIT-SENT", "AUTH-SENT", "AUTH-WAIT", "READY", "REPLACED", "DELETING", "DEAD"}

type ikeSA struct {
	e         *ikeEngine
	conn      *ikeConn
	initiator bool // of this IKE SA: whose SK_*i keys are whose, and the I flag
	state     int
	spiI      ikeSPI
	spiR      ikeSPI
	local     netip.AddrPort
	remote    netip.AddrPort
	natLocal  bool // we are behind a NAT
	natRemote bool // the peer is
	frag      bool // the peer reassembles fragments
	mobike    bool // the peer may change its address (ike_mobike.go)
	trying    *ikePath
	moves     int
	sigHashes []uint16

	offer     []ikeProposal
	suite     ikeSuite
	keys      ikeKeys
	in, out   *skCipher
	dh        *ikeDH
	ni, nr    []byte
	initMsg   []byte // our first message, which AUTH covers
	peerInit  []byte
	authOffer *childOffer // of the IKE_AUTH request
	cookie    []byte
	restarts  int
	peerID    ikeID
	peerAuth  string
	certs     [][]byte     // the peer's, for a recheck in another process (ike_live.go)
	recheck   func() error // whether the peer's certificate is revoked, asked at recheckAt
	recheckAt time.Time
	parked    func(now time.Time) // IKE_AUTH goes on here when a check has its answer
	parkedAt  time.Time
	eap       *eapState       // a client that authenticates with EAP (ike_access.go)
	psk       *[2]secretBytes // from a template's keyring, until the peer has authenticated

	created, rekeyAt, expireAt time.Time
	heard                      time.Time // last authenticated sign of life
	sent                       time.Time // last packet from us, for NAT keepalives
	pollAt                     time.Time
	outAtHeard                 uint64 // packets sent when the peer was last heard

	nextOut  uint32
	pending  *ikeRequest
	tasks    []*ikeTask
	doing    *ikeTask // what pending is for
	nextIn   uint32
	lastResp [][]byte
	frags    *ikeFrags

	children   []*childSA
	childNext  time.Time // no child SA: when to ask for one
	childFails int
	sentBefore uint64
	replaces   *ikeSA    // the SA on which the peer asked for this one, until it uses this one: see unknown
	successor  *ikeSA    // made by the peer's rekey while our own is outstanding
	unusedAt   time.Time // lost against our own rekey: when to delete it ourselves
	gkm        *gkmSA    // groups the peer is a member of (gkm_ks.go)
	authed     bool      // the peer has proved who it is, on this SA or on the one that it replaces
	leaving    bool      // not registered on it: it only tells the key server why, and the next attempt is set
	minNonce   []byte    // lower nonce of the exchange that made this SA
}

type ikeRequest struct {
	id       uint32
	exchange uint8
	dgrams   [][]byte
	tries    int
	max      int
	every    time.Duration // 0: exponential
	at       time.Time
	done     func(ps []ikePayload)
}

type ikeFrags struct {
	id    uint32
	total int
	inner uint8
	parts map[int][]byte
}

type ikeEngine struct {
	mu      sync.Mutex
	env     ikeEnv
	glob    ikeGlobals
	conns   map[string]*ikeConn
	sas     map[ikeSPI]*ikeSA // by our SPI
	secret  [2][32]byte       // cookie secrets, current and previous
	secAt   time.Time
	doomed  []doomedSA // replaced ESP SAs to remove
	outs    uint64     // outbound ESP SAs installed so far
	reqSeq  uint32
	connSeq uint64
	stats   ikeStats
	certs   ikeCertStore

	// crypto maps (ike_cmap.go)
	maps   []*cmapState
	reqids map[uint32]*cmapFlow
	mapped bool // the kernel may have policies of maps
	mapsAt time.Time
	mapErr string

	gkm gkmState // GETVPN (gkm.go)

	hosts   []accessRoute // told to env.Hosts
	leaving bool          // the router stops (ike_stop.go)

	contactRecent time.Duration // see welcome; 0 in tests: a peer that obeys at once
}

type ikeStats struct {
	Unknown       uint64 `json:"unknown_peer"`      // IKE_SA_INIT from an address no tunnel has
	Malformed     uint64 `json:"malformed"`         // not parseable
	BadICV        uint64 `json:"integrity_failed"`  // did not authenticate
	Cookies       uint64 `json:"cookies_sent"`      // IKE_SA_INIT answered with a cookie
	HalfOpenDrops uint64 `json:"half_open_dropped"` // too many attempts at once
	AuthFailed    uint64 `json:"authentication_failed"`
}

func newIKEEngine(env ikeEnv) *ikeEngine {
	e := &ikeEngine{env: env, conns: map[string]*ikeConn{}, sas: map[ikeSPI]*ikeSA{}, reqids: map[uint32]*cmapFlow{}}
	e.certs, e.contactRecent = pkiCertStore{}, ikeContactRecent
	e.glob = ikeGlobals{CookieAt: ikeCookieAt, Keepalive: ikeNATKeepalive, FragSize: ikeDefaultFrag}
	// The kernel keeps an acquire's state for 30 s, also after this program has ended, and
	// asks for no SA with the same reqid and peer meanwhile. So a start uses other numbers
	// than the one before it.
	e.reqSeq = binary.BigEndian.Uint32(e.random(4))
	return e
}

// ikeDefaultFrag keeps an IKE message below the IPv6 minimum MTU with its headers.
const ikeDefaultFrag = 1200

func (e *ikeEngine) random(n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(e.env.Rand, b); err != nil {
		panic("no random numbers: " + err.Error())
	}
	return b
}

// jitter is d less up to a fifth of it, so that two ends do not act at the same moment.
func (e *ikeEngine) jitter(d time.Duration) time.Duration {
	return d - time.Duration(uint64(d)/5*uint64(binary.BigEndian.Uint16(e.random(2)))/65536)
}

func (e *ikeEngine) log(c *ikeConn) *slog.Logger {
	peer := "any"
	if !c.conf.Dynamic {
		peer = c.conf.Remote.String()
	}
	return e.env.Log.With("if", c.conf.Name, "peer", peer)
}

// ---------------------------------------------------------------- configuration

func connKey(c ikeConnConf) string {
	c.Life = ikeLife{}
	var access string
	if c.Access != nil {
		a := *c.Access
		a.ikeAccessNames = ikeAccessNames{}
		access, c.Access = fmt.Sprintf("%+v", a), nil
	}
	// the secrets do not print, so they are added, and only a hash is kept
	h := sha256.New()
	fmt.Fprintf(h, "%+v|%s|%x|%x", c, access, []byte(c.PSKLocal), []byte(c.PSKRemote))
	for _, k := range c.Ring {
		fmt.Fprintf(h, "|%x|%x", []byte(k.Local), []byte(k.Remote))
	}
	return string(h.Sum(nil))
}

// Configure takes over a new set of connections. One that did not change keeps its SAs;
// of one whose lifetimes changed only, they take effect with the running SAs.
func (e *ikeEngine) Configure(list []ikeConnConf, g ikeGlobals) {
	e.mu.Lock()
	defer e.mu.Unlock()
	defer e.syncHosts()
	e.configure(list, g)
}

func (e *ikeEngine) configure(list []ikeConnConf, g ikeGlobals) {
	e.glob = g
	now := e.env.Now()
	want := map[string]bool{}
	for _, c := range list {
		want[c.Name] = true
		key := connKey(c)
		old := e.conns[c.Name]
		if old != nil && old.key == key {
			old.conf.Access = c.Access // names of a Virtual-Template: for the next client
			e.moveClients(old)
			if old.conf.Life != c.Life {
				old.conf = c
				old.newLife()
				for _, o := range e.conns {
					if o.tmpl == old {
						o.conf.Life, o.conf.Ring = c.Life, c.Ring
						o.newLife()
					}
				}
			}
			continue
		}
		n := &ikeConn{conf: c, key: key, next: now.Add(time.Duration(e.random(1)[0]) * time.Millisecond)}
		if old != nil {
			for name, o := range e.conns {
				if o.tmpl == old {
					e.dropConn(o, ikeWhyReconfigured)
					delete(e.conns, name)
				}
			}
			e.dropConn(old, ikeWhyReconfigured)
			n.peers = old.peers
		}
		if c.GRE {
			n.reqid = e.newReqid()
		}
		e.conns[c.Name] = n
	}
	for name, c := range e.conns {
		if c.tmpl != nil {
			if !want[c.tmpl.conf.Name] || e.conns[c.tmpl.conf.Name] != c.tmpl && e.conns[c.tmpl.conf.Name] != nil {
				e.dropConn(c, ikeWhyRemoved)
				delete(e.conns, name)
			}
		} else if !want[name] {
			e.dropConn(c, ikeWhyRemoved)
			delete(e.conns, name)
		}
	}
}

func (c *ikeConn) newLife() {
	for _, sa := range c.sas {
		sa.schedule(sa.created)
		for _, ch := range sa.children {
			ch.schedule(ch.created)
		}
	}
}

// dropConn ends a connection at once, telling the peer without waiting for an answer.
func (e *ikeEngine) dropConn(c *ikeConn, why string) {
	for _, sa := range c.sas {
		for _, ch := range sa.children {
			ch.closing = true
		}
	}
	for _, sa := range slices.Clone(c.sas) {
		sa.goodbye()
		sa.kill(why)
	}
	e.dropPolicies(c)
	e.reap(func(d doomedSA) bool { return d.conn == c })
	clear(c.conf.PSKLocal)
	clear(c.conf.PSKRemote)
	if c.conf.Dynamic {
		for _, k := range c.conf.Ring {
			clear(k.Local)
			clear(k.Remote)
		}
	}
}

// Shutdown deletes every SA here and at the peers.
func (e *ikeEngine) Shutdown() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for name, c := range e.conns {
		e.dropConn(c, ikeWhyStopping)
		delete(e.conns, name)
	}
	e.reap(func(doomedSA) bool { return true })
}

// reap removes the ESP SAs that have waited for it and which now says to.
func (e *ikeEngine) reap(which func(doomedSA) bool) {
	e.doomed = slices.DeleteFunc(e.doomed, func(d doomedSA) bool {
		if !which(d) {
			return false
		}
		e.delSA(d.conn, d.dst, d.spi, d.out())
		return true
	})
}

// Clear ends SAs on request ("clear crypto ..."): of one tunnel, or of all. With
// childOnly the IKE SA stays and negotiates a new pair of ESP SAs.
func (e *ikeEngine) Clear(name string, childOnly bool) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	found := false
	for _, c := range e.conns {
		if name != "" && !slices.Contains(c.conf.tunnels(), name) {
			continue
		}
		found = true
		c.fails, c.next = 0, e.env.Now().Add(time.Second)
		for _, sa := range slices.Clone(c.sas) {
			if childOnly && sa.state == saUp {
				for _, ch := range slices.Clone(sa.children) {
					sa.closeChild(ch, "cleared")
				}
			} else if !childOnly {
				sa.close(ikeWhyCleared)
			}
		}
	}
	return found
}

// ---------------------------------------------------------------- time

func (e *ikeEngine) Tick() {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.env.Now()
	if e.leaving {
		e.tickLeaving(now)
		return
	}
	if now.Sub(e.secAt) > time.Minute {
		e.secret[1] = e.secret[0]
		copy(e.secret[0][:], e.random(32))
		if e.secAt.IsZero() {
			e.secret[1] = e.secret[0]
		}
		e.secAt = now
	}
	e.reap(func(d doomedSA) bool { return !now.Before(d.at) })
	for _, m := range e.maps {
		m.tick(now)
	}
	defer e.syncMaps(now, false)
	defer e.syncHosts()
	e.tickGKM(now)
	tick := func(name string, c *ikeConn) {
		for _, sa := range slices.Clone(c.sas) {
			sa.tick(now)
		}
		e.tickConn(c, now)
		if c.tmpl != nil && e.tidy(c, now) {
			delete(e.conns, name)
		}
	}
	if e.env.Ordered {
		for _, name := range slices.Sorted(maps.Keys(e.conns)) {
			if c := e.conns[name]; c != nil {
				tick(name, c)
			}
		}
		return
	}
	for name, c := range e.conns {
		tick(name, c)
	}
}

func (e *ikeEngine) tickConn(c *ikeConn, now time.Time) {
	if c.conf.Disabled {
		for _, sa := range slices.Clone(c.sas) {
			sa.goodbye()
			sa.kill(ikeWhyShut)
		}
		e.reap(func(d doomedSA) bool { return d.conn == c })
		return
	}
	if now.Sub(c.checked) >= 5*time.Second || !c.local.IsValid() || c.tmpl != nil {
		c.checked = now
		a := c.local
		var err error
		if c.tmpl != nil {
			a = c.tmpl.local
		} else {
			a, err = e.env.Local(&c.conf)
		}
		switch {
		case errors.Is(err, errNotYet): // nothing is known to have changed: ask again at the next tick
			a, c.checked = c.local, time.Time{}
		case err != nil && now.Before(c.liveUntil):
			a = c.local // the interface is being set up again
		case err != nil:
			if c.localErr != err.Error() {
				c.localErr = err.Error()
				e.log(c).Warn("ipsec tunnel has no source address", "err", err)
			}
			a = netip.Addr{}
		case c.localErr != "":
			c.localErr = ""
		}
		if a != c.local {
			for _, sa := range slices.Clone(c.sas) {
				sa.goodbye()
				sa.kill("the tunnel's source address changed")
			}
			e.dropPolicies(c)
			c.local, c.next = a, now
		}
	}
	if !c.local.IsValid() || !c.initiates() || now.Before(c.next) {
		return
	}
	if !slices.ContainsFunc(c.sas, func(sa *ikeSA) bool { return sa.state != saClosing && sa.state != saReplaced }) {
		e.initiate(c, now)
	}
}

// retry schedules the next attempt after a failure: 1, 2, 4 ... 60 seconds.
func (c *ikeConn) retry(e *ikeEngine, why string) {
	now := e.env.Now()
	if c.lastErr != why {
		e.log(c).Warn("ipsec negotiation failed", "err", why)
	}
	c.lastErr, c.errAt = why, now
	c.next = now.Add(e.jitter(min(time.Second<<min(c.fails, 6), time.Minute)))
	c.fails++
	if c.cmap != nil {
		c.cmap.peerFailed(c)
	}
	e.gkmFailed(c)
}

// rekeyMargin is how long before the end of a lifetime the rekeying starts at the latest:
// time for a request's every retransmission, unless the lifetime is too short for that.
func rekeyMargin(life time.Duration) time.Duration {
	return min(max(life/10, 2*time.Minute), life/2)
}

func (sa *ikeSA) schedule(from time.Time) {
	l := sa.conn.conf.Life.IKE
	sa.expireAt = from.Add(l)
	sa.rekeyAt = from.Add(sa.e.jitter(l - rekeyMargin(l)))
}

// park keeps an IKE_AUTH message whose check has no answer yet; tick tries again.
func (sa *ikeSA) park(again func(now time.Time)) {
	if sa.parkedAt.IsZero() {
		sa.parkedAt = sa.e.env.Now()
	}
	sa.parked = again
}

func (sa *ikeSA) tick(now time.Time) {
	if f := sa.parked; f != nil {
		sa.parked = nil
		f(now)
		if sa.state == saDead {
			return
		}
		if sa.parked != nil && sa.state == saAuthSent && now.Sub(sa.parkedAt) > ikeParkTime {
			sa.conn.retry(sa.e, "the check of the peer's certificate takes too long")
			sa.kill("no answer about the peer's certificate")
			return
		}
	}
	switch sa.state {
	case saAuthWait:
		if now.Sub(sa.created) > ikeHalfOpenTime && (sa.eap == nil || now.Sub(sa.created) > ikeEAPTime) {
			if sa.eap != nil && !sa.eap.refused {
				sa.noteRefused(errors.New("the client did not finish EAP"), now)
			}
			sa.kill("no IKE_AUTH")
		}
		return
	case saReplaced:
		if now.Sub(sa.heard) > ikeRekeyedWait {
			sa.close("replaced")
		}
	case saUp:
		if now.After(sa.expireAt) {
			sa.conn.retry(sa.e, "the IKE SA expired before it could be rekeyed")
			sa.close("lifetime expired")
			return
		}
		if now.After(sa.rekeyAt) {
			sa.rekeyAt = sa.expireAt.Add(time.Hour)
			if sa.conn.cmap != nil && len(sa.children) == 0 {
				sa.close("nothing uses it")
				return
			}
			sa.addTask(&ikeTask{kind: taskRekeyIKE})
		}
		if !sa.unusedAt.IsZero() && now.After(sa.unusedAt) && len(sa.children) == 0 {
			sa.close("unused")
			return
		}
		if sa.recheck != nil && now.After(sa.recheckAt) {
			sa.recheckAt = now.Add(ikeRecheck)
			if err := sa.recheck(); errors.Is(err, errRevoked) {
				sa.conn.retry(sa.e, err.Error())
				sa.close("the peer's certificate is revoked")
				return
			} else if errors.Is(err, errRevokePending) {
				sa.recheckAt = now.Add(ikeRecheckSoon) // it has just begun to fetch the answer
			}
		}
		if !sa.tickClient(now) {
			return
		}
		sa.tickChildren(now)
		sa.tickAlive(now)
	}
	if sa.state == saDead {
		return
	}
	if r := sa.pending; r != nil && !now.Before(r.at) {
		if r.tries >= r.max {
			sa.unanswered()
			return
		}
		if sa.state == saInitSent && r.tries > 0 && slices.ContainsFunc(sa.conn.sas, func(o *ikeSA) bool { return o.state == saUp }) {
			sa.kill("the peer connected first")
			return
		}
		sa.transmit(r, now)
	}
	if sa.natLocal && sa.state == saUp && sa.e.glob.Keepalive > 0 && now.Sub(sa.sent) >= sa.e.glob.Keepalive {
		sa.sent = now
		sa.e.env.Send(ikePacket{VRF: sa.conn.conf.VRF, Local: sa.local, Remote: sa.peerAt(), Keepalive: true})
	}
	sa.pump(now)
}

// tickAlive is the liveness check: when nothing arrived from the peer for a while, in
// ESP or in IKE, ask it.
func (sa *ikeSA) tickAlive(now time.Time) {
	l := sa.conn.conf.Life
	if l.DPD == 0 || !sa.unusedAt.IsZero() || sa.pending != nil || len(sa.tasks) > 0 || now.Sub(sa.heard) < l.DPD {
		return
	}
	if l.OnDemand && sa.sentPackets() == sa.outAtHeard {
		return
	}
	sa.addTask(&ikeTask{kind: taskAlive})
}

func (sa *ikeSA) hear(now time.Time) {
	sa.heard, sa.outAtHeard = now, sa.sentPackets()
}

// unanswered ends an SA whose peer did not answer a request.
func (sa *ikeSA) unanswered() {
	c := sa.conn
	switch sa.state {
	case saInitSent, saAuthSent:
		if c.lastErr == "" || c.errAt.Before(sa.created) {
			c.retry(sa.e, "no answer from the peer")
		} else {
			c.retry(sa.e, c.lastErr) // it answered with an error in the meantime
		}
	case saUp:
		if sa.successor != nil { // our rekey was not answered, but the peer's was
			sa.adopt()
			break
		}
		if sa.leaving {
			break
		}
		sa.e.log(c).Warn("ipsec peer does not answer", "exchange", ikeExchangeNames[sa.pending.exchange])
		c.lastErr, c.errAt = "the peer stopped answering", sa.e.env.Now()
		c.next = sa.e.env.Now()
		if c.cmap != nil {
			defer c.cmap.peerFailed(c)
		}
		sa.e.gkmFailed(c)
	}
	sa.kill(ikeWhyNoAnswer)
}

// ---------------------------------------------------------------- sending

func (sa *ikeSA) ourSPI() ikeSPI {
	if sa.initiator {
		return sa.spiI
	}
	return sa.spiR
}

func (sa *ikeSA) header(exchange uint8, id uint32, response bool) ikeHeader {
	h := ikeHeader{SPIi: sa.spiI, SPIr: sa.spiR, Exchange: exchange, ID: id}
	if sa.initiator {
		h.Flags |= ikeFlagInitiator
	}
	if response {
		h.Flags |= ikeFlagResponse
	}
	return h
}

func (sa *ikeSA) send(dgrams [][]byte) { sa.sendTo(sa.peerAt(), dgrams) }

func (sa *ikeSA) sendTo(to netip.AddrPort, dgrams [][]byte) {
	sa.sent = sa.e.env.Now()
	for _, d := range dgrams {
		sa.e.env.Send(ikePacket{VRF: sa.conn.conf.VRF, Local: sa.local, Remote: to, Data: d})
	}
}

func (sa *ikeSA) seal(h ikeHeader, ps []ikePayload) ([][]byte, error) {
	max := 0
	if sa.frag {
		max = sa.e.glob.FragSize
	}
	return sealIKE(sa.out, h, ps, max, sa.e.env.Rand)
}

// request sends an encrypted request and calls done with the answer's payloads. The
// window is one: callers check that nothing is pending.
func (sa *ikeSA) request(exchange uint8, ps []ikePayload, done func([]ikePayload)) {
	d, err := sa.seal(sa.header(exchange, sa.nextOut, false), ps)
	if err != nil {
		sa.e.log(sa.conn).Error("ikev2 request not sent", "err", err)
		sa.kill("cannot build a request")
		return
	}
	sa.start(exchange, d, done)
}

func (sa *ikeSA) start(exchange uint8, dgrams [][]byte, done func([]ikePayload)) {
	sa.pending = &ikeRequest{id: sa.nextOut, exchange: exchange, dgrams: dgrams, max: ikeTries, done: done}
	sa.nextOut++
	sa.transmit(sa.pending, sa.e.env.Now())
}

func (sa *ikeSA) transmit(r *ikeRequest, now time.Time) {
	wait := r.every
	if wait == 0 {
		wait = ikeRequestTimeout
		for range r.tries {
			wait = wait * 8 / 5
		}
	}
	r.tries++
	r.at = now.Add(wait)
	sa.e.log(sa.conn).Debug("ikev2 request", "exchange", ikeExchangeNames[r.exchange], "id", r.id, "datagrams", len(r.dgrams), "try", r.tries, "to", sa.peerAt().String())
	sa.send(r.dgrams)
}

// goodbye sends a delete for the IKE SA without waiting for the answer.
func (sa *ikeSA) goodbye() {
	if sa.state != saUp && sa.state != saReplaced && sa.state != saClosing || sa.out == nil {
		return
	}
	if sa.pending != nil {
		return // the window is closed: the peer would not accept it
	}
	d, err := sa.seal(sa.header(ikeInfo, sa.nextOut, false), []ikePayload{ikeDelete{Proto: ikeProtoIKE}.payload()})
	if err == nil {
		sa.nextOut++
		sa.send(d)
		sa.send(d) // a lost one leaves the peer with a dead SA until its liveness check
	}
}

// close deletes the SA in an exchange with the peer. Its ESP SAs go at once.
func (sa *ikeSA) close(why string) {
	switch sa.state {
	case saDead, saClosing:
		return
	case saUp, saReplaced:
	default:
		sa.kill(why)
		return
	}
	sa.dropChildren()
	if sa.state == saUp {
		sa.e.log(sa.conn).Info("ike sa deleted", "reason", why)
	}
	sa.state = saClosing
	sa.tasks = []*ikeTask{{kind: taskDeleteIKE}}
	sa.e.clientDown(sa.conn, why)
	sa.pump(sa.e.env.Now())
}

// kill forgets an SA: kernel state, keys, everything.
func (sa *ikeSA) kill(why string) {
	if sa.state == saDead {
		return
	}
	if sa.state == saUp {
		sa.e.log(sa.conn).Info("ike sa down", "reason", why)
	}
	sa.dropChildren()
	if s := sa.successor; s != nil {
		sa.successor = nil
		if s.state == saUp && len(s.children) == 0 {
			s.close("unused")
		}
	}
	sa.state = saDead
	sa.pending, sa.tasks, sa.frags = nil, nil, nil
	sa.keys.wipe()
	sa.wipePSK()
	sa.eap.wipe()
	sa.dh.wipe()
	sa.in, sa.out = nil, nil
	delete(sa.e.sas, sa.ourSPI())
	sa.conn.sas = slices.DeleteFunc(sa.conn.sas, func(x *ikeSA) bool { return x == sa })
	sa.e.clientDown(sa.conn, why)
	sa.e.syncPolicies(sa.conn)
}

// ---------------------------------------------------------------- receiving

func (e *ikeEngine) Input(p ikePacket) {
	e.mu.Lock()
	defer e.mu.Unlock()
	m, err := parseIKE(p.Data)
	if err != nil {
		e.stats.Malformed++
		return
	}
	now := e.env.Now()
	if m.Exchange == ikeSAInit {
		e.env.Log.Debug("ikev2 received", "exchange", ikeExchangeNames[ikeSAInit], "answer", m.response(), "from", p.Remote.String(), "vrf", p.VRF, "payloads", ikeDescribe(m.Payloads))
	}
	if m.Exchange == ikeSAInit && !m.response() {
		if m.Flags&ikeFlagInitiator != 0 && m.SPIr == (ikeSPI{}) && m.SPIi != (ikeSPI{}) && m.ID == 0 && m.Sealed == nil {
			e.initRequest(p, m, now)
		} else {
			e.stats.Malformed++
		}
		return
	}
	own := m.SPIi
	if m.Flags&ikeFlagInitiator != 0 {
		own = m.SPIr
	}
	sa := e.sas[own]
	if sa == nil || sa.initiator == (m.Flags&ikeFlagInitiator != 0) || sa.conn.conf.VRF != p.VRF || !sa.mayComeFrom(p) {
		return
	}
	if m.Exchange == ikeSAInit {
		if sa.state == saInitSent && m.ID == 0 && m.Sealed == nil {
			sa.initResponse(p, m, now)
		}
		return
	}
	if sa.in == nil || m.SPIi != sa.spiI || m.SPIr != sa.spiR || m.Sealed == nil || len(m.Payloads) != 0 {
		return
	}
	// before decrypting: only messages the window has room for
	if m.response() {
		if sa.pending == nil || m.ID != sa.pending.id || m.Exchange != sa.pending.exchange {
			return
		}
	} else if m.ID != sa.nextIn {
		if m.ID+1 == sa.nextIn && sa.lastResp != nil && m.Sealed.Frag <= 1 {
			// the answer was lost
			if !sa.mobike {
				sa.send(sa.lastResp)
			} else if _, err := sa.in.open(m.Sealed.AAD, m.Sealed.Body); err == nil {
				sa.sendTo(p.Remote, sa.lastResp) // perhaps with the old address
			}
		}
		return
	} else if !sa.serves(m.Exchange) {
		return // no answer, and not counted: if it only came too early, it comes again
	}
	plain, err := sa.in.open(m.Sealed.AAD, m.Sealed.Body)
	if errors.Is(err, errIKEAuthTag) {
		e.stats.BadICV++
		return
	}
	inner := m.Sealed.Inner
	if err == nil && m.Sealed.Total > 0 {
		if plain, inner = sa.reassemble(m, plain); plain == nil {
			return
		}
	}
	var ps []ikePayload
	if err == nil {
		ps, err = parseIKEPayloads(inner, plain)
	}
	e.log(sa.conn).Debug("ikev2 received", "exchange", ikeExchangeNames[m.Exchange], "answer", m.response(), "id", m.ID, "from", p.Remote.String(), "payloads", ikeDescribe(ps))
	if sa.state != saAuthWait && sa.state != saAuthSent {
		// authenticated: a peer behind a NAT may have a new port (RFC 7296 2.23)
		sa.hear(now)
		if old := sa.replaces; old != nil {
			sa.replaces = nil
			if err == nil && old.successor == sa && old.state == saUp && !deletesIKE(ps) {
				old.adopt() // both rekeyed, and the peer is done
			}
		}
		if sa.natRemote && !sa.mobike && !m.response() && p.Remote.Port() != sa.remote.Port() && p.Local.Port() == ikeNATTPort {
			sa.moved(p.Remote)
		}
	}
	if m.response() {
		r := sa.pending
		sa.pending = nil
		if err != nil {
			e.stats.Malformed++
			sa.conn.retry(e, "malformed answer from the peer")
			sa.kill("malformed answer")
			return
		}
		r.done(ps)
	} else {
		if sa.state == saAuthWait {
			sa.local, sa.remote = netip.AddrPortFrom(sa.local.Addr(), p.Local.Port()), p.Remote // it may have moved to 4500
		}
		sa.nextIn++
		sa.lastResp = nil
		sa.serve(p, m, ps, err, now)
	}
	if sa.state != saDead {
		sa.pump(now)
	}
}

// reassemble collects the fragments of a message (RFC 7383); nil until it is complete.
// Only authenticated fragments get here.
func (sa *ikeSA) reassemble(m *ikeMessage, part []byte) ([]byte, uint8) {
	s := m.Sealed
	id := m.ID
	if m.response() {
		id |= 1 << 31 // requests and answers have separate message IDs
	}
	f := sa.frags
	if f == nil || f.id != id || s.Total > f.total {
		f = &ikeFrags{id: id, total: s.Total, parts: map[int][]byte{}}
		sa.frags = f
	}
	if s.Total != f.total || f.parts[s.Frag] != nil {
		return nil, 0
	}
	f.parts[s.Frag] = part
	if s.Frag == 1 {
		f.inner = s.Inner
	}
	if len(f.parts) < f.total {
		return nil, 0
	}
	sa.frags = nil
	out := []byte{}
	for i := range f.total {
		out = append(out, f.parts[i+1]...)
	}
	return out, f.inner
}

// serves says whether a request of the peer is looked at. Before the peer has authenticated,
// anybody on the way can be the other end of the SA: all he may do is the authentication, and
// nothing if it is we who wait for his answer. A new exchange needs no entry here.
func (sa *ikeSA) serves(exchange uint8) bool {
	return sa.authed || sa.state == saAuthWait && exchange == sa.conn.conf.authExchange() && sa.parked == nil
}

// serve answers a request that serves lets pass.
func (sa *ikeSA) serve(p ikePacket, m *ikeMessage, ps []ikePayload, err error, now time.Time) {
	exchange := m.Exchange
	if !sa.serves(exchange) {
		return
	}
	reply := func(out []ikePayload) {
		if sa.out == nil {
			return
		}
		d, err := sa.seal(sa.header(exchange, m.ID, true), out)
		if err != nil {
			sa.e.log(sa.conn).Error("ikev2 answer not sent", "err", err)
			return
		}
		sa.lastResp = d
		if exchange != ikeAuth && sa.mobike {
			sa.sendTo(p.Remote, d) // a request may test another path
			return
		}
		sa.send(d)
	}
	var ns ikeNotifies
	if err == nil {
		ns, err = parseIKENotifies(ps)
	}
	if err != nil {
		sa.e.stats.Malformed++
		reply([]ikePayload{ikeNotify{Type: ikeNInvalidSyntax}.payload()})
		sa.note("malformed request from the peer")
		sa.kill("malformed request")
		return
	}
	if t, bad := unsupportedCritical(ps); bad {
		reply([]ikePayload{ikeNotify{Type: ikeNUnsupportedCritical, Data: []byte{t}}.payload()})
		return
	}
	switch {
	case !sa.authed:
		sa.authRequest(ps, ns, reply, now)
	case exchange == ikeInfo:
		if sa.mobike {
			more, plain := sa.mobility(p, m.ikeHeader, ns), reply
			reply = func(out []ikePayload) { plain(append(out, more...)) }
		}
		sa.infoRequest(ps, ns, reply)
	case exchange == ikeCreateChild:
		sa.createRequest(ps, ns, reply, now)
	case sa.conn.conf.GKM.on():
		sa.gkmRequest(exchange, ps, ns, reply, now)
	default:
		reply([]ikePayload{ikeNotify{Type: ikeNInvalidSyntax}.payload()})
	}
}

// ---------------------------------------------------------------- IKE_SA_INIT

// findConn finds the tunnel to a peer, or else the multipoint tunnel at our address.
func (e *ikeEngine) findConn(p ikePacket) *ikeConn {
	var tmpl *ikeConn
	for _, c := range e.conns {
		if c.conf.GKM.Member != "" {
			continue // it asks its key servers, and nobody asks it
		}
		if c.tmpl != nil || c.conf.Disabled || c.conf.VRF != p.VRF || !c.local.IsValid() || p.Local.Addr().IsValid() && p.Local.Addr() != c.local {
			continue
		}
		if c.conf.Dynamic && c.local.Is4() == p.Remote.Addr().Is4() {
			tmpl = c
		} else if c.conf.Remote == p.Remote.Addr() {
			return c
		}
	}
	return tmpl
}

func (e *ikeEngine) newSA(c *ikeConn, initiator bool, now time.Time) *ikeSA {
	sa := &ikeSA{e: e, conn: c, initiator: initiator, created: now, heard: now, sent: now}
	var spi ikeSPI
	for spi == (ikeSPI{}) || e.sas[spi] != nil {
		copy(spi[:], e.random(8))
	}
	if initiator {
		sa.spiI = spi
	} else {
		sa.spiR = spi
	}
	e.sas[spi] = sa
	c.sas = append(c.sas, sa)
	return sa
}

func (e *ikeEngine) initiate(c *ikeConn, now time.Time) {
	sa := e.newSA(c, true, now)
	sa.state = saInitSent
	sa.local, sa.remote = netip.AddrPortFrom(c.local, c.conf.port()), netip.AddrPortFrom(c.conf.Remote, c.conf.port())
	if err := sa.chooseKey(nil); err != nil {
		c.retry(e, err.Error())
		sa.kill("no key")
		return
	}
	sa.offer = ikeOffer(c.conf.IKE, ikeProtoIKE, nil, nil)
	sa.ni = e.random(32)
	if !sa.newDH(c.conf.IKE[0].Groups[0]) {
		return
	}
	sa.sendInit()
}

func (sa *ikeSA) newDH(group uint16) bool {
	d, err := newIKEDH(group, sa.e.env.Rand)
	if err != nil {
		sa.conn.retry(sa.e, err.Error())
		sa.kill("no key pair")
		return false
	}
	sa.dh.wipe()
	sa.dh = d
	return true
}

func (sa *ikeSA) natNotifies(spiR ikeSPI, to netip.AddrPort) []ikePayload {
	src := sa.local
	if sa.conn.conf.ForceEncap {
		src = netip.AddrPortFrom(src.Addr(), 0) // looks translated to the peer
	}
	return []ikePayload{
		ikeNotify{Type: ikeNNATSource, Data: ikeNATHash(sa.spiI, spiR, src)}.payload(),
		ikeNotify{Type: ikeNNATDest, Data: ikeNATHash(sa.spiI, spiR, to)}.payload(),
	}
}

func (e *ikeEngine) capabilities(c *ikeConn) []ikePayload {
	var ps []ikePayload
	if e.glob.FragSize > 0 {
		ps = append(ps, ikeNotify{Type: ikeNFragSupported}.payload())
	}
	if isCertAuth(c.conf.AuthRemote) || isCertAuth(c.conf.AuthLocal) {
		ps = append(ps, ikeNotify{Type: ikeNSigHashes, Data: ikeSigHashList()}.payload())
	}
	return ps
}

func (sa *ikeSA) sendInit() {
	var ps []ikePayload
	if sa.cookie != nil {
		ps = append(ps, ikeNotify{Type: ikeNCookie, Data: sa.cookie}.payload())
	}
	ps = append(ps, ikePayload{Type: ikePSA, Body: encodeIKESA(sa.offer)},
		ikePayload{Type: ikePKE, Body: encodeIKEKE(sa.dh.Group, sa.dh.Public)},
		ikePayload{Type: ikePNonce, Body: sa.ni})
	ps = append(ps, sa.natNotifies(ikeSPI{}, sa.remote)...)
	ps = append(ps, sa.e.capabilities(sa.conn)...)
	sa.initMsg = encodeIKEClear(sa.header(ikeSAInit, 0, false), ps)
	sa.nextOut = 0
	sa.start(ikeSAInit, [][]byte{sa.initMsg}, nil)
	if m := sa.conn.cmap; m != nil && m.alternatives(sa.conn) || len(sa.conn.conf.GKM.Servers) > 1 {
		sa.pending.max = cmapInitTries
	}
}

// initResponse handles the answer to IKE_SA_INIT. It is not authenticated, so an error
// in it is noted but does not end the attempt: a real answer may still come.
func (sa *ikeSA) initResponse(p ikePacket, m *ikeMessage, now time.Time) {
	c := sa.conn
	ns, err := parseIKENotifies(m.Payloads)
	if err != nil {
		sa.e.stats.Malformed++
		return
	}
	if ck, ok := ns.get(ikeNCookie); ok && m.SPIr == (ikeSPI{}) {
		if len(ck.Data) == 0 || len(ck.Data) > 64 || sa.restarts >= 4 {
			return
		}
		sa.restarts++
		sa.cookie = slices.Clone(ck.Data)
		sa.sendInit()
		return
	}
	if ke, ok := ns.get(ikeNInvalidKE); ok {
		if len(ke.Data) != 2 || sa.restarts >= 4 {
			return
		}
		g := binary.BigEndian.Uint16(ke.Data)
		if g == sa.dh.Group || !slices.ContainsFunc(sa.offer, func(p ikeProposal) bool { return p.offers(ikeTDH, g, 0) }) {
			sa.note("the peer wants Diffie-Hellman group %d, which is not configured", g)
			return
		}
		sa.restarts++
		if sa.newDH(g) {
			sa.sendInit()
		}
		return
	}
	if f, ok := ns.failure(); ok {
		sa.note("the peer refused IKE_SA_INIT: %s", ikeNotifyName(f.Type))
		return
	}
	if t, bad := unsupportedCritical(m.Payloads); bad {
		sa.note("the peer requires the unknown payload %d", t)
		return
	}
	suite, nr, shared, why := sa.acceptInit(m)
	if why != "" {
		sa.note("%s", why)
		return
	}
	sa.spiR, sa.suite, sa.nr, sa.peerInit = m.SPIr, suite, nr, slices.Clone(m.Raw)
	sa.capable(ns)
	sa.detectNAT(m.ikeHeader, ns, p)
	if !sa.derive(ikePRF(suite.PRF, append(slices.Clone(sa.ni), nr...), shared)) {
		return
	}
	clear(shared)
	if (sa.natLocal || sa.natRemote) && !c.conf.GKM.on() {
		sa.local = netip.AddrPortFrom(sa.local.Addr(), ikeNATTPort)
		sa.remote = netip.AddrPortFrom(sa.remote.Addr(), ikeNATTPort)
	}
	sa.pending = nil
	sa.state = saAuthSent
	sa.sendAuth(c, now)
}

// note records why an attempt is failing, while its retransmissions go on.
func (sa *ikeSA) note(format string, a ...any) {
	why := fmt.Sprintf(format, a...)
	if sa.conn.lastErr != why {
		sa.e.log(sa.conn).Warn("ikev2 attempt refused", "err", why)
	}
	sa.conn.lastErr, sa.conn.errAt = why, sa.e.env.Now()
}

func (sa *ikeSA) acceptInit(m *ikeMessage) (suite ikeSuite, nr, shared []byte, why string) {
	body, err := onePayload(m.Payloads, ikePSA, "SA")
	var props []ikeProposal
	if err == nil {
		props, err = parseIKESA(body)
	}
	if err != nil || m.SPIr == (ikeSPI{}) {
		return suite, nil, nil, "malformed IKE_SA_INIT answer"
	}
	suite, ok := checkAnswer(sa.offer, props, 0)
	if !ok {
		return suite, nil, nil, "the peer chose algorithms that were not offered"
	}
	ke, err1 := onePayload(m.Payloads, ikePKE, "KE")
	nonce, err2 := onePayload(m.Payloads, ikePNonce, "nonce")
	if err1 != nil || err2 != nil || !goodNonce(nonce) {
		return suite, nil, nil, "malformed IKE_SA_INIT answer"
	}
	g, pub, err := parseIKEKE(ke)
	if err != nil || g != suite.Group || g != sa.dh.Group {
		return suite, nil, nil, "the peer's key exchange is of another group"
	}
	if shared, err = sa.dh.Shared(pub); err != nil {
		return suite, nil, nil, err.Error()
	}
	return suite, slices.Clone(nonce), shared, ""
}

func goodNonce(n []byte) bool { return len(n) >= 16 && len(n) <= 256 }

func (sa *ikeSA) capable(ns ikeNotifies) {
	if _, ok := ns.get(ikeNFragSupported); ok && sa.e.glob.FragSize > 0 {
		sa.frag = true
	}
	if n, ok := ns.get(ikeNSigHashes); ok {
		for d := n.Data; len(d) >= 2; d = d[2:] {
			sa.sigHashes = append(sa.sigHashes, binary.BigEndian.Uint16(d))
		}
	}
}

// detectNAT compares the hashes with the addresses seen here; h is the header of the
// message they came in, whose SPIs they cover.
func (sa *ikeSA) detectNAT(h ikeHeader, ns ikeNotifies, p ikePacket) {
	sa.natLocal, sa.natRemote = sa.natOnPath(h, ns, p)
}

func (sa *ikeSA) natOnPath(h ikeHeader, ns ikeNotifies, p ikePacket) (local, remote bool) {
	local, remote = sa.natLocal, sa.natRemote
	src, dst := false, false
	seen := false
	for _, n := range ns {
		switch n.Type {
		case ikeNNATSource:
			seen = true
			src = src || subtle.ConstantTimeCompare(n.Data, ikeNATHash(h.SPIi, h.SPIr, p.Remote)) == 1
		case ikeNNATDest:
			dst = dst || subtle.ConstantTimeCompare(n.Data, ikeNATHash(h.SPIi, h.SPIr, sa.local)) == 1
		}
	}
	if seen {
		remote, local = !src, !dst
	}
	return local || sa.conn.conf.ForceEncap, remote
}

func (sa *ikeSA) derive(skeyseed []byte) bool {
	sa.keys = deriveIKEKeys(sa.suite, skeyseed, sa.ni, sa.nr, sa.spiI, sa.spiR)
	clear(skeyseed)
	sa.dh.wipe()
	i, err1 := newSKCipher(sa.suite, sa.keys.Ei, sa.keys.Ai)
	r, err2 := newSKCipher(sa.suite, sa.keys.Er, sa.keys.Ar)
	if err := errors.Join(err1, err2); err != nil {
		sa.conn.retry(sa.e, err.Error())
		sa.kill("no cipher")
		return false
	}
	sa.minNonce = lowerNonce(sa.ni, sa.nr)
	if sa.initiator {
		sa.out, sa.in = i, r
	} else {
		sa.out, sa.in = r, i
	}
	return true
}

func lowerNonce(a, b []byte) []byte {
	if string(a) < string(b) {
		return a
	}
	return b
}

func (e *ikeEngine) cookieFor(n int, p ikePacket, ni []byte, spi ikeSPI) []byte {
	return ikePRF(prfSHA256, e.secret[n][:], ni, p.Remote.Addr().AsSlice(), spi[:])
}

// initRequest answers a new peer. Nothing is kept until the source address is one of a
// configured tunnel, and under load until it has also returned a cookie.
func (e *ikeEngine) initRequest(p ikePacket, m *ikeMessage, now time.Time) {
	if e.leaving {
		return
	}
	c := e.findConn(p)
	if c == nil {
		e.stats.Unknown++
		return
	}
	half, total, same, most := 0, 0, 0, ikeHalfOpenMax
	if c.conf.Dynamic {
		most = ikeHalfOpenMulti
	}
	for _, sa := range e.sas {
		if sa.state != saAuthWait {
			continue
		}
		total++
		if sa.conn != c && sa.conn.tmpl != c {
			continue
		}
		half++
		if sa.remote.Addr() == p.Remote.Addr() {
			same++
		}
		if sa.spiI == m.SPIi && sa.remote == p.Remote {
			if string(sa.peerInit) == string(m.Raw) {
				sa.send(sa.lastResp)
			}
			return
		}
	}
	h := ikeHeader{SPIi: m.SPIi, Exchange: ikeSAInit, Flags: ikeFlagResponse}
	answer := func(n ikeNotify) {
		e.env.Send(ikePacket{VRF: p.VRF, Local: p.Local, Remote: p.Remote, Data: encodeIKEClear(h, []ikePayload{n.payload()})})
	}
	refuse := func(typ uint16, why string) {
		if c.lastErr != why {
			e.log(c).Warn("ikev2 request refused", "err", why)
		}
		c.lastErr, c.errAt = why, now
		answer(ikeNotify{Type: typ})
	}
	ns, err := parseIKENotifies(m.Payloads)
	sab, err1 := onePayload(m.Payloads, ikePSA, "SA")
	ke, err2 := onePayload(m.Payloads, ikePKE, "KE")
	ni, err3 := onePayload(m.Payloads, ikePNonce, "nonce")
	if errors.Join(err, err1, err2, err3) != nil || !goodNonce(ni) {
		e.stats.Malformed++
		return
	}
	if total >= e.glob.CookieAt {
		ck, ok := ns.get(ikeNCookie)
		if !ok || subtle.ConstantTimeCompare(ck.Data, e.cookieFor(0, p, ni, m.SPIi))|subtle.ConstantTimeCompare(ck.Data, e.cookieFor(1, p, ni, m.SPIi)) != 1 {
			e.stats.Cookies++
			answer(ikeNotify{Type: ikeNCookie, Data: e.cookieFor(0, p, ni, m.SPIi)})
			return
		}
	}
	if half >= most || c.conf.Access != nil && same >= ikeHalfOpenPeer {
		e.stats.HalfOpenDrops++
		return
	}
	if t, bad := unsupportedCritical(m.Payloads); bad {
		answer(ikeNotify{Type: ikeNUnsupportedCritical, Data: []byte{t}})
		return
	}
	offer, err := parseIKESA(sab)
	g, pub, errKE := parseIKEKE(ke)
	if err != nil || errKE != nil {
		e.stats.Malformed++
		return
	}
	prop, suite, ok := chooseProposal(offer, c.conf.IKE, ikeProtoIKE, 0, dhRule{prefer: g})
	if !ok {
		refuse(ikeNNoProposal, "no IKE proposal in common with the peer")
		return
	}
	if suite.Group != g {
		answer(ikeNotify{Type: ikeNInvalidKE, Data: binary.BigEndian.AppendUint16(nil, suite.Group)})
		return
	}
	dh, err := newIKEDH(g, e.env.Rand)
	if err != nil {
		return
	}
	shared, err := dh.Shared(pub)
	if err != nil {
		e.stats.Malformed++
		return
	}
	if c.conf.Dynamic {
		c = e.fromTemplate(c, p.Remote.Addr(), true, now)
	}
	sa := e.newSA(c, false, now)
	sa.state, sa.spiI, sa.suite = saAuthWait, m.SPIi, suite
	sa.local, sa.remote = netip.AddrPortFrom(c.local, p.Local.Port()), p.Remote
	sa.ni, sa.nr = slices.Clone(ni), e.random(32)
	sa.peerInit = slices.Clone(m.Raw)
	sa.capable(ns)
	sa.detectNAT(m.ikeHeader, ns, p)
	ps := []ikePayload{{Type: ikePSA, Body: encodeIKESA([]ikeProposal{prop})},
		{Type: ikePKE, Body: encodeIKEKE(g, dh.Public)}, {Type: ikePNonce, Body: sa.nr}}
	ps = append(ps, sa.natNotifies(sa.spiR, sa.remote)...)
	if isCertAuth(c.conf.AuthRemote) {
		if req := e.certs.request(c.conf.TrustPoint); req != nil {
			ps = append(ps, ikePayload{Type: ikePCertReq, Body: req})
		}
	}
	ps = append(ps, e.capabilities(c)...)
	sa.initMsg = encodeIKEClear(sa.header(ikeSAInit, 0, true), ps)
	sa.nextIn = 1
	if !sa.derive(ikePRF(suite.PRF, append(slices.Clone(sa.ni), sa.nr...), shared)) {
		return
	}
	clear(shared)
	dh.wipe()
	sa.lastResp = [][]byte{sa.initMsg}
	sa.send(sa.lastResp)
}

// ---------------------------------------------------------------- IKE_AUTH

func (sa *ikeSA) localID() (ikeID, error) {
	id := sa.conn.conf.LocalID
	switch {
	case id.Type == 0:
		return ikeAddrID(sa.conn.local), nil
	case id.Type == ikeIDDN && id.Data == "":
		return sa.e.certs.subject(sa.conn.conf.TrustPoint)
	}
	return id, nil
}

// authPayloads are our identity and its proof: CERT and AUTH. The signed octets are our
// first message, the peer's nonce and our ID payload.
func (sa *ikeSA) authPayloads(idType uint8) ([]ikePayload, error) {
	id, err := sa.localID()
	if err != nil {
		return nil, err
	}
	nonce, skp := sa.nr, sa.keys.Pi
	if !sa.initiator {
		nonce, skp = sa.ni, sa.keys.Pr
	}
	signed := ikeSignedOctets(sa.suite.PRF, sa.initMsg, nonce, skp, id)
	ps := []ikePayload{{Type: idType, Body: id.body()}}
	if isCertAuth(sa.conn.conf.AuthLocal) {
		certs, method, sig, err := sa.e.certs.sign(sa.conn.conf.TrustPoint, sa.conn.conf.AuthLocal, signed, sa.sigHashes)
		if err != nil {
			return nil, err
		}
		for _, c := range certs {
			ps = append(ps, ikePayload{Type: ikePCert, Body: append([]byte{4}, c...)})
		}
		return append(ps, ikePayload{Type: ikePAuth, Body: append([]byte{method, 0, 0, 0}, sig...)}), nil
	}
	key, _ := sa.pskOf()
	if len(key) == 0 {
		return nil, errors.New("no pre-shared key")
	}
	mac := ikePSKAuth(sa.suite.PRF, key, signed)
	return append(ps, ikePayload{Type: ikePAuth, Body: append([]byte{ikeAuthShared, 0, 0, 0}, mac...)}), nil
}

// verifyPeer checks the peer's identity and AUTH payload.
func (sa *ikeSA) verifyPeer(ps []ikePayload, idType uint8) error {
	body, err := onePayload(ps, idType, "ID")
	if err != nil {
		return err
	}
	id, err := parseIKEID(body)
	if err != nil {
		return err
	}
	c := &sa.conn.conf
	if c.AuthRemote == ikeAuthEAP {
		return errors.New("only clients authenticate with EAP")
	}
	auth, err := onePayload(ps, ikePAuth, "AUTH")
	if err != nil || len(auth) < 5 {
		return fmt.Errorf("the peer %s sent no AUTH payload", id)
	}
	if !slices.ContainsFunc(c.RemoteIDs, func(m ikeIDMatch) bool { return m.match(id) }) {
		return fmt.Errorf("the peer's identity %s does not match the profile", id)
	}
	if !sa.initiator {
		if err := sa.chooseKey(&id); err != nil {
			return err
		}
	}
	nonce, skp := sa.nr, sa.keys.Pi
	if sa.initiator {
		nonce, skp = sa.ni, sa.keys.Pr
	}
	// the ID payload as received: its reserved bytes are signed too
	signed := append(append(slices.Clone(sa.peerInit), nonce...), ikePRF(sa.suite.PRF, skp, body)...)
	method, proof := auth[0], auth[4:]
	if isCertAuth(c.AuthRemote) {
		recheck, err := sa.e.certs.verify(c.TrustPoint, c.AuthRemote, id, ps, method, signed, proof, sa.e.env.Now())
		if err != nil {
			return err
		}
		sa.recheck, sa.recheckAt, sa.certs = recheck, sa.e.env.Now().Add(ikeRecheck), ikeCertsOf(ps)
	} else {
		if method != ikeAuthShared {
			return fmt.Errorf("the peer %s did not authenticate with a pre-shared key", id)
		}
		_, key := sa.pskOf()
		if len(key) == 0 || subtle.ConstantTimeCompare(proof, ikePSKAuth(sa.suite.PRF, key, signed)) != 1 {
			return fmt.Errorf("the pre-shared key of the peer %s is wrong", id)
		}
	}
	sa.peerID, sa.peerAuth = id, c.AuthRemote
	return nil
}

func (sa *ikeSA) othersUp() bool {
	return slices.ContainsFunc(sa.conn.sas, func(o *ikeSA) bool { return o != sa && o.state == saUp })
}

// firstContact reports whether the peer may forget every other SA it has with us, which
// INITIAL_CONTACT tells it to do. An SA that the peer is setting up at this moment counts:
// on its side it can be up before our message arrives, and strongSwan then deletes it, while
// we close ours as the duplicate. Which connection it will belong to is known only after
// IKE_AUTH, so its address decides. With a wrong no, dead peer detection clears old SAs.
func (sa *ikeSA) firstContact() bool {
	if sa.othersUp() {
		return false
	}
	for _, c := range sa.e.conns {
		if slices.ContainsFunc(c.sas, func(o *ikeSA) bool {
			return o != sa && o.state == saAuthWait && o.remote.Addr() == sa.remote.Addr()
		}) {
			return false
		}
	}
	return true
}

func (sa *ikeSA) sendAuth(c *ikeConn, now time.Time) {
	ps, err := sa.authPayloads(ikePIDi)
	if err != nil {
		c.retry(sa.e, err.Error())
		sa.kill("cannot authenticate")
		return
	}
	if isCertAuth(c.conf.AuthRemote) {
		if req := sa.e.certs.request(c.conf.TrustPoint); req != nil {
			ps = append(ps, ikePayload{Type: ikePCertReq, Body: req})
		}
	}
	if c.conf.GKM.on() {
		if g, ok := sa.gkmAuth(); ok {
			sa.nextOut = 1
			sa.request(gsaAuth, append(ps, g...), func(ps []ikePayload) { sa.authResponse(ps, nil) })
		} else {
			sa.kill("the group was removed")
		}
		return
	}
	if sa.firstContact() {
		ps = append(ps, ikeNotify{Type: ikeNInitialContact}.payload())
	}
	x := sa.e.newChildOffer(sa, nil, nil, nil)
	if x == nil {
		sa.kill("no traffic wants it any more")
		return
	}
	ps = append(ps, x.payloads(nil)...)
	sa.nextOut = 1
	sa.authOffer = x
	sa.request(ikeAuth, ps, func(ps []ikePayload) { sa.authResponse(ps, x) })
}

func (sa *ikeSA) authResponse(ps []ikePayload, x *childOffer) {
	c := sa.conn
	ns, err := parseIKENotifies(ps)
	if err == nil && findPayload(ps, ikePAuth) == nil {
		if f, ok := ns.failure(); ok {
			err = fmt.Errorf("the peer refused IKE_AUTH: %s", ikeNotifyName(f.Type))
		}
		if err == nil {
			err = errors.New("the peer sent no AUTH payload")
		}
		c.retry(sa.e, err.Error())
		sa.kill("refused")
		return
	}
	if err == nil {
		err = sa.verifyPeer(ps, ikePIDr)
	}
	if errors.Is(err, errRevokePending) {
		sa.park(func(time.Time) { sa.authResponse(ps, x) })
		return
	}
	if err != nil {
		sa.e.stats.AuthFailed++
		sa.nextOut = 2
		// the peer believes the SA is up: tell it why it is not
		if d, serr := sa.seal(sa.header(ikeInfo, sa.nextOut, false), []ikePayload{ikeNotify{Type: ikeNAuthFailed}.payload()}); serr == nil {
			sa.send(d)
		}
		c.retry(sa.e, err.Error())
		sa.kill("authentication failed")
		return
	}
	sa.established()
	if x == nil {
		sa.gkmRegistered(ps, ns, sa.e.env.Now())
		return
	}
	if err := x.accept(sa, ps, ns); err != nil {
		sa.childFailed(err)
	}
	sa.settleDuplicates()
}

func (sa *ikeSA) authRequest(ps []ikePayload, ns ikeNotifies, reply func([]ikePayload), now time.Time) {
	c := sa.conn
	if c.conf.AuthRemote == ikeAuthEAP {
		sa.eapRequest(ps, ns, reply, now)
		return
	}
	if err := sa.verifyPeer(ps, ikePIDi); errors.Is(err, errRevokePending) {
		sa.park(func(now time.Time) { sa.authRequest(ps, ns, reply, now) })
		return
	} else if err != nil {
		sa.e.stats.AuthFailed++
		if c.lastErr != err.Error() {
			sa.e.log(c).Warn("ikev2 peer refused", "err", err)
		}
		c.lastErr, c.errAt = err.Error(), now
		reply([]ikePayload{ikeNotify{Type: ikeNAuthFailed}.payload()})
		sa.kill("authentication failed")
		return
	}
	sa.settle()
	c = sa.conn
	out, err := sa.authPayloads(ikePIDr)
	if err != nil {
		c.lastErr, c.errAt = err.Error(), now
		sa.e.log(c).Warn("ikev2 cannot authenticate to the peer", "err", err)
		reply([]ikePayload{ikeNotify{Type: ikeNAuthFailed}.payload()})
		sa.kill("cannot authenticate")
		return
	}
	sa.welcome(ps, ns, out, reply, now)
}

// welcome brings up an SA whose peer has authenticated: out are our payloads so far.
func (sa *ikeSA) welcome(ps []ikePayload, ns ikeNotifies, out []ikePayload, reply func([]ikePayload), now time.Time) {
	c := sa.conn
	if c.conf.GKM.on() {
		sa.established()
		sa.gkmRegister(ps, ns, out, reply, now)
		return
	}
	if c.conf.Access != nil {
		var ok bool
		if natForbidden(ns, ikePacket{Local: sa.local, Remote: sa.remote}) {
			sa.refusePeer(errors.New("the client accepts no NAT, and there is one"), []ikePayload{ikeNotify{Type: ikeNUnexpectedNAT}.payload()}, reply, now)
			return
		}
		if out, ok = sa.welcomeClient(ps, ns, out, reply, now); !ok {
			return
		}
		out = append(out, sa.agreeMobike(ns)...)
	} else if _, ok := ns.get(ikeNInitialContact); ok {
		// the peer has no other SA with us: what we still hold is from before it restarted
		for _, o := range slices.Clone(c.sas) {
			if o == sa || o.state != saUp && o.state != saReplaced {
				continue
			}
			if o.initiator && now.Sub(o.created) < sa.e.contactRecent {
				// both ends may have connected at once, and the peer sent this before that
				// one came up: ask instead
				o.addTask(&ikeTask{kind: taskAlive})
				o.pump(now)
				continue
			}
			o.kill("the peer restarted")
		}
	}
	sa.established()
	child, cps, err := sa.answerChild(ps, ns, true, nil)
	if err != nil {
		sa.e.log(c).Warn("ipsec sa refused", "err", err)
		c.lastErr, c.errAt = err.Error(), now
	} else {
		sa.installOut(child)
	}
	reply(append(out, cps...))
	if c.client != nil {
		sa.e.clientUp(c)
	}
	sa.settleDuplicates()
}

func (sa *ikeSA) established() {
	c := sa.conn
	c.peer = sa.peerID
	sa.wipePSK()
	sa.state, sa.authed = saUp, true
	sa.created = sa.e.env.Now()
	sa.hear(sa.created)
	sa.schedule(sa.created)
	sa.initMsg, sa.peerInit, sa.authOffer = nil, nil, nil
	if c.conf.GKM.Member == "" { // a member has got nowhere until it is registered
		c.fails, c.lastErr = 0, ""
	}
	c.upCount++
	log := sa.e.log(c)
	if c.client != nil {
		log = log.With("user", c.client.User, "address", fmt.Sprint(c.client.Hosts))
	}
	log.Info("ike sa up", "identity", sa.peerID.String(), "suite", sa.suite.String(), "nat", sa.natLocal || sa.natRemote,
		"role", map[bool]string{true: "initiator", false: "responder"}[sa.initiator])
}

// settleDuplicates handles two IKE SAs with one peer. If both ends connected at the same
// moment, the SA with the lowest nonce goes, deleted by the end that began it, as RFC
// 7296 2.8.1 decides between simultaneous rekeys. An SA that is older than that may be
// one the peer lost, so it is asked for a sign of life.
func (sa *ikeSA) settleDuplicates() {
	if sa.state != saUp || len(sa.children) == 0 {
		return
	}
	for _, o := range slices.Clone(sa.conn.sas) {
		if o == sa || o.state != saUp {
			continue
		}
		if sa.created.Sub(o.created) > time.Minute || len(o.children) == 0 {
			o.addTask(&ikeTask{kind: taskAlive})
			o.pump(sa.e.env.Now())
			continue
		}
		loser := o
		if string(sa.minNonce) < string(o.minNonce) {
			loser = sa
		}
		if loser.initiator {
			loser.close("duplicate: both ends connected at once")
		}
	}
}

// ---------------------------------------------------------------- INFORMATIONAL

func (sa *ikeSA) infoRequest(ps []ikePayload, ns ikeNotifies, reply func([]ikePayload)) {
	c := sa.conn
	if f, ok := ns.failure(); ok {
		reply(nil)
		if f.Type == ikeNAuthFailed || f.Type == ikeNInvalidSyntax {
			c.retry(sa.e, "the peer reports "+ikeNotifyName(f.Type))
			sa.kill("error from the peer")
		}
		return
	}
	var gone []uint32
	for _, p := range ps {
		if p.Type != ikePDelete {
			continue
		}
		d, err := parseIKEDelete(p.Body)
		if err != nil {
			reply([]ikePayload{ikeNotify{Type: ikeNInvalidSyntax}.payload()})
			return
		}
		switch d.Proto {
		case ikeProtoIKE:
			reply(nil)
			sa.deletedByPeer()
			return
		case ikeProtoESP:
			for _, spi := range d.SPIs {
				if own := sa.childDeleted(spi); own != 0 {
					gone = append(gone, own)
				}
			}
		}
	}
	if len(gone) > 0 {
		reply([]ikePayload{ikeDelete{Proto: ikeProtoESP, SPIs: gone}.payload()})
		return
	}
	reply(nil)
}

func (sa *ikeSA) deletedByPeer() {
	c := sa.conn
	if sa.successor != nil { // the peer's rekey won; ours was not answered
		sa.adopt()
	}
	up := sa.state == saUp && !sa.othersUp() && !sa.leaving
	sa.kill(ikeWhyDeleted)
	if up {
		c.lastErr, c.errAt = "the peer deleted the IKE SA", sa.e.env.Now()
		// not at once: a peer that shuts down answers nothing, one that has just
		// connected itself needs no second SA
		c.next = sa.e.env.Now().Add(sa.e.jitter(2 * time.Second))
	}
}

// moved follows a peer whose NAT gave it a new port.
func (sa *ikeSA) moved(to netip.AddrPort) {
	sa.e.log(sa.conn).Info("ipsec peer behind a NAT moved", "from", sa.remote.String(), "to", to.String())
	sa.remote = to
	for _, ch := range sa.children {
		ch.updateEncap()
	}
}

package main

// IKEv2 remote access (docs/ipsec.md): clients that connect to a Virtual-Template. The
// template is an ikeConn with conf.Access set, and every client gets a connection made
// from it, as the peers of a multipoint tunnel do (ike_gre.go).
//
// What is different from a tunnel between routers: a client may authenticate with EAP
// (RFC 7296 2.16) after the router has proven itself with its certificate; it asks for
// an address in a configuration payload (2.19), taken from the pool; and its traffic
// selectors are that address and the networks it may reach. The kernel's policies hold
// the same: a packet counts only with the address of the client whose SA it came in, and
// what goes to an address is encrypted for the client that has it.

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	ikeAuthEAP = "eap"

	ikeNAddressFailure = 36
	ikeNFailedCP       = 37

	ikeEAPTime       = 2 * time.Minute // from the first message to the last: a person may type
	ikeEAPRounds     = 60              // certificates are sent in pieces
	ikeAuthDelay     = 2 * time.Second // before a client is told that its password is wrong
	ikeHalfOpenPeer  = 16              // half-open SAs of one address at a Virtual-Template
	ikeBareTime      = 2 * time.Minute // a client without an IPsec SA is disconnected after it
	ikeAccessMaxTS   = 128
	ikeAccessMaxNets = 64

	ikeCfgRequest = 1
	ikeCfgReply   = 2

	ikeCfgIP4       = 1
	ikeCfgIP4Mask   = 2
	ikeCfgIP4DNS    = 3
	ikeCfgIP6       = 8
	ikeCfgIP6DNS    = 10
	ikeCfgIP4Subnet = 13
	ikeCfgIP6Subnet = 15
	ikeCfgDNSDomain = 25    // RFC 8598: ask the DNS servers above for this domain
	ikeCfgDefDomain = 28674 // Cisco's default domain
)

// ikeAccess is what the clients of a Virtual-Template get.
type ikeAccess struct {
	EAP     string // the "aaa authentication login" list
	Query   bool   // ask for an EAP identity instead of taking the IKE identity
	Pool4   []netip.Addr
	Pool6   netip.Prefix
	Reserve []netip.Addr   // the router's own addresses, never given out
	Nets    []netip.Prefix // what clients may reach, nil: everything
	ikeAccessNames
}

// ikeAccessNames may change without disconnecting anybody.
type ikeAccessNames struct {
	DNS    []netip.Addr
	Domain string
	Split  []string

	// single users (vpn_user.go)
	UserAttrs bool                    // "aaa authorization user": what a user has of his own counts
	Users     map[string]vpnGrant     // local users
	Pools4    map[string][]netip.Addr // that a user may be given
	Pools6    map[string]netip.Prefix
	PPPoE     []netip.Addr // the PPPoE server's
	VRF       string       // inside: addresses are unique there

	Acct      string // "aaa accounting network" list (vpn_acct.go)
	AcctEvery time.Duration
}

// ikeClient is what a connection made from a Virtual-Template has.
type ikeClient struct {
	User  string // the EAP user
	Hosts []netip.Addr
	Until time.Time // zero: no limit
	bare  time.Time // since when it has no IPsec SA

	Radius bool     // a RADIUS server has authenticated it
	Grant  vpnGrant // what is its own (vpn_user.go)
	Idle   time.Duration
	active time.Time   // when it last carried something
	peak   uint64      // packets by then
	past   [2]espUsage // of ESP SAs that are gone, in and out
	acct   vpnSession  // vpn_acct.go
}

// ikeAddrPool remembers, for a Virtual-Template, who had which address.
type ikeAddrPool struct {
	last  map[string][]netip.Addr
	next4 int
	next6 uint64
	named map[string]*ikeAddrPool // of the pools that only some users have
	owner map[netip.Addr]string   // the users whose own these addresses are
}

// ---------------------------------------------------------------- configuration payload

type ikeCfgAttr struct {
	Type  uint16
	Value []byte
}

type ikeCfg struct {
	Type  uint8
	Attrs []ikeCfgAttr
}

func parseIKECfg(b []byte) (ikeCfg, error) {
	if len(b) < 4 {
		return ikeCfg{}, errors.New("short configuration payload")
	}
	c := ikeCfg{Type: b[0]}
	for b = b[4:]; len(b) > 0; {
		if len(b) < 4 || int(binary.BigEndian.Uint16(b[2:])) > len(b)-4 {
			return c, errors.New("truncated configuration attribute")
		}
		n := int(binary.BigEndian.Uint16(b[2:]))
		c.Attrs = append(c.Attrs, ikeCfgAttr{binary.BigEndian.Uint16(b) & 0x7fff, b[4 : 4+n]})
		b = b[4+n:]
	}
	return c, nil
}

func (c ikeCfg) payload() ikePayload {
	b := []byte{c.Type, 0, 0, 0}
	for _, a := range c.Attrs {
		b = binary.BigEndian.AppendUint16(b, a.Type)
		b = binary.BigEndian.AppendUint16(b, uint16(len(a.Value)))
		b = append(b, a.Value...)
	}
	return ikePayload{Type: ikePCP, Body: b}
}

func (c ikeCfg) has(t uint16) bool {
	return slices.ContainsFunc(c.Attrs, func(a ikeCfgAttr) bool { return a.Type == t })
}

func (c *ikeCfg) add(t uint16, v []byte) { c.Attrs = append(c.Attrs, ikeCfgAttr{t, v}) }

// reply tells a client its addresses, DNS servers and networks.
func (a *ikeAccess) reply(asked ikeCfg, hosts []netip.Addr) ikeCfg {
	c := ikeCfg{Type: ikeCfgReply}
	for _, h := range hosts {
		if h.Is4() {
			c.add(ikeCfgIP4, h.AsSlice())
			if asked.has(ikeCfgIP4Mask) {
				c.add(ikeCfgIP4Mask, []byte{255, 255, 255, 255})
			}
		} else {
			c.add(ikeCfgIP6, append(h.AsSlice(), 128))
		}
	}
	for _, d := range a.DNS {
		if d.Is4() {
			c.add(ikeCfgIP4DNS, d.AsSlice())
		} else {
			c.add(ikeCfgIP6DNS, d.AsSlice())
		}
	}
	for _, n := range a.Nets {
		if !slices.ContainsFunc(hosts, func(h netip.Addr) bool { return h.Is4() == n.Addr().Is4() }) {
			continue
		}
		if n.Addr().Is4() {
			m := binary.BigEndian.AppendUint32(nil, ^uint32(0)<<(32-n.Bits()))
			c.add(ikeCfgIP4Subnet, append(n.Addr().AsSlice(), m...))
		} else {
			c.add(ikeCfgIP6Subnet, append(n.Addr().AsSlice(), byte(n.Bits())))
		}
	}
	if a.Domain != "" && asked.has(ikeCfgDefDomain) {
		c.add(ikeCfgDefDomain, []byte(a.Domain))
	}
	if asked.has(ikeCfgDNSDomain) { // it must not come unasked
		for _, d := range a.Split {
			c.add(ikeCfgDNSDomain, []byte(strings.TrimSuffix(d, ".")))
		}
	}
	return c
}

// ---------------------------------------------------------------- addresses

// freeHost finds an address that no client has: the one the same client had last, or the
// next one in turn, so that an address is not given to somebody else right away.
func (e *ikeEngine) freeHost(t *ikeConn, who string, v6 bool) (netip.Addr, bool) {
	return e.freeHostIn(t, &t.pool, t.conf.Access.Pool4, t.conf.Access.Pool6, who, v6)
}

// freeHostIn does so in a given pool, of which p says where to go on.
func (e *ikeEngine) freeHostIn(t *ikeConn, p *ikeAddrPool, pool4 []netip.Addr, pool6 netip.Prefix, who string, v6 bool) (netip.Addr, bool) {
	used := e.taken(t, who)
	for _, h := range t.pool.last[who] {
		if h.Is6() == v6 && !used[h] && (v6 && pool6.Contains(h) || !v6 && slices.Contains(pool4, h)) {
			return h, true
		}
	}
	if !v6 {
		for range pool4 {
			h := pool4[p.next4%len(pool4)]
			p.next4 = (p.next4 + 1) % len(pool4)
			if !used[h] {
				return h, true
			}
		}
		return netip.Addr{}, false
	}
	if !pool6.IsValid() {
		return netip.Addr{}, false
	}
	// not the first address, which means "any router" of the prefix (RFC 4291 2.6.1)
	size := uint64(1)<<min(128-pool6.Bits(), 32) - 1
	for range uint64(len(used)) + 1 {
		b := pool6.Addr().As16()
		binary.BigEndian.PutUint64(b[8:], binary.BigEndian.Uint64(b[8:])|(1+p.next6%size))
		p.next6 = (p.next6 + 1) % size
		if h := netip.AddrFrom16(b); !used[h] {
			return h, true
		}
	}
	return netip.Addr{}, false
}

// poolKey is who a client is when it comes back.
func (c *ikeConn) poolKey() string { return c.peer.String() + "|" + c.client.User }

// assign gives a client the addresses it asks for, one of each IP version that has a pool.
func (sa *ikeSA) assign(ps []ikePayload) (ikeCfg, uint16, error) {
	c := sa.conn
	body, err := onePayload(ps, ikePCP, "CP")
	if err != nil {
		return ikeCfg{}, ikeNFailedCP, errors.New("the client asks for no address (configuration payload)")
	}
	asked, err := parseIKECfg(body)
	if err != nil || asked.Type != ikeCfgRequest {
		return ikeCfg{}, ikeNFailedCP, errors.New("malformed configuration request")
	}
	who := c.poolKey()
	acc := c.tmpl.conf.Access
	var full []string
	for _, f := range []struct {
		v6   bool
		attr uint16
		have bool
	}{{false, ikeCfgIP4, acc.Pool4 != nil}, {true, ikeCfgIP6, acc.Pool6.IsValid()}} {
		if !asked.has(f.attr) || !f.have {
			continue
		}
		h, ok, err := sa.ownHost(f.v6)
		if err != nil {
			return asked, ikeNAddressFailure, err
		}
		if !ok {
			h, ok = sa.e.freeHost(c.tmpl, who, f.v6)
		}
		if ok {
			c.client.Hosts = append(c.client.Hosts, h)
		} else {
			full = append(full, map[bool]string{false: "IPv4", true: "IPv6"}[f.v6])
		}
	}
	if len(c.client.Hosts) == 0 {
		if full != nil {
			return asked, ikeNAddressFailure, fmt.Errorf("no free %s address in the pool", strings.Join(full, " or "))
		}
		return asked, ikeNAddressFailure, errors.New("the client asks for an address of an IP version without a pool")
	}
	p := &c.tmpl.pool
	if p.last == nil || len(p.last) >= 2*pppPoolMax {
		p.last = map[string][]netip.Addr{}
	}
	p.last[who] = slices.Clone(c.client.Hosts)
	return asked, 0, nil
}

// ---------------------------------------------------------------- traffic selectors

func prefixTS(p netip.Prefix) ikeTS {
	s := prefixSpan(p)
	v6 := p.Addr().Is6()
	return ikeTS{PortB: 65535, From: s.lo.addr(v6), To: s.hi.addr(v6)}
}

// accessNets are the networks of an IP version that clients may reach.
func (a *ikeAccess) nets(v6 bool) []netip.Prefix {
	if a.Nets == nil {
		if v6 {
			return []netip.Prefix{netip.PrefixFrom(netip.IPv6Unspecified(), 0)}
		}
		return []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0)}
	}
	var out []netip.Prefix
	for _, n := range a.Nets {
		if n.Addr().Is6() == v6 {
			out = append(out, n)
		}
	}
	return out
}

// accessTS are a client's selectors as we want them: its addresses, and what it may reach.
func (c *ikeConn) accessTS() (hosts, nets []ikeTS) {
	for _, h := range c.client.Hosts {
		ns := c.conf.Access.nets(h.Is6())
		if len(ns) == 0 {
			continue
		}
		hosts = append(hosts, prefixTS(netip.PrefixFrom(h, h.BitLen())))
		for _, n := range ns {
			nets = append(nets, prefixTS(n))
		}
	}
	return hosts, nets
}

// intersectTS is what two lists of selectors have in common, without selectors for
// single protocols or ports.
func intersectTS(ours, theirs []ikeTS) []ikeTS {
	var out []ikeTS
	for _, a := range ours {
		for _, b := range theirs {
			if b.Proto != 0 || b.PortA != 0 || b.PortB != 65535 || a.From.Is4() != b.From.Is4() {
				continue
			}
			x := a
			if x.From.Less(b.From) {
				x.From = b.From
			}
			if b.To.Less(x.To) {
				x.To = b.To
			}
			if !x.To.Less(x.From) && !slices.Contains(out, x) {
				out = append(out, x)
			}
		}
	}
	return out
}

type accessAgreed struct {
	hosts, nets []ikeTS
	v4, v6      bool
}

// accessAgree narrows a client's selectors; it is also the check of its answer to ours.
func (c *ikeConn) accessAgree(client, router []ikeTS) (accessAgreed, error) {
	h, n := c.accessTS()
	h, n = intersectTS(h, client), intersectTS(n, router)
	has := func(l []ikeTS, v4 bool) bool {
		return slices.ContainsFunc(l, func(t ikeTS) bool { return t.From.Is4() == v4 })
	}
	x := accessAgreed{v4: has(h, true) && has(n, true), v6: has(h, false) && has(n, false)}
	drop := func(t ikeTS) bool { return t.From.Is4() && !x.v4 || t.From.Is6() && !x.v6 }
	x.hosts, x.nets = slices.DeleteFunc(h, drop), slices.DeleteFunc(n, drop)
	if !x.v4 && !x.v6 {
		return x, fmt.Errorf("the client's traffic selectors %v and %v hold nothing of what it may use (%v)", client, router, c.client.Hosts)
	}
	if len(x.hosts) > ikeAccessMaxTS || len(x.nets) > ikeAccessMaxTS {
		return x, errors.New("the client asks for too many traffic selectors")
	}
	return x, nil
}

// accessPolicies are those of a client's connection.
func (c *ikeConn) accessPolicies(p *ipsecPolicies) {
	p.Reqid, p.Hosts, p.Nets = c.reqid, c.client.Hosts, append(c.conf.Access.nets(false), c.conf.Access.nets(true)...)
}

// ---------------------------------------------------------------- EAP

// eapState is an IKE_AUTH that goes on over several messages.
type eapState struct {
	sess    eapSession
	id      ikeID
	idBody  []byte // as received: it is signed
	first   []ikePayload
	ns      ikeNotifies
	ours    []byte // what our AUTH covers
	asked   bool   // our identity request is out
	reqID   byte   // of the last EAP request
	rounds  int
	refused bool       // the user is refused; only the goodbyes of the EAP method are left
	done    *eapResult // success: only the client's AUTH is missing
}

func (x *eapState) wipe() {
	if x == nil {
		return
	}
	if x.sess != nil {
		x.sess.Close()
	}
	if x.done != nil {
		clear(x.done.MSK)
	}
}

// eapRequest answers an IKE_AUTH request of a client that authenticates with EAP.
func (sa *ikeSA) eapRequest(ps []ikePayload, ns ikeNotifies, reply func([]ikePayload), now time.Time) {
	switch {
	case sa.eap == nil:
		sa.eapBegin(ps, ns, reply, now)
	case sa.eap.done != nil:
		sa.eapFinish(ps, reply, now)
	default:
		sa.eapNext(ps, reply, now)
	}
}

// refusePeer ends an IKE_AUTH that failed.
func (sa *ikeSA) refusePeer(err error, out []ikePayload, reply func([]ikePayload), now time.Time) {
	if sa.eap == nil || !sa.eap.refused {
		sa.noteRefused(err, now)
	}
	if out == nil {
		out = []ikePayload{ikeNotify{Type: ikeNAuthFailed}.payload()}
	}
	reply(out)
	sa.kill("authentication failed")
}

func (sa *ikeSA) noteRefused(err error, now time.Time) {
	sa.e.stats.AuthFailed++
	sa.e.log(sa.conn).Warn("ikev2 client refused", "client", sa.remote.String(), "err", err)
	sa.conn.lastErr, sa.conn.errAt = err.Error(), now
}

// eapBegin takes the first message: the client's identity without a proof of it. We prove
// ours, and start EAP.
func (sa *ikeSA) eapBegin(ps []ikePayload, ns ikeNotifies, reply func([]ikePayload), now time.Time) {
	c := sa.conn
	fail := func(err error) { sa.refusePeer(err, nil, reply, now) }
	body, err := onePayload(ps, ikePIDi, "ID")
	var id ikeID
	if err == nil {
		id, err = parseIKEID(body)
	}
	switch {
	case err != nil:
		fail(err)
		return
	case findPayload(ps, ikePAuth) != nil:
		fail(fmt.Errorf("the client %s does not authenticate with EAP", id))
		return
	case !slices.ContainsFunc(c.conf.RemoteIDs, func(m ikeIDMatch) bool { return m.match(id) }):
		fail(fmt.Errorf("the client's identity %s does not match the profile", id))
		return
	case sa.e.env.EAP == nil:
		fail(errors.New("no EAP"))
		return
	}
	own, err := sa.localID()
	if err != nil {
		fail(err)
		return
	}
	out, err := sa.authPayloads(ikePIDr)
	if err != nil {
		fail(err)
		return
	}
	x := &eapState{id: id, idBody: slices.Clone(body), first: ps, ns: ns,
		ours: ikeSignedOctets(sa.suite.PRF, sa.initMsg, sa.ni, sa.keys.Pr, own),
		sess: sa.e.env.EAP(eapPeer{List: c.conf.Access.EAP, Remote: sa.remote.Addr(), Local: sa.local.Addr()})}
	sa.eap = x
	if c.conf.Access.Query {
		x.asked, x.reqID = true, sa.e.random(1)[0]
		reply(append(out, ikePayload{Type: ikePEAP, Body: eapPacket{Code: eapRequest, ID: x.reqID, Type: eapIdentity}.encode()}))
		return
	}
	// the IKE identity is the user name
	who := id.Data
	if id.Type != ikeIDFQDN && id.Type != ikeIDEmail && id.Type != ikeIDKeyID {
		fail(fmt.Errorf("the client's identity %s is not a user name: \"authentication remote eap query-identity\" asks for one", id))
		return
	}
	x.sess.Step(eapPacket{Code: eapResponse, ID: sa.e.random(1)[0], Type: eapIdentity, Data: []byte(who)}.encode())
	sa.eapWait(out, reply, now)
}

// eapNext hands the client's next EAP packet on.
func (sa *ikeSA) eapNext(ps []ikePayload, reply func([]ikePayload), now time.Time) {
	x := sa.eap
	body, err := onePayload(ps, ikePEAP, "EAP")
	var p eapPacket
	if err == nil {
		p, err = parseEAP(body)
	}
	if err == nil && (p.Code != eapResponse || p.ID != x.reqID) {
		err = errors.New("eap: not a response to the last request")
	}
	if x.rounds++; err == nil && x.rounds > ikeEAPRounds {
		err = errors.New("eap: the conversation does not end")
	}
	if err != nil {
		sa.refusePeer(err, nil, reply, now)
		return
	}
	x.sess.Step(slices.Clone(body))
	sa.eapWait(nil, reply, now)
}

// eapWait sends the answer of the EAP server when it is there, after front. A refusal
// waits a little, which slows down guessing.
func (sa *ikeSA) eapWait(front []ikePayload, reply func([]ikePayload), now time.Time) {
	r, ok := sa.eap.sess.Poll()
	if !ok {
		sa.park(func(now time.Time) { sa.eapWait(front, reply, now) })
		return
	}
	if r.Err != nil && !sa.eap.refused {
		at := now.Add(ikeAuthDelay)
		var send func(now time.Time)
		send = func(now time.Time) {
			if now.Before(at) {
				sa.park(send)
				return
			}
			sa.eapAnswer(r, front, reply, now)
		}
		sa.park(send)
		return
	}
	sa.eapAnswer(r, front, reply, now)
}

func (sa *ikeSA) eapAnswer(r eapResult, front []ikePayload, reply func([]ikePayload), now time.Time) {
	out := append(front, ikePayload{Type: ikePEAP, Body: r.Packet})
	if r.Done && !r.OK {
		sa.refusePeer(r.Err, out, reply, now)
		return
	}
	if r.Err != nil {
		sa.noteRefused(r.Err, now)
		sa.eap.refused = true
	}
	if r.Done {
		sa.eap.done = &r
	} else {
		if p, err := parseEAP(r.Packet); err != nil || p.Code != eapRequest {
			sa.refusePeer(errors.New("eap: the server's packet is not a request"), nil, reply, now)
			return
		} else {
			sa.eap.reqID = p.ID
		}
	}
	reply(out)
}

// eapFinish checks the AUTH payload that proves that the client has the key EAP made:
// this binds the EAP conversation to this IKE SA.
func (sa *ikeSA) eapFinish(ps []ikePayload, reply func([]ikePayload), now time.Time) {
	x, c := sa.eap, sa.conn
	auth, err := onePayload(ps, ikePAuth, "AUTH")
	signed := append(append(slices.Clone(sa.peerInit), sa.nr...), ikePRF(sa.suite.PRF, sa.keys.Pi, x.idBody)...)
	if err != nil || len(auth) < 5 || auth[0] != ikeAuthShared || len(x.done.MSK) < 32 ||
		subtle.ConstantTimeCompare(auth[4:], ikePSKAuth(sa.suite.PRF, x.done.MSK, signed)) != 1 {
		sa.refusePeer(fmt.Errorf("user %q: the client's AUTH payload does not fit the key of EAP", x.done.User), nil, reply, now)
		return
	}
	sa.peerID, sa.peerAuth = x.id, ikeAuthEAP
	c.client = &ikeClient{User: x.done.User}
	if g := x.done.Grant; g != nil {
		c.client.Radius, c.client.Grant = true, *g
	}
	if x.done.Limit > 0 {
		c.client.Until = now.Add(x.done.Limit)
	}
	mac := ikePSKAuth(sa.suite.PRF, x.done.MSK, x.ours)
	ns := append(slices.Clone(x.ns), notifiesOf(ps)...)
	first := x.first
	x.wipe()
	sa.eap = nil
	sa.settle()
	sa.welcome(first, ns, []ikePayload{{Type: ikePAuth, Body: append([]byte{ikeAuthShared, 0, 0, 0}, mac...)}}, reply, now)
}

func notifiesOf(ps []ikePayload) ikeNotifies {
	ns, _ := parseIKENotifies(ps) // serve has parsed them already
	return ns
}

// ---------------------------------------------------------------- the connection

// welcomeClient gives an authenticated client its addresses. It returns the payloads for
// the answer; false: the client was refused.
func (sa *ikeSA) welcomeClient(ps []ikePayload, ns ikeNotifies, out []ikePayload, reply func([]ikePayload), now time.Time) ([]ikePayload, bool) {
	c := sa.conn
	if c.client == nil {
		c.client = &ikeClient{}
	}
	if _, ok := ns.get(ikeNInitialContact); ok {
		// what this client still has here is from before
		for _, o := range sa.e.sessions(c.tmpl) {
			if o != c && o.peer == c.peer && o.client.User == c.client.User {
				sa.e.forget(o, vpnWhyInitial)
			}
		}
	}
	var asked ikeCfg
	notify, err := uint16(ikeNAddressFailure), c.entitle(sa.e, now)
	if err == nil {
		asked, notify, err = sa.assign(ps)
	}
	if err != nil {
		c.client.Hosts = nil
		sa.e.log(c).Warn("ikev2 client refused", "client", sa.remote.String(), "identity", sa.peerID.String(), "user", c.client.User, "err", err)
		sa.established()
		c.lastErr, c.errAt = err.Error(), now
		reply(append(out, ikeNotify{Type: notify}.payload()))
		sa.close("no address")
		return nil, false
	}
	sa.e.syncHosts() // the route is there before the client knows its address
	return append(out, c.personal().reply(asked, c.client.Hosts).payload()), true
}

// sessions are the authenticated clients of a template.
func (e *ikeEngine) sessions(t *ikeConn) []*ikeConn {
	var out []*ikeConn
	for _, c := range e.conns {
		if c.tmpl == t && c.client != nil {
			out = append(out, c)
		}
	}
	return out
}

// tickClient ends sessions whose time is over and those that carry nothing.
func (sa *ikeSA) tickClient(now time.Time) bool {
	x := sa.conn.client
	switch {
	case x == nil:
		return true
	case !x.Until.IsZero() && now.After(x.Until):
		sa.close(vpnWhyTime)
		return false
	case sa.e.idle(sa.conn, now):
		sa.close(vpnWhyIdle)
		return false
	case len(sa.children) > 0:
		x.bare = time.Time{}
	case x.bare.IsZero():
		x.bare = now
	case now.Sub(x.bare) > ikeBareTime:
		sa.close(vpnWhyBare)
		return false
	}
	return true
}

// ClearUser disconnects the sessions of a user, by the EAP or the IKE identity.
func (e *ikeEngine) ClearUser(user string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	found := false
	for _, c := range e.conns {
		if c.client == nil || user == "" || c.client.User != user && c.peer.Data != user {
			continue
		}
		found = true
		for _, sa := range slices.Clone(c.sas) {
			sa.close(ikeWhyCleared)
		}
	}
	return found
}

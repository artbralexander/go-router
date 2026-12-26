package main

// Accounting of VPN clients (RFC 2866, 2869; docs/ipsec.md, "Accounting"): a record when a
// session starts, at intervals, and when it ends with what it carried and why. And requests
// of the RADIUS server to end or limit a session (RFC 5176).
//
//	aaa accounting network VPN start-stop group radius
//	aaa accounting update periodic 15
//	crypto ikev2 profile CLIENTS
//	 aaa accounting eap VPN
//
// The engine only puts records into a queue. One goroutine per method list sends them in
// order; while no server answers they wait, and clients never notice.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	radAcctDelay       = 41
	radAuthenticLocal  = 2
	radTermNASError    = 9
	radTermNASRequest  = 10
	radTermUnneeded    = 12
	radTermPreempted   = 13
	radTermUserError   = 17
	vpnAcctQueueMax    = 3 * subMaxSess  // all sessions may end while their first records still wait
	vpnAcctDrain       = 3 * time.Second // the router stops: the last records get this long
	vpnWhyAgain        = "the user connected again"
	vpnWhyTaken        = "its address belongs to another user"
	vpnWhyIdle         = "no traffic for the idle time"
	vpnWhyTime         = "the session time that the RADIUS server set is over"
	vpnWhyBare         = "the client has no IPsec SA"
	vpnWhyServer       = "the RADIUS server asked for it"
	vpnWhyInitial      = "the client connected again"
	ikeWhyDeleted      = "deleted by the peer"
	ikeWhyNoAnswer     = "no answer"
	ikeWhyStopping     = "router stopping"
	ikeWhyCleared      = "cleared"
	ikeWhyReconfigured = "configuration changed"
	ikeWhyRemoved      = "tunnel removed"
	ikeWhyShut         = "shutdown"
)

// vpnCauses are the Acct-Terminate-Cause values of the reasons why the engine ends an SA.
var vpnCauses = map[string]uint32{
	ikeWhyDeleted: radTermUserRequest, ikeWhyNoAnswer: radTermLostCarrier, vpnWhyInitial: radTermLostCarrier,
	vpnWhyIdle: radTermIdleTimeout, vpnWhyTime: radTermSessTimeout,
	ikeWhyCleared: radTermAdminReset, vpnWhyServer: radTermAdminReset, ikeWhyReconfigured: radTermAdminReset, ikeWhyRemoved: radTermAdminReset, ikeWhyShut: radTermAdminReset,
	ikeWhyStopping: radTermAdminReboot, vpnWhyBare: radTermUnneeded, vpnWhyAgain: radTermPreempted, vpnWhyTaken: radTermPreempted,
	"error from the peer": radTermUserError, "malformed request": radTermUserError, "malformed answer": radTermUserError,
}

// vpnCause is NAS-Request for what is not in the table: the router ended it.
func vpnCause(why string) uint32 {
	if c, ok := vpnCauses[why]; ok {
		return c
	}
	return radTermNASRequest
}

// vpnSession is the accounting of a client, from the Start on.
type vpnSession struct {
	ID    string // "" before the Start and after the Stop
	List  string // of the Start: the Stop goes there too
	Since time.Time
	Last  time.Time // record
	Every time.Duration
}

// vpnRecord is an accounting record.
type vpnRecord struct {
	Status        uint32 // radAcctStart, radAcctStop, radAcctInterim
	List          string
	ID            string
	User          string
	Iface         string
	Remote, Local netip.Addr
	Hosts         []netip.Addr
	Class         [][]byte
	Authentic     uint32
	Seconds       int
	In, Out       espUsage // from and to the client
	Cause         uint32
	At            time.Time
	PPP           *pppAcctInfo // of a PPP user (ppp_aaa_run.go) or a subscriber (subscriber.go)
	Done          func()       `json:"-"` // a server has it, or it was given up
}

// pppAcctInfo is what the records of a PPP user have beside those of a VPN client.
type pppAcctInfo struct {
	IPoE            bool // no PPP: a subscriber on Ethernet
	PortType        uint32
	Port            int
	Calling, Called string
	Net6, PD        netip.Prefix
}

func (i *pppAcctInfo) add(p *radiusPacket) {
	if !i.IPoE {
		p.addInt(radNASPort, uint32(i.Port))
		p.addInt(radFramedProtocol, radFramedPPP)
	}
	for _, x := range []struct {
		t byte
		p netip.Prefix
	}{{radFramedPrefix6, i.Net6}, {radDelegatedPrefix, i.PD}} {
		if x.p.IsValid() {
			p.add(x.t, append([]byte{0, byte(x.p.Bits())}, x.p.Addr().AsSlice()[:(x.p.Bits()+7)/8]...))
		}
	}
}

func vpnAcctRequest(r vpnRecord, nas string, local netip.Addr, secret []byte, now time.Time) ([]byte, *radiusPacket, error) {
	p, err := newRadiusRequest(radAccountingRequest)
	if err != nil {
		return nil, nil, err
	}
	p.addInt(radAcctStatusType, r.Status)
	p.addString(radAcctSessionID, r.ID)
	p.addString(radUserName, r.User)
	radiusNAS(p, nas, local)
	portType, calling, called := uint32(radPortVirtual), r.Remote.String(), r.Local.String()
	if i := r.PPP; i != nil {
		portType, calling, called = i.PortType, i.Calling, i.Called
		i.add(p)
	}
	p.addInt(radNASPortType, portType)
	p.addString(radNASPortID, r.Iface)
	p.addString(radCallingStation, calling)
	if called != "" {
		p.addString(radCalledStation, called)
	}
	p.addInt(radServiceType, radServiceFramed)
	p.addInt(radAcctAuthentic, r.Authentic)
	for _, h := range r.Hosts {
		if h.Is4() {
			p.add(radFramedIP, h.AsSlice())
		} else {
			p.add(radFramedIP6, h.AsSlice())
		}
	}
	for _, c := range r.Class {
		p.add(radClass, c)
	}
	p.addInt(radEventTimestamp, uint32(r.At.Unix()))
	p.addInt(radAcctDelay, uint32(max(now.Sub(r.At), 0)/time.Second))
	if r.Status != radAcctStart {
		p.addInt(radAcctSessionTime, uint32(r.Seconds))
		for _, x := range []struct {
			octets, giga, packets byte
			u                     espUsage
		}{{radAcctInputOctets, radAcctInputGiga, radAcctInputPackets, r.In}, {radAcctOutputOctets, radAcctOutputGiga, radAcctOutputPackets, r.Out}} {
			p.addInt(x.octets, uint32(x.u.Bytes))
			p.addInt(x.giga, uint32(x.u.Bytes>>32))
			p.addInt(x.packets, uint32(x.u.Packets))
		}
	}
	if r.Status == radAcctStop {
		p.addInt(radAcctTermCause, r.Cause)
	}
	b, err := radiusAccountingRequest(p, secret)
	return b, p, err
}

// ---------------------------------------------------------------- the engine

func (u *espUsage) add(o espUsage) { u.Packets += o.Packets; u.Bytes += o.Bytes }

// delSA removes an ESP SA from the kernel. What it carried stays in the client's books.
func (e *ikeEngine) delSA(c *ikeConn, dst netip.Addr, spi uint32, out bool) {
	if c.client != nil {
		if u, err := e.env.Kernel.Usage(dst, spi); err == nil {
			c.client.past[b2i(out)].add(u)
		}
	}
	_ = e.env.Kernel.DelSA(dst, spi)
}

// traffic is what a client's session has carried, in and out: with exact, as the kernel
// knows it now, otherwise as of the last look, without the SAs that were just replaced.
func (c *ikeConn) traffic(e *ikeEngine, exact bool) (u [2]espUsage) {
	u = c.client.past
	look := func(dst netip.Addr, spi uint32, last espUsage) espUsage {
		if exact {
			if n, err := e.env.Kernel.Usage(dst, spi); err == nil {
				return n
			}
		}
		return last
	}
	for _, sa := range c.sas {
		for _, ch := range sa.children {
			if ch.hasIn {
				u[0].add(look(sa.local.Addr(), ch.spiIn, ch.in))
			}
			if ch.hasOut {
				u[1].add(look(sa.remote.Addr(), ch.spiOut, ch.out))
			}
		}
	}
	if exact {
		for _, d := range e.doomed {
			if d.conn == c {
				u[b2i(d.out())].add(look(d.dst, d.spi, espUsage{}))
			}
		}
	}
	return u
}

func (e *ikeEngine) record(c *ikeConn, status, cause uint32) {
	x, now := c.client, e.env.Now()
	r := vpnRecord{Status: status, List: x.acct.List, ID: x.acct.ID, User: c.clientName(), Iface: c.conf.Name, Remote: c.conf.Remote, Local: c.local,
		Hosts: slices.Clone(x.Hosts), Class: x.Grant.Class, Authentic: radAuthenticLocal, Cause: cause, At: now}
	if x.Radius {
		r.Authentic = radAuthenticRADIUS
	}
	if status != radAcctStart {
		r.Seconds = int(now.Sub(x.acct.Since) / time.Second)
		u := c.traffic(e, true)
		r.In, r.Out = u[0], u[1]
	}
	x.acct.Last = now
	e.env.Account(r)
}

// clientUp begins the accounting of a client that has its addresses.
func (e *ikeEngine) clientUp(c *ikeConn) {
	a := c.conf.Access
	if a.Acct == "" || e.env.Account == nil || !slices.ContainsFunc(c.sas, func(sa *ikeSA) bool { return sa.state == saUp }) {
		return
	}
	// the interval of the configuration goes before the server's (RFC 2869 2.1)
	every := a.AcctEvery
	if every == 0 {
		every = c.client.Grant.Interim
	}
	c.client.acct = vpnSession{ID: newAuditID()[:16], List: a.Acct, Since: e.env.Now(), Every: every}
	e.record(c, radAcctStart, 0)
}

// clientDown ends it when the last IKE SA of the client has.
func (e *ikeEngine) clientDown(c *ikeConn, why string) {
	if c.client == nil || c.client.acct.ID == "" || slices.ContainsFunc(c.sas, func(sa *ikeSA) bool { return sa.state == saUp }) {
		return
	}
	e.record(c, radAcctStop, vpnCause(why))
	c.client.acct.ID = ""
}

// idle tells whether a session has carried nothing for its idle time; and it is where the
// interim records are made.
func (e *ikeEngine) idle(c *ikeConn, now time.Time) bool {
	x := c.client
	if s := &x.acct; s.ID != "" && s.Every > 0 && now.Sub(s.Last) >= s.Every {
		e.record(c, radAcctInterim, 0)
	}
	if x.Idle == 0 {
		return false
	}
	u := c.traffic(e, false)
	if n := u[0].Packets + u[1].Packets; n > x.peak {
		x.peak, x.active = n, now
	}
	return now.Sub(x.active) > x.Idle
}

// dynRequest carries out a request of the RADIUS server (RFC 5176) if it is about a VPN
// client; mine is false when it is not.
func (e *ikeEngine) dynRequest(p *radiusPacket) (code byte, cause uint32, mine bool) {
	var acct, user, port string
	var hosts []netip.Addr
	var remote netip.Addr
	var limit, idle, other []byte
	for _, a := range p.Attrs {
		switch a.Type {
		case radAcctSessionID:
			acct = string(a.Value)
		case radUserName:
			user = string(a.Value)
		case radNASPortID:
			port = string(a.Value)
		case radFramedIP, radFramedIP6:
			h, _ := netip.AddrFromSlice(a.Value)
			hosts = append(hosts, h)
		case radCallingStation:
			var err error
			if remote, err = netip.ParseAddr(string(a.Value)); err != nil {
				return 0, 0, false // a MAC address: a host at a port
			}
		case radNASPort:
			return 0, 0, false
		case radSessionTimeout:
			limit = a.Value
		case radIdleTimeout:
			idle = a.Value
		case radNASIPAddress, radNASIPv6Address, radNASIdentifier, radNASPortType, radCalledStation, radMessageAuth, radEventTimestamp, radClass, radServiceType, 33:
		default:
			other = []byte{a.Type}
		}
	}
	if acct == "" && user == "" && hosts == nil && !remote.IsValid() {
		return 0, 0, false
	}
	ack, nak := byte(radCoAACK), byte(radCoANAK)
	if p.Code == radDisconnectRequest {
		ack, nak = radDisconnectACK, radDisconnectNAK
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var hit []*ikeConn
	for _, c := range e.conns {
		if c.client == nil || !slices.ContainsFunc(c.sas, func(sa *ikeSA) bool { return sa.state == saUp }) ||
			acct != "" && c.client.acct.ID != acct || user != "" && !strings.EqualFold(c.clientName(), user) || port != "" && c.conf.Name != port ||
			remote.IsValid() && c.conf.Remote != remote || slices.ContainsFunc(hosts, func(h netip.Addr) bool { return !slices.Contains(c.client.Hosts, h) }) {
			continue
		}
		hit = append(hit, c)
	}
	switch {
	case len(hit) == 0:
		return 0, 0, false
	case len(hit) > 1:
		return nak, radErrMultiple, true
	case other != nil:
		return nak, radErrUnsupportedAttr, true
	}
	c := hit[0]
	e.log(c).Info("ikev2 client: request of the RADIUS server", "user", c.clientName(), "disconnect", p.Code == radDisconnectRequest)
	if p.Code == radDisconnectRequest {
		for _, sa := range slices.Clone(c.sas) {
			sa.close(vpnWhyServer)
		}
		return ack, 0, true
	}
	switch {
	case limit == nil && idle == nil:
		return nak, radErrMissingAttr, true
	case !c.conf.Access.UserAttrs:
		return nak, radErrProhibited, true
	case limit != nil && len(limit) != 4 || idle != nil && len(idle) != 4:
		return nak, radErrInvalidValue, true
	}
	now := e.env.Now()
	if limit != nil {
		c.client.Until = time.Time{}
		if n := radiusAttrUint(p, radSessionTimeout); n > 0 {
			c.client.Until = now.Add(time.Duration(n) * time.Second)
		}
	}
	if idle != nil {
		c.client.Idle, c.client.active = time.Duration(radiusAttrUint(p, radIdleTimeout))*time.Second, now
	}
	return ack, 0, true
}

// dynRequest finds out whose session a request is about.
func (r *Router) dynRequest(p *radiusPacket) (byte, uint32) {
	if x := r.st.ipsec.Load(); x != nil {
		if code, cause, mine := x.engine.dynRequest(p); mine {
			return code, cause
		}
	}
	if x := r.st.ppp.Load(); x != nil {
		if code, cause, mine := x.dynRequest(p); mine {
			return code, cause
		}
	}
	if code, cause, mine := subscriberRT.dynRequest(p); mine {
		return code, cause
	}
	return dot1xRT.dynRequest(p)
}

// ---------------------------------------------------------------- sending

// VPNAcctStatus is about the records of all sessions.
type VPNAcctStatus struct {
	Sent    uint64 `json:"sent"`
	Waiting int    `json:"waiting"`
	Lost    uint64 `json:"lost"`
}

// vpnAcct sends the records of VPN clients, or of PPP users. It knows the servers that did not answer lately (dot1xClient).
type vpnAcct struct {
	what   string // whose, in the log
	client *dot1xClient
	keep   time.Duration // a record that nobody takes is given up after it
	retry  time.Duration

	mu       sync.Mutex
	queues   map[string]*vpnAcctQueue
	stopping bool
	sent     uint64
	lost     uint64
}

type vpnAcctItem struct {
	r vpnRecord
	e *aaaEngine // in force when the session ended: the configuration may go with it
}

type vpnAcctQueue struct {
	list    []*vpnAcctItem          // the first is being sent
	interim map[string]*vpnAcctItem // interim records behind it, by session
	kick    chan struct{}
}

func newVPNAcct(what string, engine func() *aaaEngine) *vpnAcct {
	return &vpnAcct{what: what, client: newDot1xClient(engine), keep: 10 * time.Minute, retry: 10 * time.Second, queues: map[string]*vpnAcctQueue{}}
}

// Account takes a record. It never waits: the caller has the engine's lock.
func (a *vpnAcct) Account(r vpnRecord) {
	a.mu.Lock()
	defer a.mu.Unlock()
	q := a.queues[r.List]
	if q == nil {
		q = &vpnAcctQueue{kick: make(chan struct{}, 1)}
		a.queues[r.List] = q
	}
	it := &vpnAcctItem{r, a.client.engine()}
	// an interim record that has not left is worth nothing beside a newer one, which takes
	// its place: all sessions may end at once, so no search here
	if old := q.interim[r.ID]; old != nil {
		if f := old.r.Done; f != nil {
			go f()
		}
		*old = *it
		if r.Status != radAcctInterim {
			delete(q.interim, r.ID)
		}
		return
	}
	if len(q.list) >= vpnAcctQueueMax {
		i := 1 // the first is being sent
		if len(q.interim) > 0 {
			i = max(1, slices.IndexFunc(q.list, func(x *vpnAcctItem) bool { return q.interim[x.r.ID] == x }))
		}
		if f := q.list[i].r.Done; f != nil {
			go f()
		}
		if q.interim[q.list[i].r.ID] == q.list[i] {
			delete(q.interim, q.list[i].r.ID)
		}
		q.list = slices.Delete(q.list, i, i+1)
		if a.lost++; a.lost%1000 == 1 {
			slog.Warn(a.what+" accounting: records are dropped, too many wait for a server", "list", r.List, "waiting", len(q.list))
		}
	}
	q.list = append(q.list, it)
	if len(q.list) == 1 {
		go a.run(q)
	} else if r.Status == radAcctInterim {
		if q.interim == nil {
			q.interim = map[string]*vpnAcctItem{}
		}
		q.interim[r.ID] = it
	}
}

// run sends the records of one list and ends when there are none left.
func (a *vpnAcct) run(q *vpnAcctQueue) {
	acctWait() // the servers hear first that the router has booted (subscriber_state.go)
	for {
		a.mu.Lock()
		x := *q.list[0]
		a.mu.Unlock()
		err := a.send(x)
		a.mu.Lock()
		newer := err != nil && x.r.Status == radAcctInterim && slices.ContainsFunc(q.list[1:], func(o *vpnAcctItem) bool { return o.r.ID == x.r.ID })
		if err != nil && !errors.Is(err, errVPNNoList) && !a.stopping && time.Since(x.r.At) < a.keep && !newer {
			a.mu.Unlock()
			select {
			case <-q.kick:
			case <-time.After(a.retry):
			}
			continue
		}
		if err == nil {
			a.sent++
		} else {
			a.lost++
			slog.Warn(a.what+" accounting: record lost", "list", x.r.List, "user", x.r.User, "session", x.r.ID, "err", err)
		}
		q.list[0] = nil
		q.list = q.list[1:]
		done := len(q.list) == 0
		if done {
			q.list = nil
		} else if n := q.list[0]; q.interim[n.r.ID] == n {
			delete(q.interim, n.r.ID) // it is being sent now
		}
		given := x.r.Done != nil && (err == nil || !a.stopping) // otherwise the next run sends it
		a.mu.Unlock()
		if given {
			x.r.Done()
		}
		if done {
			return
		}
	}
}

var errVPNNoList = errors.New("the accounting list is gone")

// send gives a record to the first server that takes it.
func (a *vpnAcct) send(x vpnAcctItem) error {
	e := a.client.engine() // a corrected address or key helps the records that wait
	find := func() (l AAAList, ok bool) {
		if e.active() {
			l, ok = findAAAList(e.cfg.AcctNetwork, x.r.List, 0)
		}
		return l, ok
	}
	l, ok := find()
	if !ok {
		if e = x.e; e.active() {
			l, ok = find()
		}
		if !ok {
			return errVPNNoList
		}
	}
	if l.Mode == "stop-only" && x.r.Status != radAcctStop {
		return nil
	}
	wait := time.Minute
	a.mu.Lock()
	if a.stopping {
		wait = vpnAcctDrain / 3 // the next server gets its turn too
	}
	a.mu.Unlock()
	last := errors.New("the list has no RADIUS server with address and key")
	for _, s := range a.client.serversOf(e, l, "acct") {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		_, err := e.radiusExchange(ctx, s.g, s.s, s.s.acctPort(), func(local netip.Addr) ([]byte, *radiusPacket, error) {
			return vpnAcctRequest(x.r, e.nas, local, []byte(s.s.Key), time.Now())
		})
		cancel()
		a.client.mark(s.dead, err != nil)
		if err == nil {
			return nil
		}
		last = fmt.Errorf("%s: %w", s.s.Name, err)
	}
	return last
}

// drain waits for the records that are left, but not long: the router stops.
func (a *vpnAcct) drain(d time.Duration) {
	a.mu.Lock()
	a.stopping = true
	for _, q := range a.queues {
		select {
		case q.kick <- struct{}{}:
		default:
		}
	}
	a.mu.Unlock()
	for end := time.Now().Add(d); a.status().Waiting > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			slog.Warn(a.what+" accounting: records not sent, no server answers", "records", a.status().Waiting)
			return
		}
	}
}

func (a *vpnAcct) status() VPNAcctStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := VPNAcctStatus{Sent: a.sent, Lost: a.lost}
	for _, q := range a.queues {
		s.Waiting += len(q.list)
	}
	return s
}

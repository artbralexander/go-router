package main

// The runtime of AAA for PPP users (docs/aaa.md, "PPP users"): the sockets that pppd's
// plugin radius.so asks, the method lists, the addresses, and the sessions with their
// limits, routes and accounting. What the operating system does is behind pppKernel
// (ppp_aaa_linux.go), which the tests replace.
//
// Each request has its own goroutine and each session its own pppd, so a user whose
// server does not answer waits alone. pppd itself does nothing else while it waits, not
// even answering its peer: pppAnswerIn keeps that below the time after which a peer gives
// up.
//
// x.mu guards the sessions and the plan. Nothing waits for a server with it held.

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	pppAnswerIn    = 18 * time.Second // all methods together
	pppDeadTry     = 3 * time.Second  // for a server that did not answer lately, when another method is left
	pppPluginWait  = 25               // seconds; after this the plugin refuses by itself
	pppMaxAsking   = 512              // logins that wait at a time
	pppComesUp     = 90 * time.Second // from the login to an IPv4 address
	pppOldGoes     = 3 * time.Second  // a session whose address another one takes over
	pppFailuresMax = 32
	pppOwnersMax   = 2 * pppPoolMax
	pppShapeWait   = 2 * time.Second // of a login for the queues of its speed

	pppWhyUp      = "no IPv4 address was agreed on"
	pppWhyGone    = "pppd ended"
	pppWhyTimeout = "the session time is over"
	pppWhyRemoved = "the configuration of its server is gone"
)

func init() {
	for why, cause := range map[string]uint32{pppWhyUp: radTermUserError, pppWhyGone: radTermLostCarrier, pppWhyTimeout: radTermSessTimeout, pppWhyRemoved: radTermAdminReset} {
		vpnCauses[why] = cause
	}
}

type pppKernel interface {
	Listen() (net.PacketConn, error) // on 127.0.0.1
	PID(device string) int           // of the pppd that has the device; 0: none
	Alive(pid int) bool
	Hangup(pid int) error
	Index(device string) int
	LowerMTU(device string, mtu int) error
	Counters(device string) (in, out espUsage, ok bool) // from and to the user
}

// pppLineConn is how the pppd processes of a line reach the daemon.
type pppLineConn struct {
	options string                  // for pppd's options file
	ipv6    func() map[string]pppV6 // by device
	close   func()
}

// pppV6 is the IPv6 of a session.
type pppV6 struct {
	Net6, PD netip.Prefix // PD: invalid without one
	DNS      []netip.Addr
	MTU      int
}

// pppClaim is an address or prefix that a session has. Own: the user's, not from a pool.
type pppClaim struct {
	P   netip.Prefix
	Own bool
}

// pppSess is a session from the login until its pppd is gone.
type pppSess struct {
	ID      string // comes back from the plugin as Class
	Line    *pppLine
	User    string
	Kind    string
	Device  string
	Port    int
	PID     int
	Calling string
	Method  string // who admitted the user
	Radius  bool
	Grant   pppGrant

	Addr, Net6, PD pppClaim // free (invalid) once another session has them
	MTU            int
	Routes         []pppUserRoute
	Limit, Idle    time.Duration

	Begun  time.Time // login
	Up     time.Time // zero: no IPv4 (yet, or any more)
	Until  time.Time
	Active time.Time
	Acct   vpnSession
	In     espUsage
	Out    espUsage
	who    string // the user as the owner of addresses
	why    string // of the end that the router decided
	killed time.Time
	had    [3]netip.Prefix // what it had when another session took it
	Speed  userSpeed       // what it should have; Grant and requests of the server
	slow   string          // why it has another one
}

func (s *pppSess) claims() []pppClaim { return []pppClaim{s.Addr, s.Net6, s.PD} }

// addrs are the address and the prefixes for the records: also those that another session
// has by now.
func (s *pppSess) addrs() [3]netip.Prefix {
	if s.had != [3]netip.Prefix{} {
		return s.had
	}
	return [3]netip.Prefix{s.Addr.P, s.Net6.P, s.PD.P}
}

// PPPFailure is a login that was refused.
type PPPFailure struct {
	Time   time.Time `json:"time"`
	Line   string    `json:"line"`
	User   string    `json:"user"`
	From   string    `json:"from,omitempty"`
	Reason string    `json:"reason"`
}

type pppAAA struct {
	kernel pppKernel
	engine func() *aaaEngine
	client *dot1xClient
	acct   *vpnAcct
	speed  *sessQoS
	rib    func(vrf string) *MainRIB
	dir    string
	now    func() time.Time
	total  time.Duration
	asking chan struct{}

	mu        sync.Mutex
	plan      *pppPlan
	sess      map[string]*pppSess
	next      map[string]int    // where to go on in a pool
	owner     map[string]string // "VRF ADDRESS": the user whose own it was last
	failures  []PPPFailure
	lines     int
	installed map[pppRouteKey]pppInstalled
	ticks     int
}

func newPPPAAA(k pppKernel, engine func() *aaaEngine, dir string) *pppAAA {
	return &pppAAA{kernel: k, engine: engine, client: newDot1xClient(engine), acct: newVPNAcct("ppp", engine), speed: newSessQoS(), dir: dir, now: time.Now, total: pppAnswerIn,
		asking: make(chan struct{}, pppMaxAsking), plan: &pppPlan{}, sess: map[string]*pppSess{}, next: map[string]int{}, owner: map[string]string{},
		installed: map[pppRouteKey]pppInstalled{}}
}

func (x *pppAAA) configure(p *pppPlan) {
	if p == nil {
		p = &pppPlan{}
	}
	x.mu.Lock()
	x.plan = p
	for _, s := range x.sess {
		x.shape(s)
	}
	x.mu.Unlock()
	for _, w := range p.warnings() {
		slog.Warn("ppp: " + w)
	}
}

// ---------------------------------------------------------------- the sockets

// pppDictionary names every attribute that goes between the plugin and us. The plugin
// ignores what it does not know, and logs an error for each.
const pppDictionary = `VENDOR Microsoft 311
ATTRIBUTE User-Name 1 string
ATTRIBUTE Password 2 string
ATTRIBUTE CHAP-Password 3 string
ATTRIBUTE NAS-IP-Address 4 ipaddr
ATTRIBUTE NAS-Port-Id 5 integer
ATTRIBUTE Service-Type 6 integer
ATTRIBUTE Framed-Protocol 7 integer
ATTRIBUTE Framed-IP-Address 8 ipaddr
ATTRIBUTE Reply-Message 18 string
ATTRIBUTE Class 25 string
ATTRIBUTE Calling-Station-Id 31 string
ATTRIBUTE NAS-Identifier 32 string
ATTRIBUTE Acct-Status-Type 40 integer
ATTRIBUTE Acct-Delay-Time 41 integer
ATTRIBUTE Acct-Input-Octets 42 integer
ATTRIBUTE Acct-Output-Octets 43 integer
ATTRIBUTE Acct-Session-Id 44 string
ATTRIBUTE Acct-Authentic 45 integer
ATTRIBUTE Acct-Session-Time 46 integer
ATTRIBUTE Acct-Input-Packets 47 integer
ATTRIBUTE Acct-Output-Packets 48 integer
ATTRIBUTE Acct-Terminate-Cause 49 integer
ATTRIBUTE Acct-Input-Gigawords 52 integer
ATTRIBUTE Acct-Output-Gigawords 53 integer
ATTRIBUTE CHAP-Challenge 60 string
ATTRIBUTE NAS-Port-Type 61 integer
ATTRIBUTE Port-Name 87 string
ATTRIBUTE MS-CHAP-Challenge 11 string Microsoft
ATTRIBUTE MS-CHAP2-Response 25 string Microsoft
ATTRIBUTE MS-CHAP2-Success 26 string Microsoft
ATTRIBUTE MS-Primary-DNS-Server 28 ipaddr Microsoft
ATTRIBUTE MS-Secondary-DNS-Server 29 ipaddr Microsoft
`

// pppPortArgs tell the plugin the device of a session that is not called pppN.
func pppPortArgs(device string) []string { return []string{"avpair", "Port-Name=" + device} }

// open makes the socket and the files of a line. The secret and the token in them are
// worth nothing outside of this router, and new each time.
func (x *pppAAA) open(line string) (*pppLineConn, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	secret, token := hex.EncodeToString(random[:16]), hex.EncodeToString(random[16:])
	conn, err := x.kernel.Listen()
	if err != nil {
		return nil, err
	}
	x.mu.Lock()
	x.lines++
	dir := filepath.Join(x.dir, fmt.Sprintf("line-%d", x.lines))
	x.mu.Unlock()
	fail := func(err error) (*pppLineConn, error) {
		conn.Close()
		_ = os.RemoveAll(dir)
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail(err)
	}
	file := func(n string) string { return filepath.ToSlash(filepath.Join(dir, n)) }
	server := conn.LocalAddr().String()
	for n, text := range map[string]string{
		"servers": "127.0.0.1 " + secret + "\n", "dictionary": pppDictionary, "map": "", "seq": "1\n",
		"radius.conf": "authserver " + server + "\nacctserver " + server + "\nservers " + file("servers") + "\ndictionary " + file("dictionary") +
			"\nseqfile " + file("seq") + "\nmapfile " + file("map") + "\nnas_identifier " + token +
			fmt.Sprintf("\nradius_timeout %d\nradius_retries 1\n", pppPluginWait),
	} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(text), 0o600); err != nil {
			return fail(err)
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); x.serve(conn, line, secret, token) }()
	return &pppLineConn{
		options: "plugin radius.so\nradius-config-file " + file("radius.conf") + "\n",
		ipv6:    func() map[string]pppV6 { return x.ipv6(line) },
		close: func() {
			x.endLine(line)
			conn.Close()
			<-done
			_ = os.RemoveAll(dir)
		},
	}, nil
}

// pppHeard remembers the requests of a line: the plugin repeats one when a signal
// interrupts it, and the second must not become a second login.
type pppHeard struct {
	mu   sync.Mutex
	seen map[string]pppAnswered
}

type pppAnswered struct {
	at    time.Time
	reply []byte // nil: still being worked on
}

func (h *pppHeard) first(key string, now time.Time) (again []byte, first bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, v := range h.seen {
		if now.Sub(v.at) > time.Minute {
			delete(h.seen, k)
		}
	}
	if v, ok := h.seen[key]; ok {
		return v.reply, false
	}
	h.seen[key] = pppAnswered{at: now}
	return nil, true
}

func (h *pppHeard) answered(key string, b []byte, now time.Time) {
	h.mu.Lock()
	h.seen[key] = pppAnswered{now, b}
	h.mu.Unlock()
}

func (x *pppAAA) serve(conn net.PacketConn, line, secret, token string) {
	heard := &pppHeard{seen: map[string]pppAnswered{}}
	buf := make([]byte, radMaxPacket)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		p, err := parseRadius(buf[:n])
		if err != nil {
			continue
		}
		key := from.String() + string(buf[:20])
		again, first := heard.first(key, time.Now())
		if !first {
			if again != nil {
				_, _ = conn.WriteTo(again, from)
			}
			continue
		}
		raw := slices.Clone(buf[:n])
		reply := func(a *radiusPacket) {
			if b, err := radiusAnswer(p, a, []byte(secret)); err == nil {
				heard.answered(key, b, time.Now())
				_, _ = conn.WriteTo(b, from)
			}
		}
		if p.Code == radAccountingRequest {
			if subtle.ConstantTimeCompare(radiusResponseAuth(raw, [16]byte{}, []byte(secret)), p.Auth[:]) == 1 {
				reply(&radiusPacket{Code: radAccountingResponse}) // first: pppd waits
				x.account(p)
			}
			continue
		}
		q, err := parsePPPAsk(p, secret, token)
		if err != nil {
			slog.Warn("ppp: a login that cannot be read", "line", line, "err", err)
			reply(&radiusPacket{Code: radAccessReject})
			continue
		}
		select {
		case x.asking <- struct{}{}:
			go func() { defer func() { <-x.asking }(); reply(x.ask(line, q)) }()
		default:
			reply(x.refuse(line, q, "too many logins wait for an answer", ""))
		}
	}
}

// radiusAnswer encodes an answer to a request, as a server does.
func radiusAnswer(req, a *radiusPacket, secret []byte) ([]byte, error) {
	a.ID = req.ID
	a.Auth = [16]byte{}
	b, err := a.marshal()
	if err != nil {
		return nil, err
	}
	copy(b[4:20], radiusResponseAuth(b, req.Auth, secret))
	return b, nil
}

// ---------------------------------------------------------------- a login

// ask decides about a login and answers pppd.
func (x *pppAAA) ask(line string, q pppAsk) *radiusPacket {
	x.mu.Lock()
	plan := x.plan
	l := plan.Lines[line]
	x.mu.Unlock()
	switch {
	case l == nil:
		return x.refuse(line, q, "its configuration is gone", "")
	case l.Problem != "":
		return x.refuse(line, q, l.Problem, "")
	}
	v, err := x.login(l, plan, q)
	if err != nil {
		return x.refuse(line, q, err.Error(), v.Msg)
	}
	g, err := pppEntitle(l, plan, q, v)
	if err != nil {
		return x.refuse(line, q, err.Error(), "")
	}
	s, err := x.admit(l, plan, q, v, g)
	if err != nil {
		return x.refuse(line, q, err.Error(), "")
	}
	x.mu.Lock()
	var done <-chan struct{}
	if x.sess[s.ID] == s && s.Speed != (userSpeed{}) {
		done = x.shape(s)
	}
	x.mu.Unlock()
	if done != nil { // before the first packet, unless tc hangs
		select {
		case <-done:
		case <-time.After(pppShapeWait):
		}
	}
	slog.Info("ppp: user admitted", "line", l.title(), "user", s.User, "device", s.Device, "by", s.Method, "address", s.Addr.P.Addr().String())
	if len(s.Grant.Ignored) > 0 {
		slog.Warn("ppp: attributes are ignored", "user", s.User, "attributes", strings.Join(s.Grant.Ignored, ", "))
	}
	a := &radiusPacket{Code: radAccessAccept}
	a.addInt(radServiceType, radServiceFramed)
	a.addInt(radFramedProtocol, radFramedPPP)
	a.add(radFramedIP, s.Addr.P.Addr().AsSlice())
	a.addString(radClass, s.ID)
	for i, d := range s.Grant.DNS4[:min(2, len(s.Grant.DNS4))] {
		a.add(radVendorSpecific, radiusMSValue(byte(radMSPrimaryDNS+i), d.AsSlice()))
	}
	if q.Kind == "ms-chap-v2" {
		a.add(radVendorSpecific, radiusMSValue(radMSCHAP2Success, append([]byte{q.ID}, v.Success...)))
	} else {
		a.addString(radReplyMessage, v.Msg)
	}
	return a
}

// refuse answers no and keeps the reason for the operator. The user hears no more than
// what a server says to him.
func (x *pppAAA) refuse(line string, q pppAsk, why, msg string) *radiusPacket {
	slog.Warn("ppp: user refused", "line", ciscoName(line), "user", q.User, "from", ikePrintable(q.Calling), "reason", why)
	x.mu.Lock()
	x.failures = append(x.failures, PPPFailure{x.now(), ciscoName(line), q.User, ikePrintable(q.Calling), why})
	if n := len(x.failures) - pppFailuresMax; n > 0 {
		x.failures = slices.Delete(x.failures, 0, n)
	}
	x.mu.Unlock()
	a := &radiusPacket{Code: radAccessReject}
	if q.Kind == "ms-chap-v2" { // what the peer has to get (RFC 2759 section 6)
		msg = "E=691 R=0 C=" + strings.ToUpper(hex.EncodeToString(q.Challenge)) + " V=3 M=Authentication failed"
	}
	a.addString(radReplyMessage, orStr(msg, "Authentication failed"))
	return a
}

// pppVerdict is a method's yes.
type pppVerdict struct {
	Method  string
	Reply   *radiusPacket // of a RADIUS server
	Success []byte        // MS-CHAPv2: "S=...", which proves that the server knows the password
	Msg     string        // for the user; also with a no
}

// login runs the authentication list. The next method has its turn only when no server
// of the one before answered.
func (x *pppAAA) login(l *pppLine, plan *pppPlan, q pppAsk) (pppVerdict, error) {
	e := x.engine()
	if !e.active() {
		return pppVerdict{}, errors.New("AAA is off (aaa new-model)")
	}
	type step struct {
		method  string
		servers []dot1xServer
	}
	var steps []step
	left := 0
	for _, m := range l.Auth.Methods {
		s := step{method: m}
		if strings.HasPrefix(m, "group ") {
			s.servers = x.client.serversOf(e, AAAList{Methods: []string{m}}, "auth")
			left += len(s.servers)
		}
		steps = append(steps, s)
	}
	x.mu.Lock()
	end := time.Now().Add(x.total)
	x.mu.Unlock()
	last := errors.New("the list " + l.Auth.Name + " has no RADIUS server with address and key")
	for i, st := range steps {
		switch st.method {
		case "local":
			return x.local(e, plan, q)
		case "none":
			if q.Kind == "ms-chap-v2" {
				return pppVerdict{}, errors.New("method none cannot admit anybody over MS-CHAPv2: the client wants proof that the server knows its password")
			}
			return pppVerdict{Method: "none"}, nil
		}
		for _, s := range st.servers {
			// every server has its turn before pppd's peer gives up
			wait := time.Until(end) / time.Duration(left)
			if left--; x.client.isDead(s.dead) && (left > 0 || i < len(steps)-1) {
				wait = min(wait, pppDeadTry)
			}
			resp, err := x.server(e, l, q, s, wait)
			x.client.mark(s.dead, err != nil)
			if err != nil {
				last = fmt.Errorf("%s: %w", s.s.Name, err)
				continue
			}
			return q.verdict(resp, "RADIUS server "+s.s.Name)
		}
	}
	return pppVerdict{}, fmt.Errorf("no server answers (%w)", last)
}

func (x *pppAAA) server(e *aaaEngine, l *pppLine, q pppAsk, s dot1xServer, wait time.Duration) (*radiusPacket, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return e.radiusExchange(ctx, s.g, s.s, s.s.authPort(), func(local netip.Addr) ([]byte, *radiusPacket, error) {
		p, err := newRadiusRequest(radAccessRequest)
		if err != nil {
			return nil, nil, err
		}
		p.addString(radUserName, q.User)
		q.addProof(p, []byte(s.s.Key))
		radiusNAS(p, e.nas, local)
		p.addInt(radServiceType, radServiceFramed)
		p.addInt(radFramedProtocol, radFramedPPP)
		p.addInt(radNASPortType, l.portType())
		p.addInt(radNASPort, uint32(q.unit()))
		p.addString(radNASPortID, l.Name)
		p.addString(radCallingStation, q.Calling)
		p.addString(radCalledStation, l.Local.String())
		b, err := radiusSign(p, []byte(s.s.Key))
		return b, p, err
	})
}

func (l *pppLine) portType() uint32 {
	if l.L2TP {
		return radPortVirtual
	}
	return radPortPPPoE
}

// unit is the number of the session on its line: N of pppN, SLOT of vtN-SLOT.
func (q *pppAsk) unit() int {
	if _, n, ok := strings.Cut(q.PortID, "-"); ok {
		return atoi(n)
	}
	return q.Port
}

// verdict reads the answer of a server.
func (q *pppAsk) verdict(p *radiusPacket, by string) (pppVerdict, error) {
	v := pppVerdict{Method: by, Reply: p}
	if m, ok := p.get(radReplyMessage); ok {
		v.Msg = ikePrintable(string(m[:min(len(m), 120)]))
	}
	switch p.Code {
	case radAccessChallenge:
		return v, fmt.Errorf("the %s asks another question (Access-Challenge), which PPP cannot pass on", by)
	case radAccessReject:
		return v, fmt.Errorf("refused by the %s", by)
	}
	if q.Kind == "ms-chap-v2" {
		s := radiusMSAttr(p, radMSCHAP2Success)
		if len(s) != 43 || !strings.HasPrefix(string(s[1:]), "S=") {
			return v, fmt.Errorf("the %s sent no MS-CHAP2-Success: the client would not trust the answer", by)
		}
		v.Success = s[1:]
	}
	return v, nil
}

// localName is the user without the domain that Windows puts first.
func (q *pppAsk) localName() string {
	if q.Kind == "ms-chap-v2" {
		return q.User[strings.LastIndexByte(q.User, '\\')+1:]
	}
	return q.User
}

// local checks a user of the configuration.
func (x *pppAAA) local(e *aaaEngine, plan *pppPlan, q pppAsk) (pppVerdict, error) {
	user := q.localName()
	pw, known := plan.Users[user]
	if !known { // the same work as for a wrong password
		pw = hex.EncodeToString(q.Challenge) + "-"
	}
	v := pppVerdict{Method: "local"}
	var want []byte
	got := q.Response
	switch q.Kind {
	case "pap":
		// of the same length, whatever was typed
		a, b := md5.Sum([]byte(pw)), md5.Sum(q.Pass)
		want, got = a[:], b[:]
	case "chap":
		h := md5.New()
		h.Write([]byte{q.ID})
		h.Write([]byte(pw))
		h.Write(q.Challenge)
		want = h.Sum(nil)
	default:
		peer, nt := q.Response[1:17], q.Response[25:49]
		hash := ntPasswordHash(pw)
		defer clear(hash[:])
		want, got = mschapNTResponse(q.Challenge, peer, user, hash), nt
		v.Success = []byte(mschapAuthenticator(hash, nt, peer, q.Challenge, user))
	}
	right := subtle.ConstantTimeCompare(want, got) == 1 && known
	if known {
		if err := e.localAdmits("ppp/"+user, user, right); err != nil {
			return v, err
		}
	}
	if !right {
		return v, errors.New("no such local user, or a wrong password")
	}
	return v, nil
}

// pppEntitle runs the authorization list: what applies to this user beside the line's
// settings. A user the list cannot decide about is refused, as on IOS.
func pppEntitle(l *pppLine, plan *pppPlan, q pppAsk, v pppVerdict) (g pppGrant, err error) {
	if v.Reply != nil {
		g = pppReadGrant(v.Reply)
	}
	bare := pppGrant{vpnGrant: vpnGrant{Class: g.Class, Interim: g.Interim}} // the server's records want these
	unknown := false
	if l.Author == nil {
		return bare, nil
	}
	for _, m := range l.Author.Methods {
		switch m {
		case "if-authenticated", "none":
			return bare, nil
		case "local":
			user := q.localName()
			own, has := plan.Grants[user]
			if _, known := plan.Users[user]; !known && !has { // nothing to say about him: the next method
				unknown = true
				continue
			}
			own.Class, own.Interim = g.Class, g.Interim
			own.Addr6, own.Pool6 = netip.Addr{}, "" // single addresses, for VPN clients
			return pppGrant{vpnGrant: own, Local: true}, nil
		default:
			if v.Reply == nil { // RADIUS grants with the login only
				continue
			}
			if g.Bad != "" {
				return g, fmt.Errorf("what the server grants cannot be used: %s", g.Bad)
			}
			return g, nil
		}
	}
	if unknown {
		return g, fmt.Errorf("aaa authorization network %s: no local user of this name, and no if-authenticated after local", l.Author.Name)
	}
	return g, fmt.Errorf("aaa authorization network %s has no method for a user whom method %s admitted (add local or if-authenticated)", l.Author.Name, v.Method)
}

// ---------------------------------------------------------------- addresses

// admit gives a user his addresses and makes the session.
func (x *pppAAA) admit(l *pppLine, plan *pppPlan, q pppAsk, v pppVerdict, g pppGrant) (*pppSess, error) {
	device := q.device()
	pid := x.kernel.PID(device)
	if pid == 0 {
		return nil, fmt.Errorf("the pppd of %s is not found: its session could not be ended", device)
	}
	if _, err := sessBuild(plan.QoS, g.Speed, device, 0); err != nil {
		return nil, fmt.Errorf("the speed of the user: %w", err)
	}
	now := x.now()
	s := &pppSess{Speed: g.Speed, ID: newAuditID()[:16], Line: l, User: q.User, Kind: q.Kind, Device: device, Port: q.unit(), PID: pid, Calling: ikePrintable(q.Calling),
		Method: v.Method, Radius: v.Reply != nil, Grant: g, MTU: l.MTU, Limit: l.Limit, Idle: l.Idle, Begun: now}
	if s.who = q.User; !s.Radius || g.Local { // DOMAIN\\alice of a Windows client is alice
		s.who = q.localName()
	}
	if g.MTU > 0 && g.MTU < s.MTU {
		s.MTU = g.MTU
	}
	if g.Limit > 0 {
		s.Limit = g.Limit
	}
	if g.Idle > 0 {
		s.Idle = g.Idle
	}
	for _, r := range g.Routes {
		if r.Prefix.Addr().Is4() || l.Pool6.IsValid() {
			s.Routes = append(s.Routes, r)
		}
	}
	if !l.Pool6.IsValid() {
		if g.Net6.IsValid() || g.PD.IsValid() || g.Pool6 != "" || g.PDPool != "" || len(s.Routes) < len(g.Routes) {
			s.Grant.Ignored = append(s.Grant.Ignored, "IPv6 (its server gives out no IPv6 prefixes)")
		}
		s.Grant.DNS6 = nil
	} else if s.MTU < 1280 {
		s.MTU = min(l.MTU, 1280) // IPv6 does not work below
	}

	x.mu.Lock()
	for _, o := range x.sess { // the device has a new pppd, or the same one starts anew
		if o.Device == device {
			x.finish(o, pppWhyGone)
			x.remove(o)
		}
	}
	old, err := x.number(s, plan)
	if err != nil {
		x.mu.Unlock()
		return nil, err
	}
	for _, o := range old {
		why := vpnWhyTaken
		if o.who == s.who {
			why = vpnWhyAgain
		}
		o.had = o.addrs()
		o.Addr, o.Net6, o.PD = pppClaim{}, pppClaim{}, pppClaim{}
		x.end(o, why)
	}
	x.add(s)
	x.mu.Unlock()
	// two devices with one address: the kernel would keep the route of the old one
	for end := time.Now().Add(pppOldGoes); len(old) > 0 && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		old = slices.DeleteFunc(old, func(o *pppSess) bool { return !x.kernel.Alive(o.PID) })
	}
	return s, nil
}

// number finds the addresses of a session. old are those that have to end for it: the
// rules are the same as for VPN clients (vpn_user.go, ownHost).
func (x *pppAAA) number(s *pppSess, plan *pppPlan) (old []*pppSess, err error) {
	l, g := s.Line, &s.Grant
	own := func(p netip.Prefix) (pppClaim, error) {
		if p.IsSingleIP() && p.Addr().Is4() {
			k := pppKey(l.VRF, p.Addr())
			if plan.Own[k] {
				return pppClaim{}, fmt.Errorf("the address %s of the user is the router's own", p.Addr())
			}
			if who := plan.Other[k]; who != "" {
				return pppClaim{}, fmt.Errorf("the address %s of the user belongs to %s", p.Addr(), who)
			}
			if len(x.owner) >= pppOwnersMax {
				x.owner = map[string]string{}
			}
			x.owner[k] = s.who
		}
		for _, o := range x.sess {
			for _, c := range o.claims() {
				if !c.P.IsValid() || o.Line.VRF != l.VRF || !c.P.Overlaps(p) {
					continue
				}
				if c.Own && o.who != s.who {
					return pppClaim{}, fmt.Errorf("%s is in use by user %s, whose own it is too (%s)", p, o.User, o.Device)
				}
				if !slices.Contains(old, o) {
					old = append(old, o)
				}
			}
		}
		return pppClaim{p, true}, nil
	}
	if g.Addr4.IsValid() {
		s.Addr, err = own(netip.PrefixFrom(g.Addr4, 32))
	} else {
		s.Addr, err = x.fromPool(s, plan)
	}
	if err != nil || !l.Pool6.IsValid() {
		return old, err
	}
	pick := func(own6 netip.Prefix, name string, line netip.Prefix, bits int) (pppClaim, error) {
		if own6.IsValid() {
			return own(own6)
		}
		if name != "" {
			p, ok := plan.Pools6[name]
			switch {
			case !ok:
				return pppClaim{}, fmt.Errorf("no ipv6 local pool %s", name)
			case bits == 64 && p.Bits != 64:
				return pppClaim{}, fmt.Errorf("ipv6 local pool %s does not give out /64 prefixes", name)
			}
			line, bits = p.Prefix, p.Bits
		}
		if !line.IsValid() {
			return pppClaim{}, nil
		}
		return x.fromPool6(l.VRF, line, bits, s)
	}
	if s.Net6, err = pick(g.Net6, g.Pool6, l.Pool6, 64); err != nil {
		return old, err
	}
	pdBits := l.PDBits
	if g.PDPool != "" {
		pdBits = 0
	}
	s.PD, err = pick(g.PD, g.PDPool, l.PD, pdBits)
	return old, err
}

// fromPool finds a free IPv4 address. It goes round: an address that a user just left
// is given out again last.
func (x *pppAAA) fromPool(s *pppSess, plan *pppPlan) (pppClaim, error) {
	l, name := s.Line, s.Grant.Pool4
	pool := l.Pool
	if name != "" {
		var ok bool
		if pool, ok = plan.Pools4[name]; !ok {
			return pppClaim{}, fmt.Errorf("no ip local pool %s", name)
		}
	}
	taken := map[netip.Addr]bool{}
	for _, o := range x.sess {
		if o.Line.VRF == l.VRF && o.Addr.P.IsValid() {
			taken[o.Addr.P.Addr()] = true
		}
	}
	for u, g := range plan.Grants {
		if u != s.who {
			taken[g.Addr4] = true
		}
	}
	at := "4 " + l.VRF + " " + orStr(name, l.Name)
	for i := range pool {
		n := (x.next[at] + i) % len(pool)
		a := pool[n]
		k := pppKey(l.VRF, a)
		if o := x.owner[k]; taken[a] || plan.Own[k] || plan.Other[k] != "" || o != "" && o != s.who {
			continue
		}
		x.next[at] = n + 1
		return pppClaim{netip.PrefixFrom(a, 32), false}, nil
	}
	return pppClaim{}, fmt.Errorf("no free address in the pool %s", orStr(name, "of "+l.title()))
}

// fromPool6 finds a free prefix.
func (x *pppAAA) fromPool6(vrf string, pool netip.Prefix, bits int, s *pppSess) (pppClaim, error) {
	have := map[netip.Prefix]bool{}
	var odd []netip.Prefix // of another length
	add := func(c pppClaim) {
		switch {
		case !c.P.IsValid() || !c.P.Overlaps(pool):
		case c.P.Bits() == bits:
			have[c.P] = true
		default:
			odd = append(odd, c.P)
		}
	}
	for _, o := range x.sess {
		if o.Line.VRF == vrf {
			add(o.Net6)
			add(o.PD)
		}
	}
	add(s.Net6)
	at := "6 " + vrf + " " + pool.String()
	size := 1 << min(bits-pool.Bits(), 20)
	for i := range min(size, 4*pppPoolMax) {
		n := (x.next[at] + i) % size
		p := pppCarve(pool, bits, uint64(n))
		if have[p] || slices.ContainsFunc(odd, p.Overlaps) {
			continue
		}
		x.next[at] = n + 1
		return pppClaim{p, false}, nil
	}
	return pppClaim{}, fmt.Errorf("no free prefix in %s", pool)
}

// pppCarve is prefix number i of a length up to 64 in a pool.
func pppCarve(pool netip.Prefix, bits int, i uint64) netip.Prefix {
	p := PPPoEConfig{PDPool: pool.String(), PDLength: bits}
	return p.delegatedPrefix(uint32(i))
}

// ---------------------------------------------------------------- sessions

// account hears from the plugin that a session has an address, or has lost it.
func (x *pppAAA) account(p *radiusPacket) {
	id, _ := p.get(radClass)
	x.mu.Lock()
	defer x.mu.Unlock()
	s := x.sess[string(id)]
	if s == nil {
		return
	}
	switch radiusAttrUint(p, radAcctStatusType) {
	case radAcctStart:
		x.up(s)
	case radAcctStop:
		u := func(octets, giga, packets byte) espUsage {
			return espUsage{Packets: uint64(radiusAttrUint(p, packets)), Bytes: uint64(radiusAttrUint(p, giga))<<32 | uint64(radiusAttrUint(p, octets))}
		}
		in, out := u(radAcctInputOctets, radAcctInputGiga, radAcctInputPackets), u(radAcctOutputOctets, radAcctOutputGiga, radAcctOutputPackets)
		if in.Bytes >= s.In.Bytes && out.Bytes >= s.Out.Bytes {
			s.In, s.Out = in, out
		}
		x.down(s, radiusAttrUint(p, radAcctTermCause))
	}
}

func (x *pppAAA) up(s *pppSess) {
	if !s.Up.IsZero() || s.why != "" {
		return
	}
	now := x.now()
	s.Up, s.Active, s.In, s.Out = now, now, espUsage{}, espUsage{}
	if s.Limit > 0 {
		s.Until = now.Add(s.Limit)
	}
	if s.MTU < s.Line.MTU {
		if err := x.kernel.LowerMTU(s.Device, s.MTU); err != nil {
			slog.Warn("ppp: mtu", "user", s.User, "device", s.Device, "err", err)
		}
	}
	x.syncRoutes()
	if s.Line.Acct != "" {
		every := x.plan.Every // the configuration goes before the server (RFC 2869 2.1)
		if every == 0 {
			every = s.Grant.Interim
		}
		s.Acct = vpnSession{ID: newAuditID()[:16], List: s.Line.Acct, Since: now, Every: every}
		x.record(s, radAcctStart, 0)
	}
	slog.Info("ppp: session up", "user", s.User, "device", s.Device, "address", s.Addr.P.Addr().String(), "routes", len(s.Routes))
}

// down ends the accounting. The session keeps its addresses until pppd is gone: IPv4 may
// come up again.
func (x *pppAAA) down(s *pppSess, cause uint32) {
	if s.Up.IsZero() {
		return
	}
	if s.why != "" {
		cause = vpnCause(s.why)
	}
	if s.Acct.ID != "" {
		x.record(s, radAcctStop, cause)
		s.Acct.ID = ""
	}
	slog.Info("ppp: session down", "user", s.User, "device", s.Device, "reason", orStr(s.why, "pppd ended it"), "cause", cause)
	s.Up = time.Time{}
	x.syncRoutes()
}

// finish is down for a session whose pppd did not say so.
func (x *pppAAA) finish(s *pppSess, why string) {
	if s.why == "" {
		s.why = why
	}
	x.down(s, 0)
}

// end hangs up. The rest happens when pppd reports it or is gone.
func (x *pppAAA) end(s *pppSess, why string) {
	if s.why != "" {
		return
	}
	s.why, s.killed = why, x.now()
	x.look(s)
	slog.Info("ppp: session ends", "user", s.User, "device", s.Device, "reason", why)
	if err := x.kernel.Hangup(s.PID); err != nil && x.kernel.Alive(s.PID) {
		slog.Warn("ppp: pppd does not end", "device", s.Device, "pid", s.PID, "err", err)
	}
}

func (x *pppAAA) look(s *pppSess) {
	if s.Up.IsZero() {
		return
	}
	if in, out, ok := x.kernel.Counters(s.Device); ok {
		if in.Packets > s.In.Packets {
			s.Active = x.now()
		}
		s.In, s.Out = in, out
	}
}

func (x *pppAAA) record(s *pppSess, status, cause uint32) {
	now, had := x.now(), s.addrs()
	r := vpnRecord{Status: status, List: s.Acct.List, ID: s.Acct.ID, User: s.User, Iface: s.Line.Name, Class: s.Grant.Class, Authentic: radAuthenticLocal, Cause: cause, At: now,
		PPP: &pppAcctInfo{PortType: s.Line.portType(), Port: s.Port, Calling: s.Calling, Called: s.Line.Local.String(), Net6: had[1], PD: had[2]}}
	if a := had[0]; a.IsValid() {
		r.Hosts = []netip.Addr{a.Addr()}
	}
	if s.Radius {
		r.Authentic = radAuthenticRADIUS
	}
	if status != radAcctStart {
		r.Seconds, r.In, r.Out = int(now.Sub(s.Acct.Since)/time.Second), s.In, s.Out
	}
	s.Acct.Last = now
	x.acct.Account(r)
}

// run looks after the sessions.
func (x *pppAAA) run(ctx context.Context) error {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			x.tick()
		}
	}
}

func (x *pppAAA) tick() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.ticks++
	now := x.now()
	for _, s := range x.sess {
		settled := !s.Up.IsZero() && s.why == ""
		if settled && x.ticks%5 != 0 && !(s.Until.After(s.Up) && now.After(s.Until)) {
			continue
		}
		if !x.kernel.Alive(s.PID) {
			x.finish(s, pppWhyGone)
			x.remove(s)
			continue
		}
		if s.why != "" {
			if now.Sub(s.killed) > 10*time.Second { // once more
				s.killed = now
				_ = x.kernel.Hangup(s.PID)
			}
			continue
		}
		if s.Up.IsZero() {
			if now.Sub(s.Begun) > pppComesUp && now.Sub(s.Acct.Last) > pppComesUp {
				x.end(s, pppWhyUp)
			}
			continue
		}
		due := s.Acct.ID != "" && s.Acct.Every > 0 && now.Sub(s.Acct.Last) >= s.Acct.Every
		if due || s.Idle > 0 || x.ticks%30 == 0 {
			x.look(s)
		}
		if due {
			x.record(s, radAcctInterim, 0)
		}
		switch {
		case !s.Until.IsZero() && !now.Before(s.Until):
			x.end(s, pppWhyTimeout)
		case s.Idle > 0 && now.Sub(s.Active) > s.Idle:
			x.end(s, vpnWhyIdle)
		}
	}
	if x.ticks%5 == 0 {
		x.syncRoutes() // devices and VRFs that are made again
	}
}

// endLine ends the sessions of a line whose server stops, and waits for them.
func (x *pppAAA) endLine(line string) {
	end := time.Now().Add(pppOldGoes)
	for {
		x.mu.Lock()
		n := 0
		for _, s := range x.sess {
			if s.Line.Name != line {
				continue
			}
			alive := x.kernel.Alive(s.PID)
			if alive {
				x.end(s, pppWhyRemoved)
			}
			// pppd tells the counters before it goes
			if n++; !alive && s.Up.IsZero() || time.Now().After(end) || !alive && s.killed.IsZero() {
				x.finish(s, pppWhyRemoved)
				x.remove(s)
				n--
			} else if !alive {
				s.killed = time.Time{} // one more round for a report that is on its way
			}
		}
		x.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (x *pppAAA) close() {
	x.mu.Lock()
	for _, s := range x.sess {
		x.finish(s, pppWhyRemoved)
		x.remove(s)
	}
	x.syncRoutes()
	x.mu.Unlock()
	x.speed.pass()
	x.acct.drain(vpnAcctDrain)
}

// ipv6 is what the sessions of a line advertise, by device.
func (x *pppAAA) ipv6(line string) map[string]pppV6 {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := map[string]pppV6{}
	for _, s := range x.sess {
		if s.Line.Name == line && !s.Up.IsZero() && s.Net6.P.IsValid() {
			out[s.Device] = pppV6{s.Net6.P, s.PD.P, s.Grant.DNS6, s.MTU}
		}
	}
	return out
}

// pppUserDevices are the devices of the sessions, for the connected routes to the users
// (iface.go). It has no lock of the runtime's: the RIB asks, and the runtime calls the RIB.
var pppUserDevices sync.Map

// add and remove keep pppUserDevices in step. A device is in it before it has an address.
func (x *pppAAA) add(s *pppSess) {
	x.sess[s.ID] = s
	pppUserDevices.Store(s.Device, s.ID)
}

func (x *pppAAA) remove(s *pppSess) {
	delete(x.sess, s.ID)
	if pppUserDevices.CompareAndDelete(s.Device, s.ID) {
		x.speed.set(s.Device, sessWant{})
	}
}

// shape gives the session's device its speed. A policy that is not there any more, or cannot be
// used any more, leaves the speed as it is: nobody becomes faster by a typing error.
func (x *pppAAA) shape(s *pppSess) (done <-chan struct{}) {
	w, err := sessBuild(x.plan.QoS, s.Speed, s.Device, x.kernel.Index(s.Device))
	if err != nil {
		if s.slow != err.Error() {
			slog.Warn("ppp: a session keeps the speed it has", "user", s.User, "device", s.Device, "err", err)
		}
		s.slow = err.Error()
		return nil
	}
	s.slow = ""
	return x.speed.set(s.Device, w)
}

// isPPPUserDevice reports a device whose far end is a user's own address.
func isPPPUserDevice(name string) bool {
	_, ok := pppUserDevices.Load(name)
	return ok || isVPDNDevice(name)
}

// ---------------------------------------------------------------- routes

type pppRouteKey struct {
	vrf    string
	prefix netip.Prefix
}

type pppInstalled struct {
	rib    *MainRIB
	index  int
	metric uint32
}

// syncRoutes makes the RIB have the routes of the sessions that are up: Framed-Route and
// the delegated prefixes. Of two users with the same one the lower metric counts, then who
// came first.
func (x *pppAAA) syncRoutes() {
	if x.rib == nil {
		return
	}
	type cand struct {
		s *pppSess
		m uint32
	}
	want := map[pppRouteKey]cand{}
	for _, s := range x.sess {
		if s.Up.IsZero() {
			continue
		}
		routes := s.Routes
		if s.PD.P.IsValid() {
			routes = append(slices.Clip(routes), pppUserRoute{Prefix: s.PD.P})
		}
		for _, r := range routes {
			k := pppRouteKey{s.Line.VRF, r.Prefix}
			if o, ok := want[k]; !ok || r.Metric < o.m || r.Metric == o.m && (s.Up.Before(o.s.Up) || s.Up.Equal(o.s.Up) && s.ID < o.s.ID) {
				want[k] = cand{s, r.Metric}
			}
		}
	}
	index := map[string]int{}
	next := map[pppRouteKey]pppInstalled{}
	for k, c := range want {
		d := c.s.Device
		if _, ok := index[d]; !ok {
			index[d] = x.kernel.Index(d)
		}
		if m := x.rib(k.vrf); m != nil && index[d] != 0 {
			next[k] = pppInstalled{m, index[d], c.m}
		}
	}
	for k, h := range x.installed {
		if n, ok := next[k]; !ok || n.rib != h.rib {
			h.rib.Delete(protoPPP, k.prefix)
		}
	}
	for k, n := range next {
		if x.installed[k] != n {
			n.rib.Set(&Route{Prefix: k.prefix, Ifindex: n.index, Proto: protoPPP, Distance: 1, Metric: n.metric})
		}
	}
	x.installed = next
}

// ---------------------------------------------------------------- the server's requests

// dynRequest carries out a request of the RADIUS server (RFC 5176) if it is about a PPP
// session; mine is false when it is not.
func (x *pppAAA) dynRequest(p *radiusPacket) (code byte, cause uint32, mine bool) {
	var match []func(s *pppSess) bool
	named, other := false, false
	var speed speedAttrs
	var badSpeed error
	add := func(names bool, f func(s *pppSess) bool) { match, named = append(match, f), named || names }
	for _, a := range p.Attrs {
		v := string(a.Value)
		switch a.Type {
		case radAcctSessionID:
			add(true, func(s *pppSess) bool { return s.Acct.ID == v })
		case radUserName:
			add(true, func(s *pppSess) bool { return s.User == v })
		case radFramedIP:
			h, _ := netip.AddrFromSlice(a.Value)
			add(true, func(s *pppSess) bool { return s.Addr.P.IsValid() && s.Addr.P.Addr() == h })
		case radFramedPrefix6, radDelegatedPrefix:
			if len(a.Value) < 2 || len(a.Value) > 18 {
				return 0, 0, false
			}
			var b [16]byte
			copy(b[:], a.Value[2:])
			pfx := netip.PrefixFrom(netip.AddrFrom16(b), int(a.Value[1]))
			pd := a.Type == radDelegatedPrefix
			add(true, func(s *pppSess) bool { return pd && s.PD.P == pfx || !pd && s.Net6.P == pfx })
		case radCallingStation:
			add(true, func(s *pppSess) bool { return s.Calling != "" && pppSameStation(s.Calling, v) })
		case radNASPort:
			n := radiusAttrUint(p, radNASPort)
			add(false, func(s *pppSess) bool { return uint32(s.Port) == n })
		case radNASPortID:
			add(false, func(s *pppSess) bool { return s.Line.Name == v || s.Device == v })
		case radSessionTimeout, radIdleTimeout, radNASIPAddress, radNASIPv6Address, radNASIdentifier, radNASPortType, radCalledStation, radMessageAuth,
			radEventTimestamp, radClass, radServiceType, radFramedProtocol, 33:
		case radVendorSpecific:
			rest, about, err := speed.add(a)
			if err != nil {
				badSpeed = err
			}
			other = other || !about || len(rest) > 0
		default:
			other = true
		}
	}
	other = len(speed.settle()) > 0 || other // a rate beside a policy
	if !named {
		return 0, 0, false
	}
	ack, nak := byte(radCoAACK), byte(radCoANAK)
	if p.Code == radDisconnectRequest {
		ack, nak = radDisconnectACK, radDisconnectNAK
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	var hit []*pppSess
	for _, s := range x.sess {
		if !s.Up.IsZero() && s.why == "" && !slices.ContainsFunc(match, func(f func(*pppSess) bool) bool { return !f(s) }) {
			hit = append(hit, s)
		}
	}
	switch {
	case len(hit) == 0:
		return 0, 0, false
	case len(hit) > 1:
		return nak, radErrMultiple, true
	case other:
		return nak, radErrUnsupportedAttr, true
	}
	s := hit[0]
	slog.Info("ppp: request of the RADIUS server", "user", s.User, "device", s.Device, "disconnect", p.Code == radDisconnectRequest)
	if p.Code == radDisconnectRequest {
		x.end(s, vpnWhyServer)
		return ack, 0, true
	}
	limit, hasLimit := p.get(radSessionTimeout)
	idle, hasIdle := p.get(radIdleTimeout)
	switch {
	case !hasLimit && !hasIdle && !speed.HasIn && !speed.HasOut:
		return nak, radErrMissingAttr, true
	case s.Line.Author == nil:
		return nak, radErrProhibited, true
	case hasLimit && len(limit) != 4 || hasIdle && len(idle) != 4:
		return nak, radErrInvalidValue, true
	}
	if speed.HasIn || speed.HasOut {
		next := s.Speed
		if speed.HasIn {
			next.In = speed.In
		}
		if speed.HasOut {
			next.Out = speed.Out
		}
		if badSpeed == nil {
			_, badSpeed = sessBuild(x.plan.QoS, next, s.Device, 0)
		}
		if badSpeed != nil {
			slog.Warn("ppp: the RADIUS server asks for a speed that is not possible", "user", s.User, "device", s.Device, "err", badSpeed)
			return nak, radErrInvalidValue, true
		}
		s.Speed = next
		x.shape(s)
	}
	now := x.now()
	if hasLimit { // from now on, as for VPN clients
		s.Limit, s.Until = time.Duration(radiusAttrUint(p, radSessionTimeout))*time.Second, time.Time{}
		if s.Limit > 0 {
			s.Until = now.Add(s.Limit)
		}
	}
	if hasIdle {
		x.look(s)
		s.Idle, s.Active = time.Duration(radiusAttrUint(p, radIdleTimeout))*time.Second, now
	}
	return ack, 0, true
}

// pppSameStation compares MAC addresses in any notation, and addresses as they are.
func pppSameStation(a, b string) bool {
	if a == b {
		return true
	}
	plain := func(s string) string {
		return strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "").Replace(s))
	}
	return len(plain(a)) == 12 && plain(a) == plain(b)
}

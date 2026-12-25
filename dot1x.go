package main

// The authentication manager: one state machine per host on a closed port. It asks the
// host for its identity (802.1X) or takes its MAC address (MAB), passes the
// conversation to RADIUS, and opens the port to that host in the kernel's maps
// (dot1x_bpf.go), with the VLAN and access list the server names.
//
// Everything runs under one lock, driven by tick, by the EAPOL frames and by the answers
// of the servers, which arrive with the number of the question so that a late one is
// ignored. dot1x_ports.go keeps the kernel, the links and the saved sessions in step;
// this file holds what happens to a host. Nothing here reads the time or the kernel
// other than through dot1xBackend and now: dot1x_test.go runs whole ports in memory.

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// States of a host.
const (
	dsConnect = iota // asked for its identity
	dsClient         // has an EAP request of the server to answer
	dsServer         // the server is asked
	dsAuthorized
	dsHeld // nothing happens until the timer ends
)

// Why a host is on a VLAN without having authenticated.
const (
	dot1xGuest    = "guest"
	dot1xAuthFail = "auth-fail"
	dot1xCritical = "critical"
)

const (
	dot1xData  = "data"
	dot1xVoice = "voice"

	dot1xMaxPerPort = 128
	dot1xLease      = 120 * time.Second // how long a port stays open without the daemon
	dot1xRenew      = 20 * time.Second
	dot1xProbe      = 30 * time.Second // how often critical hosts ask whether the servers are back
)

type dot1xLink struct {
	Up      bool
	Changes uint64 // carrier_changes
	MAC     [6]byte
}

// dot1xBackend is the kernel (dot1x_linux.go); tests run the programs in the
// interpreter.
type dot1xBackend interface {
	Load() error // creates the maps and the programs
	Index(port string) int
	Attach(port string) error // both programs
	Attached(port string) bool
	Detach(port string)
	Sweep(keep map[string]bool) // takes programs of an earlier run off the other ports
	Put(m int, key, val []byte) error
	Get(m int, key []byte) []byte // nil when there is none
	Del(m int, key []byte) error
	Dump(m int) ([]guardKV, error)
	Now() uint64 // the clock of the kernel programs
	Boot() string
	Link(port string) dot1xLink
	Listen(port string, fn func(src [6]byte, pdu []byte)) (io.Closer, error)
	Send(port string, dst [6]byte, pdu []byte) error
	SetVLAN(port string, vlan, voice int) error // the port's untagged and voice VLAN
	LoadACLs(script string) error               // "" removes the table
	OwnLists(hosts [2][]string) error           // the hosts a port's own list leaves out (dot1x_preauth.go)
	Close()
}

type dot1xSession struct {
	p    *dot1xPortRT
	mac  [6]byte
	tag  uint32 // the VLAN tag it was first seen with
	id   string // audit session ID
	acct string // accounting session ID, new for each authorization
	user string

	methods []string
	mi      int // current method
	state   int
	next    time.Time // timer of the state
	n       int       // requests sent in this state
	held    string    // why it is held
	quiet   bool      // held after a failure: the host cannot end it
	status  map[string]string

	eapID   byte
	req     []byte // the EAP request to repeat
	gen     int    // number of the question to the server
	ask     dot1xAsk
	radius  []byte // State attribute
	server  string
	failure int  // 802.1X failures in a row
	eapol   bool // it speaks EAPOL

	authz    bool
	method   string // that authorized it
	special  string // guest, auth-fail, critical
	domain   string
	grant    dot1xGrant
	vlan     int // assigned; 0: the port's own
	since    time.Time
	reauthAt time.Time
	reauth   bool // the timer re-authenticates; otherwise it ends the session
	idle     time.Duration
	active   time.Time // last frame from the host
	count    dot1xCounters
	base     dot1xCounters // when the accounting session began
	interim  time.Time
	probe    time.Time // critical: the next question
	probing  bool
	again    time.Time // critical: its turn to authenticate again
	keys     []mkaCA   // for MACsec, the newest first (macsec_eap.go)
	keyWhy   string    // why the login gave none
}

func (s *dot1xSession) macText() string { return guardMACText(s.mac) }

func (s *dot1xSession) current() string {
	if s.mi < len(s.methods) {
		return s.methods[s.mi]
	}
	return ""
}

type dot1xPortRT struct {
	name     string
	known    bool // conf has been set
	shut     bool // "shutdown"
	conf     Dot1xPort
	switched bool // an access port: it has a VLAN
	bridged  bool // a switch port or bridge-group port
	base     int  // the configured VLAN
	voice    int  // the tagged voice VLAN; 0: telephones use the port's own
	private  int  // a private VLAN port: the secondary VLAN, -1 without one
	idx      int
	link     dot1xLink
	attached bool
	down     bool   // kept down because it could not be closed otherwise
	val      []byte // the port's entry in the kernel
	sock     io.Closer
	err      string

	hosts map[[6]byte]*dot1xSession
	vlan  int // assigned to the port; 0: the configured one
	eapol bool

	// before a host is known: identity requests to the group address
	probing bool
	probes  int
	probeAt time.Time
	probeID byte
	silent  bool // nobody answered them

	errdis   time.Time // since when this feature holds the port down (errdisable.go)
	errCause string
	violator string
	viols    uint64
	txEAPOL  uint64
	rxEAPOL  uint64
	badEAPOL uint64
	warned   time.Time
}

func (p *dot1xPortRT) tx() time.Duration {
	return time.Duration(orInt(p.conf.TxPeriod, dot1xTxPeriod)) * time.Second
}

// others counts the authorized hosts of a domain other than s.
func (p *dot1xPortRT) others(s *dot1xSession, domain string) (n int) {
	for _, o := range p.hosts {
		if o != s && o.authz && o.domain == domain {
			n++
		}
	}
	return n
}

type dot1xRuntime struct {
	mu      sync.Mutex
	open    func() (dot1xBackend, error)
	setLink func(port string, up bool) error // up only through errs.raise
	errs    *errDisable
	be      dot1xBackend
	aaa     dot1xAAA
	now     func() time.Time
	file    string
	// relearn tells the LAN guard that a port's VLAN changed
	relearn func()

	cfg    *Config
	system bool
	ports  map[string]*dot1xPortRT
	acls   string      // the loaded access list script
	own    [2][]string // hosts the ports' own lists leave out, per family (dot1x_preauth.go)
	err    string
	fresh  bool // the saved sessions have been read
	dirty  bool
	renew  time.Time
	ticks  int
	gen    int
	turn   time.Time // when the next critical host may authenticate again
	view   atomic.Pointer[dot1xView]

	running    bool // between start and halt
	early      bool // the router is starting: accounting records wait in pending
	pending    []dot1xRecord
	stop, done chan struct{}
}

// dot1xView is what others may ask without the runtime's lock.
type dot1xView struct {
	vlans  map[string]int // ports whose VLAN differs from the configured one
	closed map[string]map[[6]byte]bool
	open   map[string]bool // closed ports that let every host in now
	gated  map[string]int  // ports with the programs on them, and their interface index
	macsec map[string]macsecEAPPort
}

func newDot1x(open func() (dot1xBackend, error), aaa dot1xAAA) *dot1xRuntime {
	d := &dot1xRuntime{open: open, aaa: aaa, now: time.Now, file: dot1xStateFile, ports: map[string]*dot1xPortRT{}, relearn: func() {},
		setLink: setLinkState, errs: errDisabled}
	d.view.Store(&dot1xView{})
	return d
}

func newAuditID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return strings.ToUpper(hex.EncodeToString(b[:]))
}

// ---------------------------------------------------------------- hosts

// host finds or admits a host that was heard on a port. It returns nil when the port has
// no room for it.
func (d *dot1xRuntime) host(p *dot1xPortRT, mac [6]byte, tag uint32, eapol bool) *dot1xSession {
	if s := p.hosts[mac]; s != nil {
		return s
	}
	if p.conf.Control != dot1xAuto || !p.errdis.IsZero() || mac[0]&1 != 0 || mac == [6]byte{} || mac == p.link.MAC {
		return nil
	}
	room := 1
	switch p.conf.hostMode() {
	case dot1xMultiDomain:
		room = 2
	case dot1xMultiAuth:
		room = dot1xMaxPerPort
	}
	if len(p.hosts) >= room {
		// a host that failed gives its place to another
		var old *dot1xSession
		for _, o := range p.hosts {
			if !o.authz && o.state == dsHeld && (old == nil || o.since.Before(old.since)) {
				old = o
			}
		}
		if old == nil {
			if !d.violation(p, mac) {
				return nil
			}
		} else {
			d.end(old, radTermPortReinit)
		}
	}
	s := &dot1xSession{p: p, mac: mac, tag: tag, id: newAuditID(), domain: dot1xData, since: d.now(), active: d.now(), status: map[string]string{}}
	s.methods = p.conf.methods(d.system)
	first := len(p.hosts) == 0
	p.hosts[mac] = s
	slog.Debug("dot1x: new host", "interface", p.name, "mac", s.macText(), "session", s.id)
	probes, at, id, was, silent := p.probes, p.probeAt, p.probeID, p.probing, p.silent
	if first {
		p.probing, p.silent = false, false
	}
	if eapol {
		s.eapID = id
		d.startEAPOL(s)
		return s
	}
	d.begin(s, 0)
	if s.state == dsConnect && first {
		// the requests to the group address were meant for it as well
		switch {
		case silent:
			d.noResponse(s)
		case was:
			s.n, s.next, s.eapID = probes, at, id
		}
	}
	return s
}

// violation deals with a host too many; true makes room for it.
func (d *dot1xRuntime) violation(p *dot1xPortRT, mac [6]byte) bool {
	if p.conf.hostMode() == dot1xMultiHost {
		return false // the first host opens the port for the others
	}
	mode := p.conf.violation()
	if p.conf.hostMode() == dot1xMultiAuth {
		mode = dot1xViolRestrict // the table is full, which is no fault of the new host
	}
	p.violator = guardMACText(mac)
	p.viols++
	switch mode {
	case dot1xViolReplace:
		for _, o := range d.sorted(p) {
			d.end(o, radTermPortReinit)
		}
		return true
	case dot1xViolRestrict:
		if d.now().Sub(p.warned) >= time.Minute || p.warned.IsZero() {
			p.warned = d.now()
			slog.Warn("dot1x: security violation, host refused", "interface", p.name, "mac", p.violator, "violations", p.viols)
		}
	case dot1xViolShutdown:
		for _, o := range d.sorted(p) {
			d.end(o, radTermPortError)
		}
		_ = d.disable(p, errDot1x, "a device too many: "+p.violator)
	}
	return false
}

func (d *dot1xRuntime) sorted(p *dot1xPortRT) []*dot1xSession {
	var out []*dot1xSession
	for _, s := range p.hosts {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b *dot1xSession) int { return slices.Compare(a.mac[:], b.mac[:]) })
	return out
}

// begin starts method i of a host, or puts it on hold when there is none.
func (d *dot1xRuntime) begin(s *dot1xSession, i int) {
	d.gen++
	s.gen, s.mi, s.radius, s.server, s.req, s.n, s.probing = d.gen, i, nil, "", nil, 0, false
	s.again = time.Time{}
	switch s.current() {
	case dot1xMethod:
		s.state, s.next = dsConnect, d.now()
		s.status[dot1xMethod] = "Running"
		s.eapID++
	case dot1xMAB:
		s.state = dsServer
		s.status[dot1xMAB] = "Running"
		user := strings.ToLower(dot1xMACText(s.mac, ""))
		d.question(s, dot1xAsk{User: user})
	default:
		d.hold(s, orInt(s.p.conf.Restart, dot1xRestart), "no method left", false)
	}
}

// startEAPOL begins 802.1X at once with a host that speaks it.
func (d *dot1xRuntime) startEAPOL(s *dot1xSession) {
	s.eapol, s.p.eapol = true, true
	i := slices.Index(s.methods, dot1xMethod)
	if i < 0 {
		if s.state == dsConnect && s.gen == 0 {
			d.begin(s, 0)
		}
		return
	}
	d.begin(s, i)
}

func (d *dot1xRuntime) hold(s *dot1xSession, seconds int, why string, quiet bool) {
	d.gen++
	s.gen, s.state, s.held, s.quiet, s.n = d.gen, dsHeld, why, quiet, 0
	s.next = d.now().Add(time.Duration(seconds) * time.Second)
}

func (d *dot1xRuntime) question(s *dot1xSession, q dot1xAsk) {
	p := s.p
	q.Port, q.NASPort, q.MAC, q.PortMAC, q.Session = p.name, p.idx, s.mac, p.link.MAC, s.id
	q.State, q.Server = s.radius, s.server
	q.Timeout = time.Duration(p.conf.ServerTimeout) * time.Second
	q.Key = q.EAP != nil && macsecEAP(d.cfg, p.name)
	d.gen++
	s.state, s.gen, s.ask = dsServer, d.gen, q
	gen := s.gen
	d.aaa.Ask(q, func(a dot1xAnswer) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if s.gen == gen && p.hosts[s.mac] == s && d.ports[p.name] == p {
			d.answer(s, a)
		}
	})
}

// eapolIn is an EAPOL frame from a port.
func (d *dot1xRuntime) eapolIn(port string, src [6]byte, pdu []byte) {
	f, err := parseEAPOL(pdu)
	if err == nil && f.Type == eapolMKA {
		return // MACsec's (macsec.go)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.ports[port]
	if p == nil || p.conf.Control != dot1xAuto || !p.conf.PAE || !d.system || !d.running {
		return
	}
	p.rxEAPOL++
	if err != nil {
		p.badEAPOL++
		return
	}
	s := p.hosts[src]
	if s != nil {
		s.active = d.now()
	}
	switch f.Type {
	case eapolStart:
		if s == nil {
			if s = d.host(p, src, dot1xUntagged, true); s != nil {
				d.stepHost(s, d.now())
			}
			return
		}
		s.eapol, p.eapol = true, true
		switch s.state {
		case dsAuthorized:
			if s.method == dot1xMAB && s.special == "" && !p.conf.outranks(dot1xMethod, dot1xMAB) {
				return
			}
		case dsHeld:
			if s.quiet {
				return
			}
		case dsServer:
			if s.current() == dot1xMethod || !p.conf.outranks(dot1xMethod, dot1xMAB) {
				return // the answer is on its way
			}
		case dsConnect:
			if s.n > 0 {
				if s.next.Sub(d.now()) < p.tx()-time.Second {
					s.next, s.n = d.now(), 0
					d.stepHost(s, d.now())
				}
				return
			}
		}
		d.startEAPOL(s)
		d.stepHost(s, d.now())
	case eapolLogoff:
		if s == nil || s.current() != dot1xMethod && s.method != dot1xMethod {
			return
		}
		d.deauth(s, radTermUserRequest)
		s.eapol = false
		d.begin(s, 0)
	case eapolEAP:
		e, raw, err := parsePaddedEAP(f.Body)
		if err != nil {
			p.badEAPOL++
			return
		}
		if e.Code != eapResponse {
			return
		}
		if s == nil {
			// the answer to a request to the group address
			if !p.probing && !p.silent || e.Type != eapIdentity || e.ID != p.probeID {
				return
			}
			if s = d.host(p, src, dot1xUntagged, true); s == nil || s.current() != dot1xMethod {
				return
			}
			s.eapID, s.n = e.ID, 1
		}
		if s.current() != dot1xMethod || e.ID != s.eapID {
			return
		}
		switch {
		case s.state == dsConnect && s.n > 0 && e.Type == eapIdentity:
			s.eapol, p.eapol = true, true
			s.user = chPrintable(string(e.Data))
			s.radius, s.server = nil, ""
			d.question(s, dot1xAsk{User: string(e.Data), EAP: slices.Clone(raw)})
		case s.state == dsClient:
			d.question(s, dot1xAsk{User: s.ask.User, EAP: slices.Clone(raw)})
		}
	}
}

func (d *dot1xRuntime) send(p *dot1xPortRT, dst [6]byte, eap []byte) {
	p.txEAPOL++
	pdu := eapolFrame{eapolVersion, eapolEAP, eap}.marshal()
	if d.be == nil {
		return
	}
	if err := d.be.Send(p.name, dst, pdu); err != nil {
		slog.Debug("dot1x: send", "interface", p.name, "err", err)
	}
}

func (d *dot1xRuntime) sendIdentity(p *dot1xPortRT, dst [6]byte, id byte) {
	d.send(p, dst, eapPacket{Code: eapRequest, ID: id, Type: eapIdentity}.encode())
}

func (d *dot1xRuntime) sendResult(s *dot1xSession, code byte) {
	d.send(s.p, s.mac, eapPacket{Code: code, ID: s.eapID}.encode())
}

// answer is what the servers said to the question that is open.
func (d *dot1xRuntime) answer(s *dot1xSession, a dot1xAnswer) {
	m := s.current()
	if s.probing {
		s.probing = false
		d.alive(s, a)
		return
	}
	if a.Dead {
		d.serverDead(s, a.Err)
		return
	}
	s.server = a.Server
	var eap eapPacket
	var raw []byte
	if m == dot1xMethod && a.EAP != nil {
		var err error
		if eap, raw, err = parsePaddedEAP(a.EAP); err != nil {
			d.failed(s, "bad EAP packet from the server: "+err.Error())
			return
		}
	}
	switch a.Code {
	case radAccessChallenge:
		if m != dot1xMethod || raw == nil || eap.Code != eapRequest {
			d.failed(s, "the server sent a challenge without an EAP request")
			return
		}
		s.state, s.req, s.eapID, s.radius, s.n = dsClient, raw, eap.ID, a.State, 1
		wait := orInt(s.p.conf.SuppTimeout, dot1xSuppTimeout)
		if a.Timeout > 0 {
			wait = min(a.Timeout, 600)
		}
		s.next = d.now().Add(time.Duration(wait) * time.Second)
		d.send(s.p, s.mac, raw)
	case radAccessAccept:
		if raw != nil && eap.Code != eapSuccess {
			// RFC 3579 section 2.6.3: contradicting messages do not open a port
			d.failed(s, "the server accepted with an EAP packet that is no success")
			return
		}
		if a.Err != "" {
			d.refuse(s, a.Err)
			return
		}
		if raw != nil {
			s.eapID = eap.ID
		}
		if why := d.authorize(s, a.Grant, ""); why != "" {
			d.refuse(s, why)
			return
		}
		s.failure = 0
		s.status[m] = "Authc Success"
		d.macsecLogin(s, a)
		if m == dot1xMethod {
			d.sendResult(s, eapSuccess)
		}
	default:
		if raw != nil {
			s.eapID = eap.ID
		}
		why := "rejected by the server"
		if a.Msg != "" {
			why += ": " + chPrintable(a.Msg)
		}
		d.failed(s, why)
	}
}

// refuse is for a host that authenticated and cannot get what the server grants.
func (d *dot1xRuntime) refuse(s *dot1xSession, why string) {
	slog.Warn("dot1x: authorization failed", "interface", s.p.name, "mac", s.macText(), "user", s.user, "why", why)
	s.status[s.current()] = "Authz Failed"
	if s.current() == dot1xMethod {
		d.sendResult(s, eapFailure)
	}
	d.deauth(s, radTermReauthFail)
	d.hold(s, orInt(s.p.conf.Restart, dot1xRestart), why, true)
}

// failed is a reject.
func (d *dot1xRuntime) failed(s *dot1xSession, why string) {
	p, m := s.p, s.current()
	slog.Info("dot1x: authentication failed", "interface", p.name, "mac", s.macText(), "method", m, "user", s.user, "why", why)
	s.status[m] = "Authc Failed"
	if m == dot1xMethod {
		d.sendResult(s, eapFailure)
		s.failure++
		if p.conf.FailNext && s.mi+1 < len(s.methods) {
			d.begin(s, s.mi+1)
			return
		}
		d.deauth(s, radTermReauthFail)
		if p.conf.FailVLAN != 0 && s.failure > p.conf.failRetry() && d.fallback(s, dot1xAuthFail, p.conf.FailVLAN) {
			return
		}
		d.hold(s, orInt(p.conf.QuietPeriod, dot1xQuietPeriod), why, true)
		return
	}
	d.exhausted(s, why)
}

// noResponse is 802.1X without a supplicant.
func (d *dot1xRuntime) noResponse(s *dot1xSession) {
	s.status[s.current()] = "No Response"
	d.exhausted(s, "no answer to 802.1X")
}

// exhausted goes to the next method, and after the last to the guest VLAN.
func (d *dot1xRuntime) exhausted(s *dot1xSession, why string) {
	p := s.p
	if s.mi+1 < len(s.methods) {
		d.begin(s, s.mi+1)
		return
	}
	d.deauth(s, radTermReauthFail)
	if p.conf.GuestVLAN != 0 && (!p.eapol || d.cfg.Dot1x.GuestSupplicant) && d.fallback(s, dot1xGuest, p.conf.GuestVLAN) {
		return
	}
	d.hold(s, orInt(p.conf.Restart, dot1xRestart), why, false)
}

// fallback authorizes a host that did not authenticate.
func (d *dot1xRuntime) fallback(s *dot1xSession, kind string, vlan int) bool {
	g := dot1xGrant{}
	if vlan != 0 {
		g.VLAN = fmt.Sprint(vlan)
	}
	if why := d.authorize(s, g, kind); why != "" {
		slog.Warn("dot1x: cannot use the "+kind+" VLAN", "interface", s.p.name, "mac", s.macText(), "why", why)
		return false
	}
	if kind != dot1xGuest && s.current() == dot1xMethod && (kind == dot1xAuthFail || d.cfg.Dot1x.CriticalEAPOL) {
		// a supplicant that is told nothing would not ask for an address
		d.sendResult(s, eapSuccess)
	}
	return true
}

func (d *dot1xRuntime) serverDead(s *dot1xSession, why string) {
	p := s.p
	slog.Warn("dot1x: no RADIUS server answered", "interface", p.name, "mac", s.macText(), "err", why)
	s.status[s.current()] = "Server Dead"
	if was := s.special; was != dot1xCritical {
		if d.criticalAll(); s.special != was {
			return // it was moved with the others
		}
	}
	if p.conf.Critical {
		if s.authz { // it stays as it is until the servers are back
			d.gen++
			s.gen, s.state, s.probe = d.gen, dsAuthorized, d.now().Add(dot1xProbe)
			if len(s.keys) == 0 {
				s.keyWhy = "no RADIUS server answered"
			}
			s.reauthAt = time.Time{}
			return
		}
		voice := p.voice != 0 && s.tag == uint32(p.voice)
		if voice && p.conf.CriticalVoice && d.authorize(s, dot1xGrant{Voice: true}, dot1xCritical) == "" ||
			!voice && d.fallback(s, dot1xCritical, p.conf.CriticalVLAN) {
			s.probe = d.now().Add(dot1xProbe)
			return
		}
	}
	d.deauth(s, radTermReauthFail)
	d.hold(s, orInt(p.conf.Restart, dot1xRestart), "no RADIUS server answered", false)
}

// criticalAll moves the hosts that are in to the critical VLAN, on the ports that want it.
func (d *dot1xRuntime) criticalAll() {
	for _, n := range slices.Sorted(maps.Keys(d.ports)) {
		p := d.ports[n]
		if p.conf.CriticalReinit == 0 {
			continue
		}
		for _, s := range d.sorted(p) {
			if !s.authz || s.special != "" || s.domain != dot1xData {
				continue
			}
			d.deauth(s, radTermReauthFail)
			if !d.fallback(s, dot1xCritical, p.conf.CriticalReinit) {
				d.hold(s, orInt(p.conf.Restart, dot1xRestart), "no RADIUS server answered", false)
				continue
			}
			s.probe = d.now().Add(dot1xProbe)
		}
	}
}

// alive looks at the answer to a critical host's question whether a server is back.
func (d *dot1xRuntime) alive(s *dot1xSession, a dot1xAnswer) {
	s.state = dsAuthorized
	if a.Dead {
		s.probe = d.now().Add(dot1xProbe)
		return
	}
	s.probe = time.Time{}
	slog.Info("dot1x: the RADIUS servers answer again", "interface", s.p.name, "mac", s.macText(), "server", a.Server)
	if s.p.conf.AliveReinit || s.special == "" { // "": it was only due for re-authentication
		delay := time.Duration(d.cfg.Dot1x.RecoveryDelay) * time.Millisecond
		if delay == 0 {
			d.begin(s, 0)
			return
		}
		// one after the other, or all of them ask the server that has just come back
		s.again = d.now()
		if d.turn.After(s.again) {
			s.again = d.turn
		}
		d.turn = s.again.Add(delay)
	}
}

// ---------------------------------------------------------------- authorization

// authorize opens the port to a host. It returns why it cannot, with nothing changed
// for the host.
func (d *dot1xRuntime) authorize(s *dot1xSession, g dot1xGrant, special string) string {
	p := s.p
	mode := p.conf.hostMode()
	if special == "" && !g.empty() && !d.aaa.Authorizes() {
		if d.now().Sub(p.warned) >= time.Minute || p.warned.IsZero() {
			p.warned = d.now()
			slog.Warn("dot1x: the server's VLAN and access list are ignored without \"aaa authorization network default group radius\"", "interface", p.name)
		}
		g.VLAN, g.Filter, g.ACL4, g.ACL6, g.DACL, g.Voice = "", "", nil, nil, nil, false
	}
	domain := dot1xData
	if g.Voice && (mode == dot1xMultiDomain || mode == dot1xMultiAuth) {
		domain = dot1xVoice
	}
	if mode == dot1xMultiDomain && p.others(s, domain) > 0 {
		return "the port has a " + domain + " device already"
	}
	vlan := 0
	if g.VLAN != "" {
		if !p.switched {
			return "VLAN " + g.VLAN + ": the port is not an access port"
		}
		if p.private != 0 {
			// its VLAN decides whom it may reach: nothing for a server to move. Its own is fine
			if g.VLAN != fmt.Sprint(p.base) && g.VLAN != fmt.Sprint(p.private) {
				return "VLAN " + g.VLAN + ": the port belongs to a private VLAN and stays there"
			}
		} else if id, err := dot1xVLANID(d.cfg, g.VLAN); err != nil {
			return err.Error()
		} else {
			vlan = id
		}
	}
	if domain == dot1xVoice {
		if have := orInt(p.voice, orInt(p.vlan, p.base)); vlan != 0 && vlan != have {
			return fmt.Sprintf("VLAN %d for a voice device: the voice VLAN of the port is %d", vlan, have)
		}
		vlan = 0
	} else if n := p.others(s, dot1xData); n > 0 {
		// one VLAN per port: the first host's
		have := orInt(p.vlan, p.base)
		if vlan != 0 && vlan != have {
			return fmt.Sprintf("VLAN %d: the port is in VLAN %d because of another host", vlan, have)
		}
		if vlan == 0 && p.vlan != 0 && special == "" {
			vlan = p.vlan
		}
	}
	old := *s
	s.grant, s.domain, s.vlan, s.special, s.method = g, domain, vlan, special, s.current()
	was, oldVLAN := s.authz, p.vlan
	s.authz = true
	undo := func(why string) string {
		s.grant, s.domain, s.vlan, s.special, s.method, s.authz = old.grant, old.domain, old.vlan, old.special, old.method, old.authz
		if err := d.moveVLAN(p, oldVLAN); err != nil {
			slog.Warn("dot1x: VLAN", "interface", p.name, "err", err)
		}
		if err := d.syncACLs(); err != nil {
			slog.Warn("dot1x: access lists", "err", err)
		}
		d.publish()
		return why
	}
	if g.filtered() {
		if _, err := dot1xACLProgs(d.cfg, g); err != nil {
			return undo(err.Error())
		}
	}
	// the access list first, then the VLAN, then the port
	if err := d.syncACLs(); err != nil {
		return undo("access list: " + err.Error())
	}
	if domain == dot1xData || p.others(s, dot1xData) == 0 { // it may have been the data host until now
		if err := d.moveVLAN(p, vlan); err != nil {
			return undo(err.Error())
		}
	}
	d.publish() // the LAN guard learns from the host's first frame
	if err := d.putHost(s); err != nil {
		return undo("kernel: " + err.Error())
	}
	now := d.now()
	s.state, s.held, s.next = dsAuthorized, "", time.Time{}
	d.gen++
	s.gen = d.gen
	if g.User != "" && special == "" {
		s.user = chPrintable(g.User)
	} else if s.user == "" || s.method == dot1xMAB {
		s.user = strings.ToLower(dot1xMACText(s.mac, ""))
	}
	d.timers(s, now)
	if !was {
		s.since, s.active = now, now
	}
	if special == "" {
		if s.acct == "" {
			d.accountStart(s)
		} else if _, news := d.aaa.Update(); news {
			d.account(s, radAcctInterim, 0)
		}
	}
	// the host moved here: its session on another port is over
	for _, q := range d.ports {
		if o := q.hosts[s.mac]; o != nil && q != p {
			slog.Info("dot1x: host moved", "mac", s.macText(), "from", q.name, "to", p.name)
			d.end(o, radTermPortReinit)
		}
	}
	d.publish()
	d.dirty = true
	slog.Info("dot1x: host authorized", "interface", p.name, "mac", s.macText(), "user", s.user, "method", s.method,
		"domain", s.domain, "vlan", orInt(s.vlan, p.base), "special", special, "session", s.id)
	return ""
}

// timers sets when the session is checked again or ends.
func (d *dot1xRuntime) timers(s *dot1xSession, now time.Time) {
	c, g := &s.p.conf, &s.grant
	s.reauthAt, s.reauth, s.idle = time.Time{}, true, 0
	if c.Periodic {
		secs := orInt(c.Reauth, dot1xReauthTime)
		if c.ReauthServer {
			secs = g.SessionTimeout
			s.reauth = g.Reauth
		}
		if secs > 0 {
			s.reauthAt = now.Add(time.Duration(secs) * time.Second)
		}
	}
	secs := c.Inactivity
	if c.InactivityServer {
		secs = g.IdleTimeout
	}
	s.idle = time.Duration(secs) * time.Second
}

// deauth closes the port to a host.
func (d *dot1xRuntime) deauth(s *dot1xSession, cause uint32) {
	if !s.authz {
		return
	}
	p := s.p
	s.authz = false
	if d.be != nil && p.idx != 0 {
		if err := d.be.Del(dmHost, dot1xHostKey(p.idx, s.mac)); err != nil {
			slog.Debug("dot1x: host entry", "interface", p.name, "err", err)
		}
	}
	d.putPort(p)
	d.readCounters(s)
	if s.acct != "" {
		d.account(s, radAcctStop, cause)
		s.acct = ""
	}
	slog.Info("dot1x: host no longer authorized", "interface", p.name, "mac", s.macText(), "user", s.user, "cause", cause)
	s.grant, s.special, s.vlan, s.method = dot1xGrant{}, "", 0, ""
	s.keys, s.keyWhy = nil, ""
	s.reauthAt, s.probe, s.again = time.Time{}, time.Time{}, time.Time{}
	if s.domain == dot1xData && p.others(s, dot1xData) == 0 {
		if err := d.moveVLAN(p, 0); err != nil {
			slog.Warn("dot1x: VLAN", "interface", p.name, "err", err)
		}
	}
	if err := d.syncACLs(); err != nil {
		slog.Warn("dot1x: access lists", "err", err)
	}
	d.publish()
	d.dirty = true
	d.save() // at once: a session that is over must not come back after a crash
}

// end forgets a host.
func (d *dot1xRuntime) end(s *dot1xSession, cause uint32) {
	d.deauth(s, cause)
	d.gen++
	s.gen = d.gen // answers that are still to come are for nobody
	if d.be != nil && s.p.idx != 0 {
		_ = d.be.Del(dmCount, dot1xHostKey(s.p.idx, s.mac))
	}
	delete(s.p.hosts, s.mac)
	if len(s.p.hosts) == 0 {
		s.p.eapol = false
	}
}

// ---------------------------------------------------------------- accounting

func (d *dot1xRuntime) accountStart(s *dot1xSession) {
	s.acct = newAuditID()[:16]
	d.readCounters(s)
	s.base = s.count
	s.since = d.now()
	d.account(s, radAcctStart, 0)
}

func (d *dot1xRuntime) account(s *dot1xSession, status, cause uint32) {
	p, c := s.p, s.count
	if status == radAcctInterim {
		d.readCounters(s)
		c = s.count
	}
	s.interim = d.now()
	d.record(dot1xRecord{Status: status, User: s.user, Port: p.name, NASPort: p.idx, MAC: s.mac, PortMAC: p.link.MAC,
		Session: s.id, AcctID: s.acct, Class: s.grant.Class, Seconds: int(d.now().Sub(s.since) / time.Second),
		InPackets: c.InPackets - s.base.InPackets, InBytes: c.InBytes - s.base.InBytes,
		OutPackets: c.OutPackets - s.base.OutPackets, OutBytes: c.OutBytes - s.base.OutBytes, Cause: cause, At: d.now()})
}

// record sends an accounting record, or keeps it until the servers can be reached.
func (d *dot1xRuntime) record(r dot1xRecord) {
	if d.early {
		d.pending = append(d.pending, r)
		return
	}
	d.aaa.Account(r)
}

// ---------------------------------------------------------------- time

// step runs the timers of a port.
func (d *dot1xRuntime) step(p *dot1xPortRT, now time.Time) {
	if p.conf.Control != dot1xAuto || !p.link.Up || !p.errdis.IsZero() {
		return
	}
	if p.probing && !now.Before(p.probeAt) {
		if p.probes > orInt(p.conf.MaxReauthReq, dot1xMaxReauthReq) {
			p.probing, p.silent = false, true
			if macsecEAP(d.cfg, p.name) {
				// the frames of a host that still encrypts are refused before anybody
				// notices the host: go on asking
				p.probing, p.probes, p.probeAt = true, 0, now.Add(time.Duration(orInt(p.conf.Restart, dot1xRestart))*time.Second)
			}
		} else {
			p.probeID++
			d.sendIdentity(p, paeGroup, p.probeID)
			p.probes++
			p.probeAt = now.Add(p.tx())
		}
	}
	for _, s := range d.sorted(p) {
		if p.hosts[s.mac] == s { // another host's step may have ended it
			d.stepHost(s, now)
		}
	}
}

func (d *dot1xRuntime) stepHost(s *dot1xSession, now time.Time) {
	p := s.p
	switch s.state {
	case dsConnect:
		if now.Before(s.next) {
			return
		}
		if s.n > orInt(p.conf.MaxReauthReq, dot1xMaxReauthReq) {
			d.noResponse(s)
			return
		}
		s.n++
		s.next = now.Add(p.tx())
		d.sendIdentity(p, s.mac, s.eapID)
	case dsClient:
		if now.Before(s.next) {
			return
		}
		if s.n > orInt(p.conf.MaxReq, dot1xMaxReq) {
			d.noResponse(s)
			return
		}
		s.n++
		s.next = now.Add(time.Duration(orInt(p.conf.SuppTimeout, dot1xSuppTimeout)) * time.Second)
		d.send(p, s.mac, s.req)
	case dsHeld:
		if !now.Before(s.next) {
			d.begin(s, 0)
		}
	case dsAuthorized:
		update, _ := d.aaa.Update()
		switch {
		case !s.again.IsZero():
			if !now.Before(s.again) {
				d.begin(s, 0)
			}
		case d.macsecKeyless(s):
			d.reauthenticate(s)
		case !s.reauthAt.IsZero() && !now.Before(s.reauthAt):
			if !s.reauth {
				d.end(s, radTermSessTimeout)
				return
			}
			s.reauthAt = time.Time{}
			d.reauthenticate(s)
		case s.idle > 0 && now.Sub(s.active) >= s.idle:
			d.end(s, radTermIdleTimeout)
		case !s.probe.IsZero() && !now.Before(s.probe):
			s.probe = time.Time{}
			s.radius, s.server = nil, "" // any server will do
			if s.ask.User == "" {        // a session from before a restart
				s.ask.User = strings.ToLower(dot1xMACText(s.mac, ""))
			}
			d.question(s, s.ask)
			s.probing = true
		case s.acct != "" && update > 0 && now.Sub(s.interim) >= time.Duration(update)*time.Minute:
			d.account(s, radAcctInterim, 0)
		}
	}
}

// reauthenticate runs the method again that authorized the host; it stays authorized
// until the result is known.
func (d *dot1xRuntime) reauthenticate(s *dot1xSession) {
	i := 0
	if s.special == "" {
		i = max(0, slices.Index(s.methods, s.method))
	}
	d.begin(s, i)
}

package main

// The MACsec runtime: per port the key agreement (mka.go), the MACsec device beside the
// port, the classifiers that lead the traffic through it (macsec_bpf.go), and what "show
// macsec" and "show mka" tell. One goroutine drives everything; EAPOL frames come in from
// the ports' sockets. All of it under one lock.
//
// The order that keeps a port closed: the port's map entry says "nothing unencrypted"
// before the programs go on, and the port is not brought up by the layer 2 unit before
// they are on (macsecHeld). When the daemon stops, programs and maps stay.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const macsecAlias = "bgprouter:macsec" // owner mark of the devices

type macsecNames struct{ Outer, Inner, Crypt string }

// macsecDevices names the three devices of a port; interface names have 15 characters.
func macsecDevices(port string) macsecNames {
	if len(port) > 12 {
		h := fnv.New32a()
		h.Write([]byte(port))
		port = fmt.Sprintf("%08x", h.Sum32())
	}
	return macsecNames{"mo-" + port, "mi-" + port, "ms-" + port}
}

// macsecBackend is the kernel (macsec_linux.go), or the tests' model of it.
type macsecBackend interface {
	Link(port string) dot1xLink
	// Setup makes the pair of a port, and removes the MACsec device of an earlier use
	Setup(n macsecNames) error
	Remove(n macsecNames)
	// Clean removes the devices of an earlier run
	Clean()
	// SecY makes the MACsec device when the key agreement asks for a cipher suite
	SecY(n macsecNames, sci macsecSCI, window int) macsecDev
	Listen(port string, fn func(dst, src [6]byte, pdu []byte)) (io.Closer, error)
	Send(port string, pdu []byte) error
	Close()
}

type macsecDev interface {
	macsecSecY // Open is not used
	SetWindow(n int) error
	State() (macsecDevState, bool)
}

type macsecPortRT struct {
	rt     *macsecRuntime
	name   string
	names  macsecNames
	conf   MACsecPort
	idx    int
	mac    [6]byte
	up     bool
	ready  bool // devices made
	outer  int
	mka    *mkaPort
	dev    macsecDev
	lis    io.Closer
	err    string
	warn   string
	wait   string // keys from 802.1X: why there is none
	opened bool
	askAt  time.Time // keys from 802.1X: when to ask for another login at the earliest
	raised int       // the interface index it was brought up with
	made   int       // counts the MACsec devices it had
	// counters of devices that are gone: a new cipher suite needs a new one
	past MACsecCounters
}

// macsecView is what others may read without the lock.
type macsecView struct {
	must   map[string]bool // ports that must be secure
	gated  map[string]int  // port -> interface index the programs are on
	ports  map[string]bool
	reason map[string]string
}

type macsecRuntime struct {
	mu    sync.Mutex
	open  func() (macsecBackend, error)
	tcs   func() (tcBackend, error)
	now   func() time.Time
	raise func(port string) error
	lower func(port string) error
	// logins is what port access control published last: keys from 802.1X
	logins func() *dot1xView
	seen   *dot1xView
	// relogin asks the hosts of a port to log in again
	relogin func(port string)
	be      macsecBackend
	tc      tcBackend
	cfg     *Config
	ports   map[string]*macsecPortRT
	at      [5]tcPorts
	table   tcTable
	err     string
	ip      *macsecIP // nil in tests that have no kernel
	late    macsecLate
	next    time.Time // of the slow part of a tick
	stop    chan struct{}
	done    chan struct{}
	view    atomic.Pointer[macsecView]
}

var macsecRT = newMACsecRuntime(openMACsecBackend, openTCBackend)

func newMACsecRuntime(open func() (macsecBackend, error), tcs func() (tcBackend, error)) *macsecRuntime {
	m := &macsecRuntime{open: open, tcs: tcs, now: time.Now, ports: map[string]*macsecPortRT{},
		raise: func(p string) error { return errDisabled.raise(p) }, lower: func(p string) error { return setLinkState(p, false) }, logins: func() *dot1xView { return dot1xRT.view.Load() },
		relogin: func(p string) {
			go func() { // never one runtime's lock inside the other's
				if _, err := dot1xRT.clear(p, "", true); err != nil {
					slog.Debug("macsec: another login", "interface", p, "err", err)
				}
			}()
		}}
	for i := range m.at {
		m.at[i].prog = i
	}
	m.table.m = msMapPort
	m.view.Store(&macsecView{})
	return m
}

// macsecHeld adds the ports that must be secure and are open yet to those the layer 2 unit
// keeps down (dot1xHeld).
func macsecHeld(c *Config, index func(string) int, held map[string]bool) map[string]bool {
	v := macsecRT.view.Load()
	for _, p := range macsecPorts(c) {
		if c.MACsec.port(p).Access == macsecShould {
			continue
		}
		if idx := index(p); idx != 0 && v.gated[p] != idx {
			if held == nil {
				held = map[string]bool{}
			}
			held[p] = true
		}
	}
	return held
}

// mayUp answers the registry of err-disabled ports like dot1xRuntime.mayUp.
func (m *macsecRuntime) mayUp(name string, index int) bool {
	v := m.view.Load()
	return !v.must[name] || v.gated[name] == index
}

// configure takes a configuration over. Ports whose lines did not change keep their link.
func (m *macsecRuntime) configure(c *Config) error {
	defer m.late.ipw.flush() // routes that are written from here on have the MTU
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = c
	names := macsecPorts(c)
	for n, p := range m.ports {
		if !slices.Contains(names, n) {
			m.drop(p)
		}
	}
	for _, n := range names {
		p := m.ports[n]
		if p == nil {
			p = &macsecPortRT{rt: m, name: n, names: macsecDevices(n)}
			m.ports[n] = p
		}
		p.conf = *c.MACsec.port(n)
	}
	if len(names) == 0 {
		if m.tc != nil {
			m.sync()
		}
		m.ipMTU()
		m.publish()
		return nil
	}
	m.publish() // the ports are to be closed: nobody may raise them from here on
	if err := m.load(); err != nil {
		m.err = err.Error()
		m.publish()
		return err
	}
	m.err = ""
	m.sync()
	m.step(true)
	return nil
}

// load opens the kernel. The classifiers come first: they keep the ports closed also when
// the kernel has no MACsec. Without them the ports that must be secure are taken down.
func (m *macsecRuntime) load() error {
	if m.tc == nil {
		tc, err := m.tcs()
		if err == nil {
			if err = tc.Load(macsecMaps, macsecProgs); err != nil {
				tc.Close()
			}
		}
		if err != nil {
			for n, p := range m.ports {
				if p.conf.Access != macsecShould {
					p.raised = 0
					if e := m.lower(n); e != nil {
						slog.Debug("macsec: link", "interface", n, "err", e)
					}
				}
			}
			return err
		}
		keep := map[string]bool{}
		for n := range m.ports {
			keep[n] = true
		}
		for i := range macsecProgs {
			tc.Sweep(i, keep)
		}
		m.tc = lateTC{tc, &m.late.attached}
	}
	if m.be == nil {
		be, err := m.open()
		if err != nil {
			m.sync()
			return err
		}
		be.Clean()
		m.be = be
	}
	return nil
}

func (m *macsecRuntime) drop(p *macsecPortRT) {
	if p.lis != nil {
		p.lis.Close()
	}
	if m.be != nil {
		m.be.Remove(p.names)
	}
	delete(m.ports, p.name)
}

// ---------------------------------------------------------------- classifiers

func (m *macsecRuntime) flags(p *macsecPortRT) (f uint32) {
	if p.conf.Access != macsecShould {
		f = msFlagMust
	}
	if p.opened {
		f |= msFlagOpen
	}
	return f
}

// sync brings the map and the programs to what the ports need: the map first, so that a
// program never finds a port without its entry.
func (m *macsecRuntime) sync() {
	key := func(i int) string { return string(nlU32(uint32(i))) }
	want := map[string][]byte{}
	on := [5]map[string]bool{}
	for i := range on {
		on[i] = map[string]bool{}
	}
	counts := map[string]bool{}
	for _, p := range m.ports {
		p.idx = m.tc.Index(p.name)
		if p.idx == 0 {
			continue
		}
		outer, crypt := 0, 0
		if p.ready {
			outer, crypt = m.tc.Index(p.names.Outer), m.tc.Index(p.names.Crypt)
		}
		f := m.flags(p)
		if crypt == 0 {
			f &^= msFlagOpen
		}
		want[key(p.idx)] = msPortVal(f, crypt, outer)
		counts[key(p.idx)] = true
		on[msProgIn][p.name], on[msProgPass][p.name], on[msProgOut][p.name] = true, true, true
		if outer != 0 {
			want[key(outer)] = msPortVal(0, p.idx, 0)
			on[msProgEnc][p.names.Outer] = true
		}
		if crypt != 0 {
			want[key(crypt)] = msPortVal(0, p.idx, 0)
			on[msProgDec][p.names.Crypt] = true
		}
	}
	for k := range counts {
		if m.tc.Get(msMapCount, []byte(k)) == nil {
			_ = m.tc.Put(msMapCount, []byte(k), make([]byte, 16))
		}
	}
	bad := map[string]error{}
	for i := range m.at { // off first, while the entries are there
		off := map[string]bool{}
		for n := range m.at[i].index {
			if on[i][n] {
				off[n] = true
			}
		}
		m.at[i].sync(m.tc, off, false)
	}
	if err := m.table.sync(m.tc, want); err != nil {
		m.err = err.Error()
		return
	}
	for i := range m.at {
		for n, err := range m.at[i].sync(m.tc, on[i], true) {
			bad[n] = err
		}
	}
	for _, p := range m.ports {
		for _, n := range []string{p.name, p.names.Outer, p.names.Crypt} {
			if err := bad[n]; err != nil {
				p.fail("classifier on "+n, err)
			}
		}
	}
	m.publish()
	for _, p := range m.ports {
		if p.idx != 0 && p.idx != p.raised && m.at[msProgIn].index[p.name] == p.idx {
			p.raised = p.idx
			if m.cfg.ifaceShutdown(p.name) {
				continue
			}
			if l := m.cfg.L2.port(p.name); l != nil || p.conf.Access != macsecShould {
				if err := m.raise(p.name); err != nil {
					slog.Debug("macsec: link", "interface", p.name, "err", err)
				}
			}
		}
	}
}

// ipMTU gives the routed ports the smaller MTU for packets (macsec_mtu.go).
func (m *macsecRuntime) ipMTU() {
	if m.ip == nil {
		return
	}
	var ports []string
	for n := range m.ports {
		if macsecRouted(m.cfg, n) {
			ports = append(ports, n)
		}
	}
	be, ip := m.be, m.ip
	_ = m.late.ipw.do(struct{}{}, true, func() error {
		ip.sync(ports, func(n string) int { return int(be.Link(n).Changes) })
		return nil
	})
}

func (m *macsecRuntime) publish() {
	v := &macsecView{must: map[string]bool{}, gated: map[string]int{}, ports: map[string]bool{}}
	for n, p := range m.ports {
		v.ports[n] = true
		v.must[n] = p.conf.Access != macsecShould
		if p.idx != 0 && m.at[msProgIn].index[n] == p.idx && m.at[msProgOut].index[n] == p.idx {
			v.gated[n] = p.idx
		}
	}
	m.view.Store(v)
}

// macsecRefuses tells whether a frame a packet socket saw on a port must be ignored:
// sockets that take every protocol see it before the classifiers refuse it. mark is the
// frame's, which the programs set on what was decrypted.
func macsecRefuses(port string, mark uint32) bool {
	return mark != msMark && macsecRT.view.Load().must[port]
}

func (p *macsecPortRT) fail(what string, err error) {
	s := what + ": " + err.Error()
	if p.err != s {
		slog.Warn("macsec", "interface", p.name, "err", s)
	}
	p.err = s
}

// ---------------------------------------------------------------- a port

// macsecPortSecY is the device as the key agreement sees it: every change that matters to
// the classifiers goes to them at once.
type macsecPortSecY struct {
	macsecDev
	p *macsecPortRT
}

func (s macsecPortSecY) Suite(suite uint64, encrypt bool) error {
	if st, ok := s.macsecDev.State(); ok {
		s.p.past = s.p.past.plus(st.Counters)
	}
	err := s.macsecDev.Suite(suite, encrypt)
	s.p.made++
	s.p.rt.sync()
	return err
}

// PN is asked for every few seconds: the hellos do not wait for it.
func (s macsecPortSecY) PN(an byte) (uint64, error) {
	st, ok := s.p.state()
	if !ok {
		return 0, errNotYet
	}
	return st.pn(an), nil
}

func (s macsecPortSecY) Open(open bool) error {
	s.p.opened = open
	s.p.rt.sync()
	return nil
}

func (a MACsecCounters) plus(b MACsecCounters) MACsecCounters {
	a.OutEncrypted += b.OutEncrypted
	a.OutOctets += b.OutOctets
	a.OutTooLong += b.OutTooLong
	a.InOK += b.InOK
	a.InOctets += b.InOctets
	a.InNotValid += b.InNotValid
	a.InLate += b.InLate
	a.InNoTag += b.InNoTag
	a.InBadTag += b.InBadTag
	a.InUnknownSCI += b.InUnknownSCI
	a.InNoKey += b.InNoKey
	return a
}

// follow keeps a port's devices, socket and key agreement in step with its interface.
func (m *macsecRuntime) follow(p *macsecPortRT) {
	idx := m.tc.Index(p.name)
	if idx == 0 {
		if p.mka != nil {
			p.close()
		}
		p.ready = false
		p.fail("port", errNoIface)
		return
	}
	link, ok := m.late.links.ask(p.name, func() dot1xLink { return m.be.Link(p.name) })
	if !ok {
		return // the kernel has not said yet
	}
	if p.mka != nil && (link.MAC != p.mac || p.idx != idx || m.tc.Index(p.names.Outer) == 0) {
		p.close() // another device, or another address: a new identity
		p.ready = false
	}
	if !p.ready {
		if err := m.be.Setup(p.names); err != nil {
			p.fail("devices", err)
			return
		}
		p.ready, p.err = true, ""
		m.sync()
	}
	if p.mka == nil {
		lis, err := m.be.Listen(p.name, func(dst, src [6]byte, pdu []byte) {
			if len(pdu) < 2 || pdu[1] != eapolMKA {
				return
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.ports[p.name] == p && p.mka != nil && p.up {
				p.mka.receive(pdu, dst, src, m.now())
			}
		})
		if err != nil {
			p.fail("socket", err)
			return
		}
		p.lis, p.mac, p.idx, p.up = lis, link.MAC, idx, false
		var sci macsecSCI
		copy(sci[:], link.MAC[:])
		sci[7] = 1
		p.dev = m.be.SecY(p.names, sci, p.conf.Window)
		p.mka = newMKAPort(p.name, link.MAC, mkaPolicy{Suite: macsecGCM128}, macsecPortSecY{p.dev, p}, func(b []byte) error { return m.be.Send(p.name, b) })
		p.mka.log = slog.Info
	}
	if link.Up != p.up {
		p.up = link.Up
		p.mka.reset(m.now())
	}
	if err := p.dev.SetWindow(p.conf.Window); err != nil {
		p.fail("replay window", err)
	}
	p.keys(m.cfg, m.now())
}

// keys gives the key agreement the policy and the keys that are valid now.
func (p *macsecPortRT) keys(c *Config, now time.Time) {
	ms := c.MACsec
	p.mka.policy = ms.policy(p.conf.Policy).resolve()
	cas := ms.chain(p.conf.KeyChain).valid(now, false)
	cas = append(cas, ms.chain(p.conf.Fallback).valid(now, true)...)
	waiting := ""
	if macsecEAP(c, p.name) {
		cas, waiting = p.eapKeys(now)
	}
	if !p.up {
		cas = nil
	}
	p.mka.setKeys(cas, now)
	p.wait = waiting
	w := macsecWarnings(c, now)[p.name]
	if w != p.warn && w != "" {
		slog.Warn("macsec: "+w, "interface", p.name)
	}
	p.warn = w
}

func (p *macsecPortRT) close() {
	if p.lis != nil {
		p.lis.Close()
	}
	p.mka.setKeys(nil, p.rt.now())
	p.mka, p.lis, p.dev, p.opened = nil, nil, nil, false
	p.made++
}

// step is one pass over the ports; slow includes what needs to look at the kernel.
func (m *macsecRuntime) step(slow bool) {
	if m.be == nil || m.tc == nil {
		return
	}
	if slow {
		for _, n := range slices.Sorted(maps.Keys(m.ports)) {
			m.follow(m.ports[n])
		}
		m.sync()
		m.ipMTU()
	}
	fresh := false // a login gave a key, or ended: at once
	if v := m.logins(); v != m.seen {
		m.seen, fresh = v, true
	}
	for _, n := range slices.Sorted(maps.Keys(m.ports)) {
		if p := m.ports[n]; p.mka != nil && p.up {
			if fresh && macsecEAP(m.cfg, n) {
				p.keys(m.cfg, m.now())
			}
			p.mka.tick(m.now())
			if p.unusedKey(m.now()) {
				slog.Info("macsec: the host does not use the key of its login, asking for another", "interface", n)
				m.relogin(n)
			}
		}
	}
}

func (m *macsecRuntime) start() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stop != nil {
		return
	}
	stop, done := make(chan struct{}), make(chan struct{})
	m.stop, m.done = stop, done
	go func() {
		defer close(done)
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				m.tick()
			}
		}
	}()
}

func (m *macsecRuntime) tick() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	slow := !now.Before(m.next)
	if slow {
		m.next = now.Add(time.Second)
		if len(m.ports) > 0 && (m.be == nil || m.tc == nil) { // the kernel refused: again
			if err := m.load(); err != nil {
				return
			}
			m.err = ""
		}
	}
	m.step(slow)
}

// shutdown ends the runtime. When the router stops the ports stay closed: the programs
// stay on, with "not secured" in their map.
func (m *macsecRuntime) shutdown(keep bool) {
	m.mu.Lock()
	stop, done := m.stop, m.done
	m.stop, m.done = nil, nil
	m.mu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.ports {
		if p.mka != nil {
			p.close()
		}
	}
	if keep && m.tc != nil {
		m.sync()
		for _, p := range m.ports {
			m.be.Remove(p.names)
		}
		m.ports = map[string]*macsecPortRT{}
	} else {
		for _, p := range m.ports {
			m.drop(p)
		}
		if m.tc != nil {
			m.sync()
		}
	}
	if m.ip != nil { // a port that stays closed needs none, and the next run sets it again
		m.late.ipw.flush()
		if keep { // the routes stay as they are
			m.ip.changed = func(map[int]bool) {}
		}
		ip := m.ip
		_ = m.late.ipw.do(struct{}{}, true, func() error { ip.sync(nil, nil); return nil })
		m.late.ipw.flush()
	}
	m.publish()
	if m.be != nil {
		m.be.Close()
	}
	if m.tc != nil {
		m.tc.Close()
	}
	m.be, m.tc, m.err = nil, nil, ""
	for i := range m.at {
		m.at[i].index = nil
	}
	m.table.have = nil
}

// ---------------------------------------------------------------- status

type MKAPeerStatus struct {
	SCI       string `json:"sci"`
	MAC       string `json:"mac"`
	MI        string `json:"member_id"`
	MN        uint32 `json:"message_number"`
	Live      bool   `json:"live"`
	Priority  int    `json:"key_server_priority"`
	KeyServer bool   `json:"key_server"`
}

type MKASession struct {
	Interface string          `json:"interface"`
	CKN       string          `json:"ckn"`
	Source    string          `json:"source"` // pre-shared, fallback, 802.1X
	MI        string          `json:"member_id"`
	MN        uint32          `json:"message_number"`
	KeyServer bool            `json:"key_server"`
	Secured   bool            `json:"secured"` // the SAK in use came through this key
	Status    string          `json:"status"`  // Secured, Standby, Init
	Peers     []MKAPeerStatus `json:"peers"`
}

type MACsecStatus struct {
	Interface  string         `json:"interface"`
	SCI        string         `json:"sci,omitempty"`
	Secured    bool           `json:"secured"`
	Since      *time.Time     `json:"since,omitempty"`
	Access     string         `json:"access_control"`
	Cipher     string         `json:"cipher,omitempty"`
	Window     int            `json:"replay_window"`
	Policy     string         `json:"mka_policy,omitempty"`
	KeyChain   string         `json:"key_chain,omitempty"`
	Fallback   string         `json:"fallback_key_chain,omitempty"`
	AN         int            `json:"an"`
	KeyID      string         `json:"key_id,omitempty"`
	KeyCreated *time.Time     `json:"key_since,omitempty"`
	NextPN     uint32         `json:"next_packet_number,omitempty"`
	Peers      []string       `json:"receive_channels"`
	Problem    string         `json:"problem,omitempty"`
	Counters   MACsecCounters `json:"counters"`
	MKA        mkaStats       `json:"mka_counters"`
	Sessions   []MKASession   `json:"sessions"`
}

type MACsecReport struct {
	Error string         `json:"error,omitempty"`
	Ports []MACsecStatus `json:"ports"`
}

func (m *macsecRuntime) status() MACsecReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := MACsecReport{Error: m.err, Ports: []MACsecStatus{}}
	for _, n := range slices.Sorted(maps.Keys(m.ports)) {
		out.Ports = append(out.Ports, m.ports[n].status())
	}
	return out
}

func (p *macsecPortRT) status() MACsecStatus {
	st := MACsecStatus{Interface: p.name, Access: orStr(p.conf.Access, macsecMust), Window: p.conf.Window, Policy: p.conf.Policy,
		KeyChain: p.conf.KeyChain, Fallback: p.conf.Fallback, Peers: []string{}, Sessions: []MKASession{}, Counters: p.past}
	for _, s := range []string{p.err, p.warn} {
		if s != "" && st.Problem == "" {
			st.Problem = s
		}
	}
	if p.idx != 0 && p.rt.tc != nil {
		if b := p.rt.tc.Get(msMapCount, nlU32(uint32(p.idx))); len(b) == 16 {
			st.Counters.RefusedPlainIn, st.Counters.RefusedPlainOut = binary.NativeEndian.Uint64(b), binary.NativeEndian.Uint64(b[8:])
		}
	}
	k := p.mka
	if k == nil {
		return st
	}
	if !p.up && st.Problem == "" {
		st.Problem = "the link is down"
	}
	if st.Problem == "" {
		st.Problem = orStr(p.wait, k.problem)
	}
	st.SCI, st.Secured, st.MKA = k.sci.String(), k.open, k.stats
	if k.open {
		t := k.since
		st.Since = &t
	}
	if l := k.latest; l != nil {
		t := l.born
		st.Cipher, st.AN, st.KeyID, st.KeyCreated = macsecSuiteName(l.suite), int(l.AN), fmt.Sprintf("%x", l.KI.bytes()), &t
		if d, ok := p.state(); ok {
			in, out := st.Counters.RefusedPlainIn, st.Counters.RefusedPlainOut
			st.Counters = p.past.plus(d.Counters)
			st.Counters.RefusedPlainIn, st.Counters.RefusedPlainOut = in, out
			st.NextPN = d.TX[l.AN]
		}
		for sci := range k.rx {
			st.Peers = append(st.Peers, sci.String())
		}
		slices.Sort(st.Peers)
	}
	for _, x := range k.parts {
		s := MKASession{Interface: p.name, CKN: fmt.Sprintf("%x", x.ca.CKN), Source: "pre-shared", MI: fmt.Sprintf("%x", x.mi[:]), MN: x.mn,
			KeyServer: x.isServer, Status: "Init", Peers: []MKAPeerStatus{}}
		switch {
		case x.ca.EAP:
			s.Source = "802.1X"
		case x.ca.Fallback:
			s.Source = "fallback"
		}
		if len(x.live()) > 0 {
			s.Status = "Standby"
		}
		if k.open && k.latest.part == x {
			s.Secured, s.Status = true, "Secured"
		}
		for _, o := range x.peers {
			s.Peers = append(s.Peers, MKAPeerStatus{SCI: o.sci.String(), MAC: guardMACText(o.mac), MI: fmt.Sprintf("%x", o.MI[:]), MN: o.MN,
				Live: o.live, Priority: int(o.priority), KeyServer: x.server == o})
		}
		slices.SortFunc(s.Peers, func(a, b MKAPeerStatus) int {
			if a.SCI < b.SCI {
				return -1
			}
			return 1
		})
		st.Sessions = append(st.Sessions, s)
	}
	return st
}

// clear starts the key agreement of a port, or of all, again.
func (m *macsecRuntime) clear(iface string) (n int, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, p := range m.ports {
		if (iface == "" || iface == name) && p.mka != nil {
			p.mka.reset(m.now())
			n++
		}
	}
	if n == 0 && iface != "" {
		return 0, fmt.Errorf("%s has no MACsec session", iface)
	}
	return n, nil
}

// ---------------------------------------------------------------- unit and API

func init() {
	macsecRT.ip = newMACsecIP()
	errDisabled.mayUp = func(name string) bool {
		i := sysfsIfindex(name)
		return dot1xRT.mayUp(name, i) && macsecRT.mayUp(name, i) && subscriberRT.mayUp(name, i)
	}
}

type macsecSpec struct {
	M     *MACsecConfig
	Ports []L2Port
	Shut  []string
	EAP   []string // ports with keys from 802.1X
}

func (r *Router) macsecUnit() *unit {
	u := &unit{name: "macsec", class: classUpdate,
		spec: func(c *Config) any {
			names := macsecPorts(c)
			if len(names) == 0 {
				return nil
			}
			s := macsecSpec{M: c.MACsec, EAP: macsecEAPPorts(c)}
			for _, n := range names {
				if p := c.L2.port(n); p != nil {
					s.Ports = append(s.Ports, *p)
				}
				if c.ifaceShutdown(n) {
					s.Shut = append(s.Shut, n)
				}
			}
			return s
		},
		start: func(c *Config) error {
			macsecRT.setRoutesChanged(func(ifaces map[int]bool) {
				go func() { // the RIBs may be waiting for this change of configuration
					for _, m := range r.ribs() {
						m.InterfacesChanged(ifaces)
					}
				}()
			})
			// a kernel that cannot do it must not stop the router: the ports stay down
			if err := macsecRT.configure(c); err != nil {
				slog.Error("macsec: ports that must be secure are kept closed", "err", err)
			}
			macsecRT.start()
			r.onStop("macsec", func() { macsecRT.shutdown(r.target == nil || restarting.Load()) })
			return nil
		}}
	u.update = func(_, c *Config) error {
		if err := macsecRT.configure(c); err != nil {
			slog.Error("macsec: ports that must be secure are kept closed", "err", err)
		}
		return nil
	}
	return u
}

func (m *macsecRuntime) setRoutesChanged(fn func(map[int]bool)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ip != nil {
		m.late.ipw.flush()
		m.ip.changed = fn
	}
}

func registerMACsecAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/macsec", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(macsecRT.status())
	})
	mux.Handle("POST /api/macsec/clear", localOnly(func(w http.ResponseWriter, req *http.Request) {
		n, err := macsecRT.clear(req.URL.Query().Get("interface"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"cleared": n})
	}))
}

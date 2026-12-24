package main

// The port mapping engine: one table of mappings for every protocol, the policy, and
// the nftables rules. A request names its sender (pmPeer); nothing in the interface
// takes another inside address, so no protocol can open a port to another host.
//
// The rules are in a table of their own, "ip bgprouter_portmap", so that a reload of
// the firewall does not touch them. Its NAT chains come after those of the static
// translations (which win) and before the dynamic source NAT, so that a mapped host
// also leaves by its mapped port. The accept rules are in table inet bgprouter
// (pmForward), which every reload replaces; keep writes the mappings into the new one.
// All elements have timeouts: the kernel ends a lease even when the daemon is gone.
//
// Lock order: op (one change at a time), fwMu, mu.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const pmTable = "bgprouter_portmap"

var pmUUIDRE = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// pmStateFile keeps the mappings over a restart; tests replace it.
var pmStateFile = "/var/lib/bgprouter/port-mappings.json"

// Why a request is refused. The protocols translate these into their own codes.
var (
	errPMDenied    = errors.New("the access list denies it")
	errPMRange     = errors.New("the port is outside the permitted range")
	errPMConflict  = errors.New("another host has the port")
	errPMRouter    = errors.New("the router uses the port itself")
	errPMHostLimit = errors.New("the host has its limit of mappings")
	errPMFull      = errors.New("the limit of mappings is reached")
	errPMNoAddress = errors.New("there is no outside address")
	errPMNonce     = errors.New("the mapping belongs to another PCP client")
	errPMMissing   = errors.New("no such mapping")
	errPMOff       = errors.New("port mapping is off here")
	errPMKernel    = errors.New("the kernel refused the rules")
	// portmap_cgn.go
	errPMShared  = errors.New("the uplink has no IPv4 address of its own: the provider translates (464XLAT or DS-Lite)")
	errPMBlocks  = errors.New("carrier-grade NAT shares the outside address, and the host has no ports of its own there")
	errPMNoBlock = errors.New("carrier-grade NAT has no address or port block left for the host")
	errPMForeign = errors.New("the port is not one of the host's own (carrier-grade NAT)")
)

// pmPeer is who sent a request: always the inside host of what it asks for.
type pmPeer struct {
	VRF   string
	Iface string
	Host  netip.Addr
}

// pmMapping is one mapping, or with an IPv6 host one opened port.
type pmMapping struct {
	VRF     string
	Iface   string
	Proto   uint8
	Host    netip.Addr
	Port    uint16 // inside
	Outside uint16 // the outside port; IPv6: the same as Port
	Remote  netip.Addr
	ID      uint16 // of an IPv6 pinhole, for UPnP
	Source  string // upnp, nat-pmp or pcp
	Nonce   string // PCP: 12 bytes
	Desc    string
	Created time.Time
	Expires time.Time
	Lease   time.Duration
	// Carrier-grade NAT (portmap_cgn.go)
	Ext    netip.Addr `json:"ext"` // the host's outside address; invalid: that of the outside interface
	Pool   string     `json:",omitempty"`
	Blocks bool       `json:",omitempty"` // the port is reserved in the pool's allocator
	held   uint64     // since which generation of it
}

func (m *pmMapping) v6() bool { return m.Host.Is6() }

// outside is the outside address, ext being the interface's.
func (m *pmMapping) outside(ext netip.Addr) netip.Addr {
	if m.Ext.IsValid() {
		return m.Ext
	}
	return ext
}

func pmInfo(what string, m *pmMapping) { slog.Info(what, m.logArgs(netip.Addr{})...) }

func (m *pmMapping) logArgs(ext netip.Addr) []any {
	a := []any{"host", m.Host.String(), "port", m.Port, "protocol", pmProtoName(m.Proto), "by", m.Source, "interface", m.Iface}
	if !m.v6() {
		a = append(a, "outside_port", m.Outside)
		if ext = m.outside(ext); ext.IsValid() {
			a = append(a, "outside", ext.String())
		}
	}
	if m.Remote.IsValid() {
		a = append(a, "remote", m.Remote.String())
	}
	if m.VRF != "" {
		a = append(a, "vrf", m.VRF)
	}
	if m.Desc != "" {
		a = append(a, "description", m.Desc)
	}
	return a
}

// pmOutside is the outside of one routing table now.
type pmOutside struct {
	plan   pmRealmPlan
	idx    int // names its maps
	Iface  string
	Addr   netip.Addr // invalid: there is none now
	last   netip.Addr // the last one there was
	Shared bool       // the provider translates: there will be none
	Epoch  time.Time  // when the clients' view of the mappings last became invalid
}

type pmEngine struct {
	op     sync.Mutex
	saveMu sync.Mutex // one writer of the file; taken before mu

	mu       sync.Mutex
	set      *pmSettings
	out      map[string]*pmOutside // by VRF
	maps     []*pmMapping
	uuid     string
	nextID   uint16
	table    string // the table's definition in the kernel
	sets     bool   // the firewall in the kernel has the sets
	pinholes bool   // and those for IPv6
	dirty    bool   // the file is older than the table
	changes  uint64
	stats    pmCounters
	refused  map[string]time.Time // last log line per host

	now     func() time.Time
	cgn     *cgnEngine
	sockets func() (map[pmPortKey]bool, error) // ports in use on the router
	notify  func(vrf string, reset bool)       // the mappings or the outside address changed
	file    string
}

type pmCounters struct {
	Granted uint64 `json:"granted"`
	Renewed uint64 `json:"renewed"`
	Refused uint64 `json:"refused"`
	Expired uint64 `json:"expired"`
	Deleted uint64 `json:"deleted"`
}

func newPMEngine() *pmEngine {
	return &pmEngine{out: map[string]*pmOutside{}, refused: map[string]time.Time{}, now: time.Now, cgn: cgn,
		sockets: pmSocketPorts, notify: func(string, bool) {}, nextID: uint16(rand.UintN(65536))}
}

// portMaps is the router's engine; the firewall loader asks it too.
var portMaps = newPMEngine()

// pmSocketPorts lists the ports of the router's sockets: TCP listeners and UDP
// sockets that are not connected.
func pmSocketPorts() (map[pmPortKey]bool, error) {
	es, err := socketsFn()
	if err != nil {
		return nil, err
	}
	out := map[pmPortKey]bool{}
	for _, e := range es {
		i := strings.LastIndexByte(e.Local, ':')
		port := atoi(e.Local[i+1:])
		switch {
		case port <= 0 || port > 65535:
		case strings.HasPrefix(e.Proto, "tcp") && e.State == "LISTEN":
			out[pmPortKey{6, uint16(port)}] = true
		case strings.HasPrefix(e.Proto, "udp") && e.State != "CONNECTED":
			out[pmPortKey{17, uint16(port)}] = true
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- configuration

// configure takes new settings (nil: off) and drops the mappings they do not allow.
func (e *pmEngine) configure(s *pmSettings) error {
	e.op.Lock()
	defer e.op.Unlock()
	e.mu.Lock()
	first := e.set == nil
	e.set = s
	if s == nil {
		n, gone := len(e.maps), e.maps
		e.maps, e.out, e.table, e.dirty = nil, map[string]*pmOutside{}, "", false
		e.mu.Unlock()
		if n > 0 {
			slog.Info("port mapping is off", "removed", n)
		}
		if e.file != "" {
			e.saveMu.Lock() // a save that has begun puts the file back
			_ = os.Remove(e.file)
			e.saveMu.Unlock()
		}
		err := e.clearKernel()
		e.release(gone)
		return err
	}
	now := e.now()
	for vrf := range e.out {
		if s.plan.realm(vrf) == nil {
			delete(e.out, vrf)
		}
	}
	for i, r := range s.plan.Realms {
		o := e.out[r.VRF]
		if o == nil {
			o = &pmOutside{Epoch: now}
			e.out[r.VRF] = o
		}
		o.plan, o.idx = r, i
		if !slices.Contains(slices.Concat(r.Out, r.Shared), o.Iface) { // the next look at the interfaces finds another
			o.Iface, o.Addr, o.Shared = "", netip.Addr{}, false
		}
	}
	if first {
		e.restore()
	}
	gone := e.dropLocked(e.disallowed)
	e.mu.Unlock()
	for _, m := range gone {
		slog.Info("port mapping removed: the configuration does not allow it any more", m.logArgs(netip.Addr{})...)
	}
	e.told(gone)
	e.holdNow()
	err := e.install()
	e.release(gone)
	return err
}

// disallowed tells whether the settings no longer permit a mapping. mu is held.
func (e *pmEngine) disallowed(m *pmMapping) bool {
	s := e.set
	r, o := s.plan.realm(m.VRF), e.out[m.VRF]
	if r == nil || o == nil || !slices.Contains(r.In, m.Iface) || !s.conf.speaks(m.Source) ||
		int(m.Outside) < s.conf.firstPort() || int(m.Outside) > s.conf.lastPort() || m.v6() && !s.conf.Pinholes {
		return true
	}
	if rest := time.Duration(s.conf.maxLease()) * time.Second; m.Expires.Sub(e.now()) > rest {
		m.Expires = e.now().Add(rest)
	}
	ext := o.last
	if m.v6() {
		ext = m.Host
	}
	iface := o.Iface
	if m.Ext.IsValid() {
		if ext != m.Ext {
			iface = ""
		}
		ext = m.Ext
	}
	if !ext.IsValid() {
		ext = netip.IPv4Unspecified()
	}
	if !s.permits(m.Host, ext, m.Proto, m.Outside) {
		return true
	}
	if m.v6() || o.Iface == "" {
		return !m.v6() && !m.Ext.IsValid() && s.router[pmPortKey{m.Proto, m.Outside}] != ""
	}
	return iface != "" && s.router[pmPortKey{m.Proto, m.Outside}] != "" || s.staticUses(iface, ext, m.Proto, m.Outside) != "" || s.misplaced(m, o)
}

// dropLocked removes the mappings that f names and returns them.
func (e *pmEngine) dropLocked(f func(*pmMapping) bool) []*pmMapping {
	var gone []*pmMapping
	e.maps = slices.DeleteFunc(e.maps, func(m *pmMapping) bool {
		if !f(m) {
			return false
		}
		gone = append(gone, m)
		return true
	})
	if len(gone) > 0 {
		e.dirty = true
		e.changes++
	}
	return gone
}

// told tells the clients of the tables whose mappings changed.
func (e *pmEngine) told(ms []*pmMapping) {
	seen := map[string]bool{}
	for _, m := range ms {
		if !seen[m.VRF] {
			seen[m.VRF] = true
			e.notify(m.VRF, false)
		}
	}
}

// pmTransition are the addresses of the router's end of DS-Lite and 464XLAT (RFC 7335):
// whoever has one is behind the provider's NAT.
var pmTransition = netip.MustParsePrefix("192.0.0.0/29")

// setOutside notes the outside interface and address of a table. Another address
// starts a new epoch: the clients must ask again, as they do when the router lost
// its state (RFC 6887 section 8.5).
func (e *pmEngine) setOutside(vrf, iface string, addr netip.Addr) error {
	e.op.Lock()
	defer e.op.Unlock()
	e.mu.Lock()
	o := e.out[vrf]
	shared := o != nil && slices.Contains(o.plan.Shared, iface) || pmTransition.Contains(addr)
	if shared {
		addr = netip.Addr{}
	}
	if o == nil || o.Iface == iface && o.Addr == addr && o.Shared == shared {
		e.mu.Unlock()
		return nil
	}
	reset := addr.IsValid() && o.last.IsValid() && addr != o.last
	was := o.Addr
	o.Iface, o.Addr, o.Shared = iface, addr, shared
	if addr.IsValid() {
		o.last = addr
	}
	if reset {
		o.Epoch = e.now()
	}
	e.dirty = true
	gone := e.dropLocked(func(m *pmMapping) bool { return m.VRF == vrf && addr.IsValid() && e.disallowed(m) })
	e.mu.Unlock()
	for _, m := range gone {
		slog.Info("port mapping removed: the port is taken on the new outside address", m.logArgs(addr)...)
	}
	slog.Info("port mapping: outside address", "vrf", orStr(vrf, "default"), "interface", iface, "address", addr, "was", was)
	if shared {
		slog.Warn("port mapping: requests for IPv4 ports are refused", "vrf", orStr(vrf, "default"), "interface", iface, "reason", errPMShared)
	}
	err := e.install()
	e.release(gone)
	e.notify(vrf, reset)
	return err
}

// outside is the outside interface, address and epoch age of a table.
func (e *pmEngine) outside(vrf string) (o pmOutside, seconds uint32, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.out[vrf]
	if p == nil {
		return pmOutside{}, 0, false
	}
	return *p, uint32(max(0, e.now().Sub(p.Epoch)/time.Second)), true
}

// ---------------------------------------------------------------- requests

// pmRequest asks for a mapping to the host that sends it.
type pmRequest struct {
	Proto   uint8
	Port    uint16 // inside port
	Outside uint16 // wanted outside port; 0: any
	// Exact: that outside port or none (UPnP, PCP PREFER_FAILURE). Otherwise the
	// router may give another one, and gives the one the host already has.
	Exact  bool
	Lease  time.Duration // 0: the longest
	Source string
	Nonce  string
	Desc   string
	Remote netip.Addr // IPv6, UPnP: only this remote host
}

// request grants or renews a mapping.
func (e *pmEngine) request(p pmPeer, r pmRequest) (pmMapping, error) {
	e.op.Lock()
	defer e.op.Unlock()
	busy, err := e.sockets()
	if err != nil {
		busy = nil // the configured services are known without it
		slog.Debug("port mapping: cannot list the router's sockets", "err", err)
	}
	refuse := func(err error) (pmMapping, error) {
		e.mu.Lock()
		e.stats.Refused++
		e.noteRefusal(p, r, err)
		e.mu.Unlock()
		return pmMapping{}, err
	}
	// the maps, the settings and the outside change only under op: reading them needs no
	// mu, which the allocator of port blocks must not be called with
	before := e.maps
	maps := make([]*pmMapping, len(before)) // copies, to go back to when the kernel refuses
	for i, m := range before {
		c := *m
		maps[i] = &c
	}
	g := pmGrant{e: e, maps: maps, busy: busy}
	m, err := g.grant(p, r)
	if err != nil {
		e.release(g.fresh)
		return refuse(err)
	}
	out := *m
	out.Ext = m.outside(g.at.Addr)
	e.mu.Lock()
	e.maps = g.maps
	e.mu.Unlock()
	if err := e.install(); err != nil {
		slog.Error("port mapping: rules not loaded", "err", err)
		e.mu.Lock()
		e.maps = before
		e.stats.Refused++
		e.mu.Unlock()
		e.release(g.fresh)
		return pmMapping{}, errPMKernel
	}
	e.mu.Lock()
	e.dirty = true
	if g.created {
		e.changes++
		e.stats.Granted++
	} else {
		e.stats.Renewed++
	}
	e.mu.Unlock()
	if g.created {
		slog.Info("port mapping opened", append(out.logArgs(netip.Addr{}), "seconds", int(out.Lease/time.Second))...)
		e.notify(p.VRF, false)
	}
	return out, nil
}

// noteRefusal logs a refusal, once in ten seconds for each host.
func (e *pmEngine) noteRefusal(p pmPeer, r pmRequest, err error) {
	now := e.now()
	k := p.VRF + " " + p.Host.String()
	if t, ok := e.refused[k]; ok && now.Sub(t) < 10*time.Second {
		return
	}
	if len(e.refused) > 1000 {
		clear(e.refused)
	}
	e.refused[k] = now
	slog.Warn("port mapping refused", "host", p.Host.String(), "port", r.Port, "outside_port", r.Outside, "protocol", pmProtoName(r.Proto),
		"by", r.Source, "interface", p.Iface, "reason", err)
}

// pmGrant is one request being decided. Nothing is changed but maps, and the reservation of a
// port in the allocator, which fresh names.
type pmGrant struct {
	e       *pmEngine
	maps    []*pmMapping
	busy    map[pmPortKey]bool
	at      pmAt
	created bool
	fresh   []*pmMapping
}

// grant decides about a request. op is held, mu is not.
func (g *pmGrant) grant(p pmPeer, r pmRequest) (m *pmMapping, err error) {
	e := g.e
	s, o := e.set, e.out[p.VRF]
	if s == nil || o == nil || !slices.Contains(o.plan.In, p.Iface) || !s.conf.speaks(r.Source) {
		return nil, errPMOff
	}
	v6 := p.Host.Is6()
	if v6 && !s.conf.Pinholes {
		return nil, errPMOff
	}
	if r.Proto != 6 && r.Proto != 17 || r.Port == 0 || !p.Host.IsValid() {
		return nil, errPMDenied
	}
	if g.at, err = e.place(p); err != nil {
		return nil, err
	}
	mine := func(x *pmMapping) bool {
		return x.VRF == p.VRF && x.Host == p.Host && x.Proto == r.Proto && x.Port == r.Port && x.Remote == r.Remote
	}
	i := slices.IndexFunc(g.maps, func(x *pmMapping) bool { return mine(x) && (!r.Exact || v6 || x.Outside == r.Outside) })
	if i < 0 && r.Nonce != "" { // a client may hold one mapping for a port, whatever outside port it wants
		i = slices.IndexFunc(g.maps, mine)
	}
	if i >= 0 {
		m = g.maps[i]
		if r.Nonce != "" && m.Nonce != "" && m.Nonce != r.Nonce {
			return nil, errPMNonce
		}
		if r.Exact && !v6 && m.Outside != r.Outside {
			return nil, errPMConflict
		}
	} else {
		m = &pmMapping{VRF: p.VRF, Proto: r.Proto, Host: p.Host, Port: r.Port, Outside: r.Port, Remote: r.Remote, Created: e.now()}
		if g.at.Pool != "" {
			m.Ext, m.Pool, m.Blocks = g.at.Addr, g.at.Pool, g.at.Blocks
		}
		if v6 {
			err = g.allowed(p, r.Proto, r.Port)
		} else {
			err = g.choose(p, r, m)
		}
		if err != nil {
			return nil, err
		}
		if j := g.index(p, r.Proto, m.Outside); !v6 && j >= 0 { // UPnP: the host moves its own mapping to another inside port
			if g.maps[j].Nonce != "" {
				return nil, errPMNonce
			}
			m.held = g.maps[j].held // the port stays reserved
			g.maps = slices.Delete(g.maps, j, j+1)
		}
		host, total := 0, 0
		for _, x := range g.maps {
			if x.v6() == v6 {
				total++
			}
			if x.VRF == p.VRF && x.Host == p.Host {
				host++
			}
		}
		if host >= s.conf.hostLimit() {
			return nil, errPMHostLimit
		}
		if total >= s.conf.totalLimit() {
			return nil, errPMFull
		}
		m.ID = e.newID()
		g.maps = append(g.maps, m)
		g.created = true
	}
	longest := time.Duration(s.conf.maxLease()) * time.Second
	lease := r.Lease
	if lease <= 0 || lease > longest {
		lease = longest
	}
	m.Iface, m.Source, m.Lease = p.Iface, r.Source, lease
	m.Expires = e.now().Add(lease)
	if r.Nonce != "" {
		m.Nonce = r.Nonce
	}
	if r.Desc != "" || g.created {
		m.Desc = pmCleanText(r.Desc)
	}
	return m, nil
}

// index is the mapping that has an outside port of the host's outside address, or -1.
func (g *pmGrant) index(p pmPeer, proto uint8, port uint16) int {
	return slices.IndexFunc(g.maps, func(x *pmMapping) bool {
		return !x.v6() && x.VRF == p.VRF && x.Proto == proto && x.Outside == port && (x.Ext == g.at.Addr || !x.Ext.IsValid() && g.at.Pool == "")
	})
}

// allowed checks an outside port for a new mapping of the host.
func (g *pmGrant) allowed(p pmPeer, proto uint8, port uint16) error {
	s, at := g.e.set, g.at
	if int(port) < s.conf.firstPort() || int(port) > s.conf.lastPort() {
		return errPMRange
	}
	if !s.permits(p.Host, at.Addr, proto, port) {
		return errPMDenied
	}
	if p.Host.Is6() {
		return nil
	}
	if at.Hi > 0 && (int(port) < at.Lo || int(port) > at.Hi) {
		return errPMForeign
	}
	k := pmPortKey{proto, port}
	if at.Iface != "" && (s.router[k] != "" || g.busy[k]) {
		return errPMRouter
	}
	if s.staticUses(at.Iface, at.Addr, proto, port) != "" {
		return errPMConflict
	}
	if j := g.index(p, proto, port); j >= 0 && g.maps[j].Host != p.Host {
		return errPMConflict
	}
	return nil
}

// choose picks the outside port of a new mapping: the one asked for, else the inside
// port, else any that is free. With port blocks the allocator reserves it.
func (g *pmGrant) choose(p pmPeer, r pmRequest, m *pmMapping) error {
	free := func(port uint16) error {
		if err := g.allowed(p, r.Proto, port); err != nil {
			return err
		}
		if g.index(p, r.Proto, port) >= 0 { // its own, for another inside port
			return errPMConflict
		}
		return nil
	}
	want := []uint16{r.Outside, r.Port}
	if r.Exact {
		m.Outside, want = r.Outside, want[:1]
		if err := g.allowed(p, r.Proto, r.Outside); err != nil || g.index(p, r.Proto, r.Outside) >= 0 {
			return err // its own already, or nobody's to give
		}
	}
	if g.at.Blocks {
		port, held, err := g.e.cgn.mapPort(g.at.Pool, pmKey(p.Host), int(r.Proto), want, !r.Exact, free)
		if err != nil {
			return err
		}
		m.Outside, m.held = port, held
		g.fresh = append(g.fresh, m)
		return nil
	}
	if r.Exact {
		return nil
	}
	why := errPMDenied
	for _, port := range want {
		if port != 0 {
			if why = free(port); why == nil {
				m.Outside = port
				return nil
			}
		}
	}
	first, last := g.e.set.conf.firstPort(), g.e.set.conf.lastPort()
	if g.at.Hi > 0 {
		first, last = max(first, g.at.Lo), min(last, g.at.Hi)
	}
	n := last - first + 1
	if n <= 0 {
		return errPMRange
	}
	start := rand.IntN(n)
	denied := 0
	for i := range n {
		port := uint16(first + (start+i)%n)
		err := free(port)
		if err == nil {
			m.Outside = port
			return nil
		}
		if err == errPMDenied {
			denied++
		}
	}
	if denied == n {
		return errPMDenied
	}
	return errPMFull
}

func (e *pmEngine) newID() uint16 {
	for {
		e.nextID++
		if !slices.ContainsFunc(e.maps, func(m *pmMapping) bool { return m.ID == e.nextID }) {
			return e.nextID
		}
	}
}

// remove deletes the mappings of the host that match. It answers how many, and
// errPMNonce when one was another PCP client's.
func (e *pmEngine) remove(p pmPeer, nonce string, match func(*pmMapping) bool) (int, error) {
	e.op.Lock()
	defer e.op.Unlock()
	e.mu.Lock()
	foreign := false
	gone := e.dropLocked(func(m *pmMapping) bool {
		if m.VRF != p.VRF || m.Host != p.Host || !match(m) {
			return false
		}
		if m.Nonce != "" && m.Nonce != nonce {
			foreign = true
			return false
		}
		return true
	})
	e.stats.Deleted += uint64(len(gone))
	e.mu.Unlock()
	var err error
	if foreign {
		err = errPMNonce
	}
	if len(gone) == 0 {
		return 0, err
	}
	for _, m := range gone {
		slog.Info("port mapping closed by its host", m.logArgs(netip.Addr{})...)
	}
	if ierr := e.install(); ierr != nil {
		slog.Error("port mapping: rules not loaded", "err", ierr)
		err = errPMKernel
	}
	e.release(gone)
	e.told(gone)
	return len(gone), err
}

// of lists the mappings of a host.
func (e *pmEngine) of(p pmPeer) []pmMapping {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []pmMapping
	for _, m := range e.maps {
		if m.VRF == p.VRF && m.Host == p.Host {
			out = append(out, *m)
		}
	}
	return out
}

// opened tells which mapping lets a forwarded packet in, for "show firewall explain":
// with the inside address and port, as the filter sees it.
func (e *pmEngine) opened(k FWPacket) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, m := range e.maps {
		if m.Host == k.Dst && int(m.Proto) == k.Proto && int(m.Port) == k.DPort && (!m.Remote.IsValid() || m.Remote == k.Src) {
			return fmt.Sprintf("%s port %d of %s, opened by the host with %s", pmProtoName(m.Proto), m.Port, m.Host, m.Source)
		}
	}
	return ""
}

// clear removes mappings for the operator, with their connections.
func (e *pmEngine) clear(match func(*pmMapping) bool) (int, error) {
	e.op.Lock()
	defer e.op.Unlock()
	e.mu.Lock()
	gone := e.dropLocked(match)
	ext := map[string]netip.Addr{}
	for vrf, o := range e.out {
		ext[vrf] = o.Addr
	}
	e.mu.Unlock()
	if len(gone) == 0 {
		return 0, nil
	}
	err := e.install()
	e.release(gone)
	for _, m := range gone {
		slog.Info("port mapping cleared by the operator", m.logArgs(ext[m.VRF])...)
		f := anyFilter()
		f.Proto, f.DPort = int(m.Proto), m.Outside
		if m.v6() {
			f.Family, f.Dst = "ipv6", netip.PrefixFrom(m.Host, 128)
		} else if a := m.outside(ext[m.VRF]); a.IsValid() {
			f.Family, f.Dst, f.NAT = "ipv4", netip.PrefixFrom(a, 32), "dnat"
		} else {
			continue
		}
		if _, cerr := ctDeleteFn(f); cerr != nil {
			slog.Debug("port mapping: connections of a cleared mapping", "err", cerr)
		}
	}
	e.told(gone)
	return len(gone), err
}

// expire removes the mappings whose lease is over, and those of hosts that are no
// longer on their interface's subnets (onLink answers true when it cannot tell).
func (e *pmEngine) expire(onLink func(iface string, host netip.Addr) bool) {
	e.op.Lock()
	defer e.op.Unlock()
	now := e.now()
	e.mu.Lock()
	old := e.dropLocked(func(m *pmMapping) bool { return !now.Before(m.Expires) })
	moved := e.dropLocked(func(m *pmMapping) bool { return !onLink(m.Iface, m.Host) })
	e.stats.Expired += uint64(len(old))
	e.mu.Unlock()
	if lost := e.holdNow(); !lost && len(old)+len(moved) == 0 {
		return
	}
	for _, m := range old {
		slog.Info("port mapping expired", m.logArgs(netip.Addr{})...)
	}
	for _, m := range moved {
		slog.Info("port mapping removed: the host's address is not on the interface any more", m.logArgs(netip.Addr{})...)
	}
	if err := e.install(); err != nil {
		slog.Error("port mapping: rules not loaded", "err", err)
	}
	e.release(append(old, moved...))
	e.told(append(old, moved...))
}

// pmCleanText keeps the printable ASCII of a description, at most 64 characters. It is
// shown and logged; it never reaches a script.
func pmCleanText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= ' ' && r < 0x7f && b.Len() < 64 {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// ---------------------------------------------------------------- nftables

func pmMapName(idx int, proto, dir string) string { return fmt.Sprintf("t%d_%s_%s", idx, proto, dir) }

// definition is the table without its elements. mu is held.
func (e *pmEngine) definition() string {
	var decl, pre, post strings.Builder
	for _, r := range e.set.plan.Realms {
		o := e.out[r.VRF]
		if o == nil || !o.Addr.IsValid() || validIfname(o.Iface) != nil {
			continue
		}
		in, err := nftIfset(r.In)
		if err != nil {
			continue
		}
		hairpin := e.set.hairpin && r.VRF == ""
		for _, proto := range []string{"tcp", "udp"} {
			mi, mo := pmMapName(o.idx, proto, "in"), pmMapName(o.idx, proto, "out")
			for _, m := range []string{mi, mo} { // outside to inside, and back
				fmt.Fprintf(&decl, "  map %s { type ipv4_addr . inet_service : ipv4_addr . inet_service; flags timeout; }\n", m)
			}
			dnat := fmt.Sprintf("meta l4proto %s dnat ip to ip daddr . %s dport map @%s", proto, proto, mi)
			fmt.Fprintf(&pre, "    iifname %q %s\n", o.Iface, dnat)
			if hairpin {
				fmt.Fprintf(&pre, "    iifname %s %s\n", in, dnat)
			}
			fmt.Fprintf(&post, "    oifname %q meta l4proto %s snat ip to ip saddr . %s sport map @%s\n", o.Iface, proto, proto, mo)
		}
		if hairpin {
			fmt.Fprintf(&post, "    iifname %s oifname %s ct status dnat masquerade\n", in, in)
		}
	}
	if decl.Len() == 0 {
		return ""
	}
	return fmt.Sprintf("table ip %s {\n%s  chain prerouting {\n    type nat hook prerouting priority dstnat + 5; policy accept;\n%s  }\n"+
		"  chain postrouting {\n    type nat hook postrouting priority srcnat - 5; policy accept;\n%s  }\n}\n", pmTable, decl.String(), pre.String(), post.String())
}

// left is the timeout of an element: a little more than the lease, so that the daemon,
// when it runs, is the one that ends it.
func (e *pmEngine) left(m *pmMapping) string {
	return fmt.Sprintf("timeout %ds", int(max(0, m.Expires.Sub(e.now()))/time.Second)+3)
}

func addElements(b *strings.Builder, set string, el []string) {
	if len(el) > 0 {
		fmt.Fprintf(b, "add element %s { %s }\n", set, strings.Join(el, ", "))
	}
}

// natElements are the elements of the maps. mu is held.
func (e *pmEngine) natElements(flush bool) string {
	var b strings.Builder
	oneToOne := map[string]bool{} // hosts with an outside address of their own keep it for what they send
	for _, s := range e.set.static {
		if s.Proto == "" {
			oneToOne[s.VRF+" "+s.To] = true
		}
	}
	for _, r := range e.set.plan.Realms {
		o := e.out[r.VRF]
		if o == nil || !o.Addr.IsValid() {
			continue
		}
		for _, proto := range []uint8{6, 17} {
			var in, out []string
			seen := map[netip.AddrPort]bool{}
			for _, m := range e.maps {
				if m.v6() || m.VRF != r.VRF || m.Proto != proto {
					continue
				}
				in = append(in, fmt.Sprintf("%s . %d %s : %s . %d", m.outside(o.Addr), m.Outside, e.left(m), m.Host, m.Port))
				if k := netip.AddrPortFrom(m.Host, m.Port); !seen[k] && !oneToOne[r.VRF+" "+m.Host.String()] {
					seen[k] = true
					out = append(out, fmt.Sprintf("%s . %d %s : %s . %d", m.Host, m.Port, e.left(m), m.outside(o.Addr), m.Outside))
				}
			}
			for _, x := range []struct {
				dir string
				el  []string
			}{{"in", in}, {"out", out}} {
				name := "ip " + pmTable + " " + pmMapName(o.idx, pmProtoName(proto), x.dir)
				if flush {
					fmt.Fprintf(&b, "flush map %s\n", name)
				}
				addElements(&b, name, x.el)
			}
		}
	}
	return b.String()
}

// filterElements are the elements of the sets in table inet bgprouter. mu is held.
func (e *pmEngine) filterElements(flush bool) string {
	var v4, v6, v6r []string
	seen := map[string]bool{}
	for _, m := range e.maps {
		k := fmt.Sprintf("%s . %s . %d", m.Host, pmProtoName(m.Proto), m.Port)
		if m.Remote.IsValid() {
			k = m.Remote.String() + " . " + k
		}
		if seen[k] { // two outside ports to one inside port: the later lease counts
			continue
		}
		seen[k] = true
		last := m
		for _, x := range e.maps {
			if x.Host == m.Host && x.Proto == m.Proto && x.Port == m.Port && x.Remote == m.Remote && x.Expires.After(last.Expires) {
				last = x
			}
		}
		el := k + " " + e.left(last)
		switch {
		case !m.v6():
			v4 = append(v4, el)
		case m.Remote.IsValid():
			v6r = append(v6r, el)
		default:
			v6 = append(v6, el)
		}
	}
	var b strings.Builder
	put := func(set string, el []string) {
		if flush {
			fmt.Fprintf(&b, "flush set inet bgprouter %s\n", set)
		}
		addElements(&b, "inet bgprouter "+set, el)
	}
	put(pmSet4, v4)
	if e.pinholes {
		put(pmSet6, v6)
		put(pmSet6R, v6r)
	}
	return b.String()
}

// install makes the kernel hold the mappings of now, in one transaction. op is held.
func (e *pmEngine) install() error {
	fwMu.Lock()
	defer fwMu.Unlock()
	e.mu.Lock()
	if e.set == nil {
		e.mu.Unlock()
		return nil
	}
	def := e.definition()
	fresh := def != e.table
	var b strings.Builder
	switch {
	case def == "":
		fmt.Fprintf(&b, "table ip %s {}\ndelete table ip %s\n", pmTable, pmTable)
	case fresh:
		fmt.Fprintf(&b, "table ip %s {}\ndelete table ip %s\n%s%s", pmTable, pmTable, def, e.natElements(false))
	default:
		b.WriteString(e.natElements(true))
	}
	if e.sets {
		b.WriteString(e.filterElements(true))
	}
	e.mu.Unlock()
	err := runNft(b.String())
	e.mu.Lock()
	e.table = def
	if err != nil {
		e.table = "?" // write all of it next time
	}
	e.mu.Unlock()
	return err
}

func (e *pmEngine) clearKernel() error {
	fwMu.Lock()
	defer fwMu.Unlock()
	return runNft(fmt.Sprintf("table ip %s {}\ndelete table ip %s\n", pmTable, pmTable))
}

// keep adds the mappings to a firewall ruleset about to be loaded. fwMu is held.
func (e *pmEngine) keep(script string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sets = strings.Contains(script, "  set "+pmSet4+" {")
	e.pinholes = strings.Contains(script, "  set "+pmSet6+" {")
	if !e.sets || e.set == nil {
		return script
	}
	if !strings.HasSuffix(script, "\n") {
		script += "\n"
	}
	return script + e.filterElements(false)
}

// noFirewall notes that the ruleset is gone. fwMu is held.
func (e *pmEngine) noFirewall() {
	e.mu.Lock()
	e.sets, e.pinholes = false, false
	e.mu.Unlock()
}

// ---------------------------------------------------------------- the state file

type pmState struct {
	UUID    string                `json:"uuid"`
	Saved   time.Time             `json:"saved"`
	Outside map[string]pmStateOut `json:"outside"`
	Maps    []pmStateMap          `json:"mappings"`
}

type pmStateOut struct {
	Addr  netip.Addr `json:"address"`
	Epoch int64      `json:"epoch"` // its age in seconds
}

type pmStateMap struct {
	pmMapping
	Left int64 `json:"left"` // seconds
}

// save writes the file when something changed.
func (e *pmEngine) save() {
	e.saveMu.Lock()
	defer e.saveMu.Unlock()
	e.mu.Lock()
	if !e.dirty || e.set == nil || e.file == "" {
		e.mu.Unlock()
		return
	}
	e.dirty = false
	now := e.now()
	st := pmState{UUID: e.uuid, Saved: now, Outside: map[string]pmStateOut{}, Maps: []pmStateMap{}}
	for vrf, o := range e.out {
		st.Outside[vrf] = pmStateOut{o.last, int64(now.Sub(o.Epoch) / time.Second)}
	}
	for _, m := range e.maps {
		s := pmStateMap{*m, int64(m.Expires.Sub(now) / time.Second)}
		s.Nonce = fmt.Sprintf("%x", m.Nonce)
		st.Maps = append(st.Maps, s)
	}
	e.mu.Unlock()
	data, err := json.MarshalIndent(st, "", " ")
	if err == nil {
		_ = os.MkdirAll(filepath.Dir(e.file), 0o755)
		err = atomicWriteFile(e.file, data, 0o600)
	}
	if err != nil {
		slog.Warn("port mapping: state not saved", "err", err)
	}
}

// restore takes the mappings and epochs of an earlier process. Leases go on while the
// router was away; when the clock went backwards (a machine without one, before NTP)
// nobody knows how long that was, and the leases end when they would have without the
// gap, never later than the longest lease from now. mu is held.
func (e *pmEngine) restore() {
	e.uuid = strings.ToLower(newUUID())
	if e.file == "" {
		return
	}
	e.dirty = true
	data, err := os.ReadFile(e.file)
	if err != nil {
		return
	}
	var st pmState
	if err := json.Unmarshal(data, &st); err != nil {
		slog.Warn("port mapping: the state file is not readable; the hosts must ask again", "file", e.file, "err", err)
		return
	}
	if pmUUIDRE.MatchString(st.UUID) {
		e.uuid = st.UUID
	}
	now := e.now()
	away := max(0, now.Sub(st.Saved))
	for vrf, s := range st.Outside {
		if o := e.out[vrf]; o != nil {
			o.last, o.Epoch = s.Addr, now.Add(-time.Duration(max(0, s.Epoch))*time.Second-away)
		}
	}
	ports := map[string]bool{}
	for i := range st.Maps {
		m := st.Maps[i].pmMapping
		left := time.Duration(min(max(0, st.Maps[i].Left), pmLeaseLimit))*time.Second - away
		var nonce []byte
		if _, err := fmt.Sscanf(m.Nonce, "%x", &nonce); err == nil {
			m.Nonce = string(nonce)
		} else {
			m.Nonce = ""
		}
		k := fmt.Sprint(m.VRF, m.v6(), m.Proto, m.Outside, m.Ext)
		if m.v6() {
			k += fmt.Sprint(m.Host, m.Remote)
		}
		if left <= 0 || !m.Host.IsValid() || m.Host.Zone() != "" || m.Host.Is4In6() || m.Remote.IsValid() && (!m.v6() || !m.Remote.Is6() || m.Remote.Zone() != "") ||
			m.Blocks && m.Pool == "" || m.Pool != "" && (!m.Ext.Is4() || m.v6()) || m.Pool == "" && m.Ext.IsValid() ||
			m.Proto != 6 && m.Proto != 17 || m.Port == 0 || m.Outside == 0 || ports[k] || len(e.maps) >= 2*pmMaxTotal {
			continue
		}
		ports[k] = true
		m.Expires, m.Desc = now.Add(left), pmCleanText(m.Desc)
		e.maps = append(e.maps, &m)
	}
	if len(e.maps) > 0 {
		slog.Info("port mapping: restored", "mappings", len(e.maps))
	}
}

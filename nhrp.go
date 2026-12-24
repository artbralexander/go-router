package main

// NHRP for DMVPN (RFC 2332 as Cisco uses it), IPv4 over IPv4 GRE:
//
//   - a spoke registers its tunnel address and NBMA (outer) address with its hubs
//     ("ip nhrp nhs"), every holdtime/3 or "ip nhrp registration timeout";
//   - a hub (any router that receives registrations) keeps them as kernel neighbour
//     entries on its "tunnel mode gre multipoint" device, so its packets to a spoke's
//     tunnel address go to that spoke's NBMA address;
//   - phase 2: a spoke whose route points at another spoke's tunnel address resolves it
//     through the hub (resolution request forwarded to that spoke, which answers
//     directly), triggered by the kernel's unresolved neighbour entries;
//   - phase 3: the hub ("ip nhrp redirect") sends a traffic indication to a spoke whose
//     packet it forwards back into the tunnel; the spoke ("ip nhrp shortcut") resolves
//     the destination and installs a shortcut route (protocol nhrp, distance 250) to
//     the other spoke's tunnel address.
//
// nhrpEngine is pure: packets and time go in, packets, neighbour entries and routes go
// out through nhrpEnv. nhrp_run.go and nhrp_linux.go connect it to the kernel.

import (
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// NHRPConfig is "ip nhrp ..." on a tunnel interface.
type NHRPConfig struct {
	NetworkID  uint32       `json:"network_id"`
	Auth       string       `json:"authentication,omitempty"` // cleartext, at most 8 characters
	Holdtime   int          `json:"holdtime,omitempty"`       // seconds; 0 is 7200
	RegTimeout int          `json:"registration_timeout,omitempty"`
	NHS        []NHRPServer `json:"nhs,omitempty"`
	Maps       []NHRPMap    `json:"maps,omitempty"`
	Redirect   bool         `json:"redirect,omitempty"` // hub: traffic indications (phase 3)
	Shortcut   bool         `json:"shortcut,omitempty"` // spoke: shortcut routes (phase 3)
}

// NHRPServer is "ip nhrp nhs ADDRESS [nbma NBMA]".
type NHRPServer struct {
	Address string `json:"address"`
	NBMA    string `json:"nbma,omitempty"`
}

// NHRPMap is "ip nhrp map ADDRESS NBMA".
type NHRPMap struct {
	Address string `json:"address"`
	NBMA    string `json:"nbma"`
}

const nhrpRouteDistance = 250 // as IOS installs NHRP routes

func (n *NHRPConfig) holdtime() int { return orInt(n.Holdtime, 7200) }

func (n *NHRPConfig) regInterval() time.Duration {
	if n.RegTimeout != 0 {
		return time.Duration(n.RegTimeout) * time.Second
	}
	return time.Duration(max(n.holdtime()/3, 1)) * time.Second
}

// tunnelAddr4 is the tunnel's first IPv4 address: NHRP's protocol address.
func tunnelAddr4(ic InterfaceConf) (netip.Prefix, bool) {
	for _, a := range ic.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

func (n *NHRPConfig) validate(ic InterfaceConf) error {
	v4 := func(s string) bool {
		a, err := netip.ParseAddr(s)
		return err == nil && a.Is4() && !a.IsMulticast() && !a.IsUnspecified()
	}
	if n.NetworkID == 0 {
		return fmt.Errorf("ip nhrp needs \"ip nhrp network-id N\"")
	}
	if n.Auth != "" && (len(n.Auth) > nhrpAuthMaxSecret || strings.ContainsAny(n.Auth, " \t")) {
		return fmt.Errorf("ip nhrp authentication: one word of at most 8 characters")
	}
	if n.Holdtime < 0 || n.Holdtime > 65535 || n.RegTimeout < 0 || n.RegTimeout > 65535 {
		return fmt.Errorf("ip nhrp holdtime and registration timeout: 1-65535 seconds")
	}
	if _, ok := tunnelAddr4(ic); !ok {
		return fmt.Errorf("ip nhrp needs an IPv4 address on the tunnel (its protocol address)")
	}
	multipoint := ic.GRE.mode().multipoint
	maps := map[string]bool{}
	for _, m := range n.Maps {
		if !v4(m.Address) || !v4(m.NBMA) {
			return fmt.Errorf("ip nhrp map %s %s: IPv4 tunnel and NBMA addresses expected", m.Address, m.NBMA)
		}
		if maps[m.Address] {
			return fmt.Errorf("ip nhrp map %s: mapped twice", m.Address)
		}
		maps[m.Address] = true
		if !multipoint {
			return fmt.Errorf("ip nhrp map needs tunnel mode gre multipoint")
		}
	}
	for _, s := range n.NHS {
		if !v4(s.Address) || s.NBMA != "" && !v4(s.NBMA) {
			return fmt.Errorf("ip nhrp nhs %s: IPv4 addresses expected", s.Address)
		}
		if multipoint && s.NBMA == "" && !maps[s.Address] {
			return fmt.Errorf("ip nhrp nhs %s: give its NBMA address (\"ip nhrp nhs %s nbma A.B.C.D\" or \"ip nhrp map\")", s.Address, s.Address)
		}
	}
	if (n.Redirect || n.Shortcut || len(n.NHS) == 0) && !multipoint {
		return fmt.Errorf("ip nhrp redirect, shortcut and a hub without \"ip nhrp nhs\" need tunnel mode gre multipoint")
	}
	return nil
}

// nhrpGrammar adds "ip nhrp ..." to the interface's "ip" node.
func addNHRPGrammar(g map[string]*cliNode) {
	set := func(f func(n *NHRPConfig, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error {
			ic := b.ifConf(b.iface)
			if ic.GRE == nil {
				ic.GRE = &GREConfig{}
			}
			if ic.GRE.NHRP == nil {
				ic.GRE.NHRP = &NHRPConfig{}
			}
			f(ic.GRE.NHRP, t)
			return nil
		}
	}
	nhs := func(t []string) NHRPServer {
		s := NHRPServer{Address: t[3]}
		if len(t) > 5 {
			s.NBMA = t[5]
		}
		return s
	}
	addNHS := func(n *NHRPConfig, t []string) {
		s := nhs(t)
		n.NHS = slices.DeleteFunc(n.NHS, func(o NHRPServer) bool { return o.Address == s.Address })
		n.NHS = append(n.NHS, s)
	}
	node := kw("nhrp", "NHRP (DMVPN)",
		kw("network-id", "NHRP domain on this router", param("<1-4294967295>", "Network identifier").set(set(func(n *NHRPConfig, t []string) {
			v, _ := strconv.ParseUint(t[3], 10, 32)
			n.NetworkID = uint32(v)
		}))),
		kw("authentication", "Cleartext key carried in every NHRP packet", param("WORD", "Key, at most 8 characters").set(set(func(n *NHRPConfig, t []string) { n.Auth = t[3] }))),
		kw("holdtime", "How long others keep what we register or answer", param("<1-65535>", "Seconds").set(set(func(n *NHRPConfig, t []string) { n.Holdtime = atoi(t[3]) }))),
		kw("registration", "Registration with the hubs",
			kw("timeout", "Interval between registrations", param("<1-65535>", "Seconds").set(set(func(n *NHRPConfig, t []string) { n.RegTimeout = atoi(t[4]) })))),
		kw("nhs", "Next hop server (hub)", param("A.B.C.D", "Hub's tunnel address", kw("nbma", "Hub's NBMA (outer) address",
			param("A.B.C.D", "NBMA address").set(set(addNHS)))).set(set(addNHS)).many()),
		kw("map", "Static mapping", param("A.B.C.D", "Tunnel address", param("A.B.C.D", "NBMA (outer) address").set(set(func(n *NHRPConfig, t []string) {
			n.Maps = slices.DeleteFunc(n.Maps, func(o NHRPMap) bool { return o.Address == t[3] })
			n.Maps = append(n.Maps, NHRPMap{Address: t[3], NBMA: t[4]})
		}))).many()),
		kw("redirect", "Hub: tell spokes about shorter paths (phase 3)").set(set(func(n *NHRPConfig, _ []string) { n.Redirect = true })),
		kw("shortcut", "Spoke: install shortcut routes (phase 3)").set(set(func(n *NHRPConfig, _ []string) { n.Shortcut = true })))
	for _, c := range g[modeIf].children {
		if c.word == "ip" {
			c.children = append(c.children, node)
		}
	}
}

func (n *NHRPConfig) lines() []string {
	if n == nil {
		return nil
	}
	out := []string{fmt.Sprintf("ip nhrp network-id %d", n.NetworkID)}
	if n.Auth != "" {
		out = append(out, "ip nhrp authentication "+n.Auth)
	}
	if n.Holdtime != 0 {
		out = append(out, "ip nhrp holdtime "+strconv.Itoa(n.Holdtime))
	}
	if n.RegTimeout != 0 {
		out = append(out, "ip nhrp registration timeout "+strconv.Itoa(n.RegTimeout))
	}
	for _, m := range n.Maps {
		out = append(out, "ip nhrp map "+m.Address+" "+m.NBMA)
	}
	for _, s := range n.NHS {
		l := "ip nhrp nhs " + s.Address
		if s.NBMA != "" {
			l += " nbma " + s.NBMA
		}
		out = append(out, l)
	}
	if n.Redirect {
		out = append(out, "ip nhrp redirect")
	}
	if n.Shortcut {
		out = append(out, "ip nhrp shortcut")
	}
	return out
}

// ---- engine

// nhrpEnv is the engine's outside world.
type nhrpEnv interface {
	send(pkt []byte, nbma netip.Addr) error
	neighSet(proto, nbma netip.Addr) error
	neighDel(proto netip.Addr) error
	// unresolved lists tunnel addresses the kernel failed to resolve (phase 2)
	unresolved() []netip.Addr
	// route is the overlay's selected route to a: its prefix, next hop (invalid when
	// connected) and whether it leaves through this tunnel
	route(a netip.Addr) (pfx netip.Prefix, nh netip.Addr, viaTunnel, ok bool)
	routeSet(p netip.Prefix, via netip.Addr)
	routeDel(p netip.Prefix)
}

type nhrpEntry struct {
	NBMA    netip.Addr
	Type    string // static, nhs, dynamic (registered with us), resolved
	Expires time.Time
	Created time.Time
	Behind  bool // behind a NAT, so it must connect to us (nhrp_secure.go)
}

type nhrpShortcut struct {
	Via     netip.Addr
	Expires time.Time
	Created time.Time
}

type nhsState struct {
	addr, nbma netip.Addr
	up         bool
	since      time.Time
	next       time.Time // next registration
	reqID      uint32
	waiting    bool // the last request is unanswered
	misses     int
	secured    bool // there was an IPsec SA (nhrp_secure.go)
}

type nhrpPending struct {
	target   netip.Addr
	shortcut bool
	sent     time.Time
}

type nhrpEngine struct {
	name       string
	cfg        NHRPConfig
	self       netip.Prefix // tunnel address
	nbma       netip.Addr   // our outer address
	multipoint bool
	env        nhrpEnv

	mu        sync.Mutex
	entries   map[netip.Addr]*nhrpEntry
	shortcuts map[netip.Prefix]*nhrpShortcut
	nhs       []*nhsState
	pending   map[uint32]*nhrpPending
	asked     map[netip.Addr]time.Time // targets resolved recently
	indicated map[[2]netip.Addr]time.Time
	nextID    uint32
	stats     map[string]uint64

	// "tunnel protection" (nhrp_secure.go)
	sec    nhrpSecurity // nil: not protected
	waits  map[netip.Addr]*nhrpWait
	mapped netip.Addr // our address behind a NAT, as the hub sees it
}

const nhrpAskAgain = 10 * time.Second // between two requests for one target

func newNHRPEngine(name string, cfg NHRPConfig, self netip.Prefix, nbma netip.Addr, multipoint bool, dest netip.Addr, env nhrpEnv, now time.Time) *nhrpEngine {
	e := &nhrpEngine{name: name, cfg: cfg, self: self, nbma: nbma, multipoint: multipoint, env: env,
		entries: map[netip.Addr]*nhrpEntry{}, shortcuts: map[netip.Prefix]*nhrpShortcut{}, pending: map[uint32]*nhrpPending{},
		asked: map[netip.Addr]time.Time{}, indicated: map[[2]netip.Addr]time.Time{}, nextID: uint32(now.UnixNano()), stats: map[string]uint64{}, waits: map[netip.Addr]*nhrpWait{}}
	for _, m := range cfg.Maps {
		e.setEntry(netip.MustParseAddr(m.Address), netip.MustParseAddr(m.NBMA), "static", time.Time{}, now)
	}
	for _, s := range cfg.NHS {
		st := &nhsState{addr: netip.MustParseAddr(s.Address), next: now}
		switch {
		case s.NBMA != "":
			st.nbma = netip.MustParseAddr(s.NBMA)
		case !multipoint:
			st.nbma = dest // a point-to-point spoke's hub is the tunnel destination
		default:
			for _, m := range cfg.Maps {
				if m.Address == s.Address {
					st.nbma = netip.MustParseAddr(m.NBMA)
				}
			}
		}
		if multipoint {
			e.setEntry(st.addr, st.nbma, "nhs", time.Time{}, now)
		}
		e.nhs = append(e.nhs, st)
	}
	return e
}

// setEntry records a mapping and installs it as a neighbour entry; e.mu is held or
// the engine is not running yet.
func (e *nhrpEngine) setEntry(proto, nbma netip.Addr, typ string, expires, now time.Time) {
	if !e.multipoint || !nbma.IsValid() || proto == e.self.Addr() {
		return
	}
	old := e.entries[proto]
	if old != nil && (old.Type == "static" || old.Type == "nhs") && typ != old.Type {
		return // configured mappings win
	}
	if old == nil || old.NBMA != nbma {
		if err := e.env.neighSet(proto, nbma); err != nil {
			slog.Warn("nhrp: neighbour entry", "if", e.name, "addr", proto, "nbma", nbma, "err", err)
		}
		if old == nil || old.NBMA != nbma {
			slog.Info("nhrp: mapping", "if", e.name, "addr", proto, "nbma", nbma, "type", typ)
		}
		old = &nhrpEntry{Created: now}
		e.entries[proto] = old
	}
	old.NBMA, old.Type, old.Expires = nbma, typ, expires
}

// rewrite installs the neighbour entries again: the kernel drops them, permanent ones
// included, when the tunnel goes down.
func (e *nhrpEngine) rewrite() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for proto, en := range e.entries {
		if err := e.env.neighSet(proto, en.NBMA); err != nil {
			slog.Warn("nhrp: neighbour entry", "if", e.name, "addr", proto, "nbma", en.NBMA, "err", err)
		}
	}
}

func (e *nhrpEngine) newID() uint32 {
	e.nextID++
	return e.nextID
}

// base fills what every packet we originate carries.
func (e *nhrpEngine) base(typ uint8, dst netip.Addr) *nhrpPacket {
	p := &nhrpPacket{Type: typ, HopCount: 255, SrcNBMA: e.nbma, SrcProto: e.self.Addr(), DstProto: dst}
	if e.cfg.Auth != "" {
		p.HasAuth, p.Auth = true, []byte(e.cfg.Auth)
	}
	return p
}

func (e *nhrpEngine) selfCIE(prefixLen uint8) nhrpCIE {
	return nhrpCIE{Code: nhrpCodeOK, PrefixLen: prefixLen, Holdtime: uint16(e.cfg.holdtime()), NBMA: e.nbma, Proto: e.self.Addr()}
}

func (e *nhrpEngine) sendTo(p *nhrpPacket, nbma netip.Addr) {
	e.stats["sent "+nhrpTypeName(p.Type)]++
	if err := e.env.send(p.encode(), nbma); err != nil {
		slog.Debug("nhrp: send", "if", e.name, "to", nbma, "type", nhrpTypeName(p.Type), "err", err)
	}
}

// tick sends registrations, expires mappings and shortcuts and resolves what the
// kernel could not.
func (e *nhrpEngine) tick(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.nhs {
		if !e.nhsSecure(s, now) || now.Before(s.next) || !s.nbma.IsValid() {
			continue
		}
		if s.waiting {
			s.misses++
			if s.up && s.misses >= 3 {
				s.up, s.since = false, now
				slog.Warn("nhrp: hub not answering", "if", e.name, "nhs", s.addr)
			}
		}
		p := e.base(nhrpRegistrationRequest, s.addr)
		p.Flags = nhrpFlagUReg
		s.reqID = e.newID()
		p.RequestID = s.reqID
		p.CIEs = []nhrpCIE{e.selfCIE(nhrpHostPrefix)}
		e.registerExt(p, s)
		e.sendTo(p, s.nbma)
		s.waiting = true
		// unanswered: try again soon, backing off to the interval
		retry := time.Duration(1<<min(s.misses, 6)) * time.Second
		if s.up {
			retry = e.cfg.regInterval()
		}
		s.next = now.Add(min(retry, e.cfg.regInterval()))
	}
	for a, en := range e.entries {
		if !en.Expires.IsZero() && now.After(en.Expires) {
			delete(e.entries, a)
			if err := e.env.neighDel(a); err != nil {
				slog.Debug("nhrp: remove neighbour", "if", e.name, "addr", a, "err", err)
			}
			slog.Info("nhrp: mapping expired", "if", e.name, "addr", a)
		}
	}
	for p, s := range e.shortcuts {
		if now.After(s.Expires) {
			delete(e.shortcuts, p)
			e.env.routeDel(p)
			slog.Info("nhrp: shortcut expired", "if", e.name, "prefix", p)
		}
	}
	for id, p := range e.pending {
		if now.Sub(p.sent) > 10*time.Second {
			delete(e.pending, id)
		}
	}
	for a, t := range e.asked {
		if now.Sub(t) > nhrpAskAgain {
			delete(e.asked, a)
		}
	}
	for k, t := range e.indicated {
		if now.Sub(t) > 10*time.Second {
			delete(e.indicated, k)
		}
	}
	if e.multipoint && len(e.nhs) > 0 {
		for _, a := range e.env.unresolved() {
			if en := e.entries[a]; en != nil {
				_ = e.env.neighSet(a, en.NBMA) // the kernel lost it
			} else if e.self.Contains(a) {
				e.resolve(a, false, now)
			}
		}
	}
	e.tickSecure(now)
}

// resolve sends a resolution request for target to the first hub that is up (or the
// first hub); e.mu is held.
func (e *nhrpEngine) resolve(target netip.Addr, shortcut bool, now time.Time) {
	if t, ok := e.asked[target]; ok && now.Sub(t) < nhrpAskAgain {
		return
	}
	hub := e.hub()
	if hub == nil {
		return
	}
	e.asked[target] = now
	p := e.base(nhrpResolutionRequest, target)
	p.Flags = nhrpFlagQ
	p.RequestID = e.newID()
	p.CIEs = []nhrpCIE{e.selfCIE(nhrpHostPrefix)}
	e.pending[p.RequestID] = &nhrpPending{target: target, shortcut: shortcut, sent: now}
	e.natSelf(p)
	e.sendTo(p, hub.nbma)
}

// handle processes an NHRP packet that arrived from the NBMA address from.
func (e *nhrpEngine) handle(b []byte, from netip.Addr, now time.Time) {
	p, err := decodeNHRP(b)
	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil {
		e.stats["malformed"]++
		slog.Debug("nhrp: malformed packet", "if", e.name, "from", from, "err", err)
		return
	}
	if e.cfg.Auth != "" && (!p.HasAuth || string(p.Auth) != e.cfg.Auth) {
		e.stats["authentication failures"]++
		slog.Debug("nhrp: authentication failed", "if", e.name, "from", from)
		return
	}
	e.stats["received "+nhrpTypeName(p.Type)]++
	if !from.IsValid() {
		from = p.SrcNBMA
	}
	switch p.Type {
	case nhrpRegistrationRequest:
		e.registration(p, from, now)
	case nhrpRegistrationReply:
		for _, s := range e.nhs {
			if s.reqID != p.RequestID || !s.waiting {
				continue
			}
			s.waiting, s.misses = false, 0
			ok := len(p.CIEs) > 0 && p.CIEs[0].Code == nhrpCodeOK
			if ok != s.up {
				s.up, s.since = ok, now
				slog.Info("nhrp: hub registration", "if", e.name, "nhs", s.addr, "up", ok)
			}
			if ok {
				s.next = now.Add(e.cfg.regInterval())
				e.registered(p)
			}
		}
	case nhrpResolutionRequest:
		e.resolutionRequest(p, b, from, now)
	case nhrpResolutionReply:
		if p.SrcProto.IsValid() && p.SrcProto != e.self.Addr() {
			e.forwardReply(p, b)
			return
		}
		e.resolutionReply(p, now)
	case nhrpTrafficIndication:
		if !e.cfg.Shortcut || len(p.Payload) < 20 || p.Payload[0]>>4 != 4 {
			return
		}
		dst, _ := netip.AddrFromSlice(p.Payload[16:20])
		if _, ok := e.shortcutFor(dst); !ok {
			e.resolve(dst, true, now)
		}
	case nhrpPurgeRequest:
		for _, c := range p.CIEs {
			if en := e.entries[c.Proto]; c.Proto.IsValid() && en != nil && en.Type != "static" && en.Type != "nhs" {
				delete(e.entries, c.Proto)
				_ = e.env.neighDel(c.Proto)
			}
			delete(e.waits, c.Proto)
			for pf, s := range e.shortcuts {
				if s.Via == c.Proto || pf.Contains(p.DstProto) {
					delete(e.shortcuts, pf)
					e.env.routeDel(pf)
				}
			}
		}
		r := *p
		r.Type, r.Exts, r.HasAuth, r.Auth = nhrpPurgeReply, nil, e.cfg.Auth != "", []byte(e.cfg.Auth)
		e.sendTo(&r, from)
	case nhrpErrorIndication:
		slog.Info("nhrp: error indication", "if", e.name, "from", from, "code", p.RequestID>>16)
	}
}

func (e *nhrpEngine) shortcutFor(a netip.Addr) (netip.Prefix, bool) {
	for p := range e.shortcuts {
		if p.Contains(a) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// registration: we are the hub.
func (e *nhrpEngine) registration(p *nhrpPacket, from netip.Addr, now time.Time) {
	r := *p
	r.Type, r.Exts, r.HasAuth, r.Auth = nhrpRegistrationReply, nil, e.cfg.Auth != "", []byte(e.cfg.Auth)
	r.CIEs = slices.Clone(p.CIEs)
	if len(r.CIEs) == 0 {
		r.CIEs = []nhrpCIE{{PrefixLen: nhrpHostPrefix, Holdtime: uint16(e.cfg.holdtime())}}
	}
	for i := range r.CIEs {
		c := &r.CIEs[i]
		proto := c.Proto
		if !proto.IsValid() {
			proto = p.SrcProto
		}
		if !e.multipoint || !e.self.Contains(proto) {
			c.Code = nhrpCodeDenied
			continue
		}
		c.Code = nhrpCodeOK
		hold := time.Duration(max(int(c.Holdtime), 1)) * time.Second
		// the address the packet came from: right behind NAT too
		e.setEntry(proto, from, "dynamic", now.Add(hold), now)
	}
	e.registeredExt(p, &r, from)
	e.sendTo(&r, from)
}

// resolutionRequest answers for a destination behind us, or forwards the request
// towards it.
func (e *nhrpEngine) resolutionRequest(p *nhrpPacket, raw []byte, from netip.Addr, now time.Time) {
	dst := p.DstProto
	pfx, nh, viaTunnel, ok := e.env.route(dst)
	egress := dst == e.self.Addr() || ok && !viaTunnel
	if egress {
		bits := uint8(32)
		if dst != e.self.Addr() {
			bits = uint8(pfx.Bits())
		}
		r := e.base(nhrpResolutionReply, dst)
		r.SrcNBMA, r.SrcProto = p.SrcNBMA, p.SrcProto // replies keep the requester's fields
		r.Flags = p.Flags | nhrpFlagA | nhrpFlagD
		r.RequestID = p.RequestID
		r.CIEs = []nhrpCIE{e.selfCIE(bits)}
		if e.sec != nil {
			e.secureRequest(p, r, now)
			return
		}
		// the requester will send to us directly: we can answer it directly too
		if len(p.CIEs) > 0 {
			hold := time.Duration(max(int(p.CIEs[0].Holdtime), 1)) * time.Second
			e.setEntry(p.SrcProto, p.SrcNBMA, "resolved", now.Add(hold), now)
		}
		e.sendTo(r, p.SrcNBMA)
		return
	}
	if !ok || p.HopCount <= 1 {
		e.stats["unresolvable requests"]++
		return
	}
	next := nh
	if !next.IsValid() {
		next = dst
	}
	en := e.entries[next]
	if en == nil || en.Type == nhrpViaHub {
		e.stats["unresolvable requests"]++
		return
	}
	e.stats["forwarded resolution request"]++
	if err := e.env.send(nhrpNextHop(raw, p.HopCount-1), en.NBMA); err != nil {
		slog.Debug("nhrp: forward", "if", e.name, "err", err)
	}
	_ = from
}

func (e *nhrpEngine) resolutionReply(p *nhrpPacket, now time.Time) {
	pend := e.pending[p.RequestID]
	if pend == nil {
		return
	}
	delete(e.pending, p.RequestID)
	for _, c := range p.CIEs {
		if c.Code != nhrpCodeOK || !c.Proto.IsValid() || !c.NBMA.IsValid() {
			continue
		}
		expires := now.Add(time.Duration(max(int(c.Holdtime), 1)) * time.Second)
		bits := min(int(c.PrefixLen), 32)
		pf, err := p.DstProto.Prefix(bits)
		shortcut := err == nil && pend.shortcut && !(pf.Contains(c.Proto) && bits == 32)
		if e.sec != nil {
			e.secureReply(p, c, pend, pf, shortcut, expires, now)
			continue
		}
		e.setEntry(c.Proto, c.NBMA, "resolved", expires, now)
		if shortcut {
			e.addShortcut(pf, c.Proto, c.NBMA, expires, now)
		}
	}
}

// forwarded looks at a packet the hub received from a spoke: one that goes back into
// the tunnel earns that spoke a traffic indication (phase 3).
func (e *nhrpEngine) forwarded(pkt []byte, from netip.Addr, now time.Time) {
	if !e.cfg.Redirect || len(pkt) < 20 || pkt[0]>>4 != 4 {
		return
	}
	src, _ := netip.AddrFromSlice(pkt[12:16])
	dst, _ := netip.AddrFromSlice(pkt[16:20])
	if dst == e.self.Addr() || dst.IsMulticast() || !dst.IsGlobalUnicast() && !dst.IsPrivate() {
		return
	}
	_, nh, viaTunnel, ok := e.env.route(dst)
	if !ok || !viaTunnel {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if en := e.entries[nh]; en != nil && en.NBMA == from {
		return // back to the spoke it came from
	}
	key := [2]netip.Addr{from, dst}
	if t, ok := e.indicated[key]; ok && now.Sub(t) < 10*time.Second {
		return
	}
	e.indicated[key] = now
	ti := e.base(nhrpTrafficIndication, src)
	ti.HopCount = 1
	ti.Payload = append([]byte(nil), pkt[:min(len(pkt), 28)]...)
	e.sendTo(ti, from)
}

// close removes the shortcut routes; the neighbour entries go with the device.
func (e *nhrpEngine) close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for p := range e.shortcuts {
		e.env.routeDel(p)
	}
	e.shortcuts = map[netip.Prefix]*nhrpShortcut{}
	if e.sec != nil {
		e.sec.setPeers(nil)
	}
}

// ---- status

type nhrpEntryView struct {
	Address string `json:"address"` // tunnel address or shortcut prefix
	NBMA    string `json:"nbma,omitempty"`
	Via     string `json:"via,omitempty"` // shortcut: the other spoke's tunnel address
	Type    string `json:"type"`
	IPsec   string `json:"ipsec,omitempty"` // up, down; none on a tunnel without protection
	Created string `json:"created,omitempty"`
	Expires int    `json:"expires,omitempty"` // seconds; 0 never
}

type nhsView struct {
	Address string `json:"address"`
	NBMA    string `json:"nbma"`
	State   string `json:"state"` // up, down
	Since   string `json:"since,omitempty"`
}

type nhrpStatus struct {
	Interface string            `json:"interface"`
	VRF       string            `json:"vrf,omitempty"`
	NetworkID uint32            `json:"network_id"`
	Address   string            `json:"address"`
	NBMA      string            `json:"nbma"`
	Role      string            `json:"role"` // hub, spoke, hub and spoke
	Redirect  bool              `json:"redirect,omitempty"`
	Shortcut  bool              `json:"shortcut,omitempty"`
	Protected bool              `json:"protected,omitempty"` // by IPsec
	Mapped    string            `json:"nat_nbma,omitempty"`  // our address behind a NAT
	NHS       []nhsView         `json:"nhs"`
	Entries   []nhrpEntryView   `json:"entries"`
	Stats     map[string]uint64 `json:"stats"`
}

func (e *nhrpEngine) status(now time.Time) nhrpStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	role := "hub"
	switch {
	case len(e.nhs) > 0 && e.multipoint && slices.ContainsFunc(slices.Collect(maps.Values(e.entries)), func(en *nhrpEntry) bool { return en.Type == "dynamic" }):
		role = "hub and spoke"
	case len(e.nhs) > 0:
		role = "spoke"
	}
	st := nhrpStatus{Interface: e.name, NetworkID: e.cfg.NetworkID, Address: e.self.String(), NBMA: e.nbma.String(), Role: role,
		Redirect: e.cfg.Redirect, Shortcut: e.cfg.Shortcut, NHS: []nhsView{}, Entries: []nhrpEntryView{}, Stats: map[string]uint64{}}
	for k, v := range e.stats {
		st.Stats[k] = v
	}
	stamp := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	left := func(t time.Time) int {
		if t.IsZero() {
			return 0
		}
		return max(int(t.Sub(now).Seconds()), 1)
	}
	for _, s := range e.nhs {
		state := "down"
		if s.up {
			state = "up"
		}
		st.NHS = append(st.NHS, nhsView{Address: s.addr.String(), NBMA: s.nbma.String(), State: state, Since: stamp(s.since)})
	}
	for _, a := range slices.SortedFunc(maps.Keys(e.entries), func(x, y netip.Addr) int { return x.Compare(y) }) {
		en := e.entries[a]
		if en.Type == nhrpViaHub && e.waits[a] != nil {
			continue // listed below
		}
		v := nhrpEntryView{Address: a.String() + "/32", NBMA: en.NBMA.String(), Type: en.Type, Created: stamp(en.Created), Expires: left(en.Expires)}
		if e.sec != nil {
			v.IPsec = "down"
			if e.sec.secured(en.NBMA) {
				v.IPsec = "up"
			}
		}
		st.Entries = append(st.Entries, v)
	}
	st.Entries = append(st.Entries, e.waitViews(left, stamp)...)
	if st.Protected = e.sec != nil; e.mapped.IsValid() {
		st.Mapped = e.mapped.String()
	}
	for _, p := range slices.SortedFunc(maps.Keys(e.shortcuts), func(x, y netip.Prefix) int { return x.Addr().Compare(y.Addr()) }) {
		s := e.shortcuts[p]
		v := nhrpEntryView{Address: p.String(), Via: s.Via.String(), Type: "shortcut", Created: stamp(s.Created), Expires: left(s.Expires)}
		if en := e.entries[s.Via]; en != nil {
			v.NBMA = en.NBMA.String()
		}
		st.Entries = append(st.Entries, v)
	}
	return st
}

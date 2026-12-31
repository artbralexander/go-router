package main

// Port mirroring (IOS "monitor session"): local SPAN and VSPAN, and ERSPAN type II and
// III source and destination sessions. See docs/switching.md.
//
// A pure plan says which programs (span_bpf.go) go on which ports and what their maps
// hold; the runtime keeps the kernel at it and follows ports that come and go. ERSPAN
// packets are made and taken apart by the kernel's erspan devices ("spanN" for session
// N), which carry the alias "bgprouter:span".

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"sync"
)

const (
	spanAlias       = "bgprouter:span"
	spanERSource    = "erspan-source"
	spanERDest      = "erspan-destination"
	spanMaxSessions = 66
)

var spanIfRE = regexp.MustCompile(`^span([0-9]{1,2})$`)

// MonitorSession is one "monitor session N".
type MonitorSession struct {
	ID          int    `json:"id"`
	Type        string `json:"type,omitempty"` // "" (local), erspan-source, erspan-destination
	Description string `json:"description,omitempty"`
	// NoShutdown starts an ERSPAN session: like on IOS they are shut down until "no
	// shutdown". Local sessions always run.
	NoShutdown bool            `json:"no_shutdown,omitempty"`
	Sources    []MonitorSource `json:"sources,omitempty"`
	FilterVLAN string          `json:"filter_vlan,omitempty"` // of interface sources
	// Destinations are the ports the copies are sent out of (not erspan-source)
	Destinations []MonitorDest `json:"destinations,omitempty"`
	ERSPAN       *ERSPANConf   `json:"erspan,omitempty"`
}

type MonitorSource struct {
	Interface string `json:"interface,omitempty"`
	VLAN      int    `json:"vlan,omitempty"`
	Direction string `json:"direction,omitempty"` // rx, tx or "" for both
}

type MonitorDest struct {
	Interface string `json:"interface"`
	Replicate bool   `json:"replicate,omitempty"` // "encapsulation replicate": keep the VLAN tag
}

type ERSPANConf struct {
	ID         int    `json:"id,omitempty"`      // 1-1023
	Address    string `json:"address,omitempty"` // where the packets go; the local address of a destination session
	Origin     string `json:"origin,omitempty"`  // source address of the packets
	VRF        string `json:"vrf,omitempty"`
	MTU        int    `json:"mtu,omitempty"` // longer frames are cut, default 1500
	TTL        int    `json:"ttl,omitempty"` // default 255
	DSCP       int    `json:"dscp,omitempty"`
	HeaderType int    `json:"header_type,omitempty"` // 3, or 0 for type II
}

func (s *MonitorSession) running() bool { return s.Type == "" || s.NoShutdown }

func (s *MonitorSession) er() ERSPANConf {
	if s.ERSPAN == nil {
		return ERSPANConf{}
	}
	return *s.ERSPAN
}

func validateMonitor(c *Config) error {
	ids := map[int]bool{}
	dests := map[string]int{}
	slots := 0
	tunnels := map[string]int{}
	perPort := map[string]int{}
	for i := range c.MonitorSessions {
		s := &c.MonitorSessions[i]
		bad := func(format string, a ...any) error {
			return fmt.Errorf("monitor session %d: "+format, append([]any{s.ID}, a...)...)
		}
		if s.ID < 1 || s.ID > spanMaxSessions {
			return bad("the number must be 1-%d", spanMaxSessions)
		}
		if ids[s.ID] {
			return bad("configured twice")
		}
		ids[s.ID] = true
		if !slices.Contains([]string{"", spanERSource, spanERDest}, s.Type) {
			return bad("unknown type %q", s.Type)
		}
		if s.Type == spanERDest && len(s.Sources) > 0 {
			return bad("an ERSPAN destination session takes its frames from the tunnel, not from ports")
		}
		if s.Type == spanERSource && len(s.Destinations) > 0 {
			return bad("an ERSPAN source session has a destination address, not a destination interface")
		}
		if s.Type == "" && s.ERSPAN != nil {
			return bad("a local session has no ERSPAN settings")
		}
		nif, nvl := 0, 0
		seen := map[string]bool{}
		for _, x := range s.Sources {
			if !slices.Contains([]string{"", "rx", "tx"}, x.Direction) {
				return bad("direction must be rx, tx or both")
			}
			k := x.Interface + "/" + strconv.Itoa(x.VLAN)
			if seen[k] {
				return bad("the same source twice")
			}
			seen[k] = true
			if (x.Interface == "") == (x.VLAN == 0) {
				return bad("a source is an interface or a VLAN")
			}
			if x.VLAN != 0 {
				nvl++
				if x.VLAN < 1 || x.VLAN > 4094 {
					return bad("VLAN %d is not 1-4094", x.VLAN)
				}
				continue
			}
			nif++
			if err := validIfname(x.Interface); err != nil {
				return bad("%v", err)
			}
			if k := spanNotEthernet(c, x.Interface); k != "" {
				return bad("source %s: %s has no Ethernet frames to copy", x.Interface, k)
			}
		}
		if nif > 0 && nvl > 0 {
			return bad("a session has source interfaces or source VLANs, not both")
		}
		if s.FilterVLAN != "" {
			if nvl > 0 {
				return bad("filter vlan belongs to source interfaces, not to source VLANs")
			}
			if _, err := parseVLANList(s.FilterVLAN); err != nil {
				return bad("filter: %v", err)
			}
		}
		for _, d := range s.Destinations {
			if err := validIfname(d.Interface); err != nil {
				return bad("%v", err)
			}
			if o, dup := dests[d.Interface]; dup {
				return bad("%s is already a destination (session %d)", d.Interface, o)
			}
			dests[d.Interface] = s.ID
			if why := spanBadDest(c, d.Interface); why != "" {
				return bad("destination %s: %s", d.Interface, why)
			}
			slots++
		}
		if e := s.er(); s.Type != "" {
			if s.Type == spanERSource {
				slots++
			}
			if e.ID < 0 || e.ID > 1023 || e.MTU != 0 && (e.MTU < 64 || e.MTU > 9216) || e.TTL < 0 || e.TTL > 255 || e.DSCP < 0 || e.DSCP > 63 {
				return bad("erspan-id is 1-1023, mtu 64-9216, ip ttl 1-255, ip dscp 0-63")
			}
			if e.HeaderType != 0 && e.HeaderType != 3 {
				return bad("header-type must be 3 (type II is the default)")
			}
			for _, x := range []string{e.Address, e.Origin} {
				if x == "" {
					continue
				}
				if a, err := netip.ParseAddr(x); err != nil || !a.Is4() || a.IsMulticast() || a.IsUnspecified() {
					return bad("%q is not an IPv4 unicast address", x)
				}
			}
			if e.VRF != "" && !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == e.VRF }) {
				return bad("VRF %s is not defined", e.VRF)
			}
			// two sessions the kernel could not tell apart
			if s.running() && e.ID != 0 && e.Address != "" {
				k := fmt.Sprint(e.ID, " ", e.Address, " ", e.Origin, " ", e.VRF)
				if o := tunnels[k]; o != 0 {
					return bad("the same ERSPAN ID and addresses as session %d", o)
				}
				tunnels[k] = s.ID
			}
		}
	}
	for i := range c.MonitorSessions {
		for _, x := range c.MonitorSessions[i].Sources {
			if o, ok := dests[x.Interface]; ok && x.Interface != "" {
				return fmt.Errorf("monitor session %d: source %s is the destination of session %d", c.MonitorSessions[i].ID, x.Interface, o)
			}
		}
	}
	if slots > spanMaxSlots {
		return fmt.Errorf("monitor session: more than %d destinations", spanMaxSlots)
	}
	p := planSpan(c)
	for name, src := range p.Sources {
		perPort[name] = max(len(src.RX), len(src.TX))
		if perPort[name] > spanPortSlots {
			return fmt.Errorf("monitor session: %s is copied to more than %d destinations", name, spanPortSlots)
		}
	}
	return nil
}

// spanNotEthernet names the kind of an interface that carries no Ethernet frames.
func spanNotEthernet(c *Config, name string) string {
	if ic := c.ifaceByName(name); ic != nil {
		if ic.WireGuard != nil {
			return "a WireGuard interface"
		}
		if ic.GRE != nil && !ic.GRE.mode().l2 {
			return "a tunnel"
		}
	}
	if name == "lo" || loopbackRE.MatchString(name) {
		return "a loopback interface"
	}
	return ""
}

// spanBadDest says why a port cannot be a mirror destination: the port is given over to
// the copies, so nothing else may use it.
func spanBadDest(c *Config, name string) string {
	if name == "lo" || managedRE.MatchString(name) || loopbackRE.MatchString(name) || spanIfRE.MatchString(name) {
		return "must be a physical port"
	}
	if ic := c.ifaceByName(name); ic != nil {
		switch {
		case ic.GRE != nil || ic.WireGuard != nil:
			return "must be a physical port"
		case len(ic.Addresses) > 0 || ic.Unnumbered != "":
			return "has an IP address; a destination port carries only the copies"
		case ic.VRF != "":
			return "is in a VRF; a destination port carries only the copies"
		}
	}
	for _, ic := range c.Interfaces {
		if p, _, ok := subInterface(ic.Name); ok && p == name {
			return "has the subinterface " + ic.Name
		}
	}
	if p := c.Dot1x.port(name); p != nil && p.Control != "" {
		return "has authentication port-control, which would keep the copies back"
	}
	if p := c.L2.port(name); p != nil {
		switch {
		case p.isSwitchport():
			return "is a switch port"
		case p.BridgeGroup != 0:
			return "is in a bridge group"
		case p.ChannelGroup != 0:
			return "is a member of a port-channel"
		}
	}
	return ""
}

// ---------------------------------------------------------------- plan

type spanSlot struct {
	Session  int
	Dev      string
	Untag    bool
	Filtered bool // only the VLANs of spanPlan.VLANs
	Origin   netip.Addr
	Dest     netip.Addr
}

type spanSource struct {
	Native int
	RX, TX []int // slot numbers, from 1
}

type spanVLAN struct{ Slot, VLAN, Dir int }

// MarshalText lets the plan, which has these as map keys, be compared as JSON.
func (v spanVLAN) MarshalText() ([]byte, error) {
	return []byte(fmt.Sprintf("%d/%d/%d", v.Slot, v.VLAN, v.Dir)), nil
}

type spanTunnel struct {
	Name string
	Args []string // of "ip link add name NAME"
	MTU  int
}

type spanPlan struct {
	Slots   []spanSlot // slot N is Slots[N-1]
	Sources map[string]*spanSource
	VLANs   map[spanVLAN]bool
	Tunnels []spanTunnel
	// Ports are the destination ports and tunnels, with whether tags come off there
	Ports map[string]bool
	// Down are destination ports that are shut down
	Down map[string]bool
	// Why says what a session still needs before it can run
	Why map[int]string
}

func spanDevice(id int) string { return "span" + strconv.Itoa(id) }

func planSpan(c *Config) spanPlan {
	p := spanPlan{Sources: map[string]*spanSource{}, VLANs: map[spanVLAN]bool{}, Ports: map[string]bool{}, Down: map[string]bool{}, Why: map[int]string{}}
	sessions := slices.Clone(c.MonitorSessions)
	slices.SortFunc(sessions, func(a, b MonitorSession) int { return a.ID - b.ID })
	source := func(name string) *spanSource {
		if p.Sources[name] == nil {
			p.Sources[name] = &spanSource{Native: spanNative(c, name)}
		}
		return p.Sources[name]
	}
	for _, s := range sessions {
		e := s.er()
		why := ""
		switch {
		case !s.running():
			why = "administratively down"
		case s.Type != spanERDest && len(s.Sources) == 0:
			why = "no source"
		case s.Type != spanERSource && len(s.Destinations) == 0:
			why = "no destination interface"
		case s.Type != "" && e.ID == 0:
			why = "no erspan-id"
		case s.Type != "" && e.Address == "":
			why = "no ip address"
		case s.Type == spanERSource && e.Origin == "":
			why = "no origin ip address"
		}
		if why != "" {
			p.Why[s.ID] = why
			for _, d := range s.Destinations { // still not a port for anything else
				p.Ports[d.Interface] = false
			}
			continue
		}
		var mine []int
		add := func(sl spanSlot) {
			sl.Session = s.ID
			p.Slots = append(p.Slots, sl)
			mine = append(mine, len(p.Slots))
		}
		filtered := s.FilterVLAN != "" || len(s.Sources) > 0 && s.Sources[0].VLAN != 0
		if s.Type != "" {
			p.Tunnels = append(p.Tunnels, spanERSPANDevice(s))
		}
		if s.Type == spanERSource {
			org, _ := netip.ParseAddr(e.Origin)
			dst, _ := netip.ParseAddr(e.Address)
			add(spanSlot{Dev: spanDevice(s.ID), Filtered: filtered, Origin: org, Dest: dst})
			p.Ports[spanDevice(s.ID)] = false
		}
		for _, d := range s.Destinations {
			add(spanSlot{Dev: d.Interface, Filtered: filtered, Untag: !d.Replicate && s.Type == ""})
			p.Ports[d.Interface] = !d.Replicate && s.Type == ""
			if c.ifaceShutdown(d.Interface) {
				p.Down[d.Interface] = true
			}
		}
		if s.Type == spanERDest {
			src := source(spanDevice(s.ID))
			src.RX = append(src.RX, mine...)
			p.Ports[spanDevice(s.ID)] = false // the copies must not reach the router itself
			continue
		}
		if s.FilterVLAN != "" {
			ids, _ := parseVLANList(s.FilterVLAN)
			for _, sl := range mine {
				for _, v := range ids {
					p.VLANs[spanVLAN{sl, v, spanRX}], p.VLANs[spanVLAN{sl, v, spanTX}] = true, true
				}
			}
		}
		rx, tx := map[string]bool{}, map[string]bool{}
		for _, x := range s.Sources {
			names := []string{x.Interface}
			if x.VLAN != 0 {
				names = spanVLANPorts(c, x.VLAN)
				for _, sl := range mine {
					if x.Direction != "tx" {
						p.VLANs[spanVLAN{sl, x.VLAN, spanRX}] = true
					}
					if x.Direction != "rx" {
						p.VLANs[spanVLAN{sl, x.VLAN, spanTX}] = true
					}
				}
			}
			for _, n := range names {
				rx[n] = rx[n] || x.Direction != "tx"
				tx[n] = tx[n] || x.Direction != "rx"
			}
		}
		for n, on := range rx {
			if on {
				src := source(n)
				src.RX = append(src.RX, mine...)
			}
		}
		for n, on := range tx {
			if on {
				src := source(n)
				src.TX = append(src.TX, mine...)
			}
		}
	}
	return p
}

// spanNative is the VLAN of the untagged frames of a switch port, 0 for other ports.
func spanNative(c *Config, name string) int {
	if m := sviRE.FindStringSubmatch(name); m != nil {
		return atoi(m[1])
	}
	p := c.L2.port(name)
	switch {
	case p == nil || !p.isSwitchport():
		return 0
	case p.Mode == "trunk":
		return p.native()
	}
	return p.access()
}

// spanVLANPorts are the switch ports that carry a VLAN.
func spanVLANPorts(c *Config, vlan int) []string {
	if c.L2 == nil {
		return nil
	}
	var out []string
	for i := range c.L2.Ports {
		p := &c.L2.Ports[i]
		if !p.isSwitchport() || p.ChannelGroup != 0 {
			continue
		}
		if p.Mode == "trunk" {
			ids, err := parseVLANList(p.Allowed)
			if err != nil || !slices.Contains(ids, vlan) && p.native() != vlan {
				continue
			}
		} else if p.access() != vlan && p.voiceID() != vlan {
			continue
		}
		out = append(out, p.Name)
	}
	return out
}

// spanERSPANDevice is the kernel device of an ERSPAN session. "nopmtudisc ignore-df":
// a copy too long for the path is fragmented; with path MTU discovery the kernel would
// send "fragmentation needed" to the host whose packet was copied.
func spanERSPANDevice(s MonitorSession) spanTunnel {
	e := s.er()
	a := []string{"type", "erspan", "seq", "key", strconv.Itoa(e.ID)}
	if s.Type == spanERSource {
		a = append(a, "local", e.Origin, "remote", e.Address)
	} else {
		a = append(a, "local", e.Address)
	}
	if e.VRF != "" {
		a = append(a, "dev", e.VRF)
	}
	if e.HeaderType == 3 {
		dir := "ingress"
		if !slices.ContainsFunc(s.Sources, func(x MonitorSource) bool { return x.Direction != "tx" }) && len(s.Sources) > 0 {
			dir = "egress"
		}
		a = append(a, "erspan_ver", "2", "erspan_dir", dir, "erspan_hwid", "0")
	} else {
		a = append(a, "erspan_ver", "1") // index 0: iproute2 refuses to be told so
	}
	if s.Type == spanERSource {
		a = append(a, "ttl", strconv.Itoa(orInt(e.TTL, 255)), "tos", fmt.Sprintf("0x%02x", e.DSCP<<2), "nopmtudisc", "ignore-df")
	}
	// the limit counts the VLAN tag as part of the frame's content
	return spanTunnel{Name: spanDevice(s.ID), Args: a, MTU: orInt(e.MTU, 1500) + 4}
}

// ---------------------------------------------------------------- runtime

type spanEngine struct {
	mu       sync.Mutex
	open     func() (tcBackend, error)
	run      l2Runner
	be       tcBackend
	sessions []MonitorSession
	plan     spanPlan
	err      string
	portErr  map[string]error
	progs    [4]tcPorts
	tables   [3]tcTable
	stats    map[int]bool // slots whose counters exist
	dst      map[string]string
	tunnels  map[string]string // name -> what it was created with
	raised   map[string]int    // destination ports set up, by index
	ticks    int
	stop     chan struct{}
	done     chan struct{}
}

func newSpanEngine(open func() (tcBackend, error), run l2Runner) *spanEngine {
	e := &spanEngine{open: open, run: run}
	e.reset()
	return e
}

func (e *spanEngine) reset() {
	e.sessions, e.plan, e.err, e.portErr = nil, spanPlan{}, "", nil
	e.stats, e.dst, e.raised = map[int]bool{}, map[string]string{}, map[string]int{}
	if e.tunnels == nil {
		e.tunnels = map[string]string{}
	}
	for i := range e.progs {
		e.progs[i] = tcPorts{prog: i}
	}
	e.tables = [3]tcTable{{m: smSrc}, {m: smSlot}, {m: smVLAN}}
}

func (e *spanEngine) configure(c *Config) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	plan := planSpan(c)
	if e.be == nil {
		e.reset()
	}
	// a slot that now means another destination starts counting from zero
	for i := range e.stats {
		if i > len(plan.Slots) || i > len(e.plan.Slots) || plan.Slots[i-1].Session != e.plan.Slots[i-1].Session || plan.Slots[i-1].Dev != e.plan.Slots[i-1].Dev {
			delete(e.stats, i)
		}
	}
	e.sessions, e.plan = slices.Clone(c.MonitorSessions), plan
	if e.be == nil {
		be, err := e.open()
		if err == nil {
			if err = be.Load(spanMaps, spanProgs); err != nil {
				be.Close()
			}
		}
		if err != nil {
			e.err = err.Error()
			return err
		}
		e.be = be
		for i := range spanProgs {
			be.Sweep(i, nil)
		}
	}
	return e.sync(true)
}

// sync brings the kernel to the plan.
func (e *spanEngine) sync(check bool) error {
	if e.be == nil {
		return errors.New(e.err)
	}
	var errs []error
	e.portErr = map[string]error{}
	want := map[string]spanTunnel{}
	for _, t := range e.plan.Tunnels {
		want[t.Name] = t
	}
	for name, old := range e.tunnels {
		if t, ok := want[name]; !ok || t.key() != old || e.be.Index(name) == 0 {
			if e.be.Index(name) != 0 {
				if out, err := e.run("ip", "link", "delete", "dev", name); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w: %s", name, err, out))
				}
			}
			delete(e.tunnels, name)
		}
	}
	for name, t := range want {
		if e.tunnels[name] != "" {
			continue
		}
		if err := t.create(e.run); err != nil {
			e.portErr[name] = err
			errs = append(errs, err)
			continue
		}
		e.tunnels[name] = t.key()
	}

	src, slots := map[string][]byte{}, map[string][]byte{}
	for i, s := range e.plan.Slots {
		n := i + 1
		if !e.stats[n] {
			if err := e.be.Put(smStats, ne32(uint32(n)), make([]byte, 24)); err != nil {
				errs = append(errs, err)
			} else {
				e.stats[n] = true
			}
		}
		idx := e.be.Index(s.Dev)
		if idx == 0 {
			if e.portErr[s.Dev] == nil {
				e.portErr[s.Dev] = errNoIface
			}
			continue
		}
		flags := 0
		if s.Filtered {
			flags |= spanFlagVLAN
		}
		if s.Origin.IsValid() {
			flags |= spanFlagERSPAN
		}
		slots[string(ne32(uint32(n)))] = spanSlotValue(idx, flags, s.Origin, s.Dest)
	}
	on := [4]map[string]bool{{}, {}, {}, {}}
	for name, s := range e.plan.Sources {
		idx := e.be.Index(name)
		if len(s.RX) > 0 {
			on[spRX][name] = true
		}
		if len(s.TX) > 0 {
			on[spTX][name] = true
		}
		if idx == 0 {
			continue
		}
		for dir, list := range [][]int{s.RX, s.TX} {
			v := append(ne32(uint32(s.Native)), make([]byte, spanPortSlots)...)
			for i, n := range list[:min(len(list), spanPortSlots)] {
				v[4+i] = byte(n)
			}
			if len(list) > 0 {
				src[string(ne32(uint32(idx), uint32(dir)))] = v
			}
		}
	}
	vlans := map[string][]byte{}
	for v := range e.plan.VLANs {
		vlans[string(spanVLANKey(v.Slot, v.VLAN, v.Dir))] = ne32(1)
	}
	// destinations first: a port must refuse everything else before the first copy
	dst := map[string]string{}
	for name, untag := range e.plan.Ports {
		on[spDstIn][name], on[spDstOut][name] = true, true
		idx := e.be.Index(name)
		if idx == 0 {
			continue
		}
		k, v := string(ne32(uint32(idx))), ne32(uint32(b2i(untag)), 0, 0, 0)
		dst[k] = string(v[:4])
		if e.dst[k] != dst[k] {
			if err := e.be.Put(smDst, []byte(k), v); err != nil {
				errs = append(errs, err)
			}
		}
		if e.raised[name] != idx && !e.plan.Down[name] && e.tunnels[name] == "" {
			if out, err := e.run("ip", "link", "set", "dev", name, "up"); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w: %s", name, err, out))
			}
			e.raised[name] = idx
		}
	}
	for name := range e.raised {
		if _, ok := e.plan.Ports[name]; !ok || e.plan.Down[name] {
			delete(e.raised, name)
		}
	}
	for k := range e.dst {
		if _, ok := dst[k]; !ok {
			errs = append(errs, e.be.Del(smDst, []byte(k)))
		}
	}
	e.dst = dst
	attach := func(i int) {
		for name, err := range e.progs[i].sync(e.be, on[i], check) {
			if e.portErr[name] == nil { // why the device is missing says more
				e.portErr[name] = err
			}
		}
	}
	attach(spDstIn)
	attach(spDstOut)
	errs = append(errs, e.tables[2].sync(e.be, vlans), e.tables[1].sync(e.be, slots), e.tables[0].sync(e.be, src))
	attach(spRX)
	attach(spTX)
	err := errors.Join(errs...)
	e.err = ""
	if err != nil {
		e.err = err.Error()
	}
	return err
}

func (t spanTunnel) key() string { return fmt.Sprint(t.Args, t.MTU) }

func (t spanTunnel) create(run l2Runner) error {
	_, _ = run("ip", "link", "delete", "dev", t.Name) // of an earlier run
	if out, err := run(append([]string{"ip", "link", "add", "name", t.Name}, t.Args...)...); err != nil {
		return fmt.Errorf("%s: %w: %s", t.Name, err, out)
	}
	// before the MTU: under 1280 the kernel takes IPv6 off the device, and then refuses
	// this. A kernel without IPv6 refuses it as well, and does not need it.
	_, _ = run("ip", "link", "set", "dev", t.Name, "addrgenmode", "none")
	if out, err := run("ip", "link", "set", "dev", t.Name, "alias", spanAlias, "mtu", strconv.Itoa(t.MTU), "up"); err != nil {
		_, _ = run("ip", "link", "delete", "dev", t.Name)
		return fmt.Errorf("%s: %w: %s", t.Name, err, out)
	}
	return nil
}

func (e *spanEngine) start() {
	e.stop, e.done = make(chan struct{}), make(chan struct{})
	go tcLoop(e.stop, e.done, e.tick)
}

func (e *spanEngine) tick() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.be == nil {
		return
	}
	e.ticks++
	was := e.err
	if err := e.sync(e.ticks%5 == 0); err != nil && err.Error() != was {
		slog.Warn("port mirroring not fully in effect", "err", err)
	}
}

func (e *spanEngine) shutdown() {
	if e.stop != nil {
		close(e.stop)
		<-e.done
		e.stop = nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.be != nil {
		e.plan = spanPlan{}
		if err := e.sync(false); err != nil {
			slog.Warn("port mirroring: cleaning up", "err", err)
		}
		e.be.Close()
		e.be = nil
	}
	e.reset()
}

// MonitorStatus is one session in /api/monitor.
type MonitorStatus struct {
	MonitorSession
	Up      bool           `json:"up"`
	Reason  string         `json:"reason,omitempty"` // why it is not up
	Copies  []MonitorCount `json:"copies,omitempty"`
	Missing []string       `json:"missing,omitempty"` // sources that are not copied, and why
	Device  string         `json:"device,omitempty"`  // the ERSPAN device
}

type MonitorCount struct {
	Destination string `json:"destination"`
	Packets     uint64 `json:"packets"`
	Bytes       uint64 `json:"bytes"`
	Failed      uint64 `json:"failed"`            // copies the destination did not take
	Refused     uint64 `json:"refused,omitempty"` // other frames at the destination, dropped
}

func (e *spanEngine) status() []MonitorStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []MonitorStatus{}
	for _, s := range e.sessions {
		st := MonitorStatus{MonitorSession: s, Up: true}
		if s.Type != "" {
			st.Device = spanDevice(s.ID)
		}
		down := func(why string) {
			if st.Up {
				st.Up, st.Reason = false, why
			}
		}
		if why := e.plan.Why[s.ID]; why != "" {
			down(why)
		}
		if e.be == nil {
			down("not possible here: " + e.err)
		}
		good, slots := 0, 0
		var lastErr string
		for i, sl := range e.plan.Slots {
			if sl.Session != s.ID {
				continue
			}
			slots++
			if err := e.portErr[sl.Dev]; err != nil {
				lastErr = sl.Dev + ": " + err.Error()
			} else {
				good++
			}
			n := MonitorCount{Destination: sl.Dev}
			if e.be != nil {
				if v := e.be.Get(smStats, ne32(uint32(i+1))); len(v) == 24 {
					n.Packets, n.Bytes, n.Failed = binary.NativeEndian.Uint64(v), binary.NativeEndian.Uint64(v[8:]), binary.NativeEndian.Uint64(v[16:])
				}
			}
			if e.be != nil {
				if v := e.be.Get(smDst, ne32(uint32(e.be.Index(sl.Dev)))); len(v) == 16 {
					n.Refused = binary.NativeEndian.Uint64(v[8:])
				}
			}
			st.Copies = append(st.Copies, n)
		}
		if slots > 0 && good == 0 {
			down(lastErr)
		}
		if err := e.portErr[spanDevice(s.ID)]; err != nil && s.Type != "" {
			down(err.Error())
		}
		for _, x := range s.Sources {
			if err := e.portErr[x.Interface]; err != nil && x.Interface != "" && s.running() {
				st.Missing = append(st.Missing, x.Interface+": "+err.Error())
			}
		}
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b MonitorStatus) int { return a.ID - b.ID })
	return out
}

var spanRT = newSpanEngine(openTCBackend, execRunner)

func (r *Router) monitorUnit(old, target *Config) *unit {
	deps := []string{"layer2"}
	for _, c := range []*Config{old, target} {
		if c == nil {
			continue
		}
		for _, s := range c.MonitorSessions {
			if v := s.er().VRF; v != "" && !slices.Contains(deps, "vrf "+v) {
				deps = append(deps, "vrf "+v)
			}
		}
	}
	configure := func(c *Config) error {
		// a kernel that cannot do it must not stop the router: it is logged and shown
		if err := spanRT.configure(c); err != nil {
			slog.Warn("port mirroring not in effect", "err", err)
		}
		return nil
	}
	u := &unit{name: "monitor-sessions", class: classUpdate, deps: deps,
		spec: func(c *Config) any {
			if len(c.MonitorSessions) == 0 {
				return nil
			}
			return struct {
				S []MonitorSession
				P spanPlan
			}{c.MonitorSessions, planSpan(c)}
		},
		start: func(c *Config) error {
			_ = configure(c)
			spanRT.start()
			r.onStop("monitor-sessions", spanRT.shutdown)
			return nil
		}}
	u.update = func(_, c *Config) error { return configure(c) }
	return u
}

func registerMonitorAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/monitor", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(spanRT.status())
	})
}

// spanVPPModes hands the mirrored ports to the kernel, whose classifiers make the copies.
func spanVPPModes(c *Config, set func(name, why string)) {
	p := planSpan(c)
	for name := range p.Sources {
		if m := subIfaceRE.FindStringSubmatch(name); m != nil {
			name = m[1]
		}
		set(name, "port mirroring source (monitor session)")
	}
	for name := range p.Ports {
		set(name, "port mirroring destination (monitor session)")
	}
}

// tcStalePrograms are the programs of features that are not configured: nothing would
// take them off a port again. Programs of a configured feature stay in force until its
// unit replaces them.
func tcStalePrograms(c *Config) []tcProg {
	var out []tcProg
	if len(c.MonitorSessions) == 0 {
		out = append(out, spanProgs...)
	}
	if len(c.StormControl) == 0 {
		out = append(out, stormProgs...)
	}
	if !c.CDP.running() && !c.UDLD.running() {
		out = append(out, snapProgs...)
	}
	if c.CFM == nil || !c.CFM.Enabled {
		out = append(out, cfmProgs...)
	}
	if len(c.ERPS.ports()) == 0 {
		out = append(out, erpsProgs...)
	}
	if !c.LinkOAM.running() {
		out = append(out, linkOAMProgs...)
	}
	if len(macsecPorts(c)) == 0 {
		out = append(out, macsecProgs...)
	}
	if len(subPorts(c)) == 0 {
		out = append(out, subPrograms(0)...)
	}
	if planQoSPre(c) == nil {
		out = append(out, qosPreProgs...)
	}
	if !c.L2.hasPrivate() {
		out = append(out, pvlanProgs...)
	}
	if _, idle := planVPC(c); idle != "" {
		out = append(out, vpcPrograms(0, 0, 0)...)
	}
	return out
}

package main

// Private VLANs (IOS "private-vlan"): isolated and community VLANs under a primary VLAN,
// host and promiscuous ports, trunks between switches, and the mapping of the primary
// VLAN's SVI. See docs/switching.md, and pvlan_bpf.go for how it is enforced.
//
// It fails closed. The layer 2 unit gives a private VLAN port no VLAN at all; this
// unit adds the primary VLAN once the port's classifiers are in place, and takes it away
// again if they cannot be.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	modePVHost    = "pvlan-host"
	modePVPromisc = "pvlan-promiscuous"
)

// PVLANSVI is "private-vlan mapping LIST" on an SVI.
type PVLANSVI struct {
	Interface string `json:"interface"`
	Secondary string `json:"secondary"`
}

func (p *L2Port) pvlan() bool { return p.Mode == modePVHost || p.Mode == modePVPromisc }

// pvPrimaryVLAN is the primary VLAN of a private VLAN port, 0 while it is not configured.
func (p *L2Port) pvPrimaryVLAN() int {
	if p.Mode == modePVHost {
		return p.PVHostPrimary
	}
	return p.PVMapPrimary
}

func (c *L2Config) vlan(id int) *VLANConf {
	for i := range c.VLANs {
		if c.VLANs[i].ID == id {
			return &c.VLANs[i]
		}
	}
	return nil
}

func (c *L2Config) hasPrivate() bool {
	return c != nil && (slices.ContainsFunc(c.VLANs, func(v VLANConf) bool { return v.Private != "" }) ||
		slices.ContainsFunc(c.Ports, func(p L2Port) bool { return p.pvlan() }))
}

func (c *L2Config) validatePrivate() error {
	list := func(what, s string) error {
		if s == "" {
			return nil
		}
		if s == "all" || s == "none" {
			return fmt.Errorf("%s: a list of VLAN IDs is needed", what)
		}
		if _, err := parseVLANList(s); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	}
	owner := map[int]int{}
	for _, v := range c.VLANs {
		what := fmt.Sprintf("vlan %d", v.ID)
		switch v.Private {
		case "":
		case "primary", "isolated", "community":
			if v.ID == 1 {
				return fmt.Errorf("vlan 1 cannot be a private VLAN")
			}
		default:
			return fmt.Errorf("%s: private-vlan must be primary, isolated or community", what)
		}
		if v.Association == "" {
			continue
		}
		if v.Private != "primary" {
			return fmt.Errorf("%s: private-vlan association belongs to a primary VLAN", what)
		}
		if err := list(what, v.Association); err != nil {
			return err
		}
		ids, _ := parseVLANList(v.Association)
		isolated := 0
		for _, s := range ids {
			if s == v.ID {
				return fmt.Errorf("%s cannot be associated with itself", what)
			}
			if o := owner[s]; o != 0 {
				return fmt.Errorf("%s: vlan %d is already associated with vlan %d", what, s, o)
			}
			owner[s] = v.ID
			if x := c.vlan(s); x != nil && x.Private == "isolated" {
				if isolated != 0 {
					return fmt.Errorf("%s: a primary VLAN has one isolated VLAN, not %d and %d", what, isolated, s)
				}
				isolated = s
			}
		}
	}
	for i := range c.Ports {
		p := &c.Ports[i]
		what := "interface " + p.Name
		for _, v := range []int{p.PVHostPrimary, p.PVHostSecondary, p.PVMapPrimary} {
			if v < 0 || v > 4094 {
				return fmt.Errorf("%s: VLAN out of range", what)
			}
		}
		if err := list(what, p.PVMapping); err != nil {
			return err
		}
		if p.isSwitchport() && !p.pvlan() && p.Mode != "trunk" {
			if v := c.vlan(p.access()); v != nil && v.Private != "" {
				return fmt.Errorf("%s: vlan %d is a private VLAN; use switchport mode private-vlan host or promiscuous", what, v.ID)
			}
		}
	}
	seen := map[string]bool{}
	for _, s := range c.PVLANSVIs {
		if !sviRE.MatchString(s.Interface) || seen[s.Interface] {
			return fmt.Errorf("private-vlan mapping belongs on a VLAN interface, once (%s)", s.Interface)
		}
		seen[s.Interface] = true
		if err := list("interface "+s.Interface, s.Secondary); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- plan

type pvPort struct {
	Kind, VLAN, Type int
	Primary          int   // host and promiscuous ports: the bridge VLAN they get
	Pairs            []int // secondaries mapped to a promiscuous port or SVI, or carried by a trunk
}

type pvPlan struct {
	VLANs map[int][2]int // VLAN -> primary, type
	Ports map[string]pvPort
	Why   map[string]string // ports that cannot be used yet
}

func planPVLAN(c *Config) pvPlan {
	p := pvPlan{VLANs: map[int][2]int{}, Ports: map[string]pvPort{}, Why: map[string]string{}}
	l := c.L2
	if l == nil {
		return p
	}
	of := map[int][]int{} // primary -> usable secondaries
	for _, v := range l.VLANs {
		if v.Private != "primary" {
			continue
		}
		p.VLANs[v.ID] = [2]int{v.ID, pvPrimary}
		ids := []int{}
		if v.Association != "" {
			ids, _ = parseVLANList(v.Association)
		}
		for _, s := range ids {
			x := l.vlan(s)
			if x == nil || x.Private != "isolated" && x.Private != "community" {
				continue
			}
			typ := pvIsolated
			if x.Private == "community" {
				typ = pvCommunity
			}
			p.VLANs[s] = [2]int{v.ID, typ}
			of[v.ID] = append(of[v.ID], s)
		}
	}
	// what a mapping names and the primary VLAN has
	mapped := func(primary int, s string) []int {
		if s == "" {
			return nil
		}
		ids, _ := parseVLANList(s)
		return slices.DeleteFunc(ids, func(v int) bool { return !slices.Contains(of[primary], v) })
	}
	for i := range l.Ports {
		x := &l.Ports[i]
		if x.ChannelGroup != 0 {
			continue
		}
		switch x.Mode {
		case modePVHost:
			v := p.VLANs[x.PVHostSecondary]
			switch {
			case x.PVHostPrimary == 0:
				p.Why[x.Name] = "no private-vlan host-association"
			case p.VLANs[x.PVHostPrimary][1] != pvPrimary:
				p.Why[x.Name] = fmt.Sprintf("vlan %d is not a primary VLAN", x.PVHostPrimary)
			case v[0] != x.PVHostPrimary || v[1] == pvPrimary:
				p.Why[x.Name] = fmt.Sprintf("vlan %d is not an isolated or community VLAN associated with vlan %d", x.PVHostSecondary, x.PVHostPrimary)
			default:
				p.Ports[x.Name] = pvPort{Kind: pvKindHost, VLAN: x.PVHostSecondary, Type: v[1], Primary: x.PVHostPrimary}
			}
		case modePVPromisc:
			switch {
			case x.PVMapPrimary == 0:
				p.Why[x.Name] = "no private-vlan mapping"
			case p.VLANs[x.PVMapPrimary][1] != pvPrimary:
				p.Why[x.Name] = fmt.Sprintf("vlan %d is not a primary VLAN", x.PVMapPrimary)
			default:
				p.Ports[x.Name] = pvPort{Kind: pvKindPromisc, Primary: x.PVMapPrimary, Pairs: mapped(x.PVMapPrimary, x.PVMapping)}
			}
		case "trunk":
			if len(p.VLANs) == 0 {
				continue
			}
			allowed, _ := parseVLANList(x.Allowed)
			t := pvPort{Kind: pvKindTrunk, VLAN: x.native()}
			for v, d := range p.VLANs {
				if d[1] != pvPrimary && slices.Contains(allowed, v) {
					t.Pairs = append(t.Pairs, v)
				}
			}
			slices.Sort(t.Pairs)
			p.Ports[x.Name] = t
		}
	}
	for _, ic := range c.Interfaces {
		m := sviRE.FindStringSubmatch(ic.Name)
		if m == nil || p.VLANs[atoi(m[1])][1] != pvPrimary {
			continue
		}
		s := pvPort{Kind: pvKindSVI}
		for _, x := range l.PVLANSVIs {
			if x.Interface == ic.Name {
				s.Pairs = mapped(atoi(m[1]), x.Secondary)
			}
		}
		p.Ports[ic.Name] = s
	}
	return p
}

// pvFence are the private VLAN ports whose classifiers are in place, with the primary VLAN
// they are for: planL2 leaves the VLAN on these ports and gives the others none.
type pvFence struct {
	mu    sync.Mutex
	ports map[string]int
}

var pvlanFence = &pvFence{}

func (f *pvFence) get() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.ports)
}

func (f *pvFence) set(port string, primary int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if primary == 0 {
		delete(f.ports, port)
		return
	}
	if f.ports == nil {
		f.ports = map[string]int{}
	}
	f.ports[port] = primary
}

// ---------------------------------------------------------------- runtime

type pvEngine struct {
	mu    sync.Mutex
	open  func() (tcBackend, error)
	run   l2Runner
	fence *pvFence
	be    tcBackend
	conf  *Config
	plan  pvPlan
	err   string
	bad   map[string]error
	progs [2]tcPorts
	pairs tcTable
	vlans tcTable
	ports map[string]string // map key -> value written, without the counter
	index map[string]int    // fenced ports
	ticks int
	stop  chan struct{}
	done  chan struct{}
}

func newPVEngine(open func() (tcBackend, error), run l2Runner, fence *pvFence) *pvEngine {
	e := &pvEngine{open: open, run: run, fence: fence}
	e.reset()
	return e
}

func (e *pvEngine) reset() {
	e.conf, e.plan, e.err, e.bad = nil, pvPlan{}, "", map[string]error{}
	e.progs = [2]tcPorts{{prog: pvIn}, {prog: pvOut}}
	e.pairs, e.vlans = tcTable{m: pmPair}, tcTable{m: pmVLAN}
	e.ports, e.index = map[string]string{}, map[string]int{}
}

func (e *pvEngine) configure(c *Config) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.conf, e.plan = c, planPVLAN(c)
	if e.be == nil {
		be, err := e.open()
		if err == nil {
			if err = be.Load(pvlanMaps, pvlanProgs); err != nil {
				be.Close()
			}
		}
		if err != nil {
			e.err = err.Error()
			return err
		}
		e.be, e.err = be, ""
		in, out := e.want()
		be.Sweep(pvIn, in)
		be.Sweep(pvOut, out)
	}
	return e.sync(true)
}

func (e *pvEngine) want() (in, out map[string]bool) {
	in, out = map[string]bool{}, map[string]bool{}
	for n, p := range e.plan.Ports {
		in[n] = true
		if p.Kind != pvKindSVI {
			out[n] = true
		}
	}
	return
}

// unfence takes the primary VLAN off a port whose classifiers are not in place. A port
// that is no private VLAN port any more belongs to the layer 2 unit again.
func (e *pvEngine) unfence(port string, stopping bool) error {
	primary := e.fence.get()[port]
	e.fence.set(port, 0)
	delete(e.index, port)
	if primary == 0 || e.be.Index(port) == 0 {
		return nil
	}
	if e.conf != nil && !stopping {
		if p := e.conf.L2.port(port); p == nil || !p.pvlan() {
			return nil
		}
	}
	if out, err := e.run("bridge", "vlan", "del", "dev", port, "vid", strconv.Itoa(primary)); err != nil {
		return fmt.Errorf("%s: %w: %s", port, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (e *pvEngine) sync(check bool) error {
	var errs []error
	for port, primary := range e.fence.get() {
		if e.plan.Ports[port].Primary != primary || e.be.Index(port) != e.index[port] {
			errs = append(errs, e.unfence(port, false))
		}
	}
	vl, pairs, ports := map[string][]byte{}, map[string][]byte{}, map[string]string{}
	for v, d := range e.plan.VLANs {
		vl[string(ne32(uint32(v)))] = ne32(uint32(d[0]), uint32(d[1]))
	}
	for name, p := range e.plan.Ports {
		idx := e.be.Index(name)
		if idx == 0 {
			continue
		}
		for _, s := range p.Pairs {
			pairs[string(ne32(uint32(idx), uint32(s)))] = ne32(1)
		}
		ports[string(ne32(uint32(idx)))] = string(pvPortValue(p.Kind, p.VLAN, p.Type)[:16])
	}
	for k := range e.ports {
		if _, ok := ports[k]; !ok {
			errs = append(errs, e.be.Del(pmPort, []byte(k)))
			delete(e.ports, k)
		}
	}
	for k, v := range ports {
		if e.ports[k] == v {
			continue
		}
		if err := e.be.Put(pmPort, []byte(k), append([]byte(v), make([]byte, 8)...)); err != nil {
			errs = append(errs, err)
			continue
		}
		e.ports[k] = v
	}
	errs = append(errs, e.vlans.sync(e.be, vl), e.pairs.sync(e.be, pairs))
	in, out := e.want()
	e.bad = e.progs[pvIn].sync(e.be, in, check)
	maps.Copy(e.bad, e.progs[pvOut].sync(e.be, out, check))
	mapsOK := errors.Join(errs...) == nil
	for name, p := range e.plan.Ports {
		if p.Primary == 0 {
			continue
		}
		if err := e.bad[name]; err != nil || !mapsOK {
			if err != errNoIface {
				errs = append(errs, err, e.unfence(name, false))
			}
			continue
		}
		if e.fence.get()[name] == p.Primary {
			continue
		}
		if out, err := e.run("bridge", "vlan", "add", "dev", name, "vid", strconv.Itoa(p.Primary), "pvid", "untagged"); err != nil {
			e.bad[name] = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
			errs = append(errs, fmt.Errorf("%s: %w", name, e.bad[name]))
			continue
		}
		e.fence.set(name, p.Primary)
		e.index[name] = e.be.Index(name)
	}
	return errors.Join(errs...)
}

func (e *pvEngine) start() {
	e.stop, e.done = make(chan struct{}), make(chan struct{})
	go tcLoop(e.stop, e.done, e.tick)
}

func (e *pvEngine) tick() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.be == nil {
		return
	}
	e.ticks++
	err := e.sync(e.ticks%5 == 0)
	if err != nil && err.Error() != e.err {
		slog.Warn("private VLANs not fully in effect; the ports concerned carry no traffic", "err", err)
	}
	e.err = ""
	if err != nil {
		e.err = err.Error()
	}
}

// shutdown leaves everything in force when the router is only restarting.
func (e *pvEngine) shutdown(restart bool) {
	if e.stop != nil {
		close(e.stop)
		<-e.done
		e.stop = nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.be != nil {
		if !restart {
			for port := range e.fence.get() { // first the VLAN, then what guarded it
				if err := e.unfence(port, true); err != nil {
					slog.Warn("private VLANs: cleaning up", "err", err)
				}
			}
			e.progs[pvIn].sync(e.be, nil, false)
			e.progs[pvOut].sync(e.be, nil, false)
		}
		e.be.Close()
		e.be = nil
	}
	e.reset()
}

// PVLANStatus is /api/private-vlan.
type PVLANStatus struct {
	VLANs []PVLANVLANStatus `json:"vlans"`
	Ports []PVLANPortStatus `json:"ports"`
	SVIs  []PVLANSVIStatus  `json:"svis"`
}

type PVLANVLANStatus struct {
	Primary   int      `json:"primary,omitempty"`   // 0: not associated
	Secondary int      `json:"secondary,omitempty"` // 0: a primary VLAN without secondaries
	Type      string   `json:"type"`                // isolated, community, primary
	Ports     []string `json:"ports"`
}

type PVLANPortStatus struct {
	Interface string `json:"interface"`
	Mode      string `json:"mode"` // host, promiscuous, trunk
	Primary   int    `json:"primary,omitempty"`
	Secondary string `json:"secondary,omitempty"`
	Active    bool   `json:"active"`
	Reason    string `json:"reason,omitempty"`
	Dropped   uint64 `json:"dropped"` // frames kept from leaving here, or a trunk's not carried secondaries
}

type PVLANSVIStatus struct {
	Interface string `json:"interface"`
	Mapping   string `json:"mapping"` // secondaries that reach the router
	Dropped   uint64 `json:"dropped"`
}

func (e *pvEngine) status() PVLANStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := PVLANStatus{VLANs: []PVLANVLANStatus{}, Ports: []PVLANPortStatus{}, SVIs: []PVLANSVIStatus{}}
	if e.conf == nil || e.conf.L2 == nil {
		return st
	}
	drops := func(name string) uint64 {
		if e.be == nil || e.be.Index(name) == 0 {
			return 0
		}
		return pvDrops(e.be.Get(pmPort, ne32(uint32(e.be.Index(name)))))
	}
	member := func(primary, secondary int) []string {
		out := []string{}
		for n, p := range e.plan.Ports {
			if p.Kind == pvKindHost && p.VLAN == secondary || p.Kind == pvKindPromisc && p.Primary == primary && (secondary == 0 || slices.Contains(p.Pairs, secondary)) {
				out = append(out, n)
			}
		}
		slices.SortFunc(out, func(a, b string) int { return int(b2i(ifaceLess(b, a)) - b2i(ifaceLess(a, b))) })
		return out
	}
	for _, v := range e.conf.L2.VLANs {
		if v.Private == "" {
			continue
		}
		d := e.plan.VLANs[v.ID]
		x := PVLANVLANStatus{Primary: d[0], Type: v.Private}
		if v.Private == "primary" {
			if slices.ContainsFunc(slices.Collect(maps.Values(e.plan.VLANs)), func(o [2]int) bool { return o[0] == v.ID && o[1] != pvPrimary }) {
				continue // its secondaries are listed
			}
			x.Ports = member(v.ID, 0)
		} else {
			x.Secondary, x.Ports = v.ID, member(d[0], v.ID)
		}
		st.VLANs = append(st.VLANs, x)
	}
	slices.SortFunc(st.VLANs, func(a, b PVLANVLANStatus) int {
		return (a.Primary*5000 + a.Secondary) - (b.Primary*5000 + b.Secondary)
	})
	fenced := e.fence.get()
	for i := range e.conf.L2.Ports {
		p := &e.conf.L2.Ports[i]
		pp, planned := e.plan.Ports[p.Name]
		if !p.pvlan() && !planned {
			continue
		}
		x := PVLANPortStatus{Interface: p.Name, Mode: strings.TrimPrefix(p.Mode, "pvlan-"), Primary: pp.Primary, Dropped: drops(p.Name)}
		if p.pvlan() {
			x.Primary = p.pvPrimaryVLAN()
			x.Active = fenced[p.Name] != 0
		} else {
			x.Active = e.bad[p.Name] == nil && e.be != nil
		}
		if p.Mode == modePVHost {
			x.Secondary = strconv.Itoa(p.PVHostSecondary)
		} else if len(pp.Pairs) > 0 {
			x.Secondary = formatVLANList(pp.Pairs)
		}
		switch {
		case e.plan.Why[p.Name] != "":
			x.Reason = e.plan.Why[p.Name]
		case e.be == nil:
			x.Reason = e.err
		case e.bad[p.Name] != nil:
			x.Reason = e.bad[p.Name].Error()
		}
		st.Ports = append(st.Ports, x)
	}
	for n, p := range e.plan.Ports {
		if p.Kind == pvKindSVI {
			m := ""
			if len(p.Pairs) > 0 {
				m = formatVLANList(p.Pairs)
			}
			st.SVIs = append(st.SVIs, PVLANSVIStatus{n, m, drops(n)})
		}
	}
	slices.SortFunc(st.SVIs, func(a, b PVLANSVIStatus) int { return strings.Compare(a.Interface, b.Interface) })
	return st
}

var pvlanRT = newPVEngine(openTCBackend, execRunner, pvlanFence)

func (r *Router) pvlanUnit() *unit {
	configure := func(c *Config) {
		if err := pvlanRT.configure(c); err != nil {
			slog.Warn("private VLANs not in effect; their ports carry no traffic", "err", err)
		}
	}
	u := &unit{name: "private-vlan", class: classUpdate, deps: []string{"layer2"},
		spec: func(c *Config) any {
			if !c.L2.hasPrivate() {
				return nil
			}
			return struct {
				V []VLANConf
				P []L2Port
				S []PVLANSVI
				N pvPlan
			}{c.L2.VLANs, c.L2.Ports, c.L2.PVLANSVIs, planPVLAN(c)}
		},
		start: func(c *Config) error {
			configure(c)
			pvlanRT.start()
			r.onStop("private-vlan", func() { pvlanRT.shutdown(restarting.Load()) })
			return nil
		}}
	u.update = func(_, c *Config) error { configure(c); return nil }
	return u
}

func registerPVLANAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/private-vlan", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(pvlanRT.status())
	})
}

// ---------------------------------------------------------------- grammar

func pvlanVLANGrammar() *cliNode {
	typ := func(word, help string) *cliNode {
		return kw(word, help).set(func(b *iosB, _ []string) error { b.vlanDef(b.vlan).Private = word; return nil }).key(1)
	}
	return kw("private-vlan", "Make this a private VLAN",
		typ("primary", "The VLAN of promiscuous ports, which the secondary VLANs belong to"),
		typ("isolated", "Secondary VLAN whose hosts reach only promiscuous ports"),
		typ("community", "Secondary VLAN whose hosts reach each other and promiscuous ports"),
		kw("association", "Secondary VLANs of this primary VLAN",
			param("WORD", "VLAN IDs, e.g. 101,102-104").set(func(b *iosB, t []string) error {
				list, err := canonVLANList(t[2])
				b.vlanDef(b.vlan).Association = list
				return err
			})))
}

func addPVLANGrammar(g map[string]*cliNode) {
	g[modeVLAN].children = append(g[modeVLAN].children, pvlanVLANGrammar())
	port := func(f func(p *L2Port, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.l2Port(b.iface), t) }
	}
	for _, n := range g[modeIf].children {
		if n.word != "switchport" {
			continue
		}
		for _, m := range n.children {
			if m.word != "mode" {
				continue
			}
			mode := func(word, help, v string) *cliNode {
				return kw(word, help).set(port(func(p *L2Port, _ []string) error { p.Mode, p.Switchport = v, false; return nil })).key(2)
			}
			m.children = append(m.children, kw("private-vlan", "Port of a private VLAN",
				mode("host", "Port of a secondary VLAN", modePVHost),
				mode("promiscuous", "Port that reaches the hosts of all mapped secondary VLANs", modePVPromisc)))
		}
		n.children = append(n.children, kw("private-vlan", "Private VLANs of the port",
			kw("host-association", "VLANs of a host port",
				param("<2-4094>", "Primary VLAN", param("<2-4094>", "Secondary VLAN").set(port(func(p *L2Port, t []string) error {
					p.PVHostPrimary, p.PVHostSecondary = atoi(t[3]), atoi(t[4])
					return nil
				})))),
			kw("mapping", "VLANs of a promiscuous port",
				param("<2-4094>", "Primary VLAN", param("WORD", "Secondary VLANs, e.g. 101,102-104").set(port(func(p *L2Port, t []string) error {
					list, err := canonVLANList(t[4])
					p.PVMapPrimary, p.PVMapping = atoi(t[3]), list
					return err
				}))))))
	}
	g[modeIf].children = append(g[modeIf].children, kw("private-vlan", "Private VLANs of a VLAN interface",
		kw("mapping", "Secondary VLANs whose hosts reach the router through this interface",
			param("WORD", "VLAN IDs, e.g. 101,102-104").set(func(b *iosB, t []string) error {
				list, err := canonVLANList(t[2])
				l := b.l2()
				l.PVLANSVIs = append(slices.DeleteFunc(l.PVLANSVIs, func(s PVLANSVI) bool { return s.Interface == b.iface }), PVLANSVI{b.iface, list})
				return err
			}))))
}

func (v VLANConf) privateLines() []string {
	var out []string
	if v.Private != "" {
		out = append(out, "private-vlan "+v.Private)
	}
	if v.Association != "" {
		out = append(out, "private-vlan association "+v.Association)
	}
	return out
}

func (p *L2Port) privateLines() []string {
	var out []string
	if p.PVHostPrimary != 0 {
		out = append(out, fmt.Sprintf("switchport private-vlan host-association %d %d", p.PVHostPrimary, p.PVHostSecondary))
	}
	if p.PVMapPrimary != 0 {
		out = append(out, fmt.Sprintf("switchport private-vlan mapping %d %s", p.PVMapPrimary, p.PVMapping))
	}
	return out
}

// ---------------------------------------------------------------- show

func (c *cliCtx) showPrivateVLAN() error {
	var st PVLANStatus
	if err := c.get("/api/private-vlan", &st); err != nil {
		return err
	}
	w := c.out
	num := func(n int) string {
		if n == 0 {
			return ""
		}
		return strconv.Itoa(n)
	}
	fmt.Fprintf(w, "%-8s%-10s%-18s%s\n", "Primary", "Secondary", "Type", "Ports")
	fmt.Fprintf(w, "%-8s%-10s%-18s%s\n", "-------", "---------", "-----------------", "------------------------------------------")
	for _, v := range st.VLANs {
		fmt.Fprintf(w, "%-8s%-10s%-18s%s\n", num(v.Primary), num(v.Secondary), v.Type, strings.Join(v.Ports, ", "))
	}
	if len(st.Ports) > 0 {
		t := c.tab()
		fmt.Fprintln(t, "\nPort\tMode\tPrimary\tSecondary\tState\tDropped")
		for _, p := range st.Ports {
			state := "active"
			if !p.Active {
				state = "inactive"
			}
			if p.Reason != "" {
				state += " (" + p.Reason + ")"
			}
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%d\n", p.Interface, p.Mode, num(p.Primary), p.Secondary, state, p.Dropped)
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}
	return nil
}

func (c *cliCtx) showPrivateVLANMapping() error {
	var st PVLANStatus
	if err := c.get("/api/private-vlan", &st); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Interface\tSecondary VLANs\tDropped")
	for _, s := range st.SVIs {
		fmt.Fprintf(w, "%s\t%s\t%d\n", s.Interface, orStr(s.Mapping, "none"), s.Dropped)
	}
	return w.Flush()
}

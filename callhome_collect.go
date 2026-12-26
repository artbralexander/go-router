package main

// What the alerts are about (docs/monitoring.md#alerts): once a second the router's
// state is read the way the show commands read it, as a list of conditions, each good
// or bad. State, and not log lines, because a condition has an end: the engine can
// wait for it, report the recovery and forget what is no longer configured. Things that
// only happen (a configuration change, a lockout, a VRRP transition) are reported by
// the code that logs them, through callHome.note; the log itself is an event source
// too, for whatever the other groups do not cover ("subscribe-to-alert-group syslog").

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// chCond is one condition as it is now.
type chCond struct {
	Group, Object string
	VRF           string
	Interface     string
	Bad           bool
	Severity      int    // syslog severity while bad
	Problem       string // what is wrong, one line
	Good          string // what to say when it is over
	// Epoch changes when the condition was bad and good again between two readings.
	Epoch string
	// Downs counts how often it went bad, where the source counts that: better than Epoch
	// for what goes up and down several times a second.
	Downs int
	// Discovered: nobody configured the object, it was found (an OSPF neighbor, a
	// dynamic BGP peer). It is only missed once it has been good, and it is missed as
	// long as Scope, what it was found in, is there.
	Discovered bool
	Scope      string
	Gone       string // Problem while it is missing
}

// chSnapshot is one reading.
type chSnapshot struct {
	Conds  []chCond
	Scopes map[string]bool
}

const (
	sevCritical = 2
	sevError    = 3
	sevWarning  = 4
	sevNotice   = 5
	sevInfo     = 6
)

// bgpPeerState is what alerts, traps and history need to know about a neighbor. Unlike
// NeighborStatus it does not count the prefixes, which walks the whole table.
type bgpPeerState struct {
	Name, State, LastError, Description string
	Since                               time.Time // of the established session
	Idle                                bool      // shut down, or active in no address family
	Dynamic                             bool
	AS                                  uint32
}

func (b *BGP) peerStates() []bgpPeerState {
	var out []bgpPeerState
	for _, p := range b.peerMap() {
		as := p.remoteAS()
		p.mu.Lock()
		s := bgpPeerState{Name: p.name(), State: p.state, LastError: p.lastError, Description: p.cfg.Description,
			Idle: p.cfg.Shutdown || p.noFamily, Dynamic: p.dynamic != "" || p.cancel != nil, AS: as}
		if p.est != nil {
			s.State, s.Since = "Established", p.upSince
		}
		p.mu.Unlock()
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b bgpPeerState) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// igpAdj is an adjacency without the rest of the protocol's status.
type igpAdj struct {
	Neighbor, Address, Interface, State string
	OK                                  bool
}

// adjStates lists the interfaces the instance runs on, with those that lost their link, and
// its neighbors. Two routers that are not the designated ones stay in 2-Way: that is their
// good state.
func (o *OSPF) adjStates() (ifaces []string, out []igpAdj) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, i := range o.ifaces {
		ifaces = append(ifaces, i.ifc.Name)
		for _, n := range i.nbrs {
			out = append(out, igpAdj{u32ToAddr(n.rid).String(), n.addr.String(), i.ifc.Name, nbrStateNames[n.state],
				n.state == nbrFull || n.state == nbrTwoWay && !i.noDR()})
		}
	}
	for _, ic := range o.pending {
		ifaces = o.carrier.ran(ifaces, ospfKey(ic))
	}
	return
}

func (o *OSPF6) adjStates() (ifaces []string, out []igpAdj) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, i := range o.ifaces {
		ifaces = append(ifaces, i.ifc.Name)
		for _, n := range i.nbrs {
			out = append(out, igpAdj{u32ToAddr(n.rid).String(), n.addr.String(), i.ifc.Name, nbrStateNames[n.state],
				n.state == nbrFull || n.state == nbrTwoWay && !i.p2p})
		}
	}
	for _, ic := range o.pending {
		ifaces = o.carrier.ran(ifaces, ic.Name)
	}
	return
}

func (s *ISIS) adjStates() (ifaces []string, out []igpAdj) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.circuits {
		ifaces = append(ifaces, c.ifc.Name)
		for _, a := range c.adjs {
			name := a.sys.String() // not the hostname: it is learned later, and may change
			if c.lan {
				name += " " + levelName(a.mask)
			}
			out = append(out, igpAdj{name, s.name(a.sys), c.ifc.Name, adjStateNm[a.state], a.state == adjUp})
		}
	}
	for _, p := range s.pending {
		ifaces = s.carrier.ran(ifaces, isisKey(p.cfg))
	}
	return
}

// ran adds the interface with key k to ifaces if the instance has run on it: without link it
// is not there for the protocol, but its neighbors are lost, not taken out of the
// configuration.
func (l *igpLinks) ran(ifaces []string, k string) []string {
	if n := l.names[k]; n != "" {
		ifaces = append(ifaces, n)
	}
	return ifaces
}

// linkState is an interface as the link monitor knows it.
type linkState struct {
	Name      string
	Admin, Up bool
	Flaps     int
}

func (s *ifStatsStore) linkStates() []linkState {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]linkState, 0, len(s.links))
	for n, h := range s.links {
		if h.known {
			out = append(out, linkState{n, h.admin, h.up, h.flaps})
		}
	}
	return out
}

// chCollector reads the conditions. What is costly to read is read less often.
type chCollector struct {
	r        *Router
	slow     []chCond // environment
	slowAt   time.Time
	certs    []chCond
	certsAt  time.Time
	certCfg  *Config
	over     map[string]bool // thresholds that were exceeded, for the hysteresis
	physical map[string]bool
	hw       func() ([]FileSystemInfo, MemoryStatus, []Sensor) // replaced in tests
}

func newCHCollector(r *Router) *chCollector {
	return &chCollector{r: r, over: map[string]bool{}, physical: map[string]bool{}, hw: chHardware}
}

const (
	chSlowEvery = 30 * time.Second
	chCertEvery = time.Hour
)

// read returns the conditions, or false while a configuration change replaces what they
// are read from.
func (k *chCollector) read(now time.Time) (chSnapshot, bool) {
	r := k.r
	if !r.stateMu.TryRLock() {
		return chSnapshot{}, false
	}
	defer r.stateMu.RUnlock()
	c := r.config()
	if c == nil || c.CallHome == nil {
		return chSnapshot{}, false
	}
	s := chSnapshot{Scopes: map[string]bool{}}
	k.bgp(&s, c)
	k.igp(&s, c)
	k.links(&s, c)
	k.wan(&s, c)
	for _, t := range r.tracker().TrackStatus() {
		s.Conds = append(s.Conds, chCond{Group: "track", Object: strconv.Itoa(t.ID), Bad: !t.Up, Severity: sevWarning,
			Problem: fmt.Sprintf("Track %d is down", t.ID), Good: fmt.Sprintf("Track %d is up", t.ID)})
	}
	if r.super != nil {
		for _, x := range r.super.Status() {
			if x.State == compStopped {
				continue
			}
			cd := chCond{Group: "component", Object: x.Name, Bad: x.State != compRunning, Severity: sevError, Downs: x.Restarts,
				Problem: "Component " + x.Name + " has failed: " + chClip(x.LastError), Good: "Component " + x.Name + " runs again"}
			s.Conds = append(s.Conds, cd)
		}
	}
	if k.slowAt.IsZero() || now.Sub(k.slowAt) >= chSlowEvery {
		k.slowAt, k.slow = now, k.environment(c.CallHome)
	}
	if k.certCfg != c || now.Sub(k.certsAt) >= chCertEvery {
		k.certCfg, k.certsAt, k.certs = c, now, chCertConds(c, now)
	}
	s.Conds = append(append(s.Conds, k.slow...), k.certs...)
	return s, true
}

// chClip keeps an error text to one line of reasonable length.
func chClip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:297], "") + "..."
	}
	return s
}

func chInVRF(vrf string) string {
	if vrf == "" {
		return ""
	}
	return " in vrf " + vrf
}

// chObject names an object of a VRF, so that equal names in two VRFs stay apart.
func chObject(name, vrf string) string {
	if vrf == "" {
		return name
	}
	return name + "@" + vrf
}

func (k *chCollector) bgp(s *chSnapshot, c *Config) {
	add := func(b *BGP, vrf string) {
		if b == nil {
			return
		}
		scope := "bgp " + vrf
		s.Scopes[scope] = true
		s.Conds = append(s.Conds, chBGPConds(b.peerStates(), vrf, scope)...)
	}
	add(k.r.bgp, "")
	for _, v := range c.VRFs {
		if k.r.vrfs == nil {
			break
		}
		if x := k.r.vrfs.lookup(v.Name); x != nil {
			add(x.bgp, v.Name)
		}
	}
}

func chBGPConds(ps []bgpPeerState, vrf, scope string) []chCond {
	var out []chCond
	for _, p := range ps {
		if p.Idle {
			continue
		}
		who := "BGP neighbor " + p.Name + chInVRF(vrf)
		if p.Description != "" {
			who += " (" + chClip(p.Description) + ")"
		}
		cd := chCond{Group: "bgp", Object: chObject(p.Name, vrf), VRF: vrf, Bad: p.State != "Established", Severity: sevError,
			Problem: who + " is down", Good: who + " is up", Discovered: p.Dynamic, Scope: scope, Gone: who + " is gone"}
		if p.AS != 0 {
			cd.Good += fmt.Sprintf(", AS %d", p.AS)
		}
		if p.LastError != "" {
			cd.Problem += ": " + chClip(p.LastError)
		} else {
			cd.Problem += ": state " + orStr(p.State, "Idle")
		}
		if !p.Since.IsZero() {
			cd.Epoch = strconv.FormatInt(p.Since.UnixNano(), 36)
		}
		out = append(out, cd)
	}
	return out
}

func (k *chCollector) igp(s *chSnapshot, c *Config) {
	shut := map[string]bool{}
	for _, i := range c.Interfaces {
		shut[i.Name] = i.Shutdown
	}
	add := func(proto, vrf string, ifaces []string, as []igpAdj) {
		for _, i := range ifaces {
			if !shut[i] { // "shutdown" is no problem
				s.Scopes[proto+" "+vrf+" "+i] = true
			}
		}
		s.Conds = append(s.Conds, chIGPConds(proto, vrf, as)...)
	}
	inst := func(vrf string, o *OSPF, o6, o6v4 *OSPF6, i *ISIS, b *Babel) {
		if b != nil {
			ifs, as := b.adjStates()
			add("Babel", vrf, ifs, as)
		}
		if o != nil {
			ifs, as := o.adjStates()
			add("OSPF", vrf, ifs, as)
		}
		if o6 != nil {
			ifs, as := o6.adjStates()
			add("OSPFv3", vrf, ifs, as)
		}
		if o6v4 != nil { // its adjacencies are apart from the IPv6 ones (ospf6_af.go)
			ifs, as := o6v4.adjStates()
			add("OSPFv3-IPv4", vrf, ifs, as)
		}
		if i != nil {
			ifs, as := i.adjStates()
			add("IS-IS", vrf, ifs, as)
		}
	}
	dv := func(vrf string, d dvIGP) { // RIP has no adjacencies
		for name, p := range map[string]*EIGRP{"EIGRP": d.eigrp, "EIGRP-IPv6": d.eigrp6} {
			if p != nil {
				ifs, as := p.adjStates()
				add(name, vrf, ifs, as)
			}
		}
	}
	inst("", k.r.ospf, k.r.ospf6, k.r.ospf6v4, k.r.isis, k.r.babel)
	dv("", k.r.dvIGP)
	for vrf, h := range k.r.vrfIGPs {
		if h != nil {
			inst(vrf, h.ospf, h.ospf6, h.ospf6v4, h.isis, h.babel)
			dv(vrf, h.dv)
		}
	}
}

func chIGPConds(proto, vrf string, as []igpAdj) []chCond {
	var out []chCond
	for _, a := range as {
		who := fmt.Sprintf("%s neighbor %s", proto, a.Neighbor)
		if a.Address != "" && a.Address != a.Neighbor {
			who += " (" + a.Address + ")"
		}
		who += " on " + a.Interface + chInVRF(vrf)
		out = append(out, chCond{Group: "igp", Object: chObject(strings.ToLower(proto)+"/"+a.Interface+"/"+strings.ReplaceAll(a.Neighbor, " ", "/"), vrf),
			VRF: vrf, Interface: a.Interface, Bad: !a.OK, Severity: sevError, Problem: who + " is lost: state " + a.State, Good: who + " is back: state " + a.State,
			Discovered: true, Scope: proto + " " + vrf + " " + a.Interface, Gone: who + " is lost"})
	}
	return out
}

// links reports the interfaces that are configured or hardware and went down by
// themselves; "shutdown" is no problem. One that was never up is an unused port.
func (k *chCollector) links(s *chSnapshot, c *Config) {
	conf := map[string]*InterfaceConf{}
	for i := range c.Interfaces {
		conf[c.Interfaces[i].Name] = &c.Interfaces[i]
	}
	watched := func(n string) bool {
		if conf[n] != nil || c.WAN != nil && c.WAN.Interface == n {
			return true
		}
		if slices.ContainsFunc(c.PPPoE, func(p PPPoEConfig) bool { return p.Role != "server" && p.Interface == n }) {
			return true
		}
		hw, ok := k.physical[n]
		if !ok {
			_, err := os.Stat("/sys/class/net/" + n + "/device")
			hw = err == nil
			k.physical[n] = hw
		}
		return hw
	}
	hidden := c.internalDevices()
	for _, l := range ifStats.linkStates() {
		if n := l.Name; !l.Admin || hidden[n] || c.hiddenL2VPN(n) || !watched(n) {
			continue
		}
		who, vrf := "Interface "+l.Name, c.interfaceVRF(l.Name)
		if ic := conf[l.Name]; ic != nil && ic.Description != "" {
			who += " (" + chClip(ic.Description) + ")"
		}
		s.Conds = append(s.Conds, chCond{Group: "interface", Object: l.Name, Interface: l.Name, VRF: vrf, Bad: !l.Up, Severity: sevWarning,
			Problem: who + " is down", Good: who + " is up", Downs: l.Flaps, Discovered: true, Scope: "interface " + l.Name, Gone: who + " does not exist any more"})
	}
	// a configured interface that vanishes (a PPP session that ended, a USB adapter) is
	// down; one that is shut down in the configuration is not
	for n, ic := range conf {
		s.Scopes["interface "+n] = !ic.Shutdown
	}
	for _, p := range c.PPPoE {
		if p.Role != "server" {
			s.Scopes["interface "+p.Interface] = true
		}
	}
}

func (k *chCollector) wan(s *chSnapshot, c *Config) {
	h := k.r.haState()
	h.mu.Lock()
	m, v, hs := h.mwan, h.vrrp, h.hsrp
	h.mu.Unlock()
	if m != nil {
		s.Conds = append(s.Conds, chWANConds(m.uplinkStates())...)
	} else if w := k.r.wan; w != nil && c.WAN != nil && (c.WAN.Mode == "" || c.WAN.Mode == "dhcp") {
		w.mu.Lock()
		lease := w.lease != nil
		w.mu.Unlock()
		n := c.WAN.Interface
		s.Conds = append(s.Conds, chCond{Group: "wan", Object: n, Interface: n, VRF: c.interfaceVRF(n), Bad: !lease, Severity: sevError,
			Problem: "WAN interface " + n + " has no DHCP lease", Good: "WAN interface " + n + " has a DHCP lease"})
	}
	if v != nil || hs != nil {
		for _, g := range append(v.status(""), hs.redundancy()...) {
			who := fmt.Sprintf(orStr(g.Protocol, "VRRP")+" group %d (%s) on %s", g.ID, g.Family, g.Interface)
			s.Conds = append(s.Conds, chCond{Group: "vrrp", Object: fmt.Sprintf("%s%s/%d/%s/split-brain", chFHRP(g.Protocol), g.Interface, g.ID, g.Family), Interface: g.Interface,
				Bad: g.SplitBrain || g.SyncSplitBrain, Severity: sevCritical,
				Problem: who + ": split brain, another router is master too", Good: who + ": one master again"})
		}
	}
}

// uplinkState is an uplink without the traffic shares and counters of status, which
// asks nftables.
type uplinkState struct {
	Name, Interface, Reason string
	Healthy                 bool
	Changes                 int
}

func (m *mwanManager) uplinkStates() (vrf string, out []uplinkState) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.ups {
		if h := m.hist[u.Name]; h != nil && !u.Shutdown {
			out = append(out, uplinkState{u.Name, u.Interface, h.reason, u.Healthy, h.changes})
		}
	}
	return m.vrf, out
}

func chWANConds(vrf string, ups []uplinkState) []chCond {
	var out []chCond
	left := slices.ContainsFunc(ups, func(u uplinkState) bool { return u.Healthy })
	for _, u := range ups {
		who := "WAN uplink " + u.Name + " (" + u.Interface + ")"
		cd := chCond{Group: "wan", Object: u.Name, Interface: u.Interface, VRF: vrf, Bad: !u.Healthy, Severity: sevError,
			Problem: who + " is down", Good: who + " is up", Epoch: strconv.Itoa(u.Changes)}
		if u.Reason != "" {
			cd.Problem += ": " + chClip(u.Reason)
		}
		if len(ups) > 1 && !left {
			cd.Severity = sevCritical
			cd.Problem += "; no uplink is left"
		}
		out = append(out, cd)
	}
	return out
}

// chHardware reads what the environment group watches.
func chHardware() ([]FileSystemInfo, MemoryStatus, []Sensor) {
	var fss []FileSystemInfo
	for _, e := range readMounts(procRoot) {
		f := FileSystemInfo{Mount: e.dir, RO: slices.Contains(strings.Split(e.opts, ","), "ro")}
		if size, free, avail, ok := diskUsage(e.dir); ok {
			f.Size, f.Used, f.Free = size, size-free, avail
		}
		fss = append(fss, f)
	}
	m := readProcMeminfo(procRoot)
	return fss, MemoryStatus{Total: m["MemTotal"], Available: m["MemAvailable"]}, readSensors(sysfsRoot)
}

// exceeded compares with a threshold; once over it, the value must fall by margin to
// be good again.
func (k *chCollector) exceeded(key string, v, limit, margin float64) bool {
	if k.over[key] {
		limit -= margin
	}
	bad := v >= limit
	k.over[key] = bad
	return bad
}

func (k *chCollector) environment(cfg *CallHomeConfig) []chCond {
	var out []chCond
	fss, mem, sensors := k.hw()
	disk, memory := float64(orInt(cfg.Disk, chDefaultDisk)), float64(orInt(cfg.Memory, chDefaultMemory))
	for _, f := range fss {
		if f.RO || f.Size == 0 || f.Used+f.Free == 0 {
			continue
		}
		pct := 100 * float64(f.Used) / float64(f.Used+f.Free) // as df: without the blocks reserved for root
		cd := chCond{Group: "environment", Object: "disk:" + f.Mount, Bad: k.exceeded("disk "+f.Mount, pct, disk, 3), Severity: sevWarning,
			Problem: fmt.Sprintf("File system %s is %.0f%% full, %s free", f.Mount, pct, chBytes(f.Free)),
			Good:    fmt.Sprintf("File system %s has space again: %.0f%% used, %s free", f.Mount, pct, chBytes(f.Free))}
		if pct >= 97 {
			cd.Severity = sevCritical
		}
		out = append(out, cd)
	}
	if mem.Total > 0 && mem.Available > 0 {
		pct := 100 * float64(mem.Total-min(mem.Available, mem.Total)) / float64(mem.Total)
		cd := chCond{Group: "environment", Object: "memory", Bad: k.exceeded("memory", pct, memory, 3), Severity: sevWarning,
			Problem: fmt.Sprintf("Memory is %.0f%% used, %s available", pct, chBytes(mem.Available)),
			Good:    fmt.Sprintf("Memory use is normal again: %.0f%%", pct)}
		if pct >= 97 {
			cd.Severity = sevCritical
		}
		out = append(out, cd)
	}
	seen := map[string]bool{}
	for _, x := range sensors {
		if x.Type != "temperature" {
			continue
		}
		name := x.Chip + "/" + strings.ReplaceAll(orStr(x.Label, x.Name), " ", "-")
		if seen[name] {
			name += "/" + x.Name
		}
		seen[name] = true
		// the operator's threshold; without one the sensor's own limit, if it has a sane one
		limit := float64(cfg.Temperature)
		if limit == 0 {
			limit = chDefaultTemp
			if x.High > 30 && x.High < 125 {
				limit = x.High
			} else if x.Critical > 40 && x.Critical < 130 {
				limit = min(limit, x.Critical-5)
			}
		}
		cd := chCond{Group: "environment", Object: "temperature:" + name, Bad: k.exceeded("temp "+name, x.Value, limit, 5), Severity: sevWarning,
			Problem: fmt.Sprintf("Temperature %s is %.0f C (limit %.0f C)", name, x.Value, limit), Good: fmt.Sprintf("Temperature %s is normal again: %.0f C", name, x.Value)}
		if x.State == "critical" {
			cd.Severity = sevCritical
		}
		out = append(out, cd)
	}
	return out
}

func chBytes(n uint64) string {
	v, u := float64(n), 0
	for ; v >= 1024 && u < 4; u++ {
		v /= 1024
	}
	return strconv.FormatFloat(v, 'f', map[bool]int{true: 0, false: 1}[u == 0 || v >= 100], 64) + " " + []string{"B", "KiB", "MiB", "GiB", "TiB"}[u]
}

// chCertConds are the certificates of the trustpoints (pki.go).
func chCertConds(c *Config, now time.Time) []chCond {
	limit := orInt(c.CallHome.Certificate, chDefaultCert)
	var out []chCond
	n := map[string]int{}
	for _, tp := range pkiStatus(c, nil, now) {
		for _, x := range tp.Certs {
			obj := x.TrustPoint
			if x.Usage != "certificate" {
				obj += "/" + x.Usage
			}
			if n[obj]++; n[obj] > 1 {
				obj += "-" + strconv.Itoa(n[obj])
			}
			end, err := time.Parse(time.RFC3339, x.NotAfter)
			if err != nil {
				continue
			}
			who := fmt.Sprintf("The %s of trustpoint %s (%s)", map[bool]string{true: "CA certificate", false: "certificate"}[x.Usage == "ca"], x.TrustPoint, x.Subject)
			left, warn := end.Sub(now), time.Duration(limit)*24*time.Hour
			if t := c.trustPoint(x.TrustPoint); t != nil && x.Usage == "certificate" && t.Enrollment == "acme" && t.AutoEnroll != 0 {
				// It renews itself, and may live shorter than the limit: a problem only when
				// the renewal is well overdue.
				if start, err := time.Parse(time.RFC3339, x.NotBefore); err == nil {
					warn = min(warn, end.Sub(start)/6, end.Sub(start)*time.Duration(100-t.AutoEnroll)/200)
				}
			}
			cd := chCond{Group: "certificate", Object: obj, Bad: left < warn, Severity: sevWarning,
				Problem: fmt.Sprintf("%s expires in %d days, on %s", who, int(left.Hours()/24), end.UTC().Format("2006-01-02")),
				Good:    who + " was renewed, it is valid until " + end.UTC().Format("2006-01-02")}
			if left <= 0 {
				cd.Severity, cd.Problem = sevCritical, who+" expired on "+end.UTC().Format("2006-01-02")
			}
			out = append(out, cd)
		}
	}
	return out
}

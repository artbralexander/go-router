package main

// What the history records (history.go): every ten seconds the values are read the way
// the show commands read them, only cheaper. Interface counters come from /proc/net/dev
// in one read, or from VPP for its ports; nothing walks a routing table.

import (
	"bufio"
	"bytes"
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// histCounters are an interface's counters at one time.
type histCounters struct {
	at                             time.Time
	src                            string // "kernel" or "vpp"
	rxB, rxP, txB, txP, errs, drop uint64
}

// parseNetDev reads /proc/net/dev.
func parseNetDev(b []byte, at time.Time) map[string]histCounters {
	out := map[string]histCounters{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		// an alias (eth0:1) has no line of its own; a header has no colon
		f := strings.Fields(rest)
		if !ok || len(f) < 16 {
			continue
		}
		n := make([]uint64, 16)
		for i := range n {
			n[i], _ = strconv.ParseUint(f[i], 10, 64)
		}
		out[strings.TrimSpace(name)] = histCounters{at: at, src: "kernel", rxB: n[0], rxP: n[1], txB: n[8], txP: n[9],
			errs: n[2] + n[10], drop: n[3] + n[11]}
	}
	return out
}

// histMaxGap is how far apart two readings of a counter may be to give a rate. Beyond
// it (the router was suspended, VPP did not answer) the time stays empty.
const histMaxGap = 35 * time.Second

// histRates turns two readings into rates per second. There is none when a counter went
// back (the device was made anew, VPP was restarted) or comes from another place than
// before: the interval is a gap, never a spike.
func histRates(a, b histCounters) (rx, tx, rxp, txp, errs, drop float64, ok bool) {
	dt := b.at.Sub(a.at)
	if a.src != b.src || dt < time.Second || dt > histMaxGap || b.rxB < a.rxB || b.txB < a.txB || b.rxP < a.rxP || b.txP < a.txP {
		return
	}
	s := dt.Seconds()
	d := func(x, y uint64) float64 {
		if y < x {
			return 0
		}
		return float64(y-x) / s
	}
	return d(a.rxB, b.rxB) * 8, d(a.txB, b.txB) * 8, d(a.rxP, b.rxP), d(a.txP, b.txP), d(a.errs, b.errs), d(a.drop, b.drop), true
}

// slaHist collects an operation's results between two readings: several probes may run
// in ten seconds, or none.
type slaHist struct {
	n, failed int
	rtt, top  time.Duration
}

func (h *slaHist) add(res slaResult) {
	h.n++
	if res.code != slaOK && res.code != slaOverThreshold {
		h.failed++
		return
	}
	h.rtt += res.rtt
	h.top = max(h.top, res.rtt)
}

// slaReading is what one operation did since the last reading. Between two probes the
// last result stands, so that an operation that runs once a minute is no row of gaps.
type slaReading struct {
	ID     int
	Label  string
	VRF    string
	Loss   float64 // percent
	RTT    float64 // milliseconds; negative: no answer
	MaxRTT float64
}

func (t *Tracker) histReadings(now time.Time) []slaReading {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []slaReading
	for id, op := range t.slas {
		h := op.hist
		op.hist = slaHist{}
		if op.st.State != "active" || op.st.Start.IsZero() {
			continue
		}
		r := slaReading{ID: id, Label: op.st.Type + " " + op.st.Target, VRF: op.st.VRF, RTT: -1}
		ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
		switch age := now.Sub(op.st.Start); {
		case h.n > 0:
			r.Loss = 100 * float64(h.failed) / float64(h.n)
			if n := h.n - h.failed; n > 0 {
				r.RTT, r.MaxRTT = ms(h.rtt)/float64(n), ms(h.top)
			}
			op.held = r
		case age < 2*time.Duration(op.st.Frequency)*time.Second+time.Duration(op.st.Timeout)*time.Millisecond && op.held.ID == id:
			r = op.held
		default:
			continue
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b slaReading) int { return a.ID - b.ID })
	return out
}

// receivedCounts are the prefixes received from each established neighbor, from the
// counter maximum-prefix uses: counting them would walk the table.
func (b *BGP) receivedCounts() map[string]int {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string]int{}
	for s := range b.sessions {
		out[s.peer.name()] += s.nrecv + len(s.wgIn)
	}
	return out
}

// histState is the last known state of an object whose changes are marked.
type histState struct {
	up   bool
	mark string // changes when the object went down and up again between two readings
	seen bool
}

// histReader reads the samples. The caller holds the router's state lock.
type histReader struct {
	r       *Router
	now     func() time.Time
	netdev  func() ([]byte, error)
	prev    map[string]histCounters
	cpu     cpuTicks
	states  map[string]*histState
	sensors []histSample
	sensAt  time.Time
	pools   map[[2]string]int // of the configuration poolCfg: a pool without leases counts 0
	poolCfg *Config

	vppRead func() (map[string]vppIfCounters, time.Time) // replaced in tests
	vppWait chan vppReading                              // of a reading that VPP has not answered yet
	vpp     vppReading
}

type vppReading struct {
	val map[string]vppIfCounters
	at  time.Time
}

// readVPP asks VPP for its counters. It runs without the router's state lock and waits for
// a limited time: a VPP that hangs must hold up neither a configuration change nor the
// recording of everything else.
func (k *histReader) readVPP(limit time.Duration) {
	if k.vppWait == nil {
		ch := make(chan vppReading, 1)
		k.vppWait = ch
		go func() {
			val, at := k.vppRead()
			ch <- vppReading{val, at}
		}()
	}
	select {
	case k.vpp = <-k.vppWait:
		k.vppWait = nil
	case <-time.After(limit): // the last reading stands: its time tells that it is no new one
	}
}

const histSensorEvery = 30 * time.Second // some sensors sit behind slow buses

func newHistReader(r *Router) *histReader {
	return &histReader{r: r, now: time.Now, states: map[string]*histState{},
		netdev:  func() ([]byte, error) { return os.ReadFile(filepath.Join(procRoot, "net/dev")) },
		vppRead: func() (map[string]vppIfCounters, time.Time) { return r.vppPortCountersAt(time.Second) }}
}

// read returns the values since the last call and the changes of state it finds. readVPP
// comes before it.
func (k *histReader) read() (out []histSample, events []histEvent) {
	c := k.r.config()
	if c == nil || c.History == nil {
		return nil, nil
	}
	now := k.now()
	add := func(metric, object, vrf, label string, v float64) {
		out = append(out, histSample{Key: histKey{metric, object, vrf}, Label: label, Value: v})
	}
	change := func(kind, object, vrf string, up bool, mark, text string) {
		id := kind + "\x00" + vrf + "\x00" + object
		s := k.states[id]
		if s == nil {
			s = &histState{up: up, mark: mark}
			k.states[id] = s
		}
		s.seen = true
		state := func(up bool) string {
			if up {
				return text + " is up"
			}
			return text + " is down"
		}
		switch {
		case s.up != up:
			events = append(events, histEvent{Time: now.Unix(), Kind: kind, Object: object, VRF: vrf, Up: up, Text: state(up)})
		case s.mark != mark && up:
			events = append(events, histEvent{Time: now.Unix(), Kind: kind, Object: object, VRF: vrf, Up: up, Text: text + " went down and up"})
		}
		s.up, s.mark = up, mark
	}

	// the order matters when max-series is reached: the few series of the router and its
	// sessions come before the many of the interfaces
	k.system(now, add)
	k.bgp(c, add, change)
	k.igp(add)
	k.sla(c, now, &out, change)
	k.uplinks(add, change)
	if k.r.dhcp != nil {
		if k.poolCfg != c {
			k.poolCfg, k.pools = c, map[[2]string]int{}
		}
		for p := range k.pools {
			k.pools[p] = 0
		}
		for _, l := range k.r.dhcp.Leases() {
			id := [2]string{cmp.Or(l.Pool, l.Interface), l.VRF}
			if k.pools[id] += 0; l.State == "active" {
				k.pools[id]++
			}
		}
		for p, n := range k.pools {
			add("dhcp-leases", p[0], p[1], "", float64(n))
		}
	}
	k.interfaces(c, now, &out, change)

	for id, s := range k.states {
		if !s.seen {
			delete(k.states, id) // no longer there
		}
		s.seen = false
	}
	return out, events
}

type (
	histAdd    func(metric, object, vrf, label string, v float64)
	histChange func(kind, object, vrf string, up bool, mark, text string)
)

func (k *histReader) system(now time.Time, add histAdd) {
	if t, ok := readCPUTicks(procRoot); ok {
		if p := k.cpu; p.total != 0 && t.total > p.total && t.busy >= p.busy {
			add("cpu", "", "", "", 100*float64(t.busy-p.busy)/float64(t.total-p.total))
		}
		k.cpu = t
	}
	if m := readProcMeminfo(procRoot); m["MemTotal"] > 0 {
		add("memory", "", "", "", 100*float64(m["MemTotal"]-min(m["MemAvailable"], m["MemTotal"]))/float64(m["MemTotal"]))
	}
	if n, _ := conntrackLimits(); n >= 0 {
		add("conntrack", "", "", "", float64(n))
	}
	if k.sensAt.IsZero() || now.Sub(k.sensAt) >= histSensorEvery {
		k.sensAt, k.sensors = now, nil
		for _, s := range readSensors(sysfsRoot) {
			if s.Type == "temperature" {
				k.sensors = append(k.sensors, histSample{Key: histKey{"temperature", s.Chip + "/" + s.Name, ""}, Label: s.Label, Value: s.Value})
			}
		}
	}
	for _, s := range k.sensors {
		add(s.Key.Metric, s.Key.Object, "", s.Label, s.Value)
	}
}

// eachVRF calls f for the global table ("") and every VRF.
func (k *histReader) eachVRF(c *Config, f func(vrf string, b *BGP, m *MainRIB)) {
	f("", k.r.bgp, k.r.mrib)
	for _, v := range c.VRFs {
		if x := k.r.vrfs.lookup(v.Name); x != nil {
			f(v.Name, x.bgp, x.mrib)
		}
	}
}

func (k *histReader) bgp(c *Config, add histAdd, change histChange) {
	k.eachVRF(c, func(vrf string, b *BGP, m *MainRIB) {
		if m != nil {
			add("routes", cmp.Or(vrf, "default"), vrf, "", float64(m.selectedCount()))
		}
		if b == nil {
			return
		}
		counts := b.receivedCounts()
		for _, p := range b.peerStates() {
			if p.Idle {
				continue
			}
			up, mark := 0.0, ""
			if p.State == "Established" {
				up, mark = 1, strconv.FormatInt(p.Since.UnixNano(), 36)
				add("bgp-prefixes", p.Name, vrf, chClip(p.Description), float64(counts[p.Name]))
			}
			add("bgp-up", p.Name, vrf, chClip(p.Description), up)
			change("bgp", p.Name, vrf, up == 1, mark, "BGP neighbor "+p.Name+chInVRF(vrf))
		}
	})
}

func (k *histReader) igp(add histAdd) {
	count := func(proto, vrf string, adj []igpAdj) {
		n := 0
		for _, a := range adj {
			if a.OK {
				n++
			}
		}
		add("adjacencies", proto, vrf, "", float64(n))
	}
	inst := func(vrf string, o *OSPF, o6 *OSPF6, i *ISIS, b *Babel) {
		if b != nil {
			_, a := b.adjStates()
			count("babel", vrf, a)
		}
		if o != nil {
			_, a := o.adjStates()
			count("ospf", vrf, a)
		}
		if o6 != nil {
			_, a := o6.adjStates()
			count("ospfv3", vrf, a)
		}
		if i != nil {
			_, a := i.adjStates()
			count("isis", vrf, a)
		}
	}
	dv := func(vrf string, d dvIGP) {
		for name, p := range map[string]*EIGRP{"eigrp": d.eigrp, "eigrp6": d.eigrp6} {
			if p != nil {
				_, a := p.adjStates()
				count(name, vrf, a)
			}
		}
	}
	inst("", k.r.ospf, k.r.ospf6, k.r.isis, k.r.babel)
	dv("", k.r.dvIGP)
	for vrf, h := range k.r.vrfIGPs {
		if h != nil {
			inst(vrf, h.ospf, h.ospf6, h.isis, h.babel)
			dv(vrf, h.dv)
		}
	}
}

// slaUplinks names the uplinks whose track object watches an operation.
func slaUplinks(c *Config) map[int]string {
	out := map[int]string{}
	if c.MultiWAN == nil {
		return out
	}
	for _, u := range c.MultiWAN.Uplinks {
		for _, t := range c.Tracks {
			if t.ID == u.Track && u.Track != 0 && t.Type == "ip-sla" {
				if out[t.SLA] != "" {
					out[t.SLA] += ", "
				}
				out[t.SLA] += u.Name
			}
		}
	}
	return out
}

func (k *histReader) sla(c *Config, now time.Time, out *[]histSample, change histChange) {
	t := k.r.trackerIfRunning()
	if t == nil {
		return
	}
	ups := slaUplinks(c)
	for _, s := range t.histReadings(now) {
		id := strconv.Itoa(s.ID)
		if u := ups[s.ID]; u != "" {
			s.Label += ", uplink " + u
		}
		*out = append(*out, histSample{Key: histKey{"sla-loss", id, s.VRF}, Label: s.Label, Value: s.Loss})
		if s.RTT >= 0 {
			*out = append(*out, histSample{Key: histKey{"sla-rtt", id, s.VRF}, Label: s.Label, Value: s.RTT, Max: s.MaxRTT})
		}
		change("ip-sla", id, s.VRF, s.RTT >= 0, "", "IP SLA "+id+" ("+s.Label+")")
	}
}

func (k *histReader) uplinks(add histAdd, change histChange) {
	h := k.r.haState()
	h.mu.Lock()
	m := h.mwan
	h.mu.Unlock()
	if m == nil {
		return
	}
	vrf, ups := m.uplinkStates()
	for _, u := range ups {
		v := 0.0
		if u.Healthy {
			v = 1
		}
		add("uplink-up", u.Name, vrf, u.Interface, v)
		change("uplink", u.Name, vrf, u.Healthy, strconv.Itoa(u.Changes), "WAN uplink "+u.Name)
	}
}

func (k *histReader) interfaces(c *Config, now time.Time, out *[]histSample, change histChange) {
	b, err := k.netdev()
	if err != nil {
		k.prev = nil
		return
	}
	cur := parseNetDev(b, now)
	at := k.vpp.at
	for name, v := range k.vpp.val {
		if _, ok := cur[name]; ok {
			cur[name] = histCounters{at: at, src: "vpp", rxB: v.RxBytes, rxP: v.RxPackets, txB: v.TxBytes, txP: v.TxPackets,
				errs: v.RxErrors + v.TxErrors, drop: v.Drops}
		}
	}
	hidden := c.internalDevices()
	conf := map[string]*InterfaceConf{}
	for i := range c.Interfaces {
		conf[c.Interfaces[i].Name] = &c.Interfaces[i]
	}
	names := make([]string, 0, len(cur))
	for n := range cur {
		if n == "lo" || tunnelFallback[n] || hidden[n] || c.hiddenL2VPN(n) || c.History.excluded(n) {
			delete(cur, n)
			continue
		}
		names = append(names, n)
	}
	// configured interfaces first: they are the last to be left out
	slices.SortFunc(names, func(a, b string) int {
		if ca, cb := conf[a] != nil, conf[b] != nil; ca != cb {
			if ca {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	for _, n := range names {
		p, ok := k.prev[n]
		if !ok {
			continue
		}
		rx, tx, rxp, txp, errs, drop, ok := histRates(p, cur[n])
		if !ok {
			continue
		}
		desc, vrf := "", c.interfaceVRF(n)
		if ic := conf[n]; ic != nil {
			desc = chClip(ic.Description)
		}
		for _, m := range [...]struct {
			metric string
			v      float64
		}{{"rx-bps", rx}, {"tx-bps", tx}, {"rx-pps", rxp}, {"tx-pps", txp}, {"errors", errs}, {"drops", drop}} {
			*out = append(*out, histSample{Key: histKey{m.metric, n, ""}, Label: desc, VRF: vrf, Value: m.v})
		}
	}
	k.prev = cur
	for _, l := range ifStats.linkStates() {
		if _, ok := cur[l.Name]; ok {
			change("link", l.Name, c.interfaceVRF(l.Name), l.Up, strconv.Itoa(l.Flaps), fmt.Sprintf("Interface %s", ciscoName(l.Name)))
		}
	}
}

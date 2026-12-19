package main

// The flow exporter (docs/monitoring.md#flow-export). Flows come from the kernel's
// connection tracking, not from packets: the kernel counts each connection's
// packets and bytes in both directions (nf_conntrack_acct), and reports a
// connection when it starts and ends (ctnetlink events). That costs nothing per
// packet in user space, unlike copying packets out (NFLOG, AF_PACKET), and it
// sees what the kernel forwards, including NAT and VRFs.
//
// Which interfaces a connection crossed is not part of conntrack, so the router
// marks it: every interface with a flow monitor gets a slot, and nftables sets
// conntrack label bit 2*slot on a connection's first packet when it arrives on
// the interface and bit 2*slot+1 when it leaves through it (table inet
// bgprouter_flow, flow_linux.go). The labels come back in the events.
//
// A connection is two unidirectional flows. "ip flow monitor M input" on X
// reports the direction that enters X: the original direction of connections
// that arrived on X and the reply direction of those that left through X;
// "output" the other way round. Records go out when the connection ends, and
// for long connections every "cache timeout active" seconds with the counts
// since the last report.

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"
)

// flowSlotBit tells whether label bit n is set. The kernel keeps the labels as
// an array of unsigned longs and sends that memory as it is.
func flowSlotBit(labels []byte, n int) bool {
	if hostLittleEndian {
		return n/8 < len(labels) && labels[n/8]>>(n%8)&1 != 0
	}
	i := (n/64)*8 + 7 - (n%64)/8
	return i < len(labels) && labels[i]>>(n%8)&1 != 0
}

var hostLittleEndian = binary.NativeEndian.Uint16([]byte{1, 0}) == 1

type flowAttach struct {
	slot  int
	input bool
	v6    bool
	mon   *flowMon
}

type flowMon struct {
	cfg       FlowMonitor
	tmpl      flowTemplate
	active    time.Duration
	exporters []*flowExp
	records   uint64
}

type flowExp struct {
	cfg      FlowExporter
	conn     net.Conn
	mons     []*flowMon
	seq      uint32 // v9: packets; IPFIX: data records
	lastTmpl time.Time
	packets  uint64
	records  uint64
	errors   uint64
	lastErr  string
}

// flowState is a tracked connection.
type flowState struct {
	e                    CTEntry
	labels               []byte
	first, seen, lastExp time.Time
	sentOB, sentOP       uint64 // counts already reported, original direction
	sentRB, sentRP       uint64 // reply direction
	exported             bool
}

type flowEngine struct {
	mu       sync.Mutex
	boot     time.Time
	domain   uint32
	slots    map[string]int
	slotIf   []string
	ifindex  func(name string) uint32
	attach   []flowAttach
	mons     []*flowMon
	exps     map[string]*flowExp
	flows    map[uint32]*flowState
	dial     func(e FlowExporter) (net.Conn, error)
	dumps    uint64
	events   uint64
	lostEvts uint64
}

func newFlowEngine(now time.Time) *flowEngine {
	return &flowEngine{boot: now, domain: 1, flows: map[uint32]*flowState{}, exps: map[string]*flowExp{},
		ifindex: func(name string) uint32 {
			if i, err := net.InterfaceByName(name); err == nil {
				return uint32(i.Index)
			}
			return 0
		},
		dial: flowDial}
}

// flowSlots assigns label slots to the interfaces with monitors, in name order.
func flowSlots(f *FlowConfig) []string {
	var out []string
	for _, a := range f.Interfaces {
		if !slices.Contains(out, a.Interface) {
			out = append(out, a.Interface)
		}
	}
	sort.Strings(out)
	return out
}

// configure takes a configuration; tracked connections stay.
func (g *flowEngine) configure(f *FlowConfig) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.slotIf = flowSlots(f)
	g.slots = map[string]int{}
	for i, n := range g.slotIf {
		g.slots[n] = i
	}
	exps := map[string]*flowExp{}
	for _, e := range f.Exporters {
		x := g.exps[e.Name]
		if x == nil || x.cfg != e {
			if x != nil && x.conn != nil {
				x.conn.Close()
			}
			x = &flowExp{cfg: e}
		}
		x.mons = nil
		exps[e.Name] = x
	}
	for name, x := range g.exps {
		if exps[name] == nil && x.conn != nil {
			x.conn.Close()
		}
	}
	g.exps = exps
	g.mons = nil
	monByName := map[string]*flowMon{}
	for i, m := range f.Monitors {
		r, _ := f.record(m.Record)
		fm := &flowMon{cfg: m, tmpl: newFlowTemplate(uint16(256+i), r),
			active: time.Duration(orInt(m.ActiveTimeout, 1800)) * time.Second}
		for _, xn := range m.Exporters {
			if x := exps[xn]; x != nil {
				fm.exporters = append(fm.exporters, x)
				x.mons = append(x.mons, fm)
				x.lastTmpl = time.Time{} // the templates may have changed: send them again
			}
		}
		g.mons = append(g.mons, fm)
		monByName[m.Name] = fm
	}
	g.attach = nil
	for _, a := range f.Interfaces {
		if m := monByName[a.Monitor]; m != nil {
			g.attach = append(g.attach, flowAttach{slot: g.slots[a.Interface], input: a.Direction == "input", v6: a.IPv6, mon: m})
		}
	}
}

func (g *flowEngine) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, x := range g.exps {
		if x.conn != nil {
			x.conn.Close()
			x.conn = nil
		}
	}
}

// ours reports whether a connection carries one of the monitored slots' labels.
func (g *flowEngine) ours(labels []byte) bool {
	for s := range g.slotIf {
		if flowSlotBit(labels, 2*s) || flowSlotBit(labels, 2*s+1) {
			return true
		}
	}
	return false
}

// onEvent handles a ctnetlink event: a new or updated connection (with its
// labels), or a destroyed one (the kernel does not repeat the labels then).
func (g *flowEngine) onEvent(e CTEntry, labels []byte, destroyed bool, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.events++
	st := g.flows[e.ID]
	if destroyed {
		if st != nil {
			st.e = mergeCounters(st.e, e)
			g.export(st, now, true)
			delete(g.flows, e.ID)
		}
		return
	}
	if !g.ours(labels) {
		return
	}
	if st == nil || st.e.Original != e.Original {
		st = &flowState{first: now, lastExp: now}
		g.flows[e.ID] = st
	}
	st.e, st.labels, st.seen = mergeCounters(st.e, e), slices.Clone(labels), now
}

// mergeCounters keeps the larger counts: an event may come without them.
func mergeCounters(old, e CTEntry) CTEntry {
	e.OrigBytes, e.OrigPackets = max(e.OrigBytes, old.OrigBytes), max(e.OrigPackets, old.OrigPackets)
	e.ReplyBytes, e.ReplyPackets = max(e.ReplyBytes, old.ReplyBytes), max(e.ReplyPackets, old.ReplyPackets)
	return e
}

// ctLabeled is a dumped connection with its labels.
type ctLabeled struct {
	CTEntry
	Labels []byte
}

// onDump takes a full listing of the table: connections the events missed are
// picked up, those gone are forgotten, and long ones are reported.
func (g *flowEngine) onDump(es []ctLabeled, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dumps++
	present := map[uint32]bool{}
	for _, e := range es {
		if !g.ours(e.Labels) {
			continue
		}
		present[e.ID] = true
		st := g.flows[e.ID]
		if st == nil || st.e.Original != e.Original {
			st = &flowState{first: now, lastExp: now}
			g.flows[e.ID] = st
		}
		st.e, st.labels, st.seen = mergeCounters(st.e, e.CTEntry), slices.Clone(e.Labels), now
	}
	for id, st := range g.flows {
		if !present[id] {
			// ended without a destroy event (the socket overflowed): report what was seen
			g.lostEvts++
			g.export(st, now, true)
			delete(g.flows, id)
			continue
		}
		for _, a := range g.attach {
			if now.Sub(st.lastExp) >= a.mon.active {
				g.export(st, now, false)
				break
			}
		}
	}
}

// export sends the counts of a connection since its last report.
func (g *flowEngine) export(st *flowState, now time.Time, final bool) {
	e := st.e
	dOB, dOP := sub0(e.OrigBytes, st.sentOB), sub0(e.OrigPackets, st.sentOP)
	dRB, dRP := sub0(e.ReplyBytes, st.sentRB), sub0(e.ReplyPackets, st.sentRP)
	// without accounting the kernel counts nothing: report the connection once
	noAcct := e.OrigPackets == 0 && e.ReplyPackets == 0
	origDue := dOP > 0 || noAcct && final && !st.exported
	replyDue := dRP > 0
	if !origDue && !replyDue {
		return
	}
	st.sentOB, st.sentOP, st.sentRB, st.sentRP = e.OrigBytes, e.OrigPackets, e.ReplyBytes, e.ReplyPackets
	st.exported, st.lastExp = true, now
	var inSlot, outSlot = -1, -1
	for s := range g.slotIf {
		if flowSlotBit(st.labels, 2*s) {
			inSlot = s
		}
		if flowSlotBit(st.labels, 2*s+1) {
			outSlot = s
		}
	}
	idx := func(s int) uint32 {
		if s < 0 {
			return 0
		}
		return g.ifindex(g.slotIf[s])
	}
	v6 := e.Family == "ipv6"
	mk := func(t CTTuple, in, out uint32, b, p uint64, egress bool) flowRec {
		r := flowRec{Src: t.Src, Dst: t.Dst, Proto: uint8(e.ProtoNum), SPort: t.SPort, DPort: t.DPort,
			In: in, Out: out, Bytes: b, Pkts: p, First: st.first, Last: now, Egress: egress}
		if t.ICMPType != nil {
			r.SPort, r.DPort = 0, uint16(*t.ICMPType)<<8
			if t.ICMPCode != nil {
				r.DPort |= uint16(*t.ICMPCode)
			}
		}
		return r
	}
	byMon := map[*flowMon][]flowRec{}
	for _, a := range g.attach {
		if a.v6 != v6 {
			continue
		}
		orig, reply := inSlot == a.slot, outSlot == a.slot
		if !a.input {
			orig, reply = outSlot == a.slot, inSlot == a.slot
		}
		if orig && origDue {
			byMon[a.mon] = append(byMon[a.mon], mk(e.Original, idx(inSlot), idx(outSlot), dOB, dOP, !a.input))
		}
		if reply && replyDue {
			byMon[a.mon] = append(byMon[a.mon], mk(e.Reply, idx(outSlot), idx(inSlot), dRB, dRP, !a.input))
		}
	}
	for m, recs := range byMon {
		m.records += uint64(len(recs))
		for _, x := range m.exporters {
			g.send(x, m, recs, now)
		}
	}
}

func sub0(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

// flowMTU bounds an export packet.
const flowMTU = 1400

// send encodes records of one monitor for one exporter, with the templates
// when they are due, in as many packets as needed.
func (g *flowEngine) send(x *flowExp, m *flowMon, recs []flowRec, now time.Time) {
	ipfix := x.cfg.Protocol == "ipfix"
	per := max((flowMTU-20-4-int(m.tmpl.recLen())-200)/max(m.tmpl.recLen(), 1), 1)
	for len(recs) > 0 {
		n := min(per, len(recs))
		p := &flowPacket{ipfix: ipfix, domain: g.domain, seq: x.seq, boot: g.boot, now: now}
		if x.lastTmpl.IsZero() || now.Sub(x.lastTmpl) >= time.Duration(orInt(x.cfg.TemplateTimeout, 600))*time.Second {
			var ts []flowTemplate
			for _, mm := range x.mons {
				ts = append(ts, mm.tmpl)
			}
			p.addTemplates(ts)
			x.lastTmpl = now
		}
		p.addData(m.tmpl, recs[:n])
		g.write(x, p.bytes())
		if ipfix {
			x.seq += uint32(p.dataRecs)
		} else {
			x.seq++
		}
		x.records += uint64(n)
		recs = recs[n:]
	}
}

func (g *flowEngine) write(x *flowExp, b []byte) {
	if x.conn == nil {
		c, err := g.dial(x.cfg)
		if err != nil {
			x.errors++
			x.lastErr = err.Error()
			return
		}
		x.conn = c
	}
	if _, err := x.conn.Write(b); err != nil {
		x.errors++
		x.lastErr = err.Error()
		x.conn.Close()
		x.conn = nil
		x.lastTmpl = time.Time{}
		return
	}
	x.packets++
}

// refreshTemplates sends the templates of exporters whose refresh is due, also
// when no flow ended (collectors forget templates).
func (g *flowEngine) refreshTemplates(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, x := range g.exps {
		if len(x.mons) == 0 || !x.lastTmpl.IsZero() && now.Sub(x.lastTmpl) < time.Duration(orInt(x.cfg.TemplateTimeout, 600))*time.Second {
			continue
		}
		p := &flowPacket{ipfix: x.cfg.Protocol == "ipfix", domain: g.domain, seq: x.seq, boot: g.boot, now: now}
		var ts []flowTemplate
		for _, m := range x.mons {
			ts = append(ts, m.tmpl)
		}
		p.addTemplates(ts)
		x.lastTmpl = now
		g.write(x, p.bytes())
		if !p.ipfix {
			x.seq++
		}
	}
}

// flowDial opens the socket to a collector; tests replace flowEngine.dial.
func flowDial(e FlowExporter) (net.Conn, error) {
	addr, err := netip.ParseAddr(e.Destination)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 3 * time.Second, Control: flowSockControl(e.VRF, e.DSCP, addr.Is6())}
	if e.Source != "" {
		la, err := ifaceSourceAddr(e.Source, addr.Is6())
		if err != nil {
			return nil, fmt.Errorf("source %s: %w", e.Source, err)
		}
		d.LocalAddr = &net.UDPAddr{IP: la.AsSlice()}
	}
	return d.Dial("udp", netip.AddrPortFrom(addr, uint16(orInt(e.Port, 9995))).String())
}

// FlowStatus is "show flow monitor" and "show flow exporter".
type FlowStatus struct {
	Running    bool                `json:"running"`
	Error      string              `json:"error,omitempty"`
	Accounting bool                `json:"accounting"`
	Tracked    int                 `json:"tracked_connections"`
	Events     uint64              `json:"events"`
	Dumps      uint64              `json:"dumps"`
	Lost       uint64              `json:"lost_events"`
	Slots      []string            `json:"interfaces"`
	Monitors   []FlowMonitorStatus `json:"monitors"`
	Exporters  []FlowExporterStat  `json:"exporters"`
	Cache      []FlowCacheEntry    `json:"cache,omitempty"`
}

type FlowMonitorStatus struct {
	Name       string   `json:"name"`
	Record     string   `json:"record"`
	TemplateID uint16   `json:"template_id"`
	Exporters  []string `json:"exporters"`
	Active     int      `json:"active_timeout"`
	Records    uint64   `json:"records_exported"`
	Interfaces []string `json:"interfaces"`
}

type FlowExporterStat struct {
	Name        string `json:"name"`
	Destination string `json:"destination"`
	VRF         string `json:"vrf,omitempty"`
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	Packets     uint64 `json:"packets_sent"`
	Records     uint64 `json:"records_sent"`
	Errors      uint64 `json:"send_errors"`
	LastError   string `json:"last_error,omitempty"`
}

type FlowCacheEntry struct {
	Family   string `json:"family"`
	Proto    string `json:"proto"`
	Original string `json:"original"`
	Reply    string `json:"reply"`
	Input    string `json:"input,omitempty"`
	Output   string `json:"output,omitempty"`
	Bytes    uint64 `json:"bytes"`
	Packets  uint64 `json:"packets"`
	Age      int64  `json:"age_seconds"`
}

func (g *flowEngine) status(now time.Time, cache int) FlowStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := FlowStatus{Running: true, Tracked: len(g.flows), Events: g.events, Dumps: g.dumps, Lost: g.lostEvts, Slots: slices.Clone(g.slotIf)}
	for _, m := range g.mons {
		ms := FlowMonitorStatus{Name: m.cfg.Name, Record: m.cfg.Record, TemplateID: m.tmpl.id, Active: int(m.active / time.Second), Records: m.records}
		for _, x := range m.exporters {
			ms.Exporters = append(ms.Exporters, x.cfg.Name)
		}
		for _, a := range g.attach {
			if a.mon == m {
				ms.Interfaces = append(ms.Interfaces, fmt.Sprintf("%s %s", g.slotIf[a.slot], map[bool]string{true: "input", false: "output"}[a.input]))
			}
		}
		s.Monitors = append(s.Monitors, ms)
	}
	names := make([]string, 0, len(g.exps))
	for n := range g.exps {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		x := g.exps[n]
		s.Exporters = append(s.Exporters, FlowExporterStat{Name: n, Destination: x.cfg.Destination, VRF: x.cfg.VRF,
			Port: orInt(x.cfg.Port, 9995), Protocol: map[bool]string{true: "ipfix", false: "netflow-v9"}[x.cfg.Protocol == "ipfix"],
			Packets: x.packets, Records: x.records, Errors: x.errors, LastError: x.lastErr})
	}
	for _, st := range g.flows {
		if len(s.Cache) >= cache {
			break
		}
		ce := FlowCacheEntry{Family: st.e.Family, Proto: st.e.Proto, Original: st.e.Original.String(), Reply: st.e.Reply.String(),
			Bytes: st.e.OrigBytes + st.e.ReplyBytes, Packets: st.e.OrigPackets + st.e.ReplyPackets, Age: int64(now.Sub(st.first) / time.Second)}
		for i, n := range g.slotIf {
			if flowSlotBit(st.labels, 2*i) {
				ce.Input = n
			}
			if flowSlotBit(st.labels, 2*i+1) {
				ce.Output = n
			}
		}
		s.Cache = append(s.Cache, ce)
	}
	slices.SortFunc(s.Cache, func(a, b FlowCacheEntry) int { return cmp.Compare(b.Bytes, a.Bytes) })
	return s
}

// logFlowStart reports the exporter's start once.
func logFlowStart(f *FlowConfig) {
	slog.Info("flow export started", "monitors", len(f.Monitors), "exporters", len(f.Exporters), "interfaces", len(flowSlots(f)))
}

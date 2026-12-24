package main

// The log of carrier-grade NAT (cgnat.go): "ip nat log translations syslog|flow-export".
// It says who used an address and port at a time: one record when a subscriber gets a port
// block and one when it is released, or one per connection where there are no blocks.
//
// The records go through a queue and a goroutine of their own, so that a slow collector
// never holds up the allocator. The exporters send NetFlow v9 or IPFIX with the information
// elements and event numbers of RFC 8158.

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"
)

// cgnLogConfig is where records go. It is replaced, never changed.
type cgnLogConfig struct {
	syslog  bool
	exports []CGNExport
	zones   map[uint16]string
}

type cgnLogItem struct {
	e   cgnEvent
	cfg *cgnLogConfig
}

type cgnLogger struct {
	mu      sync.Mutex
	cfg     *cgnLogConfig
	queue   chan cgnLogItem
	lost    uint64 // records that did not fit into the queue
	written uint64
	exps    map[CGNExport]*cgnExporter
	dial    func(FlowExporter) (net.Conn, error)
	boot    time.Time
}

func newCGNLogger() *cgnLogger {
	return &cgnLogger{cfg: &cgnLogConfig{}, queue: make(chan cgnLogItem, 1<<16), exps: map[CGNExport]*cgnExporter{}, dial: flowDial, boot: time.Now()}
}

func (l *cgnLogger) configure(p *cgnPlan) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cfg = &cgnLogConfig{syslog: p.Syslog, exports: p.Exports, zones: p.Zones}
	keep := map[CGNExport]bool{}
	for _, x := range p.Exports {
		keep[x] = true
	}
	for x, e := range l.exps {
		if !keep[x] {
			e.close()
			delete(l.exps, x)
		}
	}
}

// put queues a record. It never blocks.
func (l *cgnLogger) put(e cgnEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	select {
	case l.queue <- cgnLogItem{e, l.cfg}:
	default:
		l.lost++
	}
}

func (l *cgnLogger) run(ctx context.Context) error {
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case it := <-l.queue:
			l.write(it)
		case <-t.C:
			l.send(time.Now())
		case <-ctx.Done():
			for {
				select {
				case it := <-l.queue:
					l.write(it)
					continue
				default:
				}
				break
			}
			l.send(time.Now())
			return nil
		}
	}
}

func (l *cgnLogger) write(it cgnLogItem) {
	e := &it.e
	level := slog.LevelDebug
	if it.cfg.syslog {
		level = slog.LevelInfo
	}
	msg, args := e.text(it.cfg.zones[e.Zone])
	switch e.Kind {
	case "addresses-exhausted", "ports-exhausted":
		level = slog.LevelWarn // also without a log: subscribers are refused
	}
	slog.Log(context.Background(), level, msg, args...)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.written++
	for _, x := range it.cfg.exports {
		w := l.exps[x]
		if w == nil {
			w = &cgnExporter{cfg: x, boot: l.boot}
			l.exps[x] = w
		}
		w.add(e, l.dial)
	}
}

func (l *cgnLogger) send(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, x := range l.cfg.exports {
		w := l.exps[x]
		if w == nil { // the templates are sent before there is something to say
			w = &cgnExporter{cfg: x, boot: l.boot}
			l.exps[x] = w
		}
		w.flush(now, l.dial)
	}
}

// text is the log line of an event.
func (e *cgnEvent) text(vrf string) (string, []any) {
	args := []any{"inside", e.Inside.String()}
	if vrf != "" {
		args = append(args, "vrf", vrf)
	}
	ports := func() []any {
		return append(args, "global", e.Global.String(), "ports", fmt.Sprintf("%d-%d", e.Lo, e.Hi), "pool", e.Pool)
	}
	session := func() []any {
		return append(args[:0:0], append([]any{"protocol", ctProtoName(e.Proto), "inside", netip.AddrPortFrom(e.Inside, e.InPort).String()},
			append(args[2:], "global", netip.AddrPortFrom(e.Global, e.GPort).String(), "outside", e.Outside.String())...)...)
	}
	switch e.Kind {
	case "block":
		return "cgnat: port block allocated", ports()
	case "block-free":
		return "cgnat: port block released", ports()
	case "pair":
		return "cgnat: address assigned", append(args, "global", e.Global.String(), "pool", e.Pool)
	case "pair-free":
		return "cgnat: address released", append(args, "global", e.Global.String(), "pool", e.Pool)
	case "session":
		return "nat: translation created", session()
	case "session-end":
		return "nat: translation deleted", session()
	case "quota":
		return "cgnat: subscriber has all its port blocks in use", append(args, "global", e.Global.String(), "pool", e.Pool)
	case "ports-exhausted":
		return "cgnat: no free port block left on the subscriber's address", append(args, "global", e.Global.String(), "pool", e.Pool)
	}
	return "cgnat: no address left for a new subscriber", append(args, "pool", e.Pool)
}

// natEvent is the event's number in RFC 8158, table 2.
func (e *cgnEvent) natEvent() byte {
	return map[string]byte{"addresses-exhausted": 3, "session": 4, "session-end": 5, "ports-exhausted": 12, "quota": 13,
		"pair": 14, "pair-free": 15, "block": 16, "block-free": 17}[e.Kind]
}

// ---------------------------------------------------------------- export

// The two record layouts: events of blocks, addresses and limits, and of sessions.
var cgnTemplates = []flowTemplate{
	{id: 256, fields: []flowField{{ie: 323, length: 8}, {ie: 230, length: 1}, {ie: 234, length: 4}, {ie: 8, length: 4}, {ie: 225, length: 4},
		{ie: 361, length: 2}, {ie: 362, length: 2}, {ie: 363, length: 2}, {ie: 364, length: 2}}},
	{id: 257, fields: []flowField{{ie: 323, length: 8}, {ie: 230, length: 1}, {ie: 234, length: 4}, {ie: 4, length: 1}, {ie: 8, length: 4}, {ie: 7, length: 2},
		{ie: 225, length: 4}, {ie: 227, length: 2}, {ie: 12, length: 4}, {ie: 11, length: 2}}},
}

// record encodes an event with its template, 0 or 1 in cgnTemplates.
func (e *cgnEvent) record() (int, []byte) {
	be := binary.BigEndian
	b := be.AppendUint64(nil, uint64(max(e.Time.UnixMilli(), 0)))
	b = append(b, e.natEvent())
	b = be.AppendUint32(b, uint32(e.Zone)) // ingressVRFID: the VRF's table id, 0 for the global table
	v4 := func(a netip.Addr) {
		if !a.Is4() {
			a = netip.IPv4Unspecified()
		}
		x := a.As4()
		b = append(b, x[:]...)
	}
	if e.Kind == "session" || e.Kind == "session-end" {
		b = append(b, byte(e.Proto))
		v4(e.Inside)
		b = be.AppendUint16(b, e.InPort)
		v4(e.Global)
		b = be.AppendUint16(b, e.GPort)
		v4(e.Outside.Addr())
		return 1, be.AppendUint16(b, e.Outside.Port())
	}
	v4(e.Inside)
	v4(e.Global)
	b = be.AppendUint16(b, uint16(e.Lo))
	b = be.AppendUint16(b, uint16(e.Hi))
	b = be.AppendUint16(b, 1)
	n := 0
	if e.Hi > 0 {
		n = e.Hi - e.Lo + 1
	}
	return 0, be.AppendUint16(b, uint16(n))
}

type cgnExporter struct {
	cfg      CGNExport
	conn     net.Conn
	boot     time.Time
	seq      uint32
	lastTmpl time.Time
	pending  [2][]byte // encoded records of each template
	count    [2]int
	packets  uint64
	records  uint64
	errors   uint64
	lastErr  string
}

const cgnTemplateEvery = time.Minute

func (x *cgnExporter) close() {
	if x.conn != nil {
		x.conn.Close()
		x.conn = nil
	}
}

func (x *cgnExporter) add(e *cgnEvent, dial func(FlowExporter) (net.Conn, error)) {
	t, rec := e.record()
	x.pending[t] = append(x.pending[t], rec...)
	x.count[t]++
	if len(x.pending[0])+len(x.pending[1]) > flowMTU-200 {
		x.flush(e.Time, dial)
	}
}

// flush sends what is pending, and the templates when they are due.
func (x *cgnExporter) flush(now time.Time, dial func(FlowExporter) (net.Conn, error)) {
	n := x.count[0] + x.count[1]
	tmpl := x.lastTmpl.IsZero() || now.Sub(x.lastTmpl) >= cgnTemplateEvery
	if n == 0 && !tmpl {
		return
	}
	p := &flowPacket{ipfix: x.cfg.Protocol == "ipfix", domain: 2, seq: x.seq, boot: x.boot, now: now}
	if tmpl {
		p.addTemplates(cgnTemplates)
	}
	for t := range cgnTemplates {
		if x.count[t] == 0 {
			continue
		}
		set := binary.BigEndian.AppendUint16(nil, cgnTemplates[t].id)
		set = append(set, 0, 0)
		set = append(set, x.pending[t]...)
		for len(set)%4 != 0 {
			set = append(set, 0)
		}
		binary.BigEndian.PutUint16(set[2:], uint16(len(set)))
		p.sets = append(p.sets, set...)
		p.records += x.count[t]
		x.pending[t], x.count[t] = x.pending[t][:0], 0
	}
	if err := x.write(p.bytes(), dial); err != nil {
		x.errors += uint64(max(n, 1))
		x.lastErr = err.Error()
		x.close()
		return
	}
	if tmpl {
		x.lastTmpl = now
	}
	if x.packets++; p.ipfix {
		x.seq += uint32(n)
	} else {
		x.seq++
	}
	x.records += uint64(n)
}

func (x *cgnExporter) write(b []byte, dial func(FlowExporter) (net.Conn, error)) error {
	if x.conn == nil {
		c, err := dial(FlowExporter{Name: "nat-log", Destination: x.cfg.Destination, Port: x.cfg.Port, VRF: x.cfg.VRF, Source: x.cfg.Source, Protocol: x.cfg.Protocol})
		if err != nil {
			return err
		}
		x.conn = c
	}
	_, err := x.conn.Write(b)
	return err
}

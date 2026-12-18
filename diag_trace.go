package main

// traceroute (UDP probes as on IOS, or ICMP echo) and mtr (repeated ICMP echo rounds
// with per-hop loss and latency). Both bind their sockets to the VRF like ping.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"sort"
	"strings"
	"syscall"
	"time"
)

type traceReq struct {
	diagTarget
	Probes   int    `json:"probe,omitempty"`    // probes per hop, default 3
	MinTTL   int    `json:"min_ttl,omitempty"`  // default 1
	MaxTTL   int    `json:"max_ttl,omitempty"`  // default 30
	Port     int    `json:"port,omitempty"`     // first UDP destination port, default 33434
	Timeout  int    `json:"timeout,omitempty"`  // seconds per probe, default 3
	Numeric  bool   `json:"numeric,omitempty"`  // no reverse lookups
	Protocol string `json:"protocol,omitempty"` // udp (default) or icmp
}

type traceEvent struct {
	Type    string `json:"type"` // start, probe, done
	Dest    string `json:"dest,omitempty"`
	Addr    string `json:"addr,omitempty"`
	VRF     string `json:"vrf,omitempty"`
	Source  string `json:"source,omitempty"`
	MaxTTL  int    `json:"max_ttl,omitempty"`
	TTL     int    `json:"ttl,omitempty"`
	Probe   int    `json:"probe,omitempty"`
	From    string `json:"from,omitempty"`
	Name    string `json:"name,omitempty"`
	RTTus   int64  `json:"rtt_us,omitempty"`
	Mark    string `json:"mark,omitempty"` // !H !N !P !A !F, or * for no answer
	Reached bool   `json:"reached,omitempty"`
}

func (t *traceReq) check() error {
	if t.Probes == 0 {
		t.Probes = 3
	}
	if t.MinTTL == 0 {
		t.MinTTL = 1
	}
	if t.MaxTTL == 0 {
		t.MaxTTL = 30
	}
	if t.Port == 0 {
		t.Port = 33434
	}
	if t.Timeout == 0 {
		t.Timeout = 3
	}
	switch {
	case t.Probes < 1 || t.Probes > 10:
		return errors.New("probe count must be 1-10")
	case t.MinTTL < 1 || t.MinTTL > 255 || t.MaxTTL < 1 || t.MaxTTL > 255:
		return errors.New("ttl must be 1-255")
	case t.MinTTL > t.MaxTTL:
		return errors.New("minimum ttl is larger than the maximum")
	case t.Port < 1 || t.Port > 65535:
		return errors.New("port must be 1-65535")
	case t.Timeout < 1 || t.Timeout > 3600:
		return errors.New("timeout must be 1-3600 seconds")
	case t.Protocol != "" && t.Protocol != "udp" && t.Protocol != "icmp":
		return errors.New("protocol must be udp or icmp")
	}
	return nil
}

// diagUDPConn sends traceroute's UDP probes.
type diagUDPConn interface {
	WriteTo(b []byte, dst netip.AddrPort) error
	LocalPort() uint16
	SetTTL(ttl int) error
	Close() error
}

var openDiagUDP = func(ctx context.Context, o diagSockOpts) (diagUDPConn, error) {
	network, laddr := "udp4", "0.0.0.0:0"
	if o.V6 {
		network, laddr = "udp6", "[::]:0"
	}
	if o.Src.IsValid() {
		laddr = netip.AddrPortFrom(o.Src, 0).String()
	}
	lc := net.ListenConfig{Control: diagControl(o)}
	pc, err := lc.ListenPacket(ctx, network, laddr)
	if err != nil {
		return nil, diagSocketError(err)
	}
	return &udpProbe{c: pc.(*net.UDPConn), v6: o.V6}, nil
}

type udpProbe struct {
	c  *net.UDPConn
	v6 bool
}

func (u *udpProbe) WriteTo(b []byte, dst netip.AddrPort) error {
	_, err := u.c.WriteToUDPAddrPort(b, dst)
	return err
}
func (u *udpProbe) LocalPort() uint16 { return uint16(u.c.LocalAddr().(*net.UDPAddr).Port) }
func (u *udpProbe) Close() error      { return u.c.Close() }
func (u *udpProbe) SetTTL(ttl int) error {
	rc, err := u.c.SyscallConn()
	if err != nil {
		return err
	}
	return diagSetTTL(rc, u.v6, ttl)
}

// diagReverse looks up the name of a hop, in the VRF, briefly.
func diagReverse(ctx context.Context, vrf string, a netip.Addr) string {
	r := net.DefaultResolver
	if vrf != "" {
		r = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Control: bindToDevice(vrf)}
			return d.DialContext(ctx, network, address)
		}}
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	names, err := r.LookupAddr(ctx, a.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

// reverseLookup is replaced in tests.
var reverseLookup = diagReverse

func runTraceroute(ctx context.Context, env diagEnv, t traceReq, emit func(traceEvent) error) error {
	if err := t.check(); err != nil {
		return err
	}
	r, err := env.resolve(ctx, t.diagTarget)
	if err != nil {
		return err
	}
	o := diagSockOpts{V6: r.V6, Device: r.Device, Src: r.Src}
	icmp, err := openDiagICMP(ctx, o)
	if err != nil {
		return err
	}
	defer icmp.Close()
	stop := context.AfterFunc(ctx, func() { _ = icmp.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	var udp diagUDPConn
	if t.Protocol != "icmp" {
		if udp, err = openDiagUDP(ctx, o); err != nil {
			return err
		}
		defer udp.Close()
	}
	start := traceEvent{Type: "start", Dest: t.Dest, Addr: r.Dst.String(), VRF: t.VRF, MaxTTL: t.MaxTTL}
	if r.Src.IsValid() {
		start.Source = r.Src.String()
	}
	if err := emit(start); err != nil {
		return err
	}
	names := map[netip.Addr]string{}
	id := uint16(rand.N(65536))
	buf := make([]byte, 65536)
	seq := 0
	reached := false
	for ttl := t.MinTTL; ttl <= t.MaxTTL && !reached && ctx.Err() == nil; ttl++ {
		stopAfter := false
		for p := 0; p < t.Probes && ctx.Err() == nil; p++ {
			seq++
			ev := traceEvent{Type: "probe", TTL: ttl, Probe: p, Mark: "*"}
			began := time.Now()
			var werr error
			port := uint16(t.Port + seq - 1)
			if udp != nil {
				if err := udp.SetTTL(ttl); err != nil {
					return err
				}
				werr = udp.WriteTo(make([]byte, 12), netip.AddrPortFrom(r.Dst, port))
			} else {
				if err := icmp.SetTTL(ttl); err != nil {
					return err
				}
				werr = icmp.WriteTo(icmpEchoPayload(r.V6, id, uint16(seq), 12, pingDefaultPattern), r.Dst)
			}
			if werr != nil {
				if errors.Is(werr, syscall.ENETUNREACH) || errors.Is(werr, syscall.EHOSTUNREACH) {
					ev.Mark = "!N"
					stopAfter = true
					if err := emit(ev); err != nil {
						return err
					}
					continue
				}
				return werr
			}
			_ = icmp.SetReadDeadline(began.Add(time.Duration(t.Timeout) * time.Second))
			for ctx.Err() == nil {
				n, from, err := icmp.ReadFrom(buf)
				if err != nil {
					break
				}
				a, ok := parseICMP(buf[:n], r.V6)
				if !ok || !traceMatches(a, r, udp, port, id, uint16(seq), from) {
					continue
				}
				ev.From, ev.RTTus = from.String(), max(time.Since(began).Microseconds(), 1)
				ev.Mark = a.traceMark(r.V6)
				if from == r.Dst || a.Kind == icmpEchoReplyKind {
					reached = true
				}
				if ev.Mark != "" {
					stopAfter = true
				}
				if !t.Numeric {
					name, ok := names[from]
					if !ok {
						name = reverseLookup(ctx, t.VRF, from)
						names[from] = name
					}
					ev.Name = name
				}
				break
			}
			if ctx.Err() != nil && ev.From == "" {
				break
			}
			if err := emit(ev); err != nil {
				return err
			}
		}
		if stopAfter {
			break
		}
	}
	return emit(traceEvent{Type: "done", Reached: reached})
}

// traceMatches reports whether an ICMP message answers the probe just sent.
func traceMatches(a icmpAnswer, r diagResolved, udp diagUDPConn, port, id, seq uint16, from netip.Addr) bool {
	if a.Kind == icmpEchoReplyKind {
		return udp == nil && a.ID == id && a.Seq == seq && from == r.Dst
	}
	if a.Kind == icmpOther || a.OrigDst != r.Dst {
		return false
	}
	if udp != nil {
		return a.Proto == 17 && a.DstPort == port && a.SrcPort == udp.LocalPort()
	}
	return (a.Proto == 1 || a.Proto == 58) && a.ID == id && a.Seq == seq
}

// ---------------------------------------------------------------- mtr

type mtrReq struct {
	diagTarget
	Count    int  `json:"count,omitempty"`    // rounds, default 10
	Interval int  `json:"interval,omitempty"` // milliseconds between rounds, default 1000
	MaxTTL   int  `json:"max_ttl,omitempty"`  // default 30
	Timeout  int  `json:"timeout,omitempty"`  // seconds to wait for a round's answers, default 2
	Size     int  `json:"size,omitempty"`     // datagram size, default 64
	Numeric  bool `json:"numeric,omitempty"`
}

func (m *mtrReq) check() error {
	if m.Count == 0 {
		m.Count = 10
	}
	if m.Interval == 0 {
		m.Interval = 1000
	}
	if m.MaxTTL == 0 {
		m.MaxTTL = 30
	}
	if m.Timeout == 0 {
		m.Timeout = 2
	}
	if m.Size == 0 {
		m.Size = 64
	}
	switch {
	case m.Count < 1 || m.Count > 10000:
		return errors.New("count must be 1-10000")
	case m.Interval < 100 || m.Interval > 60000:
		return errors.New("interval must be 100-60000 milliseconds")
	case m.MaxTTL < 1 || m.MaxTTL > 255:
		return errors.New("max-ttl must be 1-255")
	case m.Timeout < 1 || m.Timeout > 60:
		return errors.New("timeout must be 1-60 seconds")
	case m.Size < 48 || m.Size > 9000:
		return errors.New("size must be 48-9000")
	}
	return nil
}

// mtrHop is one row of the report.
type mtrHop struct {
	TTL     int      `json:"ttl"`
	Addrs   []string `json:"addrs,omitempty"` // every address that answered, the first one first
	Names   []string `json:"names,omitempty"`
	Sent    int      `json:"sent"`
	Recv    int      `json:"recv"`
	LastUs  int64    `json:"last_us"`
	BestUs  int64    `json:"best_us"`
	WorstUs int64    `json:"worst_us"`
	AvgUs   int64    `json:"avg_us"`
	StdUs   int64    `json:"stdev_us"`
	Mark    string   `json:"mark,omitempty"`
	sum     float64
	sumSq   float64
}

func (h *mtrHop) add(rtt time.Duration) {
	us := max(rtt.Microseconds(), 1)
	h.Recv++
	h.LastUs = us
	if h.Recv == 1 || us < h.BestUs {
		h.BestUs = us
	}
	h.WorstUs = max(h.WorstUs, us)
	h.sum += float64(us)
	h.sumSq += float64(us) * float64(us)
	mean := h.sum / float64(h.Recv)
	h.AvgUs = int64(mean + 0.5)
	if h.Recv > 1 {
		v := (h.sumSq - h.sum*mean) / float64(h.Recv-1)
		h.StdUs = int64(math.Sqrt(max(v, 0)) + 0.5)
	}
}

type mtrEvent struct {
	Type    string   `json:"type"` // start, round, done
	Dest    string   `json:"dest,omitempty"`
	Addr    string   `json:"addr,omitempty"`
	VRF     string   `json:"vrf,omitempty"`
	Count   int      `json:"count,omitempty"`
	Round   int      `json:"round,omitempty"`
	Hops    []mtrHop `json:"hops,omitempty"`
	Reached bool     `json:"reached,omitempty"`
}

func runMTR(ctx context.Context, env diagEnv, m mtrReq, emit func(mtrEvent) error) error {
	if err := m.check(); err != nil {
		return err
	}
	r, err := env.resolve(ctx, m.diagTarget)
	if err != nil {
		return err
	}
	hdr := 28
	if r.V6 {
		hdr = 48
	}
	conn, err := openDiagICMP(ctx, diagSockOpts{V6: r.V6, Device: r.Device, Src: r.Src})
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	if err := emit(mtrEvent{Type: "start", Dest: m.Dest, Addr: r.Dst.String(), VRF: m.VRF, Count: m.Count}); err != nil {
		return err
	}
	id := uint16(rand.N(65536))
	hops := make([]mtrHop, m.MaxTTL)
	for i := range hops {
		hops[i].TTL = i + 1
	}
	limit := m.MaxTTL // the destination's distance, once known
	reached := false
	names := map[netip.Addr]string{}
	buf := make([]byte, 65536)
	report := func(typ string, round int) error {
		last := 0
		for i := 0; i < limit; i++ {
			if hops[i].Recv > 0 {
				last = i + 1
			}
		}
		if !reached && last < limit {
			last = min(last+1, limit) // one silent hop after the last that answered
		}
		out := append([]mtrHop(nil), hops[:max(last, 1)]...)
		return emit(mtrEvent{Type: typ, Round: round, Hops: out, Reached: reached})
	}
	for round := 0; round < m.Count && ctx.Err() == nil; round++ {
		began := time.Now()
		sentAt := map[uint16]time.Time{}
		for ttl := 1; ttl <= limit; ttl++ {
			if err := conn.SetTTL(ttl); err != nil {
				return err
			}
			seq := uint16(round<<8 | ttl)
			hops[ttl-1].Sent++
			sentAt[seq] = time.Now()
			if err := conn.WriteTo(icmpEchoPayload(r.V6, id, seq, m.Size-hdr, pingDefaultPattern), r.Dst); err != nil {
				hops[ttl-1].Mark = "!N"
			}
		}
		_ = conn.SetReadDeadline(began.Add(time.Duration(m.Timeout) * time.Second))
		for len(sentAt) > 0 && ctx.Err() == nil {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				break
			}
			a, ok := parseICMP(buf[:n], r.V6)
			if !ok || a.ID != id || a.Kind == icmpOther {
				continue
			}
			if a.Kind == icmpEchoReplyKind && from != r.Dst || a.Kind != icmpEchoReplyKind && a.OrigDst != r.Dst {
				continue
			}
			at, ok := sentAt[a.Seq]
			if !ok {
				continue
			}
			delete(sentAt, a.Seq)
			ttl := int(a.Seq & 0xff)
			if ttl < 1 || ttl > len(hops) {
				continue
			}
			h := &hops[ttl-1]
			h.add(time.Since(at))
			if !containsStr(h.Addrs, from.String()) {
				h.Addrs = append(h.Addrs, from.String())
				if !m.Numeric {
					name, ok := names[from]
					if !ok {
						name = reverseLookup(ctx, m.VRF, from)
						names[from] = name
					}
					h.Names = append(h.Names, name)
				}
			}
			if mark := a.traceMark(r.V6); mark != "" {
				h.Mark = mark
			}
			if from == r.Dst {
				reached = true
				if ttl < limit {
					limit = ttl
					for s := range sentAt {
						if int(s&0xff) > limit {
							delete(sentAt, s)
						}
					}
				}
			}
		}
		if ctx.Err() != nil {
			break
		}
		if err := report("round", round+1); err != nil {
			return err
		}
		if round+1 < m.Count {
			select {
			case <-ctx.Done():
			case <-time.After(time.Duration(m.Interval)*time.Millisecond - time.Since(began)):
			}
		}
	}
	return report("done", 0)
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- client side

// traceLine prints IOS's per-hop line as the probes of a hop come in.
type traceLine struct {
	ttl  int
	last string
}

func (l *traceLine) probe(ev traceEvent) string {
	var sb strings.Builder
	if ev.TTL != l.ttl {
		if l.ttl != 0 {
			sb.WriteByte('\n')
		}
		fmt.Fprintf(&sb, "%3d", ev.TTL)
		l.ttl, l.last = ev.TTL, ""
	}
	if ev.From == "" {
		sb.WriteString(" *")
		return sb.String()
	}
	if ev.From != l.last {
		if ev.Name != "" {
			fmt.Fprintf(&sb, " %s (%s)", ev.Name, ev.From)
		} else {
			fmt.Fprintf(&sb, " %s", ev.From)
		}
		l.last = ev.From
	}
	fmt.Fprintf(&sb, " %s msec", msec(ev.RTTus))
	if ev.Mark != "" && ev.Mark != "*" {
		sb.WriteString(" " + ev.Mark)
	}
	return sb.String()
}

// mtrTable formats the report.
func mtrTable(hops []mtrHop) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%-4s %-40s %6s %5s %7s %7s %7s %7s %7s\n", "Hop", "Address", "Loss%", "Sent", "Last", "Avg", "Best", "Worst", "StDev")
	ms := func(us int64) string { return fmt.Sprintf("%.1f", float64(us)/1000) }
	for _, h := range hops {
		addr := "???"
		if len(h.Addrs) > 0 {
			addr = h.Addrs[0]
			if len(h.Names) > 0 && h.Names[0] != "" {
				addr = h.Names[0] + " (" + h.Addrs[0] + ")"
			}
		}
		if h.Mark != "" {
			addr += " " + h.Mark
		}
		loss := 0.0
		if h.Sent > 0 {
			loss = float64(h.Sent-h.Recv) * 100 / float64(h.Sent)
		}
		if h.Recv == 0 {
			fmt.Fprintf(&sb, "%3d. %-40s %6.1f %5d %7s %7s %7s %7s %7s\n", h.TTL, addr, loss, h.Sent, "-", "-", "-", "-", "-")
		} else {
			fmt.Fprintf(&sb, "%3d. %-40s %6.1f %5d %7s %7s %7s %7s %7s\n", h.TTL, addr, loss, h.Sent, ms(h.LastUs), ms(h.AvgUs), ms(h.BestUs), ms(h.WorstUs), ms(h.StdUs))
		}
		others := append([]string(nil), h.Addrs...)
		if len(others) > 1 {
			others = others[1:]
			sort.Strings(others)
			for _, o := range others {
				fmt.Fprintf(&sb, "     %s\n", o)
			}
		}
	}
	return sb.String()
}

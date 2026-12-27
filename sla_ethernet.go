package main

// The Ethernet operations of "ip sla" (ITU-T Y.1731): "ethernet y1731 delay DMM" and
// "ethernet y1731 loss SLM", see docs/ethernet-oam.md. They run on a maintenance end point
// of Ethernet CFM (cfm_run.go), whose frames and answers they share; the numbers come from
// the arithmetic of the other stream operations (sla_jitter.go).

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	slaEthDelay = "ethernet-delay" // DMM
	slaEthLoss  = "ethernet-loss"  // SLM

	modeSLAEthDelay = "config-ip-sla-y1731-delay"
	modeSLAEthLoss  = "config-ip-sla-y1731-loss"

	slaEthInterval  = 1000 // ms
	slaEthAggregate = 900  // s
	slaEthFrame     = 64   // octets
)

func init() {
	modePrompt[modeSLAEthDelay], modePrompt[modeSLAEthLoss] = modeSLAEthDelay, modeSLAEthLoss
}

// SLAEthernet is what an Ethernet operation measures.
type SLAEthernet struct {
	Domain  string `json:"domain"`
	VLAN    int    `json:"vlan,omitempty"`
	Port    bool   `json:"port,omitempty"`
	Service string `json:"service,omitempty"`
	MPID    int    `json:"mpid,omitempty"` // the target: a remote MEP
	MAC     string `json:"mac,omitempty"`  // or an address
	Cos     *int   `json:"cos,omitempty"`  // default: the service's
	Source  int    `json:"source_mpid,omitempty"`

	Interval  int  `json:"frame_interval,omitempty"`     // ms, default 1000
	Size      int  `json:"frame_size,omitempty"`         // octets, default 64
	Aggregate int  `json:"aggregate_interval,omitempty"` // seconds, default 900
	MaxDelay  int  `json:"max_delay,omitempty"`          // ms: later answers are lost
	ClockSync bool `json:"clock_sync,omitempty"`         // both clocks agree: one-way delay
}

func (s IPSLAConfig) isEthernet() bool { return s.Type == slaEthDelay || s.Type == slaEthLoss }

func (e *SLAEthernet) interval() time.Duration {
	return time.Duration(orInt(e.Interval, slaEthInterval)) * time.Millisecond
}

func (e *SLAEthernet) aggregate() time.Duration {
	return time.Duration(orInt(e.Aggregate, slaEthAggregate)) * time.Second
}

func (e *SLAEthernet) timeout() time.Duration {
	if e.MaxDelay != 0 {
		return time.Duration(e.MaxDelay) * time.Millisecond
	}
	return min(slaDefaultTimeout*time.Millisecond, e.aggregate()/2)
}

// frames go out evenly in the first part of the aggregate interval; the rest of it belongs
// to the answers of the last one.
func (e *SLAEthernet) frames() int {
	return int((e.aggregate()-e.timeout()-time.Millisecond)/e.interval()) + 1
}

func (e *SLAEthernet) on() string {
	switch {
	case e.VLAN != 0:
		return fmt.Sprintf("vlan %d", e.VLAN)
	case e.Port:
		return "port"
	}
	return "service " + e.Service
}

func (e *SLAEthernet) whom() string {
	if e.MPID != 0 {
		return fmt.Sprintf("mpid %d", e.MPID)
	}
	return "mac-address " + e.MAC
}

// target is what an operation measures, for people.
func (s IPSLAConfig) target() string {
	if s.Ethernet != nil {
		return s.Ethernet.whom() + " domain " + s.Ethernet.Domain + " " + s.Ethernet.on()
	}
	return s.Target
}

func (s IPSLAConfig) checkEthernet(where string) error {
	e := s.Ethernet
	if e == nil {
		return fmt.Errorf("%s: no Ethernet service to measure", where)
	}
	n := 0
	for _, x := range []bool{e.VLAN != 0, e.Port, e.Service != ""} {
		n += int(b2i(x))
	}
	ok := func(v, lo, hi int) bool { return v >= lo && v <= hi }
	switch {
	case e.Domain == "" || strings.ContainsAny(e.Domain, " \r\n\t"):
		return fmt.Errorf("%s: the domain is missing", where)
	case n != 1 || e.VLAN != 0 && !ok(e.VLAN, 1, 4094) || strings.ContainsAny(e.Service, "\r\n"):
		return fmt.Errorf("%s: one of vlan 1-4094, port and service", where)
	case !ok(e.MPID, 0, cfmMaxMPID) || (e.MPID != 0) == (e.MAC != ""):
		return fmt.Errorf("%s: a target: mpid 1-%d or mac-address", where, cfmMaxMPID)
	case !ok(e.Source, 0, cfmMaxMPID):
		return fmt.Errorf("%s: source mpid 1-%d", where, cfmMaxMPID)
	case e.Cos != nil && !ok(*e.Cos, 0, 7):
		return fmt.Errorf("%s: cos 0-7", where)
	case e.Interval != 0 && !ok(e.Interval, 10, 60000):
		return fmt.Errorf("%s: frame interval 10-60000 ms", where)
	case e.Size != 0 && !ok(e.Size, 64, 9000):
		return fmt.Errorf("%s: frame size 64-9000 octets", where)
	case e.Aggregate != 0 && !ok(e.Aggregate, 5, 65535):
		return fmt.Errorf("%s: aggregate interval 5-65535 seconds", where)
	case e.MaxDelay != 0 && !ok(e.MaxDelay, 1, 65535):
		return fmt.Errorf("%s: max-delay 1-65535 ms", where)
	case e.ClockSync && s.Type != slaEthDelay:
		return fmt.Errorf("%s: clock sync does not apply to a loss operation", where)
	case e.timeout() >= e.aggregate():
		return fmt.Errorf("%s: max-delay must be shorter than the aggregate interval", where)
	case e.frames() < 2 || e.frames() > slaMaxPackets:
		return fmt.Errorf("%s: the aggregate interval holds %d frames, and it must hold 2-%d", where, e.frames(), slaMaxPackets)
	case s.Target != "" || s.Port != 0 || s.SourceIP != "" || s.SourceInterface != "" || s.VRF != "" || s.Frequency != 0 || s.Timeout != 0 || s.Threshold != 0:
		return fmt.Errorf("%s: an Ethernet operation has no address, port, VRF, frequency, timeout or threshold", where)
	}
	if e.MAC != "" {
		if m, err := parseMACAddr(e.MAC); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		} else if b, _ := parseMACBytes(m); b[0]&1 != 0 {
			return fmt.Errorf("%s: %s is a group address", where, e.MAC)
		}
	}
	return nil
}

// ---------------------------------------------------------------- the operation

// ethStream collects the answers of one run.
type ethStream struct {
	mu    sync.Mutex
	ss    []slaSample
	order int
}

func (x *ethStream) sent(s slaSample) int {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.ss = append(x.ss, s)
	return len(x.ss) - 1
}

// answer notes a reply. at is when the kernel had it, by the wall clock.
func (x *ethStream) answer(i int, at time.Time, limit time.Duration, f func(s *slaSample)) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if i < 0 || i >= len(x.ss) || x.ss[i].got {
		return
	}
	s := &x.ss[i]
	s.got, s.order, s.t4 = true, x.order, at.UnixMicro()
	x.order++
	s.back = s.sent + max(time.Duration(s.t4-s.t1)*time.Microsecond, 0)
	s.late = s.back-s.sent > limit
	f(s)
}

// ethPad fills a frame up to its size. used is what it has without the padding.
func ethPad(size, used int) []oamTLV {
	if n := orInt(size, slaEthFrame) - used - 3; n > 0 {
		return []oamTLV{{oamTLVData, make([]byte, n)}}
	}
	return nil
}

// ethRun is one run of an operation.
type ethRun struct {
	r      *cfmRuntime
	c      IPSLAConfig
	q      cfmAskReq
	x      ethStream
	start  time.Time
	test   uint32
	keys   []oamAsk // of the frames that wait, the oldest first
	ages   []time.Time
	target mac6
	why    error // why the last frame was not sent
}

func newEthRun(r *cfmRuntime, c IPSLAConfig) *ethRun {
	e := c.Ethernet
	return &ethRun{r: r, c: c, start: r.now(), test: rand.Uint32(),
		q: cfmAskReq{Domain: e.Domain, Service: e.Service, VLAN: e.VLAN, Port: e.Port, Source: e.Source, MPID: e.MPID, MAC: e.MAC}}
}

func (u *ethRun) send() {
	r, e, limit := u.r, u.c.Ethernet, u.c.Ethernet.timeout()
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for u.c.Type == slaEthDelay && len(u.keys) > 0 && now.Sub(u.ages[0]) > limit {
		delete(r.eng.wait, u.keys[0])
		u.keys, u.ages = u.keys[1:], u.ages[1:]
	}
	m, to, err := r.source(&u.q)
	if m == nil || err != nil && u.target == (mac6{}) {
		u.why = err
		return
	}
	if err != nil { // the remote MEP was there and is lost: that is what is measured
		to = u.target
	}
	u.target, u.why = to, nil
	cos := m.p.service.cos()
	if e.Cos != nil {
		cos = *e.Cos
	}
	head := 14 + 4*int(b2i(m.p.VID != 0))
	i := u.x.sent(slaSample{sent: now.Sub(u.start), t1: now.UnixMicro()})
	var p *oamPDU
	if u.c.Type == slaEthDelay {
		p = dmmPDU(m.p.Level, now, nil)
		k := oamAsk{oamDMR, askOf(p).id}
		u.keys, u.ages = append(u.keys, k), append(u.ages, now)
		r.eng.wait[k] = func(_ mac6, _ *cfmMEPState, a *oamPDU, at time.Time) {
			u.x.answer(i, at, limit, func(s *slaSample) {
				if a.u32(8) != 0 && a.u32(16) != 0 {
					s.stamped, s.t2, s.t3 = true, oamTime(a.Body[8:]).UnixMicro(), oamTime(a.Body[16:]).UnixMicro()
				}
			})
		}
	} else {
		p = (&slMsg{Source: m.p.MPID, Test: u.test, TxF: uint32(i + 1)}).pdu(oamSLM, m.p.Level, nil)
		if len(u.keys) == 0 {
			u.keys = []oamAsk{{oamSLR, uint64(u.test)}}
			r.eng.wait[u.keys[0]] = func(_ mac6, _ *cfmMEPState, a *oamPDU, at time.Time) {
				if z, err := parseSL(a); err == nil {
					u.x.answer(int(z.TxF)-1, at, limit, func(s *slaSample) { s.respSeq = z.TxB })
				}
			}
		}
	}
	p.TLVs = ethPad(e.Size, head+4+len(p.Body)+1)
	r.eng.host.Send(m.p.Port, m.p.Up, oamFrame(to, m.mac, m.p.VID, cos, p.encode()))
}

func (u *ethRun) finish(ctx context.Context) slaResult {
	u.close()
	return u.x.result(ctx, u.c, u.why)
}

func (u *ethRun) close() {
	u.r.mu.Lock()
	defer u.r.mu.Unlock()
	for _, k := range u.keys {
		delete(u.r.eng.wait, k)
	}
}

// ethernetSLAProbe runs for a whole aggregate interval.
func ethernetSLAProbe(ctx context.Context, c IPSLAConfig) slaResult {
	u := newEthRun(cfmRT, c)
	defer u.close()
	every, limit := c.Ethernet.interval(), c.Ethernet.timeout()
	stop := u.start.Add(c.Ethernet.aggregate() - limit)
	t := time.NewTimer(0)
	defer t.Stop()
	for next := u.start; next.Before(stop); {
		select {
		case <-ctx.Done():
			return slaResult{code: slaError, err: "stopped"}
		case <-t.C:
		}
		u.send()
		if next = next.Add(every); time.Until(next) < 0 {
			next = time.Now() // late: no burst
		}
		t.Reset(time.Until(next))
	}
	select {
	case <-ctx.Done():
		return slaResult{code: slaError, err: "stopped"}
	case <-time.After(time.Until(stop.Add(limit - 50*time.Millisecond))):
	}
	return u.finish(ctx)
}

func (x *ethStream) result(ctx context.Context, c IPSLAConfig, why error) slaResult {
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(x.ss) == 0 {
		return slaResult{code: slaNoConnection, err: cmp.Or(why, errors.New("nothing was sent")).Error()}
	}
	loss := c.Type == slaEthLoss
	if loss {
		ethCounts(x.ss)
	}
	res := slaStreamResult(ctx, c, x.ss, loss, c.Ethernet.ClockSync, false, false)
	if res.code == slaTimeout && why != nil {
		res.err += ": " + why.Error()
	}
	return res
}

// ethCounts makes the responder's counts begin with this test. Ours count every test from
// one; a responder that counts on from an earlier test shows a count that is too high.
func ethCounts(ss []slaSample) {
	i := slices.IndexFunc(ss, func(s slaSample) bool { return s.got })
	if i < 0 || ss[i].respSeq >= 1 && ss[i].respSeq <= uint32(i+1) {
		return
	}
	d := ss[i].respSeq - uint32(i+1)
	for i := range ss {
		if ss[i].got {
			ss[i].respSeq -= d
		}
	}
}

// ---------------------------------------------------------------- grammar

// slaEthNode is "ethernet y1731 delay DMM|loss SLM domain D ON mpid N|mac-address M
// [cos N] [source mpid N]" in "ip sla N".
func slaEthNode() *cliNode {
	op := func(typ, mode string) []*cliNode {
		set := func(b *iosB, t []string) error {
			s := b.ipSLA(b.rtg.sla)
			if s.Type != "" {
				return fmt.Errorf("ip sla %d already has an operation (%s); remove it with \"no ip sla %d\" first", s.ID, s.Type, s.ID)
			}
			e := &SLAEthernet{Domain: t[5]}
			t = t[6:]
			switch t[0] {
			case "vlan":
				e.VLAN, t = atoi(t[1]), t[2:]
			case "port":
				e.Port, t = true, t[1:]
			default:
				n := cfmServiceWords(t[1])
				e.Service, t = strings.Join(t[1:1+n], " "), t[1+n:]
			}
			for len(t) > 1 {
				switch t[0] {
				case "mpid":
					e.MPID, t = atoi(t[1]), t[2:]
				case "mac-address":
					m, err := parseMACAddr(t[1])
					if err != nil {
						return err
					}
					e.MAC, t = m, t[2:]
				case "cos":
					n := atoi(t[1])
					e.Cos, t = &n, t[2:]
				default: // source mpid N
					e.Source, t = atoi(t[2]), t[3:]
				}
			}
			s.Type, s.Ethernet = typ, e
			return nil
		}
		last := func() *cliNode {
			return kw("source", "Where the frames come from", kw("mpid", "A MEP of this router (default: the one with the lowest ID)",
				param("<1-8191>", "MEP ID").enter(mode).set(set)))
		}
		end := func(n *cliNode) *cliNode {
			return n.with(kw("cos", "802.1p priority (default: that of the service)", param("<0-7>", "Priority", last()).enter(mode).set(set)), last()).enter(mode).set(set)
		}
		whom := func(n *cliNode) *cliNode {
			return n.with(kw("mpid", "A remote MEP", end(param("<1-8191>", "MEP ID"))),
				kw("mac-address", "The address of a MEP", end(param("H.H.H", "MAC address"))))
		}
		return []*cliNode{kw("domain", "Domain of Ethernet CFM", param("WORD", "Domain name",
			kw("vlan", "The service on a VLAN", whom(param("<1-4094>", "VLAN ID"))),
			whom(kw("port", "The service on a port")),
			kw("service", "A service by its name", cfmServiceNames(func(n *cliNode, _ int) *cliNode { return whom(n) })...)))}
	}
	return kw("ethernet", "Ethernet service operation", kw("y1731", "ITU-T Y.1731",
		kw("delay", "Delay and its variation", kw("DMM", "Delay measurement messages, answered by the other MEP", op(slaEthDelay, modeSLAEthDelay)...).folded()),
		kw("loss", "Frame loss", kw("SLM", "Synthetic loss measurement messages", op(slaEthLoss, modeSLAEthLoss)...).folded())))
}

// slaEthModes are the settings of the Ethernet operations.
func slaEthModes(set func(f func(s *IPSLAConfig, v string)) func(b *iosB, t []string) error) map[string]*cliNode {
	eth := func(f func(e *SLAEthernet, v string)) func(b *iosB, t []string) error {
		return set(func(s *IPSLAConfig, v string) {
			if s.Ethernet != nil {
				f(s.Ethernet, v)
			}
		})
	}
	common := func() []*cliNode {
		return []*cliNode{
			kw("frame", "The frames",
				kw("interval", "Time between two", param("<10-60000>", "Milliseconds (default 1000)").set(eth(func(e *SLAEthernet, v string) { e.Interval = atoi(v) }))),
				kw("size", "Their size, filled up with zeros", param("<64-9000>", "Octets (default 64)").set(eth(func(e *SLAEthernet, v string) { e.Size = atoi(v) })))),
			kw("aggregate", "How long one measurement takes",
				kw("interval", "Time after which there is a result", param("<5-65535>", "Seconds (default 900)").set(eth(func(e *SLAEthernet, v string) { e.Aggregate = atoi(v) })))),
			kw("max-delay", "Answers that take longer are lost", param("<1-65535>", "Milliseconds (default 5000)").set(eth(func(e *SLAEthernet, v string) { e.MaxDelay = atoi(v) }))),
		}
	}
	return map[string]*cliNode{
		modeSLAEthDelay: kw("", "", common()...).with(kw("clock", "Clocks", kw("sync", "Both ends have the same time: measure each direction").
			set(eth(func(e *SLAEthernet, _ string) { e.ClockSync = true })))),
		modeSLAEthLoss: kw("", "", common()...),
	}
}

func (s IPSLAConfig) ethLine() string {
	e := s.Ethernet
	if e == nil {
		return ""
	}
	l := "ethernet y1731 delay DMM"
	if s.Type == slaEthLoss {
		l = "ethernet y1731 loss SLM"
	}
	l += " domain " + e.Domain + " " + e.on() + " " + e.whom()
	if e.Cos != nil {
		l += fmt.Sprintf(" cos %d", *e.Cos)
	}
	if e.Source != 0 {
		l += fmt.Sprintf(" source mpid %d", e.Source)
	}
	return l
}

func (e *SLAEthernet) render(w func(depth int, f string, a ...any)) {
	if e == nil {
		return
	}
	for _, x := range []struct {
		word string
		v    int
	}{{"frame interval", e.Interval}, {"frame size", e.Size}, {"aggregate interval", e.Aggregate}, {"max-delay", e.MaxDelay}} {
		if x.v != 0 {
			w(2, "%s %d", x.word, x.v)
		}
	}
	if e.ClockSync {
		w(2, "clock sync")
	}
}

// slaLossText is the frame loss ratio per direction.
func (c *cliCtx) slaLossText(typ string, j *SLAJitter) {
	if typ != slaEthLoss || j == nil || j.Sent == 0 {
		return
	}
	pc := func(n, of int64) string {
		if of <= 0 {
			return "unknown"
		}
		return fmt.Sprintf("%.4f%%", 100*float64(n)/float64(of))
	}
	known := j.Sent - j.MIA
	fmt.Fprintf(c.out, "        Frame Loss Ratio: forward %s, backward %s\n", pc(j.LossSD, known), pc(j.LossDS, known-j.LossSD))
}

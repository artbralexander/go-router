package main

// Speed per subscriber (docs/qos.md, "Speed of single users"): a policy-map of this
// router, or a plain rate, for the device of one session. RADIUS or an "aaa attribute
// list" names it, not "service-policy", so nothing of it is in the configuration.
//
// A session has queues of its own (tc, planQoSTC). What classifies, polices and marks is
// nftables: for what the user sends a table per session at the ingress hook of its device, for
// what he gets chains in one table for all, which a map finds by the device (sessOutBase says
// why not at the egress hook). So no packet passes the rules of other sessions, and thousands
// of sessions cost each packet what one does.
//
// compileSess turns policies into text with a placeholder for the device. It is part of the plan
// of the unit that has the sessions, so they follow a change of the policy. sessQoS brings the
// kernel in line with what the sessions want, many devices in one nft and one tc call.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	radVendorWISPr = 14122
	radWISPrUp     = 7 // WISPr-Bandwidth-Max-Up, bit/s
	radWISPrDown   = 8

	sessDev        = "@DEV@" // no device name has an @ from us
	sessTable      = "bgprouter_sq_"
	sessOutTable   = "bgprouter_sqout" // one for all sessions: what they get
	sessRateMin    = 8000
	sessQoSRetry   = 30 * time.Second
	sessPolicyRate = "rate" // of the policy that a plain rate becomes
)

// speedHalf is the speed of one direction: a policy-map or a rate.
type speedHalf struct {
	Policy string `json:"policy,omitempty"`
	Bps    uint64 `json:"bps,omitempty"`
}

func (h speedHalf) String() string {
	switch {
	case h.Policy != "":
		return "policy " + h.Policy
	case h.Bps != 0:
		return strconv.FormatUint(h.Bps, 10) + " bit/s"
	}
	return ""
}

// userSpeed is what one user may use. In is what he sends.
type userSpeed struct {
	In, Out speedHalf
}

// speedAttrs reads the attributes that set a speed.
type speedAttrs struct {
	userSpeed
	HasIn, HasOut bool
	up, down      *uint64
}

// add reads a Vendor-Specific attribute. rest names the AV pairs in it that are about something
// else; mine is false when the attribute as a whole is.
func (s *speedAttrs) add(a radiusAttr) (rest []string, mine bool, err error) {
	if a.Type != radVendorSpecific || len(a.Value) < 6 {
		return nil, false, nil
	}
	switch binary.BigEndian.Uint32(a.Value) {
	case radVendorCisco:
		for _, av := range ciscoAVPairs(&radiusPacket{Attrs: []radiusAttr{a}}) {
			k, v, _ := strings.Cut(av, "=")
			var h *speedHalf
			switch k {
			case "ip:sub-qos-policy-in":
				h, s.HasIn = &s.In, true
			case "ip:sub-qos-policy-out":
				h, s.HasOut = &s.Out, true
			default:
				rest = append(rest, ikePrintable(k))
				continue
			}
			if validObjName(v) != nil {
				err = fmt.Errorf("%s: %q is not the name of a policy-map", k, ikePrintable(v))
			}
			h.Policy = v
		}
		return rest, true, err
	case radVendorWISPr:
		for v := a.Value[4:]; len(v) >= 2 && int(v[1]) >= 2 && int(v[1]) <= len(v); v = v[v[1]:] {
			if v[0] != radWISPrUp && v[0] != radWISPrDown {
				rest = append(rest, fmt.Sprintf("WISPr attribute %d", v[0]))
				continue
			}
			if v[1] != 6 {
				return rest, true, errors.New("malformed WISPr-Bandwidth-Max")
			}
			n := uint64(binary.BigEndian.Uint32(v[2:]))
			if n != 0 && n < sessRateMin {
				err = fmt.Errorf("WISPr-Bandwidth-Max of %d bit/s: at least %d", n, sessRateMin)
			}
			if v[0] == radWISPrUp {
				s.up, s.HasIn = &n, true
			} else {
				s.down, s.HasOut = &n, true
			}
		}
		return rest, true, err
	}
	return nil, false, nil
}

// settle is after the last attribute: a policy goes before a rate.
func (s *speedAttrs) settle() (ignored []string) {
	for _, x := range []struct {
		h    *speedHalf
		n    *uint64
		name string
	}{{&s.In, s.up, "WISPr-Bandwidth-Max-Up"}, {&s.Out, s.down, "WISPr-Bandwidth-Max-Down"}} {
		switch {
		case x.n == nil:
		case x.h.Policy != "":
			ignored = append(ignored, x.name+" (there is a policy)")
		default:
			x.h.Bps = *x.n
		}
	}
	return ignored
}

// ---------------------------------------------------------------- compiling

// sessHalf is a policy for one direction of a session.
type sessHalf struct {
	Err    string   `json:"err,omitempty"` // why no session can have it
	Chains string   `json:"chains,omitempty"`
	Rule   string   `json:"rule,omitempty"` // in the base chain
	TC     []string `json:"tc,omitempty"`
}

type sessPolicy struct{ In, Out sessHalf }

// sessPolicies compiles every policy-map for sessions.
func sessPolicies(c *Config) map[string]sessPolicy {
	if c.QoS == nil {
		return nil
	}
	out := map[string]sessPolicy{}
	for i := range c.QoS.PolicyMaps {
		pm := &c.QoS.PolicyMaps[i]
		out[pm.Name] = sessPolicy{compileSess(c, pm, qosDirIn), compileSess(c, pm, qosDirOut)}
	}
	return out
}

func compileSess(c *Config, pm *QoSPolicyMap, dir string) (h sessHalf) {
	q := c.QoS
	fail := func(why string) sessHalf {
		return sessHalf{Err: "policy-map " + pm.Name + ": " + strings.ReplaceAll(why, sessDev, "a session")}
	}
	switch {
	case q.uses(pm, qosHasVLAN) || q.uses(pm, qosHasCoS) || q.uses(pm, qosSetsCoS):
		return fail("a session has no VLAN tag to match or set")
	case q.uses(pm, qosMatches(func(m QoSMatch) bool { return m.InputInterface != "" })):
		return fail("match input-interface is not possible for a session")
	case dir == qosDirIn && q.uses(pm, qosAnyQueue):
		return fail("what a user sends can be policed and marked, not queued (use police)")
	}
	nodes := qosTree(q, pm)
	if dir == qosDirOut && q.queuing(pm) {
		p, err := planQoSTC(q, pm, sessDev, 0)
		if err != nil {
			return fail(err.Error())
		}
		h.TC = p.Batch
	}
	if n := nodes[0]; len(nodes) == 1 && n.leaf() && n.Class.Police == nil && n.Class.SetDSCP == nil && n.Class.SetPrecedence == nil {
		return h // nothing to decide per packet
	}
	w := &qosNftWriter{c: c}
	name := dir // a table per session, or a name per session in the table of all
	if dir == qosDirOut {
		name = "s_" + sessDev
	}
	top := w.policyChain(name, &qosWhere{c: c, dir: dir, iface: sessDev, devs: []qosDev{{sessDev, 0}}}, nodes, dir == qosDirOut && qosQueued(q, pm))
	if w.err != nil {
		return fail(w.err.Error())
	}
	var b strings.Builder
	for _, ch := range w.chains {
		fmt.Fprintf(&b, "  chain %s {\n", ch.name)
		for _, r := range ch.rules {
			fmt.Fprintf(&b, "    %s\n", r)
		}
		b.WriteString("  }\n")
	}
	h.Chains = b.String()
	if dir == qosDirIn { // the hooks of a device know a packet's protocol, not the family of a table
		h.Chains = strings.NewReplacer("meta nfproto ipv4", "meta protocol ip", "meta nfproto ipv6", "meta protocol ip6").Replace(h.Chains)
	}
	h.Rule = "jump " + top
	return h
}

// sessRate is a plain rate as a policy: what the user gets is shaped, what he sends policed.
func sessRate(bps uint64, dir string) sessHalf {
	d := &QoSClass{Police: &QoSPolice{CIR: bps}}
	if dir == qosDirOut {
		d = &QoSClass{ShapeBps: bps, FairQueue: "fq-codel"}
	}
	pm := QoSPolicyMap{Name: sessPolicyRate, Default: d}
	return compileSess(&Config{QoS: &QoSConfig{PolicyMaps: []QoSPolicyMap{pm}}}, &pm, dir)
}

// sessWant is what the kernel should have for a device.
type sessWant struct {
	Index int
	Nft   string // the table for what he sends; "": none
	Out   string // the chains for what he gets, in the table of all sessions
	TC    string
}

func (w sessWant) empty() bool { return w.Nft == "" && w.Out == "" && w.TC == "" }

// sessBuild puts a speed together for a device.
func sessBuild(pols map[string]sessPolicy, u userSpeed, dev string, index int) (sessWant, error) {
	half := func(s speedHalf, dir string) (sessHalf, error) {
		var h sessHalf
		switch {
		case s.Policy != "":
			p, ok := pols[s.Policy]
			if !ok {
				return h, fmt.Errorf("no policy-map %s", s.Policy)
			}
			if h = p.Out; dir == qosDirIn {
				h = p.In
			}
		case s.Bps != 0:
			h = sessRate(s.Bps, dir)
		}
		if h.Err != "" {
			return h, errors.New(h.Err)
		}
		return h, nil
	}
	in, err := half(u.In, qosDirIn)
	if err != nil {
		return sessWant{}, err
	}
	out, err := half(u.Out, qosDirOut)
	if err != nil {
		return sessWant{}, err
	}
	w := sessWant{Index: index}
	if in.Rule != "" {
		// before the flowtable (priority 0), which would forward without us
		w.Nft = strings.ReplaceAll(fmt.Sprintf("table netdev %s%s {\n%s  chain ingress {\n    type filter hook ingress device %s priority -150; policy accept;\n    %s\n  }\n}\n",
			sessTable, dev, in.Chains, nftQuote(dev), in.Rule), sessDev, dev)
	}
	if out.Rule != "" {
		w.Out = strings.ReplaceAll(out.Chains, sessDev, dev)
	}
	w.TC = strings.ReplaceAll(strings.Join(out.TC, "\n"), sessDev, dev)
	return w, nil
}

// ---------------------------------------------------------------- the kernel

// sessQoSDevs are the devices whose queues belong to sessions: the qos unit, which removes
// every tree that no service-policy wants, leaves them alone.
var sessQoSDevs sync.Map

// sessNftTables lists the tables of sessions in the kernel; the tests replace it.
var sessNftTables = func() (out []string) {
	b, err := exec.Command("nft", "list", "tables", "netdev").Output()
	if err != nil {
		return nil
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[1] == "netdev" && strings.HasPrefix(f[2], sessTable) {
			out = append(out, strings.TrimPrefix(f[2], sessTable))
		}
	}
	return out
}

// sessOutLeft tells whether the table of all sessions is in the kernel; the tests replace it.
var sessOutLeft = func() bool {
	return exec.Command("nft", "list", "chain", "inet", sessOutTable, "post").Run() == nil
}

type sessQoS struct {
	mu   sync.Mutex
	want map[string]sessWant
	errs map[string]string
	wait []chan struct{} // closed when what is wanted now has been tried
	kick chan struct{}

	run1 sync.Mutex // one pass at a time; guards have, outs, base and swept
	have map[string]sessWant
	outs map[string]string // device -> its chains in the table of all sessions
	base bool              // that table is there, and ours
	// swept: what a daemon that crashed left is gone
	swept bool
}

func newSessQoS() *sessQoS {
	return &sessQoS{want: map[string]sessWant{}, errs: map[string]string{}, kick: make(chan struct{}, 1), have: map[string]sessWant{}, outs: map[string]string{}}
}

// set says what a device should have; an empty want takes everything away. done is closed when the
// kernel has it, or has refused it.
func (s *sessQoS) set(dev string, w sessWant) (done <-chan struct{}) {
	ch := make(chan struct{})
	s.mu.Lock()
	defer s.mu.Unlock()
	old, had := s.want[dev]
	if w.empty() && !had || had && old == w && s.errs[dev] == "" {
		close(ch)
		return ch
	}
	if w.empty() {
		delete(s.want, dev)
		delete(s.errs, dev)
	} else {
		s.want[dev] = w
		sessQoSDevs.Store(dev, true)
	}
	s.wait = append(s.wait, ch)
	select {
	case s.kick <- struct{}{}:
	default:
	}
	return ch
}

// problem is why the kernel does not have what a device should have.
func (s *sessQoS) problem(dev string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.errs[dev]
}

func (s *sessQoS) run(ctx context.Context) error {
	t := time.NewTicker(sessQoSRetry)
	defer t.Stop()
	s.pass()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-s.kick:
		case <-t.C:
			s.mu.Lock()
			n := len(s.errs)
			s.mu.Unlock()
			if n == 0 {
				continue
			}
		}
		s.pass()
	}
}

func sessClear(dev string) string {
	return "table netdev " + sessTable + dev + "\ndelete table netdev " + sessTable + dev + "\n"
}

// The rules for what a session gets hang on postrouting, not on the egress hook of its device:
// the kernel skips that hook, whatever the device, for a packet that waited in the queues of the
// port it came in on (the ifb leaves nf_skip_egress set). Nothing passes by postrouting on its
// way to a session: its device is never in a flowtable. One chain finds the session by its
// device, so the number of sessions costs nothing.
const sessOutBase = "table inet " + sessOutTable + "\ndelete table inet " + sessOutTable + "\ntable inet " + sessOutTable + ` {
  map sessions {
    type ifname : verdict
  }
  chain post {
    type filter hook postrouting priority srcnat + 20; policy accept;
    oifname vmap @sessions
  }
}
`

func sessChains(def string) (out []string) {
	for _, l := range strings.Split(def, "\n") {
		if n, ok := strings.CutPrefix(l, "  chain "); ok {
			out = append(out, strings.TrimSuffix(n, " {"))
		}
	}
	return out
}

// sessOutScript replaces the chains of a device. Its chain "s_DEVICE" keeps its name, so the map
// needs a change only when the first or the last rule comes or goes.
func sessOutScript(dev, old, def string) string {
	if old == def {
		return ""
	}
	var b strings.Builder
	line := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	elem := func(verb, verdict string) {
		line("%s element inet %s sessions { %s : %s }", verb, sessOutTable, nftQuote(dev), verdict)
	}
	if def == "" {
		elem("delete", "jump s_"+dev)
	}
	was, now := sessChains(old), sessChains(def)
	for _, c := range was { // all are empty before one goes: they name each other
		line("flush chain inet %s %s", sessOutTable, c)
	}
	if def != "" {
		line("table inet %s {\n%s}", sessOutTable, def)
	}
	for _, c := range was {
		if !slices.Contains(now, c) {
			line("delete chain inet %s %s", sessOutTable, c)
		}
	}
	if old == "" {
		elem("add", "jump s_"+dev)
	}
	return b.String()
}

// load writes the tables of some devices in one transaction.
func (s *sessQoS) load(devs []string, want map[string]sessWant) error {
	var b, outs strings.Builder
	for _, d := range devs {
		b.WriteString(sessClear(d) + want[d].Nft)
		outs.WriteString(sessOutScript(d, s.outs[d], want[d].Out))
	}
	if outs.Len() > 0 && !s.base {
		b.WriteString(sessOutBase)
	}
	if err := qosNftLoad(b.String() + outs.String()); err != nil {
		return err
	}
	s.base = s.base || outs.Len() > 0
	for _, d := range devs {
		if s.outs[d] = want[d].Out; s.outs[d] == "" {
			delete(s.outs, d)
		}
	}
	if s.base && len(s.outs) == 0 && qosNftLoad("delete table inet "+sessOutTable+"\n") == nil {
		s.base = false
	}
	return nil
}

// pass brings the kernel in line.
func (s *sessQoS) pass() {
	s.run1.Lock()
	defer s.run1.Unlock()
	s.mu.Lock()
	want, wait := maps.Clone(s.want), s.wait
	s.wait = nil
	s.mu.Unlock()
	defer func() {
		for _, ch := range wait {
			close(ch)
		}
	}()
	var stale []string
	if !s.swept {
		s.swept = true
		stale = sessNftTables()
		if sessOutLeft() { // of a run before this one
			_ = qosNftLoad("delete table inet " + sessOutTable + "\n")
		}
	}
	var gone, change []string
	for dev := range s.have {
		if _, ok := want[dev]; !ok {
			gone = append(gone, dev)
		}
	}
	for _, dev := range stale {
		if _, ok := want[dev]; !ok && !slices.Contains(gone, dev) {
			gone = append(gone, dev)
		}
	}
	for _, dev := range sortedKeys(want) {
		if s.have[dev] != want[dev] {
			change = append(change, dev)
		}
	}
	if len(gone)+len(change) == 0 {
		return
	}
	errs := map[string]error{}
	each := func(devs []string, all func([]string) error, one func(string) error) {
		if len(devs) == 0 || len(devs) > 1 && all(devs) == nil {
			return
		}
		for _, d := range devs { // one bad device fails all of them together
			if err := one(d); err != nil && errs[d] == nil {
				errs[d] = err
			}
		}
	}

	// the queues; those of a device that is gone went with it
	noRoot := func(dev string) {
		if ours, err := qosOurRoots(dev); err == nil && ours[dev] {
			_ = qosDelRoot(dev)
		}
	}
	for _, dev := range gone {
		if qosDevExists(dev) {
			noRoot(dev)
		}
	}
	var tc []string
	for _, dev := range change {
		if old, ok := s.have[dev]; ok && old.Index == want[dev].Index && old.TC == want[dev].TC {
			continue
		} else if ok && old.TC != "" && old.Index == want[dev].Index {
			noRoot(dev)
		}
		if want[dev].TC != "" {
			tc = append(tc, dev)
		}
	}
	lines := func(dev string) []string { return strings.Split(want[dev].TC, "\n") }
	each(tc, func(devs []string) error {
		var b []string
		for _, d := range devs {
			b = append(b, lines(d)...)
		}
		return qosTCBatch(b)
	}, func(d string) error {
		noRoot(d)
		err := qosTCBatch(lines(d))
		if err != nil {
			noRoot(d) // no half of a tree
		}
		return err
	})

	// the tables
	each(slices.Concat(gone, change), func(devs []string) error { return s.load(devs, want) },
		func(d string) error { return s.load([]string{d}, want) })

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, dev := range gone {
		delete(s.have, dev)
		if _, again := s.want[dev]; !again {
			sessQoSDevs.Delete(dev)
		}
	}
	for _, dev := range change {
		_, still := s.want[dev]
		err := errs[dev]
		if err == nil {
			s.have[dev] = want[dev]
			delete(s.errs, dev)
			continue
		}
		s.have[dev] = sessWant{Index: want[dev].Index, TC: "?"} // tried: the next pass starts clean
		if still && qosDevExists(dev) {
			if s.errs[dev] != err.Error() {
				slog.Warn("qos: the speed of a session is not applied", "device", dev, "err", err)
			}
			s.errs[dev] = err.Error()
		}
	}
}

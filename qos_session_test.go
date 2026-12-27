package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const sessQoSText = `ip access-list extended WEB
 permit tcp any any eq 443
ipv6 access-list WEB
 permit tcp any any eq 443
class-map match-any VOICE
 match dscp ef
class-map match-any WEB
 match access-group name WEB
class-map match-any TAGGED
 match cos 5
policy-map GOLD-CHILD
 class VOICE
  priority 1000
 class WEB
  bandwidth 5000
 class class-default
  fair-queue
policy-map GOLD
 class class-default
  shape average 20000000
  service-policy GOLD-CHILD
policy-map UP
 class VOICE
  police 1000000
 class class-default
  police 5000000
  set dscp 0
policy-map PCT
 class VOICE
  priority percent 10
policy-map TAGS
 class TAGGED
  set dscp ef
`

func wisprAttr(t byte, v uint32) radiusAttr {
	b := binary.BigEndian.AppendUint32(nil, radVendorWISPr)
	return radiusAttr{radVendorSpecific, binary.BigEndian.AppendUint32(append(b, t, 6), v)}
}

func ciscoAttr(s string) radiusAttr { return radiusAttr{radVendorSpecific, radiusCiscoAVPair(s)} }

func TestSessQoSAttributes(t *testing.T) {
	for i, tc := range []struct {
		attrs   []radiusAttr
		want    userSpeed
		ignored int
		bad     string
	}{
		{[]radiusAttr{ciscoAttr("ip:sub-qos-policy-in=UP"), ciscoAttr("ip:sub-qos-policy-out=GOLD"), ciscoAttr("lcp:other=1")}, userSpeed{speedHalf{Policy: "UP"}, speedHalf{Policy: "GOLD"}}, 1, ""},
		{[]radiusAttr{wisprAttr(radWISPrUp, 2e6), wisprAttr(radWISPrDown, 1e7), wisprAttr(2, 1)}, userSpeed{speedHalf{Bps: 2e6}, speedHalf{Bps: 1e7}}, 1, ""},
		{[]radiusAttr{wisprAttr(radWISPrDown, 1e7), ciscoAttr("ip:sub-qos-policy-out=GOLD")}, userSpeed{Out: speedHalf{Policy: "GOLD"}}, 1, ""},
		{[]radiusAttr{wisprAttr(radWISPrDown, 0)}, userSpeed{}, 0, ""},
		{[]radiusAttr{wisprAttr(radWISPrDown, 100)}, userSpeed{}, 0, "at least 8000"},
		{[]radiusAttr{ciscoAttr("ip:sub-qos-policy-in=a\"; drop")}, userSpeed{}, 0, "not the name"},
		{[]radiusAttr{ciscoAttr("ip:sub-qos-policy-in=")}, userSpeed{}, 0, "not the name"},
		{[]radiusAttr{{radVendorSpecific, []byte{0, 0, 0x37, 0x2a, 7, 3, 1}}}, userSpeed{}, 0, "malformed"},
	} {
		g := pppReadGrant(&radiusPacket{Code: radAccessAccept, Attrs: tc.attrs})
		if !strings.Contains(g.Bad, tc.bad) || (g.Bad == "") != (tc.bad == "") || tc.bad == "" && (g.Speed != tc.want || len(g.Ignored) != tc.ignored) {
			t.Errorf("%d: %+v", i, g)
		}
	}
}

func TestSessQoSCompile(t *testing.T) {
	c := qosCfg(t, sessQoSText)
	p := sessPolicies(c)
	for n, why := range map[string][2]string{"GOLD": {"use police", ""}, "UP": {"", ""}, "PCT": {"use police", "speed of a session is unknown"}, "TAGS": {"no VLAN tag", "no VLAN tag"}} {
		for i, h := range []sessHalf{p[n].In, p[n].Out} {
			if !strings.Contains(h.Err, why[i]) || (h.Err == "") != (why[i] == "") {
				t.Errorf("%s %d: %q", n, i, h.Err)
			}
		}
	}
	w, err := sessBuild(p, userSpeed{speedHalf{Policy: "UP"}, speedHalf{Policy: "GOLD"}}, "vt2-0", 7)
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, "table", w.Nft, "table netdev bgprouter_sq_vt2-0 {", `type filter hook ingress device "vt2-0" priority -150; policy accept;`, `type filter hook egress device "vt2-0"`,
		"meta protocol ip ip dscp 46 goto in_0", "meta protocol ip6 ip6 dscp 46", "limit rate over 125000 bytes/second", "limit rate over 625000 bytes/second", "tcp dport 443", "meta priority set 4242:", "qos|in|vt2-0|class-default|exceeded")
	wantAll(t, "queues", w.TC, "qdisc replace dev vt2-0 root handle 4242: htb", "rate 20000000bit ceil 20000000bit", "fq_codel")
	if s := w.Nft + w.TC; strings.Contains(s, "@") || strings.Contains(s, "nfproto") {
		t.Error(s)
	}
	checkChains(t, w.Nft)
	// plain rates: a shaper needs no rule per packet
	w, err = sessBuild(nil, userSpeed{Out: speedHalf{Bps: 1e7}}, "ppp3", 7)
	if err != nil || w.Nft != "" || !strings.Contains(w.TC, "ceil 10000000bit") {
		t.Errorf("%v %+v", err, w)
	}
	w, err = sessBuild(nil, userSpeed{In: speedHalf{Bps: 2e6}}, "ppp3", 7)
	if err != nil || w.TC != "" || !strings.Contains(w.Nft, "limit rate over 250000 bytes/second") || strings.Contains(w.Nft, "egress") {
		t.Errorf("%v %+v", err, w)
	}
	if _, err := sessBuild(p, userSpeed{In: speedHalf{Policy: "NONE"}}, "ppp3", 7); err == nil || err.Error() != "no policy-map NONE" {
		t.Error(err)
	}
	// a change of a list is a change of the plan
	q := sessPolicies(qosCfg(t, strings.ReplaceAll(sessQoSText, "eq 443", "eq 8443")))
	if reflect.DeepEqual(p["GOLD"], q["GOLD"]) || !reflect.DeepEqual(p["UP"], q["UP"]) {
		t.Error("the plan does not follow the access list")
	}
}

// sessKernel is what tc and nft have of sessions.
type sessKernel struct {
	mu     sync.Mutex
	devs   map[string]bool
	roots  map[string]string // device -> batch
	tables map[string]bool
	bad    string // a device that nothing can be loaded for
	calls  int
}

func (k *sessKernel) install(t *testing.T) {
	a, b, c, d, e := qosTCRun, qosTCBatch, qosNftLoad, qosDevExists, sessNftTables
	t.Cleanup(func() { qosTCRun, qosTCBatch, qosNftLoad, qosDevExists, sessNftTables = a, b, c, d, e })
	qosDevExists = func(d string) bool { k.mu.Lock(); defer k.mu.Unlock(); return k.devs[d] }
	sessNftTables = func() (out []string) {
		k.mu.Lock()
		defer k.mu.Unlock()
		return sortedKeys(k.tables)
	}
	qosNftLoad = func(s string) error {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.calls++
		next := map[string]bool{}
		for d := range k.tables {
			next[d] = true
		}
		for _, l := range strings.Split(s, "\n") {
			f := strings.Fields(l)
			switch {
			case len(f) > 2 && f[0] == "delete":
				delete(next, strings.TrimPrefix(f[3], sessTable))
			case len(f) == 4 && f[3] == "{":
				d := strings.TrimPrefix(f[2], sessTable)
				if !k.devs[d] || d == k.bad {
					return errors.New("nft: no such device")
				}
				next[d] = true
			}
		}
		k.tables = next
		return nil
	}
	qosTCBatch = func(lines []string) error {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.calls++
		for _, l := range lines {
			d := strings.Fields(l)[3]
			if !k.devs[d] || d == k.bad {
				return errors.New("tc: cannot find device")
			}
			if strings.HasPrefix(l, "qdisc") && strings.Contains(l, " root ") {
				if k.roots[d] != "" {
					return errors.New("tc: there is a root")
				}
				k.roots[d] = ""
			}
			k.roots[d] += l + "\n"
		}
		return nil
	}
	qosTCRun = func(args ...string) ([]byte, error) {
		k.mu.Lock()
		defer k.mu.Unlock()
		if args[0] == "qdisc" && args[1] == "del" {
			delete(k.roots, args[3])
			return nil, nil
		}
		var out []qosRootQdisc
		for d := range k.roots {
			if len(args) < 5 || args[4] == d {
				out = append(out, qosRootQdisc{Kind: "htb", Handle: qosHandle, Root: true, Dev: d})
			}
		}
		b, _ := json.Marshal(out)
		return b, nil
	}
}

func (k *sessKernel) has(dev, rate string, table bool) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return (rate == "" && k.roots[dev] == "" || rate != "" && strings.Contains(k.roots[dev], "ceil "+rate+"bit")) && k.tables[dev] == table
}

func TestSessQoSKernel(t *testing.T) {
	k := &sessKernel{devs: map[string]bool{"ppp1": true, "ppp2": true, "ppp3": true, "ppp4": true}, roots: map[string]string{}, tables: map[string]bool{"ppp9": true}}
	k.install(t)
	s := newSessQoS()
	rate := func(up, down uint64, dev string, index int) sessWant {
		w, err := sessBuild(nil, userSpeed{speedHalf{Bps: up}, speedHalf{Bps: down}}, dev, index)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	open := func(ch <-chan struct{}) bool {
		select {
		case <-ch:
			return false
		default:
			return true
		}
	}
	d := s.set("ppp1", rate(1e6, 5e6, "ppp1", 1))
	s.set("ppp2", rate(0, 6e6, "ppp2", 2))
	if !open(d) {
		t.Error("done before it is")
	}
	s.pass()
	if open(d) || !k.has("ppp1", "5000000", true) || !k.has("ppp2", "6000000", false) || k.tables["ppp9"] || k.calls != 2 {
		t.Fatalf("%+v", k)
	}
	if open(s.set("ppp1", rate(1e6, 5e6, "ppp1", 1))) {
		t.Error("nothing has changed")
	}
	// the qos unit removes the trees of interfaces without a policy, and leaves these
	rt := &qosRuntime{}
	k.roots["eth9"] = "x"
	rt.sync(&Config{})
	if !k.has("ppp1", "5000000", true) || !k.has("ppp2", "6000000", false) || k.roots["eth9"] != "" {
		t.Errorf("%+v", k.roots)
	}
	// one device that does not work hinders no other
	k.bad = "ppp3"
	for i, n := range []string{"ppp1", "ppp2", "ppp3", "ppp4"} {
		s.set(n, rate(1e6, 7e6, n, i+1))
	}
	s.pass()
	if !k.has("ppp1", "7000000", true) || !k.has("ppp2", "7000000", true) || !k.has("ppp4", "7000000", true) || !k.has("ppp3", "", false) || s.problem("ppp3") == "" || s.problem("ppp4") != "" {
		t.Fatalf("%+v %v", k, s.errs)
	}
	k.bad = ""
	s.pass()
	if !k.has("ppp3", "7000000", true) || s.problem("ppp3") != "" {
		t.Errorf("%+v %v", k, s.errs)
	}
	// a device that is another one now, one without a limit, one that is gone
	delete(k.roots, "ppp1")
	delete(k.tables, "ppp1")
	s.set("ppp1", rate(1e6, 7e6, "ppp1", 11))
	s.set("ppp2", sessWant{})
	k.mu.Lock()
	delete(k.devs, "ppp4")
	delete(k.roots, "ppp4")
	k.mu.Unlock()
	s.set("ppp4", sessWant{})
	s.pass()
	if !k.has("ppp1", "7000000", true) || !k.has("ppp2", "", false) || !k.has("ppp4", "", false) {
		t.Errorf("%+v", k)
	}
	if _, ok := sessQoSDevs.Load("ppp2"); ok {
		t.Error("still registered")
	}
	s.set("ppp1", sessWant{})
	s.set("ppp3", sessWant{})
	s.pass()
	if len(k.roots)+len(k.tables)+len(s.have) != 0 {
		t.Errorf("left: %+v %v", k, s.have)
	}
}

func TestPPPSpeed(t *testing.T) {
	k := &sessKernel{devs: map[string]bool{}, roots: map[string]string{}, tables: map[string]bool{}}
	for _, d := range []string{"ppp1", "ppp2", "ppp3", "ppp4"} {
		k.devs[d] = true
	}
	k.install(t)
	text := strings.Replace(pppAAAText, " attribute type addr 10.8.0.99\n", " attribute type addr 10.8.0.99\n attribute type sub-qos-policy-in UP\n attribute type sub-qos-policy-out GOLD\n", 1) + sessQoSText
	r := newPPPUserRig(t, text, map[string]pppRadUser{
		"gold": {pw: "p", attrs: []radiusAttr{ciscoAttr("ip:sub-qos-policy-in=UP"), ciscoAttr("ip:sub-qos-policy-out=GOLD")}},
		"rate": {pw: "p", attrs: []radiusAttr{wisprAttr(radWISPrUp, 1e6), wisprAttr(radWISPrDown, 3e6)}},
		"none": {pw: "p", attrs: []radiusAttr{ciscoAttr("ip:sub-qos-policy-out=NONE")}},
		"in":   {pw: "p", attrs: []radiusAttr{ciscoAttr("ip:sub-qos-policy-in=GOLD")}},
	})
	if !strings.Contains(renderIOS(r.c), " attribute type sub-qos-policy-out GOLD\n") {
		t.Error(renderIOS(r.c))
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = r.x.speed.run(ctx) }()
	defer func() { cancel(); <-done }()
	wait := func(what string, f func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !f(); time.Sleep(2 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: %+v", what, k)
			}
		}
	}
	// the speed is there when the login is answered
	g := r.user("eth1", "ppp1", "gold", "p", "pap").up()
	if !k.has("ppp1", "20000000", true) {
		t.Errorf("%+v", k)
	}
	u := r.user("eth1", "ppp2", "rate", "p", "pap").up()
	if !k.has("ppp2", "3000000", true) {
		t.Errorf("%+v", k)
	}
	r.refused(r.user("eth1", "ppp3", "none", "p", "pap"), "no policy-map NONE")
	r.refused(r.user("eth1", "ppp3", "in", "p", "pap"), "use police")
	st := r.x.status().Sessions
	if len(st) != 2 || st[0].SpeedIn != "policy UP" || st[1].SpeedOut != "3000000 bit/s" || st[0].SpeedProblem != "" {
		t.Errorf("%+v", st)
	}
	var b strings.Builder
	showPPPUser(&b, st[0])
	wantAll(t, "show", b.String(), "Speed to him:", "policy GOLD")

	ask := func(attrs ...radiusAttr) (byte, uint32) {
		c, cause, _ := r.x.dynRequest(&radiusPacket{Code: radCoARequest, Attrs: append([]radiusAttr{{radUserName, []byte("rate")}}, attrs...)})
		return c, cause
	}
	for i, tc := range []struct {
		attrs []radiusAttr
		cause uint32
	}{
		{[]radiusAttr{ciscoAttr("ip:sub-qos-policy-out=NONE"), pppInt(radSessionTimeout, 5)}, radErrInvalidValue},
		{[]radiusAttr{wisprAttr(radWISPrDown, 5)}, radErrInvalidValue},
		{[]radiusAttr{ciscoAttr("ip:sub-qos-policy-out=GOLD"), ciscoAttr("ip:inacl#1=permit ip any any")}, radErrUnsupportedAttr},
	} {
		if c, cause := ask(tc.attrs...); c != radCoANAK || cause != tc.cause {
			t.Errorf("%d: %d %d", i, c, cause)
		}
	}
	if s := u.sess(); s.Limit != 0 || s.Speed.Out.Bps != 3e6 {
		t.Errorf("a refused request changed something: %+v", s)
	}
	if c, _ := ask(wisprAttr(radWISPrDown, 9e6)); c != radCoAACK {
		t.Error(c)
	}
	wait("CoA", func() bool { return k.has("ppp2", "9000000", true) })
	if c, _ := ask(ciscoAttr("ip:sub-qos-policy-out=GOLD"), wisprAttr(radWISPrUp, 0)); c != radCoAACK {
		t.Error(c)
	}
	wait("CoA with a policy", func() bool { return k.has("ppp2", "20000000", true) && u.sess().Speed.In == speedHalf{} })

	// the policy changes: so do the sessions. It goes: they keep what they have
	change := func(text string) { r.x.configure(planPPP(pppAAAParse(t, text))) }
	change(strings.Replace(text, "shape average 20000000", "shape average 30000000", 1))
	wait("a new shaper", func() bool { return k.has("ppp1", "30000000", true) && k.has("ppp2", "30000000", true) })
	change(pppAAAText)
	if st := r.x.status().Sessions; !strings.Contains(st[0].SpeedProblem, "no policy-map") {
		t.Errorf("%+v", st)
	}
	if !k.has("ppp1", "30000000", true) {
		t.Error("the speed is gone with the policy")
	}
	change(text)
	wait("the policy is back", func() bool { return k.has("ppp1", "20000000", true) && r.x.status().Sessions[0].SpeedProblem == "" })
	// queues for received traffic on a port: the sessions' own rules miss what came through them
	in := "policy-map IN\n class class-default\n  shape average 9000000\ninterface eth7\n service-policy input IN\n"
	change(text + in)
	if st := r.x.status().Sessions; !strings.Contains(st[0].SpeedNote, "comes in on eth7 does not meet the classes") {
		t.Errorf("%+v", st[0])
	}
	for _, u := range []userSpeed{{}, {Out: speedHalf{Bps: 3e6}}, {In: speedHalf{Policy: "UP"}}} {
		if n := sessPassedBy(r.x.plan.QoS, u, r.x.plan.Queued); n != "" {
			t.Errorf("%+v: %s", u, n)
		}
	}
	change(text)
	if st := r.x.status().Sessions; st[0].SpeedNote != "" {
		t.Errorf("%+v", st[0])
	}
	g.hangup(1)
	u.hangup(1)
	for range 5 {
		r.x.tick()
	}
	wait("nothing is left", func() bool { return k.has("ppp1", "", false) && k.has("ppp2", "", false) })
	// a local user, by his attribute list
	r.s.mu.Lock()
	r.s.mute = true
	r.s.mu.Unlock()
	r.total(2 * time.Second)
	r.user("eth1", "ppp4", "alice", "Al1ce-secret", "pap").up()
	if !k.has("ppp4", "20000000", true) {
		t.Errorf("%+v", k)
	}
	if w := planPPP(pppAAAParse(t, strings.Replace(text, "sub-qos-policy-out GOLD", "sub-qos-policy-out GONE", 1))).warnings(); !slices.ContainsFunc(w, func(s string) bool { return strings.Contains(s, "user alice is refused") }) {
		t.Error(w)
	}
}

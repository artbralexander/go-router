package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

const qosBase = "hostname r1\nrouter-id 1.1.1.1\n!\ninterface eth0\n ip address 192.0.2.1 255.255.255.0\n!\ninterface eth1\n ip address 10.0.0.1 255.255.255.0\n!\n"

const qosText = `ip access-list extended VOIP-HOSTS
 permit udp 10.0.0.0 0.0.0.255 any range 16384 32767
 deny ip any any
ipv6 access-list VOIP-HOSTS
 permit udp 2001:db8::/64 any eq 5060
class-map match-any VOICE
 match dscp ef cs5
 match access-group name VOIP-HOSTS
class-map match-all BULK
 match precedence 1 2
 match protocol ip
 match not dscp af41
class-map match-all SMALL
 match packet length min 64 max 200
policy-map CHILD
 class VOICE
  priority 1000 3000
  set dscp ef
 class BULK
  bandwidth remaining percent 20
  random-detect
  queue-limit 200 packets
 class SMALL
  police cir 1000000 bc 20000 conform-action set-dscp-transmit af21 exceed-action drop
 class class-default
  fair-queue
policy-map WAN
 class class-default
  shape average 20000000
  service-policy CHILD
policy-map HOME
 class class-default
  shape average 50000000
  fair-queue cake
policy-map MARK
 class BULK
  set precedence 1
  police cir 64000 conform-action transmit exceed-action set-dscp-transmit 8
 class class-default
  police cir 8000000
interface eth0
 service-policy output WAN
interface eth1
 service-policy input MARK
 service-policy output HOME
`

func qosCfg(t *testing.T, text string) *Config {
	t.Helper()
	c, err := parseIOS(qosBase + text)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestQoSIOSRoundTrip(t *testing.T) {
	c := qosCfg(t, qosText)
	q := c.QoS
	if q == nil || len(q.ClassMaps) != 3 || len(q.PolicyMaps) != 4 || len(q.Interfaces) != 2 {
		t.Fatalf("parsed %+v", q)
	}
	voice := q.classMap("VOICE")
	if !voice.MatchAny || !reflect.DeepEqual(voice.Matches[0].DSCP, []int{46, 40}) || voice.Matches[1].AccessGroup != "VOIP-HOSTS" {
		t.Errorf("VOICE %+v", voice)
	}
	bulk := q.classMap("BULK")
	if bulk.MatchAny || !reflect.DeepEqual(bulk.Matches[0].Precedence, []int{1, 2}) || !bulk.Matches[2].Not {
		t.Errorf("BULK %+v", bulk)
	}
	child := q.policyMap("CHILD")
	if v := child.Classes[0]; v.PriorityKbps != 1000 || v.PriorityBurst != 3000 || *v.SetDSCP != 46 {
		t.Errorf("VOICE class %+v", v)
	}
	if p := child.Classes[2].Police; p.CIR != 1000000 || p.Bc != 20000 || p.Conform != "set-dscp-transmit" || p.ConformDSCP != 18 || p.Exceed != "" {
		t.Errorf("police %+v", p)
	}
	if d := child.Default; d == nil || d.FairQueue != "fq-codel" {
		t.Errorf("CHILD default %+v", d)
	}
	if d := q.policyMap("WAN").Default; d.ShapeBps != 20000000 || d.ServicePolicy != "CHILD" {
		t.Errorf("WAN %+v", d)
	}
	if qi := q.iface("eth1"); qi.Input != "MARK" || qi.Output != "HOME" {
		t.Errorf("eth1 %+v", qi)
	}
	text := renderIOS(c)
	for _, l := range []string{"class-map match-any VOICE", " match dscp ef cs5", " match access-group name VOIP-HOSTS",
		"  police cir 1000000 bc 20000 conform-action set-dscp-transmit af21 exceed-action drop",
		"  police cir 8000000 conform-action transmit exceed-action drop", "  fair-queue cake", " service-policy input MARK",
		"  queue-limit 200 packets", " match not dscp af41", " match packet length min 64 max 200"} {
		if !strings.Contains(text, l+"\n") {
			t.Errorf("render lacks %q\n%s", l, text)
		}
	}
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !reflect.DeepEqual(c.QoS, c2.QoS) {
		a, _ := json.Marshal(c.QoS)
		b, _ := json.Marshal(c2.QoS)
		t.Errorf("round trip differs\n%s\n%s", a, b)
	}
	if renderIOS(c2) != text {
		t.Error("render is not stable")
	}
	// JSON as well
	data, _ := json.Marshal(c)
	c3, err := parseConfig(data)
	if err != nil || !reflect.DeepEqual(c3.QoS, c.QoS) {
		t.Errorf("JSON round trip: %v", err)
	}
}

func TestQoSValidation(t *testing.T) {
	for _, tc := range []struct{ text, want string }{
		{"class-map match-all A\n", "has no match"},
		{"class-map A\n match access-group name NOPE\n", "access list NOPE is not configured"},
		{"ip access-list extended X\n permit ip any any\nclass-map A\n match not access-group name X\n", "match not access-group"},
		{"ip access-list extended X\n permit ip any any\nip access-list extended Y\n permit ip any any\nclass-map match-all A\n match access-group name X\n match access-group name Y\n", "one access-group"},
		{"policy-map P\n class NOPE\n  bandwidth 100\n", "class-map NOPE is not configured"},
		{"class-map A\n match any\npolicy-map P\n class A\n  bandwidth 100\n  priority 100\n", "exclude each other"},
		{"class-map A\n match any\npolicy-map P\n class A\n  bandwidth percent 60\n class class-default\n  bandwidth percent 50\n", "add up to 110%"},
		{"class-map A\n match any\npolicy-map P\n class A\n  bandwidth percent 10\n class class-default\n  bandwidth 100\n", "not both"},
		{"class-map A\n match any\npolicy-map P\n class A\n  bandwidth remaining percent 10\n class class-default\n  bandwidth 100\n", "cannot be mixed"},
		{"policy-map C\n class class-default\n  fair-queue\npolicy-map P\n class class-default\n  service-policy C\n", "needs \"shape average\""},
		{"policy-map C\n class class-default\n  set dscp ef\npolicy-map P\n class class-default\n  service-policy NOPE\n", "service-policy NOPE is not configured"},
		{"policy-map H\n class class-default\n  set dscp ef\npolicy-map G\n class class-default\n  service-policy H\npolicy-map C\n class class-default\n  service-policy G\npolicy-map P\n class class-default\n  service-policy C\n", "three levels at most"},
		{"policy-map P\n class class-default\n  fair-queue cake\n  queue-limit 10\n", "no queue-limit"},
		{"policy-map P\n class class-default\n  fair-queue\n  random-detect\n", "exclude each other"},
		{"interface eth1\n service-policy output NOPE\n", "policy-map is not configured"},
		{"ip access-list extended X\n permit tcp any any time-range T\ntime-range T\n periodic daily 8:00 to 9:00\nclass-map A\n match access-group name X\n", "time ranges cannot classify"},
	} {
		_, err := parseIOS(qosBase + tc.text)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: error %v, want %q", tc.text, err, tc.want)
		}
	}
	// malformed JSON values
	for _, js := range []string{
		`{"class_maps":[{"name":"A","matches":[{"dscp":[64]}]}]}`,
		`{"class_maps":[{"name":"A","matches":[{"any":true,"dscp":[1]}]}]}`,
		`{"class_maps":[{"name":"A","matches":[{"protocol":"arp"}]}]}`,
		`{"policy_maps":[{"name":"P","class_default":{"police":{"cir":100}}}]}`,
		`{"policy_maps":[{"name":"P","class_default":{"police":{"cir":100000,"exceed":"explode"}}}]}`,
		`{"policy_maps":[{"name":"P","class_default":{"fair_queue":"pie"}}]}`,
		`{"policy_maps":[{"name":"P","class_default":{"set_dscp":99}}]}`,
		`{"policy_maps":[{"name":"P","classes":[{"class":"class-default"}]}]}`,
		`{"policy_maps":[{"name":"P"},{"name":"P"}]}`,
		`{"interfaces":[{"name":"eth0"}]}`,
		`{"interfaces":[{"name":"bad name","output":"P"}]}`,
	} {
		c := &Config{QoS: &QoSConfig{}}
		if err := json.Unmarshal([]byte(js), c.QoS); err != nil {
			t.Fatal(err)
		}
		if err := validateQoS(c); err == nil {
			t.Errorf("%s: accepted", js)
		}
	}
}

func TestQoSNftScript(t *testing.T) {
	c := qosCfg(t, qosText)
	s, err := qosNftScript(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"table inet bgprouter_qos\ndelete table inet bgprouter_qos\n",
		"type filter hook postrouting priority mangle; policy accept;",
		"type filter hook prerouting priority mangle; policy accept;",
		`oifname "eth0" jump o0`,
		`iifname "eth1" jump i1`,
		`oifname "eth1" jump o1`,
		// VOICE: dscp in both families, and the access list (IPv4 and IPv6 entries)
		"meta nfproto ipv4 ip dscp { 46, 40 } goto o0_0_p_0",
		"meta nfproto ipv6 ip6 dscp { 46, 40 } goto o0_0_p_0",
		"jump o0_0_p_0_a1",
		"meta nfproto ipv4 ip saddr 10.0.0.0/24 udp dport 16384-32767 goto o0_0_p_0",
		"meta nfproto ipv4 return",
		"meta nfproto ipv6 ip6 saddr 2001:db8::/64 udp dport 5060 goto o0_0_p_0",
		// BULK, match-all: precedence ranges, IPv4 only, and not af41
		"meta nfproto ipv4 ip dscp { 8-15, 16-23 } ip dscp != 34 goto o0_0_p_1",
		// leaf classes select their HTB class
		"meta priority set 4242:11 accept",
		"meta nfproto ipv4 ip dscp set 46",
		// policing with a conform marking
		"limit rate over 125000 bytes/second burst 20000 bytes counter goto o0_0_p_2_x comment \"qos|out|eth0|class-default/SMALL|exceeded\"",
		"meta nfproto ipv4 ip dscp set 18",
		"counter comment \"qos|out|eth0|class-default/VOICE|classified\"",
		// input: no priority, set precedence 1 = cs1, default burst
		"limit rate over 8000 bytes/second burst 2000 bytes",
		"limit rate over 1000000 bytes/second burst 250000 bytes",
		"meta nfproto ipv6 ip6 dscp set 8",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	// HOME is a cake root: its classification selects no HTB class
	if i := strings.Index(s, "chain o1_0 {"); i < 0 || strings.Contains(s[i:i+200], "meta priority") {
		t.Errorf("cake root sets a priority:\n%s", s)
	}
	// input chains never select a queue
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "meta priority") && !strings.Contains(l, "4242:") {
			t.Errorf("bad priority %q", l)
		}
	}
	// every jump or goto names a chain declared earlier
	declared := map[string]bool{}
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "chain ") {
			declared[strings.Fields(l)[1]] = true
			continue
		}
		f := strings.Fields(l)
		for i, w := range f {
			if (w == "jump" || w == "goto") && i+1 < len(f) && !declared[f[i+1]] {
				t.Errorf("%q: %s is declared later or never", l, f[i+1])
			}
		}
	}
	// nothing attached: no table
	c.QoS.Interfaces = nil
	if s, _ := qosNftScript(c); s != "" {
		t.Errorf("script without attachments: %q", s)
	}
}

func TestQoSRates(t *testing.T) {
	c := qosCfg(t, qosText)
	q := c.QoS
	plan, err := planQoSTC(q, q.policyMap("WAN"), "eth0", 1_000_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Rate != 20_000_000 {
		t.Errorf("root rate %d", plan.Rate)
	}
	def := plan.Nodes[0]
	if def.Path != "class-default" || def.Ceil != 20_000_000 || len(def.Children) != 4 {
		t.Fatalf("parent %+v", def)
	}
	voice, bulk, small, other := def.Children[0], def.Children[1], def.Children[2], def.Children[3]
	if voice.Rate != 1_000_000 || voice.Ceil != 1_000_000 {
		t.Errorf("priority class %d/%d", voice.Rate, voice.Ceil)
	}
	if bulk.Rate != 3_800_000 || bulk.Ceil != 20_000_000 { // 20% of what priority leaves
		t.Errorf("remaining class %d/%d", bulk.Rate, bulk.Ceil)
	}
	if small.Rate != 7_600_000 || other.Rate != 7_600_000 { // the rest, shared
		t.Errorf("unassigned %d %d", small.Rate, other.Rate)
	}
	var sum uint64
	for _, n := range def.Children {
		sum += n.Rate
	}
	if sum > def.Ceil {
		t.Errorf("children %d exceed the parent %d", sum, def.Ceil)
	}
	want := []string{
		"qdisc replace dev eth0 root handle 4242: htb default 14",
		"class replace dev eth0 parent 4242: classid 4242:1 htb rate 20000000bit ceil 20000000bit quantum 200000",
		"class replace dev eth0 parent 4242:1 classid 4242:10 htb rate 20000000bit ceil 20000000bit prio 1 quantum 200000",
		"class replace dev eth0 parent 4242:10 classid 4242:11 htb rate 1000000bit ceil 1000000bit prio 0 quantum 12500 burst 3000",
		"class replace dev eth0 parent 4242:10 classid 4242:12 htb rate 3800000bit ceil 20000000bit prio 1 quantum 47500",
		"qdisc replace dev eth0 parent 4242:12 handle 12: red limit 302800 avpkt 1000 adaptive harddrop bandwidth 3800000bit",
		"class replace dev eth0 parent 4242:10 classid 4242:13 htb rate 7600000bit ceil 20000000bit prio 1 quantum 95000",
		"class replace dev eth0 parent 4242:10 classid 4242:14 htb rate 7600000bit ceil 20000000bit prio 1 quantum 95000",
		"qdisc replace dev eth0 parent 4242:14 handle 14: fq_codel",
	}
	if !reflect.DeepEqual(plan.Batch, want) {
		t.Errorf("batch\n%s\nwant\n%s", strings.Join(plan.Batch, "\n"), strings.Join(want, "\n"))
	}
	// cake root
	plan, err = planQoSTC(q, q.policyMap("HOME"), "eth1", 0)
	if err != nil || !reflect.DeepEqual(plan.Batch, []string{"qdisc replace dev eth1 root handle 4242: cake bandwidth 50000000bit"}) {
		t.Errorf("cake %v %v", plan, err)
	}
	// percentages at the top need the link speed
	c = qosCfg(t, "class-map A\n match any\npolicy-map P\n class A\n  bandwidth percent 30\n  fair-queue\n class class-default\n  bandwidth percent 70\n")
	if _, err := planQoSTC(c.QoS, c.QoS.policyMap("P"), "veth0", 0); err == nil || !strings.Contains(err.Error(), "speed of veth0 is unknown") {
		t.Errorf("unknown speed: %v", err)
	}
	plan, err = planQoSTC(c.QoS, c.QoS.policyMap("P"), "eth5", 100_000_000)
	if err != nil || plan.Nodes[0].Rate != 30_000_000 || plan.Nodes[1].Rate != 70_000_000 || plan.Nodes[0].Ceil != 100_000_000 {
		t.Errorf("percent: %v %+v", err, plan)
	}
	// minors are hex that reads as decimal
	for n, want := range map[int]uint32{0: 0x10, 9: 0x19, 10: 0x20, 89: 0x99, 90: 0x100} {
		if got := qosMinor(n); got != want {
			t.Errorf("minor %d = %x, want %x", n, got, want)
		}
	}
}

// fakeTC is the kernel's root qdiscs as tc sees them.
type fakeTC struct {
	mu      sync.Mutex
	roots   map[string]string // dev -> handle
	batches [][]string
	dels    []string
	fail    string // a device whose batch fails
	nft     []string
}

func (f *fakeTC) install(t *testing.T) {
	saved := []any{qosTCRun, qosTCBatch, qosNftLoad, qosLinkRate}
	t.Cleanup(func() {
		qosTCRun = saved[0].(func(...string) ([]byte, error))
		qosTCBatch = saved[1].(func([]string) error)
		qosNftLoad = saved[2].(func(string) error)
		qosLinkRate = saved[3].(func(string) uint64)
	})
	qosLinkRate = func(string) uint64 { return 0 }
	qosNftLoad = func(s string) error { f.mu.Lock(); defer f.mu.Unlock(); f.nft = append(f.nft, s); return nil }
	qosTCRun = func(args ...string) ([]byte, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case slices.Equal(args[:3], []string{"-j", "qdisc", "show"}):
			var out []qosRootQdisc
			for dev, h := range f.roots {
				if len(args) > 3 && args[4] != dev {
					continue
				}
				out = append(out, qosRootQdisc{Kind: "htb", Handle: h, Root: true, Dev: dev})
			}
			b, _ := json.Marshal(out)
			return b, nil
		case args[0] == "qdisc" && args[1] == "del":
			f.dels = append(f.dels, args[3])
			delete(f.roots, args[3])
			return nil, nil
		}
		return []byte("[]"), nil
	}
	qosTCBatch = func(lines []string) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		dev := strings.Fields(lines[0])[3]
		if dev == f.fail {
			return errors.New("Cannot find device")
		}
		f.batches = append(f.batches, lines)
		if slices.Contains(strings.Fields(lines[0]), "root") {
			f.roots[dev] = strings.Fields(lines[0])[6]
		}
		return nil
	}
}

func TestQoSUnit(t *testing.T) {
	f := &fakeTC{roots: map[string]string{"eth9": qosHandle, "eth8": "1:"}}
	f.install(t)
	r := &Router{st: newUnitState()}
	c := qosCfg(t, qosText)
	if err := r.startQoS(c); err != nil {
		t.Fatal(err)
	}
	// our stale queues go, a foreign root stays, both policies are built
	if !slices.Equal(f.dels, []string{"eth9"}) || f.roots["eth8"] != "1:" {
		t.Errorf("deleted %v, roots %v", f.dels, f.roots)
	}
	if len(f.batches) != 2 || len(f.nft) != 1 || !strings.Contains(f.nft[0], "chain output") {
		t.Fatalf("batches %d, nft %d", len(f.batches), len(f.nft))
	}
	// the same configuration again changes nothing
	f.batches, f.dels = nil, nil
	if err := r.startQoS(c); err != nil {
		t.Fatal(err)
	}
	if len(f.batches) != 0 || len(f.dels) != 0 {
		t.Errorf("unchanged: batches %v dels %v", f.batches, f.dels)
	}
	// a changed shaper changes that interface only, in place
	c2 := qosCfg(t, strings.Replace(qosText, "shape average 20000000", "shape average 30000000", 1))
	if err := r.startQoS(c2); err != nil {
		t.Fatal(err)
	}
	if len(f.batches) != 1 || len(f.dels) != 0 || !strings.HasPrefix(f.batches[0][0], "class replace dev eth0 parent 4242: classid 4242:1 ") {
		t.Errorf("changed: batches %d dels %v", len(f.batches), f.dels)
	}
	// a device that is missing is reported, and the others still work
	f.fail = "eth1"
	delete(f.roots, "eth1")
	c3 := qosCfg(t, strings.Replace(qosText, "shape average 50000000", "shape average 40000000", 1))
	if err := r.startQoS(c3); err != nil {
		t.Fatal(err)
	}
	if r.qos.errs["eth1"] == "" || r.qos.plans["eth1"] != nil || r.qos.plans["eth0"] == nil {
		t.Errorf("errs %v", r.qos.errs)
	}
	rep := r.qos.report(c3)
	var problem string
	for _, v := range rep.Interfaces {
		if v.Interface == "eth1" && v.Direction == "output" {
			problem = v.Problem
		}
	}
	if !strings.Contains(problem, "Cannot find device") {
		t.Errorf("report problem %q", problem)
	}
	// the keeper puts it back once the device works
	f.fail = ""
	r.qos.mu.Lock()
	for dev, tg := range qosTargets(c3) {
		if ours, _ := qosOurRoots(dev); !ours[dev] {
			r.qos.applyDev(c3.QoS, tg, true)
		}
	}
	r.qos.mu.Unlock()
	if r.qos.errs["eth1"] != "" || f.roots["eth1"] != qosHandle {
		t.Errorf("not reapplied: %v", r.qos.errs)
	}
	// stopping removes our queues and table, and leaves the foreign root
	f.dels = nil
	r.stopUnit("qos")
	if f.roots["eth8"] != "1:" || f.roots["eth0"] != "" || f.roots["eth1"] != "" {
		t.Errorf("after stop: %v", f.roots)
	}
	if last := f.nft[len(f.nft)-1]; last != qosNftClear && !strings.Contains(last, "delete table") {
		t.Errorf("table not removed: %q", last)
	}
	// marking-only policies need no queues
	f.batches = nil
	c4 := qosCfg(t, "class-map A\n match any\npolicy-map P\n class A\n  set dscp af11\ninterface eth0\n service-policy output P\n")
	if err := r.startQoS(c4); err != nil || len(f.batches) != 0 {
		t.Errorf("marking only: %v, %d batches", err, len(f.batches))
	}
	r.stopUnit("qos")
}

func TestQoSCountersAndShow(t *testing.T) {
	out := `table inet bgprouter_qos {
	chain o0_0_p_2 {
		counter packets 10 bytes 1500 comment "qos|out|eth0|class-default/SMALL|classified"
		limit rate over 125000 bytes/second burst 20000 bytes counter packets 3 bytes 450 goto o0_0_p_2_x comment "qos|out|eth0|class-default/SMALL|exceeded"
		counter packets 7 bytes 1050 comment "qos|out|eth0|class-default/SMALL|conformed"
	}
}`
	m := parseQoSCounters(out)
	if m["out|eth0|class-default/SMALL|exceeded"] != (qosCounter{3, 450}) || m["out|eth0|class-default/SMALL|conformed"] != (qosCounter{7, 1050}) {
		t.Fatalf("counters %v", m)
	}
	f := &fakeTC{roots: map[string]string{}}
	f.install(t)
	savedC := qosCountersNow
	t.Cleanup(func() { qosCountersNow = savedC })
	qosCountersNow = func() (map[string]qosCounter, error) { return m, nil }
	tcRun := qosTCRun
	qosTCRun = func(args ...string) ([]byte, error) {
		if slices.Equal(args, []string{"-s", "-j", "class", "show", "dev", "eth0"}) {
			return []byte(`[{"class":"htb","handle":"4242:13","parent":"4242:10","stats":{"bytes":9000,"packets":6,"drops":2,"overlimits":5,"backlog":0,"qlen":1}}]`), nil
		}
		if slices.Equal(args, []string{"-s", "-j", "qdisc", "show", "dev", "eth0"}) {
			return []byte(`[{"kind":"fq_codel","handle":"14:","parent":"4242:14","drops":4}]`), nil
		}
		return tcRun(args...)
	}
	r := &Router{st: newUnitState()}
	c := qosCfg(t, qosText)
	if err := r.startQoS(c); err != nil {
		t.Fatal(err)
	}
	defer r.stopUnit("qos")
	rep := r.qos.report(c)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/qos", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(rep) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sb := &strings.Builder{}
	cc := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: sb}
	got := cliRun(t, cc, sb, "show policy-map interface eth0")
	wantLines(t, got, " eth0", "  Service-policy output: WAN", "Queueing: htb, rate 20 Mbit/s",
		"Class-map: SMALL (match-all)", "10 packets, 1500 bytes", "Match: packet length min 64 max 200",
		"conformed 7 packets, 1050 bytes; actions:", "set-dscp-transmit af21", "exceeded 3 packets, 450 bytes; actions:",
		"Queueing (class 4242:13): rate 7.6 Mbit/s, ceiling 20 Mbit/s", "(queue depth/total drops/overlimits) 1/2/5",
		"(pkts output/bytes output) 6/9000", "Queueing (class 4242:14, fq_codel)", "service-policy CHILD")
	if strings.Contains(got, "eth1") {
		t.Errorf("other interface shown:\n%s", got)
	}
	got = cliRun(t, cc, sb, "show policy-map interface")
	wantLines(t, got, " eth1", "Service-policy input: MARK", "Service-policy output: HOME", "Queueing: cake")
	got = cliRun(t, cc, sb, "show policy-map CHILD")
	wantLines(t, got, "  Policy Map CHILD", "    Class VOICE", "      priority 1000 3000", "    Class class-default", "      fair-queue")
	got = cliRun(t, cc, sb, "show class-map VOICE")
	wantLines(t, got, " Class Map match-any VOICE", "   Match dscp ef cs5", "   Match access-group name VOIP-HOSTS")
}

func TestQoSConfigureTerminal(t *testing.T) {
	f, c, out := newFakeRouter(t)
	got := configure(t, c, out, "class-map match-any VOICE", "match dscp ef", "match dscp cs5", "exit",
		"policy-map WAN", "class VOICE", "priority percent 10", "exit", "class class-default", "shape average 10000000",
		"fair-queue", "fair-queue cake", "exit", "exit", "interface eth0", "service-policy output WAN", "end")
	if strings.Contains(got, "% Invalid") || strings.Contains(got, "% Incomplete") || strings.Contains(got, "rror") {
		t.Fatalf("configure: %s", got)
	}
	cfg, err := parseIOS(f.config)
	if err != nil {
		t.Fatal(err)
	}
	q := cfg.QoS
	if q == nil || len(q.classMap("VOICE").Matches) != 2 || q.policyMap("WAN").Default.FairQueue != "cake" ||
		q.policyMap("WAN").Classes[0].PriorityPercent != 10 || q.iface("eth0").Output != "WAN" {
		t.Fatalf("config %s", f.config)
	}
	// "no" removes a setting; the policy keeps the rest
	configure(t, c, out, "policy-map WAN", "class class-default", "no fair-queue", "end")
	cfg, _ = parseIOS(f.config)
	if cfg.QoS.policyMap("WAN").Default.FairQueue != "" || cfg.QoS.policyMap("WAN").Default.ShapeBps != 10000000 {
		t.Errorf("no fair-queue: %s", f.config)
	}
	configure(t, c, out, "interface eth0", "no service-policy output WAN", "end")
	cfg, _ = parseIOS(f.config)
	if cfg.QoS.iface("eth0") != nil {
		t.Errorf("service-policy still attached: %s", f.config)
	}
	// a typo is rejected at the prompt, not later
	got = configure(t, c, out, "policy-map WAN", "class class-default", "shape average 10", "end")
	if !strings.Contains(got, "% Invalid") {
		t.Errorf("shape average 10 accepted: %s", got)
	}
}

func TestQoSVPPModes(t *testing.T) {
	base := "router-id 1.1.1.1\ndataplane vpp\n port eth1 dpdk 0000:00:08.0\n port eth2 dpdk 0000:00:09.0\n"
	c := vppCfg(t, base+"policy-map P\n class class-default\n  shape average 10000000\ninterface eth1\n service-policy output P\n")
	if got := vppPortModes(c); !reflect.DeepEqual(got, map[string]string{"eth1": "service-policy (QoS)"}) {
		t.Errorf("modes %v", got)
	}
	if w := vppIfWants(c, func(string) uint32 { return 0 }); w["eth1"].Kernel == "" || w["eth2"].Kernel != "" {
		t.Errorf("wants %+v", w)
	}
}

// TestQoSRedStats: tc's red statistics (early and hard-limit drops) reach the queue view.
func TestQoSRedStats(t *testing.T) {
	var st []qosTCStat
	if err := json.Unmarshal([]byte(`[{"kind":"red","handle":"15:","parent":"4242:15","bytes":1,"packets":1,"drops":9,"overlimits":0,"marked":0,"early":7,"pdrop":2,"other":0}]`), &st); err != nil {
		t.Fatal(err)
	}
	st[0].norm()
	if st[0].Early != 7 || st[0].PDrop != 2 || st[0].Drops != 9 {
		t.Fatalf("%+v", st[0])
	}
}

package main

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

const qosTuneText = `class-map match-any MEDIA
 match protocol tls server-name media.example.com
 match protocol tls server-name *.stream.example.net
class-map match-any BULK
 match dscp cs1
policy-map LINE
 class MEDIA
  bandwidth 6000
  excess-priority 1
  fair-queue
 class BULK
  excess-priority 7
  fair-queue cake nat dual-srchost
 class class-default
  fair-queue
policy-map WAN
 class class-default
  shape average 19000000 account user-defined 26
  service-policy LINE
policy-map HOME
 class class-default
  shape average 50000000
  fair-queue cake nat triple-isolate overhead 34
interface eth0
 service-policy output WAN
interface eth1
 service-policy output HOME
`

func TestQoSTuningRoundTrip(t *testing.T) {
	c := qosCfg(t, qosTuneText)
	text := renderIOS(c)
	wantLines(t, text, " match protocol tls server-name media.example.com", "  excess-priority 1", "  fair-queue cake nat dual-srchost",
		"  shape average 19000000 account user-defined 26", "  fair-queue cake nat triple-isolate overhead 34")
	again, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if got := renderIOS(again); got != text {
		t.Errorf("round trip:\n%s\nwant\n%s", got, text)
	}
	// options of cake in any order, and atm
	c = qosCfg(t, "policy-map P\n class class-default\n  shape average percent 90 account user-defined 40 atm\n  fair-queue cake flows nat\n")
	wantLines(t, renderIOS(c), "  shape average percent 90 account user-defined 40 atm", "  fair-queue cake nat flows")
	for text, want := range map[string]string{
		"  priority 100\n  excess-priority 2\n":                                        "never borrows",
		"  fair-queue cake overhead 20\n":                                              "needs shape average",
		"  shape average 1000000 account user-defined 8\n  fair-queue cake overhead 8": "once",
	} {
		if _, err := parseIOS(qosBase + "class-map A\n match dscp ef\npolicy-map P\n class A\n" + text + "\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}

func qosPlanOf(t *testing.T, c *Config, iface string, header int) *qosTCPlan {
	t.Helper()
	pm := c.QoS.policyMap(c.QoS.iface(iface).Output)
	p, err := planQueues(pm, qosTree(c.QoS, pm), iface, 0, header, qosOutIDs)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestQoSTuningPlan(t *testing.T) {
	c := qosCfg(t, qosTuneText)
	got := strings.Join(qosPlanOf(t, c, "eth0", 14).Batch, "\n")
	want := `qdisc replace dev eth0 root handle 4242: htb default 13
class replace dev eth0 parent 4242: classid 4242:1 htb rate 19000000bit ceil 19000000bit quantum 200000 overhead 26
class replace dev eth0 parent 4242:1 classid 4242:10 htb rate 19000000bit ceil 19000000bit prio 4 quantum 200000 overhead 26
class replace dev eth0 parent 4242:10 classid 4242:11 htb rate 6000000bit ceil 19000000bit prio 1 quantum 75000 overhead 26
qdisc replace dev eth0 parent 4242:11 handle 11: fq_codel
class replace dev eth0 parent 4242:10 classid 4242:12 htb rate 190000bit ceil 19000000bit prio 7 quantum 2375 overhead 26
qdisc replace dev eth0 parent 4242:12 handle 12: cake unlimited nat dual-srchost
class replace dev eth0 parent 4242:10 classid 4242:13 htb rate 190000bit ceil 19000000bit prio 4 quantum 2375 overhead 26
qdisc replace dev eth0 parent 4242:13 handle 13: fq_codel`
	if got != want {
		t.Errorf("batch\n%s\nwant\n%s", got, want)
	}
	// cake counts from the IP packet, account from what the interface counts
	if got := qosPlanOf(t, c, "eth1", 14).Batch[0]; got != "qdisc replace dev eth1 root handle 4242: cake bandwidth 50000000bit nat triple-isolate overhead 34" {
		t.Error(got)
	}
	c = qosCfg(t, "policy-map P\n class class-default\n  shape average 8000000 account user-defined 10 atm\n  fair-queue cake\ninterface eth0\n service-policy output P\n")
	for header, want := range map[int]string{0: "overhead 10 atm", 14: "overhead 24 atm"} {
		if got := qosPlanOf(t, c, "eth0", header).Batch[0]; !strings.HasSuffix(got, " cake bandwidth 8000000bit "+want) {
			t.Error(got)
		}
	}
}

func TestQoSServerNames(t *testing.T) {
	c := qosCfg(t, qosTuneText)
	if !nbarActive(c) || !slices.Equal(nbarQoSIfaces(c), []string{"eth0"}) {
		t.Fatal("recognition does not run")
	}
	tb := newNBARTable(c.nbarConfig())
	for name, want := range map[string]string{"media.example.com": "site:media.example.com", "a.stream.example.net": "site:*.stream.example.net", "www.example.com": ""} {
		if got := tb.names[tb.server(name)]; got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
	s, err := qosNftScript(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, app := range []string{"site:media.example.com", "site:*.stream.example.net"} {
		if !strings.Contains(s, nbarNft(tb.ids[app], 0)) {
			t.Errorf("no rule for %s:\n%s", app, s)
		}
	}
	if _, err := parseIOS(qosBase + "ip nbar custom media composite server-name media.example.com\n" + qosTuneText); err == nil || !strings.Contains(err.Error(), "ip nbar custom media") {
		t.Errorf("a name with two applications: %v", err)
	}
	// an application of the operator's own that is called tls keeps working
	c = qosCfg(t, "ip nbar custom tls composite server-name *.example.org\nclass-map A\n match protocol tls\n")
	if m := c.QoS.ClassMaps[0].Matches[0]; m.Protocol != "tls" || m.ServerName != "" {
		t.Errorf("%+v", m)
	}
}

func qosMutate(base string, edits ...string) string {
	return strings.NewReplacer(edits...).Replace(base)
}

// TestQoSTCChange: a changed plan names only what differs, and a class keeps its number.
func TestQoSTCChange(t *testing.T) {
	type tree map[string]string
	apply := func(tr tree, lines []string) error { // what tc does with the lines
		for _, l := range lines {
			f := strings.Fields(l)
			if f[1] == "del" {
				id := f[0] + " " + f[5]
				if _, ok := tr[id]; !ok {
					return fmt.Errorf("%s: no such thing", l)
				}
				if f[0] == "class" {
					for k, v := range tr {
						if strings.HasPrefix(k, "class ") && qosTCLineOf(v).parent == f[5] {
							return fmt.Errorf("%s: it has children", l)
						}
					}
					delete(tr, "qdisc "+f[5])
				}
				delete(tr, id)
				continue
			}
			x := qosTCLineOf(l)
			if old, ok := tr[x.id]; ok {
				if o := qosTCLineOf(old); o.parent != x.parent || x.id != "root" && strings.HasPrefix(x.id, "qdisc") && !qosSameShape(o.conf, x.conf) {
					return fmt.Errorf("%s: cannot change %s", l, old)
				}
			}
			if x.parent != "" && x.parent != "4242:" && tr["class "+x.parent] == "" {
				return fmt.Errorf("%s: no parent", l)
			}
			tr[x.id] = l
		}
		return nil
	}
	rt := &qosRuntime{}
	names := []string{"A", "B", "C", "D", "E", "F"}
	rng := rand.New(rand.NewSource(1))
	var old []string
	tr := tree{}
	inPlace := 0
	numbers := map[string]uint32{}
	for step := range 400 {
		var b strings.Builder
		for _, n := range names {
			fmt.Fprintf(&b, "class-map %s\n match dscp %d\n", n, n[0]-'A')
		}
		b.WriteString("policy-map CHILD\n")
		order := rng.Perm(len(names))[:1+rng.Intn(len(names))]
		var in []string
		for _, i := range order {
			fmt.Fprintf(&b, " class %s\n  bandwidth %d\n", names[i], 100+rng.Intn(3)*100)
			b.WriteString([]string{"", "  fair-queue\n", "  fair-queue cake\n", "  queue-limit 50 packets\n", "  random-detect\n", "  excess-priority 2\n"}[rng.Intn(6)])
			in = append(in, "class-default/"+names[i])
		}
		fmt.Fprintf(&b, "policy-map WAN\n class class-default\n  shape average %d\n  service-policy CHILD\ninterface eth0\n service-policy output WAN\n", 5_000_000+rng.Intn(3)*1_000_000)
		c := qosCfg(t, b.String())
		st := rt.next(c)
		rt.policies, rt.state = qosPolicies(c), st
		at := st.minors["out|eth0"]
		used := map[uint32]string{}
		for p, m := range at {
			if used[m] != "" {
				t.Fatalf("step %d: %s and %s are both %x", step, p, used[m], m)
			}
			used[m] = p
		}
		for _, p := range in {
			if m, ok := numbers[p]; ok && m != at[p] {
				t.Fatalf("step %d: %s was %x and is %x", step, p, m, at[p])
			}
		}
		numbers = at
		pm := c.QoS.policyMap("WAN")
		plan, err := planQueues(pm, st.tree(c.QoS, pm, qosDirOut, "eth0"), "eth0", 0, 0, qosOutIDs)
		if err != nil {
			t.Fatal(err)
		}
		change, ok := qosTCChange("eth0", old, plan.Batch)
		if old == nil || !ok {
			tr, change = tree{}, plan.Batch
		} else {
			inPlace++
		}
		if err := apply(tr, change); err != nil {
			t.Fatalf("step %d: %v\nold\n%s\nnew\n%s", step, err, strings.Join(old, "\n"), strings.Join(plan.Batch, "\n"))
		}
		if len(tr) != len(plan.Batch) {
			t.Fatalf("step %d: %d objects, want %d", step, len(tr), len(plan.Batch))
		}
		for _, l := range plan.Batch {
			if x := qosTCLineOf(l); tr[x.id] != l {
				t.Fatalf("step %d: %q, want %q", step, tr[x.id], l)
			}
		}
		old = plan.Batch
	}
	if inPlace < 390 {
		t.Errorf("only %d of 400 changes in place", inPlace)
	}
}

func TestQoSCountersSurviveAChange(t *testing.T) {
	f := &fakeTC{roots: map[string]string{}}
	f.install(t)
	saved := qosCountersNow
	t.Cleanup(func() { qosCountersNow = saved })
	have := map[string]qosCounter{"out|eth0|class-default/MEDIA|classified": {5, 500}, "out|eth1|class-default|classified": {7, 700}}
	qosCountersNow = func() (map[string]qosCounter, error) { return have, nil }
	r := &Router{st: newUnitState()}
	defer r.stopUnit("qos")
	if err := r.startQoS(qosCfg(t, qosTuneText)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.nft[0], "counter packets") {
		t.Error("a start takes over counters")
	}
	// another rate, a new class in front, and another policy-map on eth1
	text := qosMutate(qosTuneText, "19000000", "18000000", " class MEDIA\n", " class NEW\n  bandwidth 100\n class MEDIA\n", "HOME", "HOUSE", "50000000", "40000000")
	f.batches, f.dels = nil, nil
	if err := r.startQoS(qosCfg(t, "class-map NEW\n match dscp ef\n"+text)); err != nil {
		t.Fatal(err)
	}
	s := f.nft[len(f.nft)-1]
	if !strings.Contains(s, `counter packets 5 bytes 500 comment "qos|out|eth0|class-default/MEDIA|classified"`) || strings.Contains(s, "packets 7 ") {
		t.Errorf("script:\n%s", s)
	}
	if !slices.Equal(f.dels, []string{"eth1"}) {
		t.Errorf("rebuilt %v, want eth1 only", f.dels)
	}
	for _, b := range f.batches {
		if strings.Contains(b[0], "eth0") && !slices.ContainsFunc(b, func(l string) bool { return strings.Contains(l, "classid 4242:14 ") }) {
			t.Errorf("the new class has no number of its own: %v", b)
		}
	}
}

const qosPreText = `class-map match-any VOICE
 match dscp ef
class-map match-any BULK
 match dscp cs1
policy-map WAN
 class VOICE
  priority 1000
  set dscp cs5
 class BULK
  bandwidth 500
  police cir 1000000
 class class-default
  bandwidth 2000
policy-map OTHER
 class BULK
  bandwidth 1000
interface eth0
 service-policy output WAN
interface eth1
 service-policy output OTHER
interface wg0
 wireguard private-key K
 wireguard listen-port 51820
 qos pre-classify
interface wg1
 wireguard private-key K
 wireguard listen-port 51821
`

func TestQoSPreClassify(t *testing.T) {
	c := qosCfg(t, qosPreText)
	if text := renderIOS(c); !strings.Contains(text, "\n qos pre-classify\n") {
		t.Errorf("not rendered:\n%s", text)
	}
	if _, err := parseIOS(qosBase + "interface eth0\n qos pre-classify\n"); err == nil {
		t.Error("accepted on a port that is no tunnel")
	}
	p := planQoSPre(c)
	if p == nil || len(p.Fields) != 2 || p.Fields[0].Mask != 3 || p.Fields[1].Mask != 0xc || len(p.Tunnels) != 1 {
		t.Fatalf("plan %+v", p)
	}
	s, err := qosNftScript(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`oifname "eth0" udp sport { 51820 } @th,64,32 0x04000000 counter meta priority set 4247:1 accept`,
		`oifname { "wg0" } meta mark set meta mark and 0xfffffffc or 0x1 accept`,
		`oifname { "wg0" } meta mark set meta mark and 0xfffffff3 or 0x4 accept`,
		`oifname != { "wg0" } meta nfproto ipv4 ip dscp set 40`,
		`type filter hook postrouting priority mangle - 1; policy accept;`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	if why := qosNoOffload(c)["wg0"]; why == "" || qosNoOffload(c)["wg1"] != "" {
		t.Error("flowtable: ", qosNoOffload(c))
	}
	// without a tunnel nothing of it is there
	c2 := qosCfg(t, strings.Replace(qosPreText, " qos pre-classify\n", "", 1))
	if s, _ := qosNftScript(c2); strings.Contains(s, "4247") || strings.Contains(s, "meta mark") || planQoSPre(c2) != nil {
		t.Errorf("without pre-classify:\n%s", s)
	}
}

// TestQoSPrePrograms sends packets through both classifiers: the mark that nftables wrote
// becomes the class's priority behind the encryption, which only keeps the hash.
func TestQoSPrePrograms(t *testing.T) {
	f := &fakeTC{roots: map[string]string{}}
	f.install(t)
	ports := newFakePorts(t, "eth0", "eth1", "wg0")
	savedOpen := openQoSPre
	t.Cleanup(func() { openQoSPre = savedOpen })
	openQoSPre = ports.open
	r := &Router{st: newUnitState()}
	c := qosCfg(t, qosPreText)
	if err := r.startQoS(c); err != nil {
		t.Fatal(err)
	}
	if got := ports.attached(); !slices.Equal(got, []string{"eth0 qos_pre_out", "eth1 qos_pre_out", "wg0 qos_pre_in"}) {
		t.Fatalf("attached %v", got)
	}
	frame := make([]byte, 60)
	send := func(port string, mark, hash uint32) tcFrame {
		in, ok, _ := ports.run("wg0", true, tcFrame{b: frame, vlan: -1, mark: 0xabcd0000 | mark, hash: hash})
		if !ok || in.mark != 0xabcd0000|mark {
			t.Fatalf("the first classifier: %v, mark %#x", ok, in.mark)
		}
		out, ok, _ := ports.run(port, true, tcFrame{b: frame, vlan: -1, prio: qosPreTag, hash: in.hash}) // encrypted
		if !ok {
			t.Fatal("dropped")
		}
		return out
	}
	minors := r.qos.state.minors
	for i, class := range []string{"VOICE", "BULK", "class-default"} {
		out := send("eth0", uint32(i+1)|1<<2, 0x12345678)
		if want := qosMajor<<16 | minors["out|eth0"][class]; out.prio != want {
			t.Errorf("eth0 %s: priority %x, want %x", class, out.prio, want)
		}
		if out.hash != 0x12341234 {
			t.Errorf("hash %x: the flows must stay apart in all bits", out.hash)
		}
	}
	if out := send("eth1", 1|1<<2, 1); out.prio != qosMajor<<16|minors["out|eth1"]["BULK"] {
		t.Errorf("eth1 BULK: %x", out.prio)
	}
	// no class, and other traffic
	if out := send("eth0", 0, 1); out.prio != 0 {
		t.Errorf("no class: %x", out.prio)
	}
	if out, _, _ := ports.run("eth0", true, tcFrame{b: frame, vlan: -1, prio: 0x42420011, hash: 0x77}); out.prio != 0x42420011 || out.hash != 0x77 {
		t.Errorf("another packet was changed: %+v", out)
	}
	// where the programs cannot be loaded the policy sees the encrypted packets as before
	r.stopUnit("qos")
	if got := ports.attached(); len(got) != 0 {
		t.Errorf("left behind: %v", got)
	}
	openQoSPre = func() (tcBackend, error) { return nil, fmt.Errorf("no eBPF here") }
	if err := r.startQoS(c); err != nil {
		t.Fatal(err)
	}
	defer r.stopUnit("qos")
	if s := f.nft[len(f.nft)-1]; strings.Contains(s, "4247") {
		t.Errorf("tagged without a program:\n%s", s)
	}
	if n := r.qos.report(c).Interfaces[0].Notes; len(n) != 1 || !strings.Contains(n[0], "no eBPF here") {
		t.Errorf("notes %v", n)
	}
}

func TestQoSRateBook(t *testing.T) {
	var b qosRateBook
	t0 := time.Unix(1000, 0)
	if r, _ := b.look("eth0", t0, map[string]uint64{"4242:10": 1000}); r != nil {
		t.Error("a rate from one look")
	}
	r, over := b.look("eth0", t0.Add(2*time.Second), map[string]uint64{"4242:10": 251000, "4242:11": 9})
	if r["4242:10"] != 1_000_000 || over != 2*time.Second {
		t.Errorf("%v over %v", r, over)
	}
	if again, _ := b.look("eth0", t0.Add(2100*time.Millisecond), map[string]uint64{"4242:10": 900000}); again["4242:10"] != 1_000_000 {
		t.Errorf("asked again at once: %v", again)
	}
	if r, _ = b.look("eth0", t0.Add(4*time.Second), map[string]uint64{"4242:10": 5}); r["4242:10"] != 0 {
		t.Errorf("a queue that was made again: %v", r)
	}
	q := &qosQueueView{Backlog: 12500}
	q.fill("x", map[string]uint64{"x": 1_000_000}, time.Second, &qosTCStat{Kind: "fq_codel", ECN: 3})
	if q.DelayMs != 100 || q.DelayFrom != "estimated" || q.ECNMarks != 3 {
		t.Errorf("%+v", q)
	}
	q.fill("x", nil, 0, &qosTCStat{Kind: "cake", Tins: []qosCakeTin{{AvgDelay: 1500, Marks: 2}, {AvgDelay: 200, Marks: 1}}})
	if q.DelayMs != 1.5 || q.DelayFrom != "measured" || q.ECNMarks != 3 {
		t.Errorf("%+v", q)
	}
}

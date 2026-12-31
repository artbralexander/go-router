package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The additions to QoS: three-colour policers, matches on the link, queues for
// received traffic, and the control plane's policy.

const qosMoreText = `class-map match-all GUEST
 match input-interface eth1.20
class-map match-any TRUNK
 match vlan 20 30-31
class-map match-any PRIO
 match cos 5 6
class-map match-any SSH
 match access-group name SSH
policy-map CORE
 class PRIO
  police cir 1000000 bc 20000 pir 2000000 be 40000 conform-action transmit exceed-action set-dscp-transmit af12 violate-action drop
 class TRUNK
  police cir 1000000 bc 20000 be 30000 conform-action transmit exceed-action set-prec-transmit 1 violate-action drop
policy-map LEAF
 class GUEST
  set cos 1
 class class-default
  fair-queue
policy-map MIDDLE
 class TRUNK
  bandwidth percent 40
  service-policy LEAF
 class class-default
  fair-queue
policy-map OUT
 class class-default
  shape average 50000000
  service-policy MIDDLE
policy-map DOWN
 class class-default
  shape average 20000000
  service-policy KIDS
policy-map KIDS
 class SSH
  priority 1000
 class class-default
  fair-queue
policy-map COPP
 class SSH
  police rate 100 pps burst 20 packets conform-action transmit exceed-action drop
 class class-default
  police rate 1000 pps peak-rate 2000 pps conform-action transmit exceed-action transmit violate-action drop
interface eth0
 service-policy input DOWN
interface eth1
 service-policy input CORE
 service-policy output OUT
control-plane
 service-policy input COPP
`

const qosMoreIfaces = `ip access-list extended SSH
 permit tcp any any eq 22
interface eth1.20
 encapsulation dot1q 20
 ip address 10.0.20.1 255.255.255.0
interface eth1.30
 encapsulation dot1q 30
 ip address 10.0.30.1 255.255.255.0
`

func TestQoSMoreRoundTrip(t *testing.T) {
	c := qosCfg(t, qosMoreIfaces+qosMoreText)
	text := renderIOS(c)
	for _, l := range strings.Split(strings.TrimSpace(qosMoreText), "\n") {
		if !strings.Contains(text, l+"\n") {
			t.Errorf("render lacks %q", l)
		}
	}
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !reflect.DeepEqual(c.QoS, c2.QoS) || renderIOS(c2) != text {
		t.Error("round trip differs")
	}
	data, _ := json.Marshal(c)
	if c3, err := parseConfig(data); err != nil || !reflect.DeepEqual(c3.QoS, c.QoS) {
		t.Errorf("JSON round trip: %v", err)
	}
	// the options of a policer come in any order, and an empty mode is nothing
	a := qosCfg(t, "policy-map P\n class class-default\n  police cir 1000000 pir 2000000 be 9000 bc 8000 violate-action drop exceed-action transmit conform-action transmit\ncontrol-plane\n")
	if p := a.QoS.policyMap("P").Default.Police; p.PIR != 2000000 || p.Be != 9000 || p.Bc != 8000 || p.Exceed != "transmit" || a.QoS.ControlPlane != "" {
		t.Errorf("police %+v", p)
	}
	if strings.Contains(renderIOS(a), "control-plane") {
		t.Error("an empty control-plane is rendered")
	}
}

func TestQoSMoreValidation(t *testing.T) {
	for _, tc := range []struct{ text, want string }{
		{"policy-map P\n class class-default\n  police cir 2000000 pir 1000000 conform-action transmit exceed-action drop\n", "must not be below"},
		{"class-map A\n match vlan 4095\n", "4095"},
		{"class-map A\n match cos 5 5\n", "each once"},
		{"control-plane\n service-policy input NOPE\n", "not configured"},
		{"policy-map P\n class class-default\n  shape average 1000000\ncontrol-plane\n service-policy input P\n", "no queuing"},
		{"class-map A\n match vlan 5\npolicy-map P\n class A\n  set dscp ef\ncontrol-plane\n service-policy input P\n", "do not apply to the control plane"},
		{"policy-map P\n class class-default\n  set cos 3\ninterface eth0\n service-policy input P\n", "use it in an output policy"},
		{"class-map A\n match cos 3\npolicy-map P\n class A\n  set dscp ef\ninterface eth0\n service-policy output P\n", "use it in an input policy"},
	} {
		if _, err := parseIOS(qosBase + tc.text); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: error %v, want %q", tc.text, err, tc.want)
		}
	}
}

// ---------------------------------------------------------------- the colours

// nftBucket is "limit rate over R bytes/second burst B bytes" as the kernel runs it
// (nft_limit.c): a bucket of one second at the rate plus the burst.
type nftBucket struct{ rate, size, tokens float64 }

var nftLimitRE = regexp.MustCompile(`limit rate over (\d+) (bytes/second burst (\d+) bytes|/second)`)

func newNftBucket(t *testing.T, rule string) *nftBucket {
	t.Helper()
	m := nftLimitRE.FindStringSubmatch(rule)
	if m == nil {
		t.Fatalf("no limit in %q", rule)
	}
	r, _ := strconv.ParseFloat(m[1], 64)
	b, _ := strconv.ParseFloat(m[3], 64)
	return &nftBucket{r, r + b, r + b}
}

func (b *nftBucket) over(dt, size float64) bool {
	b.tokens = min(b.size, b.tokens+b.rate*dt)
	if b.tokens < size {
		return true
	}
	b.tokens -= size
	return false
}

// policerRules are the two limits of a three-colour policer, in rule order.
func policerRules(t *testing.T, p *QoSPolice) (violate, exceed string) {
	w := &qosNftWriter{}
	w.policeChains("x", p, func(s string) string { return `comment "` + s + `"` }, []string{"accept"})
	for _, r := range w.chains[len(w.chains)-1].rules {
		switch {
		case strings.Contains(r, `"violated"`):
			if exceed != "" {
				t.Fatal("the committed rate is checked before the peak")
			}
			violate = r
		case strings.Contains(r, `"exceeded"`):
			exceed = r
		}
	}
	return violate, exceed
}

// TestQoSPolicerColours compares the generated limits with the colour-blind markers
// as RFC 2697 and RFC 2698 define them. The kernel's buckets hold one second at
// their rate more than the configured burst (docs/qos.md), so the reference does too.
func TestQoSPolicerColours(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for run := range 200 {
		cir := uint64(80_000 + rng.IntN(5_000_000))
		cir -= cir % 8
		p := &QoSPolice{CIR: cir, Bc: uint64(1500 + rng.IntN(50_000)), Be: uint64(1500 + rng.IntN(50_000)), Conform: "transmit", Exceed: "transmit", Violate: "drop"}
		two := run%2 == 0
		if two {
			p.PIR = cir + 8*uint64(rng.IntN(500_000))
		}
		v, e := policerRules(t, p)
		vb, eb := newNftBucket(t, v), newNftBucket(t, e)
		cbs := float64(p.Bc) + float64(p.CIR/8)
		tc := cbs
		var te, tp, pbs float64
		if two {
			pbs = float64(p.Be) + float64(p.PIR/8)
			tp = pbs
		} else {
			te = float64(p.Be)
		}
		diff := map[string]float64{}
		for i := range 3000 {
			dt, size := rng.ExpFloat64()*0.004, float64(64+rng.IntN(1437))
			got := "conform"
			if vb.over(dt, size) {
				got = "violate"
				eb.over(dt, 1e18) // time passes for the second bucket too
			} else if eb.over(dt, size) {
				got = "exceed"
			}
			want := ""
			if two { // RFC 2698, colour blind
				tc, tp = min(cbs, tc+float64(p.CIR/8)*dt), min(pbs, tp+float64(p.PIR/8)*dt)
				switch {
				case tp < size:
					want = "violate"
				case tc < size:
					want = "exceed"
					tp -= size
				default:
					want = "conform"
					tp, tc = tp-size, tc-size
				}
				if got != want {
					// both compute with floats: a tie may fall either way
					if d := min(abs64(tp-size), abs64(tc-size), abs64(tp), abs64(tc)); d > 1e-3 {
						t.Fatalf("run %d packet %d: %s, RFC 2698 says %s", run, i, got, want)
					}
				}
				continue
			}
			// RFC 2697: the tokens fill C first, then E
			tc += float64(p.CIR/8) * dt
			if tc > cbs {
				te, tc = min(float64(p.Be), te+tc-cbs), cbs
			}
			switch {
			case tc >= size:
				want, tc = "conform", tc-size
			case te >= size:
				want, te = "exceed", te-size
			default:
				want = "violate"
			}
			diff[got] += size
			diff[want] -= size
			for colour, d := range diff {
				if abs64(d) > 4*1500 {
					t.Fatalf("run %d packet %d: %g bytes more %s than with RFC 2697", run, i, d, colour)
				}
			}
		}
	}
}

func abs64(v float64) float64 { return max(v, -v) }

func TestQoSPoliceText(t *testing.T) {
	for in, want := range map[string]string{
		"police 1000000": "police cir 1000000 conform-action transmit exceed-action drop",
		"police rate 100 pps burst 10 packets conform-action transmit exceed-action drop":         "police rate 100 pps burst 10 packets conform-action transmit exceed-action drop",
		"police cir 1000000 pir 3000000 conform-action transmit exceed-action transmit":           "police cir 1000000 pir 3000000 conform-action transmit exceed-action transmit",
		"police cir 64000 conform-action set-prec-transmit 5 exceed-action set-dscp-transmit cs1": "police cir 64000 conform-action set-prec-transmit 5 exceed-action set-dscp-transmit cs1",
		"police rate 10 pps peak-rate 20 pps peak-burst 9 packets violate-action drop":            "police rate 10 pps peak-rate 20 pps peak-burst 9 packets conform-action transmit exceed-action drop violate-action drop",
	} {
		p, err := parsePolice(strings.Fields(in))
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got := policeLine(p); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}

// ---------------------------------------------------------------- scripts

// checkChains fails when a jump names a chain that is not declared before it.
func checkChains(t *testing.T, s string) {
	t.Helper()
	declared := map[string]bool{}
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) > 1 && f[0] == "chain" {
			declared[f[1]] = true
			continue
		}
		for i, w := range f {
			if (w == "jump" || w == "goto") && i+1 < len(f) && !declared[f[i+1]] {
				t.Errorf("%q: %s is declared later or never", l, f[i+1])
			}
		}
	}
}

func wantAll(t *testing.T, what, s string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("%s lacks %q", what, w)
		}
	}
	if t.Failed() {
		t.Log(s)
	}
}

func TestQoSMoreScript(t *testing.T) {
	c := qosCfg(t, qosMoreIfaces+qosMoreText)
	s, err := qosNftScript(c)
	if err != nil {
		t.Fatal(err)
	}
	checkChains(t, s)
	wantAll(t, "script", s,
		// the trunk's subinterfaces are covered, their VLANs are interface names
		`iifname { "eth1", "eth1.20", "eth1.30" } jump i1`,
		`oifname { "eth1", "eth1.20", "eth1.30" } jump o1`,
		`iifname { "eth1.20", "eth1.30" } goto`,
		`oifname { "eth1.20", "eth1.30" } goto`,
		// the received priority, from the VLAN devices' maps
		"meta priority 4245:60 goto", "meta priority 4245:70 goto",
		`iifname "eth1.20" goto`,
		// peak first, then committed
		"limit rate over 250000 bytes/second burst 40000 bytes counter goto",
		"limit rate over 125000 bytes/second burst 50000 bytes counter goto",
		"limit rate over 125000 bytes/second burst 20000 bytes counter goto",
		"limit rate over 100/second burst 20 packets counter goto",
		"limit rate over 2000/second burst 500 packets counter goto",
		"type filter hook input priority mangle; policy accept;")
	// the input policy with queues only marks and counts here
	i := strings.Index(s, "chain i0_0_p_0 {")
	if i < 0 || strings.Contains(s[i:i+200], "meta priority") {
		t.Error("the input chain selects a queue")
	}
	// the guard comes before the policy
	cp := s[strings.Index(s, "chain control_plane {"):]
	if g, p := strings.Index(cp, "@cp_tcp4"), strings.Index(cp, "jump c"); g < 0 || p < 0 || g > p {
		t.Errorf("guard after the policy:\n%s", cp)
	}
	// VRF members: the forward chain notes them, the input chain asks sdifname
	c = qosCfg(t, "vrf definition red\ninterface eth2\n vrf forwarding red\nclass-map A\n match input-interface eth2\npolicy-map P\n class A\n  set dscp ef\ninterface eth0\n service-policy output P\ncontrol-plane\n service-policy input P\n")
	if s, err = qosNftScript(c); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "vrf script", s, `meta sdifname "eth2" meta priority set 4243:10`, "meta priority 4243:10 goto", `meta sdifname "eth2" goto`, "type filter hook forward priority mangle")
}

func TestQoSIngressScript(t *testing.T) {
	c := qosCfg(t, qosMoreIfaces+qosMoreText)
	tg := qosTargets(c)
	in, ok := tg["ifb-eth0"]
	if len(tg) != 2 || !ok || in.iface != "eth0" || !in.ingress() || tg["eth1"].ingress() {
		t.Fatalf("targets %+v", tg)
	}
	s, err := qosIFBScript(c, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkChains(t, s)
	wantAll(t, "ifb table", s, "table netdev bgprouter_ifb_", `type filter hook ingress device "eth0" priority -5`,
		"meta protocol ip tcp dport 22 goto", `meta priority set 4246:110 fwd to "ifb-eth0"`)
	if strings.Contains(s, "counter") || strings.Contains(s, "nfproto") {
		t.Errorf("the queue table counts or uses nfproto:\n%s", s)
	}
	if n := qosIFBName("enp0s31f6.4094"); len(n) > 15 || n == qosIFBName("enp0s31f6.4093") {
		t.Errorf("name %q", n)
	}
	// one queue: nothing to choose
	c = qosCfg(t, "policy-map P\n class class-default\n  shape average 1000000\ninterface eth0\n service-policy input P\n")
	if s, err := qosIFBScript(c, qosTargets(c)["ifb-eth0"], nil); err != nil || strings.Contains(s, "jump") || !strings.Contains(s, "accept;\n    fwd to \"ifb-eth0\"") {
		t.Errorf("%q %v", s, err)
	}
	// a tagged frame still has its tag on the port's ifb, not on a subinterface's
	c = qosCfg(t, qosMoreIfaces+"class-map V\n match vlan 20\n match cos 5\npolicy-map P\n class V\n  priority 100\n class class-default\n  fair-queue\ninterface eth1\n service-policy input P\ninterface eth1.20\n service-policy input P\n")
	tg = qosTargets(c)
	if s, err = qosIFBScript(c, tg["ifb-eth1"], nil); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "port", s, "vlan id { 20 } vlan pcp { 5 } goto")
	if s, err = qosIFBScript(c, tg["ifb-eth1.20"], nil); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "subinterface", s, "meta priority 4245:60 goto")
}

func TestQoSVLANMaps(t *testing.T) {
	c := qosCfg(t, qosMoreIfaces+qosMoreText)
	m := qosVLANMaps(c)
	if len(m) != 2 || !m["eth1.20"].Ingress || !m["eth1.30"].Ingress || len(m["eth1.20"].Egress) != 1 {
		t.Fatalf("maps %v", m)
	}
	for k, cos := range m["eth1.20"].Egress { // the class's own queue carries it
		if k>>16 != qosMajor || cos != 1 {
			t.Errorf("egress %x:%x -> %d", k>>16, k&0xffff, cos)
		}
	}
	var links []qosVLANLink
	if err := json.Unmarshal([]byte(`[
	 {"ifname":"eth1.20","linkinfo":{"info_data":{"ingress_qos":[{"from":3,"to":9}],"egress_qos":[{"from":2,"to":2}]}}},
	 {"ifname":"eth7.5","linkinfo":{"info_data":{"ingress_qos":[{"from":1,"to":1111818272},{"from":2,"to":7}],"egress_qos":[{"from":1111752720,"to":4},{"from":1,"to":1}]}}}]`), &links); err != nil {
		t.Fatal(err)
	}
	links[1].Info.Data.Ingress[0].To = qosTagValue(qosMajorPCP, 2)
	links[1].Info.Data.Egress[0].From = qosTagValue(qosMajorCoS, 5)
	got := planQoSVLAN(links, map[string]*qosVLANMap{"eth1.20": m["eth1.20"]})
	if len(got) != 2 {
		t.Fatalf("plan %v", got)
	}
	a, b := strings.Join(got[0], " "), strings.Join(got[1], " ")
	if !strings.Contains(a, fmt.Sprintf("ingress-qos-map 0:%d 1:", qosTagValue(qosMajorPCP, 1))) || !strings.Contains(a, "egress-qos-map 1111") {
		t.Errorf("wanted maps: %s", a)
	}
	// only what is ours is taken back
	if want := fmt.Sprintf("link set dev eth7.5 type vlan ingress-qos-map 1:0 egress-qos-map %d:0", qosTagValue(qosMajorCoS, 5)); b != want {
		t.Errorf("cleanup\n got %s\nwant %s", b, want)
	}
	if qosNoTag(c, c.QoS.policyMap("CORE"), qosDirIn, "eth1") != "" || !strings.Contains(qosNoTag(c, c.QoS.policyMap("CORE"), qosDirIn, "eth0"), "no VLAN tag") {
		t.Error("qosNoTag")
	}
}

// ---------------------------------------------------------------- input queues

// fakeIFB is the kernel's ifb devices and redirects.
type fakeIFB struct {
	*fakeTC
	links map[string]string // ifb -> alias
	redir map[string]string // interface -> ifb, by tc
	fwd   map[string]string // the same, by nftables
	log   []string
	noFwd bool   // the kernel has no nftables fwd
	deny  string // an "ip" or "tc" command with this text fails
}

func (f *fakeIFB) install(t *testing.T) {
	f.fakeTC.install(t)
	ip, exists, tc, load, sel := qosIPRun, qosDevExists, qosTCRun, qosNftLoad, qosNftSelect
	t.Cleanup(func() { qosIPRun, qosDevExists, qosNftSelect = ip, exists, sel }) // the others: fakeTC
	f.fwd = map[string]string{}
	qosNftSelect = func(iface string) string {
		if f.fwd[iface] == "" {
			return ""
		}
		return "type filter hook ingress device " + nftQuote(iface)
	}
	fwdRE := regexp.MustCompile(`hook ingress device "([^"]+)"[^}]*?(?:fwd to|jump)`)
	qosDevExists = func(dev string) bool { return strings.HasPrefix(dev, "eth") || f.links[dev] != "" }
	qosNftLoad = func(s string) error {
		if strings.Contains(s, "table netdev") {
			if m := fwdRE.FindStringSubmatch(s); m == nil {
				for iface := range f.links {
					if iface = strings.TrimPrefix(iface, "ifb-"); strings.Contains(s, qosIFBTable(iface)) {
						f.log = append(f.log, "nft-off "+iface)
						delete(f.fwd, iface)
					}
				}
			} else if f.noFwd {
				return errors.New("no fwd here")
			} else {
				if qosIFBName(m[1]) != "ifb-"+m[1] || f.links["ifb-"+m[1]] == "" || f.roots["ifb-"+m[1]] == "" {
					t.Errorf("packets of %s are sent to a device without queues", m[1])
				}
				f.log = append(f.log, "nft-on "+m[1])
				f.fwd[m[1]] = "ifb-" + m[1]
			}
		}
		return load(s)
	}
	qosIPRun = func(args ...string) ([]byte, error) {
		s := strings.Join(args, " ")
		if f.deny != "" && strings.Contains(s, f.deny) {
			return nil, errors.New("denied")
		}
		switch {
		case s == "-d -j link show type ifb":
			var ls []qosIFBLink
			for n, a := range f.links {
				ls = append(ls, qosIFBLink{n, a})
			}
			return json.Marshal(ls)
		case strings.HasPrefix(s, "link add"):
			f.links[args[3]] = "-"
		case strings.HasPrefix(s, "link set") && args[4] == "alias":
			f.links[args[3]] = args[5]
		case strings.HasPrefix(s, "link del"):
			if i := strings.TrimPrefix(args[3], "ifb-"); f.fwd[i] != "" || f.redir[i] != "" {
				t.Errorf("%s is removed while packets of %s go there", args[3], i)
			}
			f.log = append(f.log, "del "+args[3])
			delete(f.links, args[3])
			delete(f.roots, args[3])
		}
		return nil, nil
	}
	qosTCRun = func(args ...string) ([]byte, error) {
		s := strings.Join(args, " ")
		if f.deny != "" && strings.Contains(s, f.deny) {
			return nil, errors.New("denied")
		}
		switch {
		case strings.HasPrefix(s, "filter show"):
			if d := f.redir[args[3]]; d != "" {
				return []byte("action order 1: mirred (Egress Redirect to device " + d + ") stolen"), nil
			}
			return nil, nil
		case strings.HasPrefix(s, "filter add"):
			f.log = append(f.log, "redirect "+args[3])
			f.redir[args[3]] = args[len(args)-1]
			return nil, nil
		case strings.HasPrefix(s, "filter del"):
			f.log = append(f.log, "unredirect "+args[3])
			delete(f.redir, args[3])
			return nil, nil
		case strings.HasPrefix(s, "qdisc add"):
			return nil, nil
		case strings.HasPrefix(s, "qdisc del dev ifb-"):
			if i := strings.TrimPrefix(args[3], "ifb-"); f.fwd[i] != "" || f.redir[i] != "" {
				t.Errorf("the queues of %s are removed while its packets go there", i)
			}
			f.log = append(f.log, "del-root "+args[3])
		}
		return tc(args...)
	}
}

func TestQoSIngressRuntime(t *testing.T) {
	f := &fakeIFB{fakeTC: &fakeTC{roots: map[string]string{"ifb-eth9": qosHandle}},
		links: map[string]string{"ifb-eth9": qosIFBAlias + "eth9", "ifb0": "someone's"}, redir: map[string]string{"eth9": "ifb-eth9"}}
	f.install(t)
	r := &Router{st: newUnitState()}
	text := qosMoreIfaces + "class-map match-any SSH\n match access-group name SSH\npolicy-map KIDS\n class SSH\n  priority 1000\n class class-default\n  fair-queue\npolicy-map DOWN\n class class-default\n  shape average 20000000\n  service-policy KIDS\ninterface eth0\n service-policy input DOWN\n"
	c := qosCfg(t, text)
	if err := r.startQoS(c); err != nil {
		t.Fatal(err)
	}
	// a crashed run's detour goes, what sends packets first; ours is built, that last
	if want := []string{"nft-off eth9", "unredirect eth9", "del ifb-eth9", "nft-on eth0", "unredirect eth0"}; !slices.Equal(f.log, want) {
		t.Errorf("order %v, want %v", f.log, want)
	}
	if f.fwd["eth0"] != "ifb-eth0" || f.roots["ifb-eth0"] != "4246:" || f.links["ifb0"] == "" || f.links["ifb-eth9"] != "" {
		t.Errorf("state %v %v %v", f.fwd, f.roots, f.links)
	}
	rep := r.qos.report(c)
	if v := rep.Interfaces[0]; v.Direction != "input" || v.Queues != "htb" || v.Rate != 20000000 || v.Problem != "" || len(v.Notes) != 0 || v.Classes[1].Queue == nil || v.Classes[1].Queue.ClassID != "4246:110" {
		t.Errorf("report %+v", v)
	}
	// another rate changes the class and nothing else
	f.log, f.batches = nil, nil
	if err := r.startQoS(qosCfg(t, strings.Replace(text, "20000000", "25000000", 1))); err != nil {
		t.Fatal(err)
	}
	if len(f.log) != 0 || len(f.batches) != 1 || !strings.Contains(strings.Join(f.batches[0], "\n"), "class replace dev ifb-eth0") {
		t.Errorf("another rate: %v %v", f.log, f.batches)
	}
	// without the child policy: the packets pass by the queues while those are made again
	f.log = nil
	if err := r.startQoS(qosCfg(t, strings.Replace(text, "  service-policy KIDS\n", "", 1))); err != nil {
		t.Fatal(err)
	}
	if want := []string{"nft-off eth0", "unredirect eth0", "del-root ifb-eth0", "nft-on eth0", "unredirect eth0"}; !slices.Equal(f.log, want) {
		t.Errorf("other queues: %v, want %v", f.log, want)
	}
	if err := r.startQoS(c); err != nil {
		t.Fatal(err)
	}
	// nothing missing: nothing done
	f.log = nil
	restore := func() {
		r.qos.mu.Lock()
		defer r.qos.mu.Unlock()
		r.qos.restore(c)
	}
	if restore(); len(f.log) != 0 {
		t.Errorf("restore did %v", f.log)
	}
	// the interface was recreated: the chain went with it
	delete(f.fwd, "eth0")
	if restore(); f.fwd["eth0"] != "ifb-eth0" {
		t.Error("the chain was not put back")
	}
	// a kernel without fwd: one queue for all, and "show" says so
	f.noFwd = true
	delete(f.fwd, "eth0")
	restore()
	restore()
	v := r.qos.report(c).Interfaces[0]
	if f.redir["eth0"] != "ifb-eth0" || v.Problem != "" || v.Rate != 20000000 || len(v.Notes) != 1 || !strings.Contains(v.Notes[0], "queue of class-default") {
		t.Errorf("without fwd: %v %+v", f.redir, v)
	}
	// ... but never past the access lists of a port's hosts
	guarded := qosCfg(t, text+"dot1x system-auth-control\ninterface eth0\n authentication port-control auto\n mab\n")
	r.qos.mu.Lock()
	r.qos.restore(guarded)
	r.qos.mu.Unlock()
	if v := r.qos.report(guarded).Interfaces[0]; f.redir["eth0"] != "" || f.links["ifb-eth0"] != "" || !strings.Contains(v.Problem, "access control need") {
		t.Errorf("without fwd on a controlled port: %v %v %+v", f.redir, f.links, v)
	}
	f.noFwd = false
	if restore(); f.redir["eth0"] != "" || f.fwd["eth0"] == "" || len(r.qos.report(c).Interfaces[0].Notes) != 0 {
		t.Errorf("fwd is back: %v %v", f.redir, f.fwd)
	}
	// queues that cannot be built leave the port alone
	f.fail = "ifb-eth0"
	c2 := qosCfg(t, strings.Replace(text, "20000000", "30000000", 1))
	if err := r.startQoS(c2); err != nil {
		t.Fatal(err)
	}
	if f.fwd["eth0"] != "" || f.links["ifb-eth0"] != "" || r.qos.errs["ifb-eth0"] == "" {
		t.Errorf("after a failure: %v %v %v", f.fwd, f.links, r.qos.errs)
	}
	f.fail, f.deny, f.noFwd = "", "mirred", true
	if err := r.startQoS(c2); err != nil {
		t.Fatal(err)
	}
	if f.links["ifb-eth0"] != "" || r.qos.errs["ifb-eth0"] == "" {
		t.Errorf("without any way to the queues: %v %v", f.links, r.qos.errs)
	}
	f.deny, f.noFwd = "", false
	if err := r.startQoS(c2); err != nil || f.fwd["eth0"] == "" || r.qos.errs["ifb-eth0"] != "" {
		t.Fatalf("not repaired: %v %v", err, r.qos.errs)
	}
	r.stopUnit("qos")
	if f.fwd["eth0"] != "" || f.links["ifb-eth0"] != "" || f.links["ifb0"] == "" {
		t.Errorf("after stop: %v %v", f.fwd, f.links)
	}
}

// Whatever filters on a port's ingress hook must run before the tables that take packets
// away from it, whichever was loaded first: so no two have the same priority.
func TestIngressHookOrder(t *testing.T) {
	re := regexp.MustCompile(`hook ingress [^;]*priority (-?\d+|filter);`)
	prio := func(name, script string) int {
		m := re.FindStringSubmatch(script)
		if m == nil {
			t.Fatalf("%s has no ingress hook:\n%s", name, script)
		}
		if m[1] == "filter" {
			return 0
		}
		return atoiSigned(m[1])
	}
	c := qosCfg(t, "policy-map IN\n class class-default\n  shape average 1000000\npolicy-map POL\n class class-default\n  police cir 1000000\ninterface eth0\n service-policy input IN\n")
	queues, err := qosIFBScript(c, qosTargets(c)["ifb-eth0"], nil)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := sessBuild(sessPolicies(c), userSpeed{In: speedHalf{Policy: "POL"}}, "ppp0", 3)
	if err != nil {
		t.Fatal(err)
	}
	order := []struct {
		name string
		prio int
	}{
		{"sessions", prio("sessions", sess.Nft)},
		{"802.1X", prio("802.1X", dot1xACLScript([]dot1xACLHost{{Port: "eth0"}}, nil))},
		{"queues", prio("queues", queues)},
		{"flowtable", 0},
	}
	for i := 1; i < len(order); i++ {
		if order[i-1].prio >= order[i].prio {
			t.Errorf("%s (%d) is not before %s (%d)", order[i-1].name, order[i-1].prio, order[i].name, order[i].prio)
		}
	}
	// a new table on this hook belongs into the list above
	known := map[string]bool{"qos_ingress.go": true, "qos_session.go": true, "dot1x_acl.go": true, "subscriber.go": true, "fwaccel.go": true}
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || known[f] {
			continue
		}
		if b, _ := os.ReadFile(f); strings.Contains(string(b), "hook ingress device") || strings.Contains(string(b), "hook ingress priority") {
			t.Errorf("%s has a chain on the ingress hook: give it a priority before the queues for received packets", f)
		}
	}
}

func atoiSigned(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// ---------------------------------------------------------------- control plane

func TestCoPPGuardSets(t *testing.T) {
	saved, sources := coppTCPSessions, coppPeerSources
	t.Cleanup(func() { coppTCPSessions, coppPeerSources = saved, sources })
	ap := netip.MustParseAddrPort
	coppTCPSessions = func() []coppTCP {
		return []coppTCP{{ap("192.0.2.1:179"), ap("192.0.2.2:41000")}, {ap("[2001:db8::1]:35000"), ap("[2001:db8::2]:179")},
			{ap("[::ffff:192.0.2.1]:179"), ap("[::ffff:192.0.2.9]:41001")}, {ap("[fe80::1%eth0]:179"), ap("[fe80::2%eth0]:4000")},
			{ap("192.0.2.1:22"), ap("198.51.100.7:50000")}}
	}
	coppPeerSources = []func(*Router) []coppPeer{func(*Router) []coppPeer {
		return []coppPeer{{addr: netip.MustParseAddr("192.0.2.3"), proto: 89}, {addr: netip.MustParseAddr("fe80::3%eth0"), port: 3784}, {}}
	}}
	r := &Router{st: newUnitState()}
	got, whole := r.coppElements(false)
	want := []string{
		"cp_ip4 192.0.2.3 . 89",
		"cp_tcp4 192.0.2.2 . 41000 . 192.0.2.1 . 179",
		"cp_tcp4 192.0.2.9 . 41001 . 192.0.2.1 . 179",
		"cp_tcp6 2001:db8::2 . 179 . 2001:db8::1 . 35000",
		"cp_tcp6 fe80::2 . 4000 . fe80::1 . 179",
		"cp_udp6 fe80::3 . 3784"}
	if !whole || !slices.Equal(sortedKeys(got), want) {
		t.Fatalf("elements %q", sortedKeys(got))
	}
	// a change is being applied: the sessions are read, the neighbors stay
	r.stateMu.Lock()
	part, whole := r.coppElements(false)
	r.stateMu.Unlock()
	if whole || len(part) != 4 {
		t.Errorf("while locked: %v %v", whole, part)
	}
	var loads []string
	load := qosNftLoad
	t.Cleanup(func() { qosNftLoad = load })
	qosNftLoad = func(s string) error { loads = append(loads, s); return nil }
	rt := &qosRuntime{guard: got}
	delete(part, "cp_tcp4 192.0.2.2 . 41000 . 192.0.2.1 . 179")
	if err := rt.setGuard(part, false); err != nil {
		t.Fatal(err)
	}
	if len(loads) != 1 || loads[0] != "delete element inet bgprouter_qos cp_tcp4 { 192.0.2.2 . 41000 . 192.0.2.1 . 179 }\n" || !rt.guard["cp_ip4 192.0.2.3 . 89"] {
		t.Errorf("loads %q guard %v", loads, rt.guard)
	}
	if err := rt.setGuard(map[string]bool{}, true); err != nil || strings.Count(loads[1], "delete element") != 5 || len(rt.guard) != 0 {
		t.Errorf("empty: %v %q", err, loads)
	}
}

func TestCoPPShow(t *testing.T) {
	c := qosCfg(t, qosMoreIfaces+qosMoreText)
	c.VPP = &VPPConfig{}
	rep := qosReport{ControlPlane: coppReport(c, parseQoSCounters(`
 counter packets 60 bytes 6000 accept comment "qos|cp|control-plane|sessions|classified"
 counter packets 30 bytes 3000 accept comment "qos|cp|control-plane|sessions|classified"
 counter packets 0 bytes 0 accept comment "qos|cp|control-plane|sessions|classified"
 counter packets 12 bytes 720 comment "qos|cp|control-plane|SSH|classified"
 limit rate over 100/second burst 20 packets counter packets 5 bytes 300 goto x comment "qos|cp|control-plane|SSH|exceeded"
 limit rate over 2000/second burst 500 packets counter packets 4 bytes 240 goto x comment "qos|cp|control-plane|class-default|violated"`))}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/qos", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(rep) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := &strings.Builder{}
	cc := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out}
	got := cliRun(t, cc, out, "show policy-map control-plane")
	wantLines(t, got, " Control Plane", "established BGP, LDP and MSDP sessions: 90 packets, 9000 bytes", "Service-policy input: COPP",
		"Class-map: SSH (match-any)", "12 packets, 720 bytes", "cir 100 pps, bc 20 packets", "exceeded 5 packets, 300 bytes; actions:",
		"pir 2000 pps, be 500 packets", "violated 4 packets, 240 bytes; actions:", "policed by the kernel")
}

// The policy that docs/qos.md recommends must load, with the class for tunnels too.
func TestCoPPDocumentedPolicy(t *testing.T) {
	b, err := os.ReadFile("docs/qos.md")
	if os.IsNotExist(err) {
		t.Skip("docs are not in the image build")
	}
	if err != nil {
		t.Fatal(err)
	}
	_, s, ok := strings.Cut(string(b), "The recommended policy:\n\n```\n")
	policy, rest, ok2 := strings.Cut(s, "```\n")
	_, s, ok3 := strings.Cut(rest, "  ```\n")
	tunnels, _, ok4 := strings.Cut(s, "  ```\n")
	if !ok || !ok2 || !ok3 || !ok4 {
		t.Fatal("the recommended policy is not where it was")
	}
	c := qosCfg(t, qosMoreIfaces+policy+strings.ReplaceAll("\n"+tunnels, "\n  ", "\n"))
	pm := c.QoS.policyMap(c.QoS.ControlPlane)
	if pm == nil || len(pm.Classes) != 3 || pm.Classes[2].Class != "CP-TUNNELS" || pm.Classes[2].Police != nil || pm.Default == nil {
		t.Fatalf("policy %+v", pm)
	}
	script, err := qosNftScript(c)
	if err != nil || !strings.Contains(script, "tcp dport 179") || !strings.Contains(script, "udp dport 4500") {
		t.Errorf("%v\n%s", err, script)
	}
}

// The routing neighbors of every instance are kept out of the policy: OSPFv3's IPv4 address
// family and multicast in VRFs run beside the default ones.
func TestCoPPPeersOfEveryInstance(t *testing.T) {
	o6 := func(addr string) *OSPF6 {
		return &OSPF6{ifaces: []*ospf6Iface{{nbrs: map[uint32]*ospf6Nbr{1: {addr: netip.MustParseAddr(addr), state: nbrTwoWay}}}}}
	}
	pim := func(addr string) *PIM {
		return &PIM{ifaces: []*pimIface{{nbrs: map[netip.Addr]*pimNbr{netip.MustParseAddr(addr): {}}}}}
	}
	babel := func(addr string) *Babel { // and one neighbor that does not hear us
		return &Babel{ifs: map[string]*babelIf{"eth0": {nbrs: map[netip.Addr]*babelNbr{netip.MustParseAddr(addr): {cost: 96}, netip.MustParseAddr("fe80::bad"): {cost: babelInfinity}}}}}
	}
	r := &Router{st: newUnitState(), ospf6: o6("fe80::1"), ospf6v4: o6("fe80::2"), babel: babel("fe80::5"),
		vrfIGPs: map[string]*vrfIGP{"red": {ospf6: o6("fe80::3"), ospf6v4: o6("fe80::4"), babel: babel("fe80::6")}},
		pims:    pimRunning{"": pim("192.0.2.1"), "red": pim("192.0.2.2")}}
	h := &hsrpRun{st: HSRPStatus{Active: &HSRPPeerStatus{Address: "192.0.2.3"}, Standby: &HSRPPeerStatus{Address: "192.0.2.9", Local: true}}}
	h.cfg.Store(&hsrpSpec{})
	h.m = &hsrpManager{groups: map[string]*hsrpRun{"a": h}}
	r.haState().hsrp = h.m
	saved := coppTCPSessions
	t.Cleanup(func() { coppTCPSessions = saved })
	coppTCPSessions = func() []coppTCP { return nil }
	got, _ := r.coppElements(false)
	want := []string{"cp_ip4 192.0.2.1 . 103", "cp_ip4 192.0.2.2 . 103", "cp_ip6 fe80::1 . 89", "cp_ip6 fe80::2 . 89", "cp_ip6 fe80::3 . 89", "cp_ip6 fe80::4 . 89", "cp_udp4 192.0.2.3 . 1985", "cp_udp6 fe80::5 . 6696", "cp_udp6 fe80::6 . 6696"}
	if !slices.Equal(sortedKeys(got), want) {
		t.Errorf("elements %q", sortedKeys(got))
	}
}

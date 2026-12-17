package main

import (
	"context"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestFlowSpecLive(t *testing.T) {
	t.Parallel()
	port := freePort(t, "127.0.0.2")
	mk := func(local, peer string, asn, remote uint32, passive bool) *BGP {
		n := NeighborConfig{Address: peer, LocalAddress: local, RemoteAS: remote, Passive: passive, Port: port, Families: []string{"ipv4-flowspec", "ipv6-flowspec"}, FlowAccept: []string{"192.0.2.0/24", "2001:db8::/32"}}
		c := &BGPConfig{ASN: asn, HoldTime: 9, ConnectRetry: 1, Neighbors: []NeighborConfig{n}, Listen: local + ":" + strconv.Itoa(port)}
		if !passive {
			c.FlowRules = []string{"192.0.2.1/32,6,443", "2001:db8:123::/48,17,53"}
		}
		b, err := newBGP(c, ip(local), newMainRIB(nil))
		if err != nil {
			t.Fatal(err)
		}
		b.log = discardLogger()
		return b
	}
	a, b := mk("127.0.0.1", "127.0.0.2", 65001, 65002, false), mk("127.0.0.2", "127.0.0.1", 65002, 65001, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Run(ctx)
	go a.Run(ctx)

	waitFor(t, 12*time.Second, "both FlowSpec rules", func() bool { return len(b.flowSnapshot()) == 2 })
	n, _ := localFlow("192.0.2.1/32,6,443")
	a.mu.Lock()
	a.removePath(n, nil)
	a.mu.Unlock()
	waitFor(t, 6*time.Second, "withdrawal", func() bool { return len(b.flowSnapshot()) == 1 })
}
func TestFlowSpecIOS(t *testing.T) {
	c, e := parseIOS(`router-id 1.1.1.1
router bgp 65000
 bgp flowspec interface eth1
 bgp flowspec discard 192.0.2.0/24,17,53
 neighbor 10.0.0.2 remote-as 65000
 neighbor 10.0.0.2 flowspec-accept 2001:db8::/32
 address-family ipv4 flowspec
  neighbor 10.0.0.2 activate
 exit-address-family
 address-family ipv6 flowspec
  neighbor 10.0.0.2 activate
 exit-address-family
end
`)
	if e != nil {
		t.Fatal(e)
	}
	s := renderIOS(c)
	d, e := parseIOS(s)
	if e != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(s, e)
	}
}

func flowFrames(t *testing.T) ([]byte, [][]byte) {
	t.Helper()
	var rules []flowRule
	for _, text := range []string{"192.0.2.0/25,17,53", "2001:db8:1::/48,6,443"} {
		n, e := localFlow(text)
		if e != nil {
			t.Fatal(e)
		}
		r, e := parseFlow(n)
		if e != nil {
			t.Fatal(e)
		}
		rules = append(rules, r)
	}
	code, e := flowProgram(rules)
	if e != nil {
		t.Fatal(e)
	}
	v4, v6 := make([]byte, 74), make([]byte, 74)
	v4[12], v4[14], v4[17], v4[23], v4[30], v4[32], v4[37] = 8, 0x45, 60, 17, 192, 2, 53
	v6[12], v6[13], v6[14], v6[19], v6[20], v6[56], v6[57] = 0x86, 0xdd, 0x60, 20, 6, 1, 187
	copy(v6[38:], ip("2001:db8:1::1").AsSlice())
	return code, [][]byte{v4, v6}
}
func TestFlowSpecBPF(t *testing.T) {
	code, frames := flowFrames(t)
	vm := new(bpfVM)
	for i, fr := range frames {
		check := func(frame []byte, drop bool) {
			t.Helper()
			o, e := vm.runProg(code, vmRun{tc: true, frame: frame})
			if e != nil || (o.verdict == tcActShot) != drop {
				t.Fatalf("frame %d drop %t got %d: %v", i, drop, o.verdict, e)
			}
		}
		check(fr, true)
		check(fr[:28], false)
		off := []int{37, 57}[i]
		fr[off]++
		check(fr, false)
		fr[off]--
		off = []int{33, 43}[i]
		fr[off] ^= 128
		check(fr, false)
	}
}
func TestFlowSpecSafety(t *testing.T) {
	s := &session{peer: &Peer{cfg: NeighborConfig{FlowAccept: []string{"192.0.2.0/24"}}}}
	a := &pathAttrs{ExtCommunities: []uint64{flowDiscard}}
	n, _ := localFlow("192.0.2.0/23")
	if acceptsFlow(s, n, a) {
		t.Fatal("scope escape")
	}
	n, _ = localFlow("192.0.2.0/24,6,443")
	if !acceptsFlow(s, n, a) || acceptsFlow(s, n, &pathAttrs{ExtCommunities: []uint64{flowDiscard + 1}}) {
		t.Fatal("action")
	}
	n.Flow += string([]byte{13, 0x81, 1})
	if acceptsFlow(s, n, a) {
		t.Fatal("ignored component")
	}
	for _, b := range [][]byte{{0}, {0xf0}, {0xff, 0xff}, {3, 1}} {
		if _, e := decodeFlows(famFlow4, b); e == nil {
			t.Fatal(b)
		}
	}
}

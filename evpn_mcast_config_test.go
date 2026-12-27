package main

import (
	"strings"
	"testing"
)

const mcastTestLines = "  multicast advertise enable\n  multicast router interface eth1\n  multicast leave-sync-delay 0\n  multicast group-limit 100\n"

func TestIOSEVPNMcast(t *testing.T) {
	base := strings.Replace(irbTestConfig, "  suppress-arp\n", "", 1)
	c, err := parseIOS(strings.Replace(base, " vni 10100\n", " vni 10100\n"+mcastTestLines, 1))
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	wantLines(t, text, strings.Split(strings.TrimSuffix(strings.ReplaceAll(mcastTestLines, "\n  ", "\n "), "\n"), "\n")...)
	d, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := mhJSON(c), mhJSON(d); a != b {
		t.Errorf("round trip:\n%s\n%s", a, b)
	}
	p := planMcast(c)
	if v, ok := p[10100]; len(p) != 1 || !ok || v.Delay != 0 || v.Limit != 100 || len(v.Routers) != 1 {
		t.Errorf("plan %+v", p)
	}
	// nothing by itself, and an old configuration has none of it
	old, err := parseIOS(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(planMcast(old)) != 0 || old.hasEVPNMcast() || strings.Contains(renderIOS(old), "multicast") || strings.Contains(mhJSON(old), "multicast") {
		t.Error("the feature is on without a line")
	}
	off, _ := parseIOS(strings.Replace(base, " vni 10100\n", " vni 10100\n  multicast advertise disable\n  multicast group-limit 100\n", 1))
	if off == nil || len(planMcast(off)) != 0 {
		t.Error("disable")
	}
	for _, l := range []string{"multicast leave-sync-delay 21", "multicast group-limit 0", "multicast advertise maybe"} {
		if _, err := parseIOS(strings.Replace(base, " vni 10100\n", " vni 10100\n  "+l+"\n", 1)); err == nil {
			t.Errorf("%q accepted", l)
		}
	}
}

func TestVPPEVPNMcastReason(t *testing.T) {
	c := evpnVPPConfig(t)
	if on, why := vppEVPN(c); !on {
		t.Skip(why)
	}
	c.EVPN.VNIs[0].Multicast = &EVPNMulticast{GroupLimit: 5}
	if on, _ := vppEVPN(c); !on {
		t.Error("a line without effect moves EVPN to the kernel")
	}
	c.EVPN.VNIs[0].Multicast.Advertise = "enable"
	if on, why := vppEVPN(c); on || !strings.Contains(why, "selective multicast") {
		t.Errorf("%v %q", on, why)
	}
}

func TestCLIEVPNMcast(t *testing.T) {
	r := newMcRig(t, 1)
	r.addHosts()
	r.run(45e9)
	r.join(r.host("three"), "239.1.1.1", anySource())
	r.join(r.host("both"), "232.1.1.2", from("198.51.100.2"))
	r.run(2e9)
	st := r.nodes["10.0.0.1"].e.mcast.status()
	var out strings.Builder
	c := &cliCtx{out: &out}
	c.printEVPNMcast(st, 0, true)
	t.Log(out.String())
	wantLines(t, out.String(), "VNI 10100, bridge br10100: selective", "IGMP and MLD proxy announced: yes", "everything: no proxy")
	for _, want := range []string{"239.1.1.1", "232.1.1.2", "198.51.100.2", "10.0.0.3"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %s", want)
		}
	}
	if n := r.nodes["10.0.0.3"].e.mcast.clear(0); n != 1 {
		t.Errorf("%d groups cleared", n)
	}
	r.run(45e9)
	r.check("after a clear", true)
}

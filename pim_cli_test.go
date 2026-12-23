package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCLIShowPIM(t *testing.T) {
	_, c, out := newFakeRouter(t)
	wantLines(t, cliRun(t, c, out, "show ip pim neighbor"), "Neighbor Address", "10.0.0.2", "eth0", "00:05:00/00:01:30", "1 / DR")
	wantLines(t, cliRun(t, c, out, "show ip pim interface"), "10.0.0.1", "DR Address", "v2/S")
	wantLines(t, cliRun(t, c, out, "show ip pim rp mapping"), "Group(s) 224.0.0.0/4, Static", "RP 10.9.9.9", "SSM range 232.0.0.0/8")
	wantLines(t, cliRun(t, c, out, "show ip mroute"), "(*, 239.1.1.1), 00:00:00/stopped, RP 10.9.9.9, flags: S", "Incoming interface: eth1, RPF nbr 10.1.1.2",
		"(10.5.5.5, 239.1.1.1), 00:01:00/stopped, flags: T, 42 packets", "Outgoing interface list:", "    eth0")
	wantLines(t, cliRun(t, c, out, "show ip igmp groups"), "239.1.1.1", "EXCLUDE", "v2")
	wantLines(t, cliRun(t, c, out, "show ip igmp interface"), "10.0.0.1", "v3")
	wantLines(t, cliRun(t, c, out, "sh ip pim nei"), "Neighbor Address")
}

const pimIOS = `hostname r1
router-id 1.1.1.1
ip routing
ip multicast-routing
ip pim rp-address 10.9.9.9
ip pim rp-address 10.8.8.8 group-list 239.0.0.0/8
ip pim ssm range 232.0.0.0/8
ip pim join-prune-interval 30
ip pim keep-alive-timer 120
!
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ip pim sparse-mode
 ip pim dr-priority 5
 ip pim query-interval 10
 ip igmp version 2
 ip igmp query-interval 60
!
interface eth1
 ip address 10.1.0.1 255.255.255.0
 ip pim sparse-mode
!
end
`

func TestPIMIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(pimIOS)
	if err != nil {
		t.Fatal(err)
	}
	p := c.PIM
	if p == nil || len(p.Interfaces) != 2 || len(p.RPs) != 2 || p.SSMRange != "232.0.0.0/8" || p.JoinPruneInterval != 30 || p.KeepaliveTime != 120 {
		t.Fatalf("%+v", p)
	}
	i := p.Interfaces[0]
	if i.Name != "eth0" || i.DRPriority == nil || *i.DRPriority != 5 || i.HelloInterval != 10 || i.IGMPVersion != 2 || i.QueryInterval != 60 {
		t.Errorf("%+v", i)
	}
	if p.RPs[1].Address != "10.8.8.8" || p.RPs[1].Group != "239.0.0.0/8" {
		t.Errorf("%+v", p.RPs)
	}
	out := renderIOS(c)
	for _, w := range []string{"ip multicast-routing", "ip pim rp-address 10.9.9.9", "ip pim rp-address 10.8.8.8 group-list 239.0.0.0/8",
		"ip pim ssm range 232.0.0.0/8", " ip pim sparse-mode", " ip pim dr-priority 5", " ip igmp version 2", " ip igmp query-interval 60"} {
		if !strings.Contains(out, w) {
			t.Errorf("render lacks %q:\n%s", w, out)
		}
	}
	c2, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if renderIOS(c2) != out {
		t.Errorf("not stable:\n%s\n---\n%s", out, renderIOS(c2))
	}
	// the JSON form round-trips as well
	if _, err := parseConfig(mustJSON(t, c)); err != nil {
		t.Error(err)
	}
	if _, err := parseIOS(strings.Replace(pimIOS, "ip igmp version 2", "ip igmp version 7", 1)); err == nil {
		t.Error("igmp version 7 accepted")
	}
	if _, err := parseIOS(strings.Replace(pimIOS, "rp-address 10.9.9.9", "rp-address 10.9.9", 1)); err == nil {
		t.Error("bad rp address accepted")
	}
}

func mustJSON(t *testing.T, c *Config) []byte {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

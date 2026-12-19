package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestOSPFDistanceIOS(t *testing.T) {
	c, e := parseIOS(`router-id 1.1.1.1
router ospf 1
 distance 100
 distance ospf intra-area 90 external 150
ipv6 router ospf 1
 distance ospf inter-area 115
end
`)
	if e != nil {
		t.Fatal(e)
	}
	if d := c.OSPF.DistanceOSPF; d == nil || *d != (OSPFDistance{IntraArea: 90, External: 150}) || c.OSPF6.DistanceOSPF.InterArea != 115 {
		t.Fatalf("%+v %+v", c.OSPF.DistanceOSPF, c.OSPF6.DistanceOSPF)
	}
	text := renderIOS(c)
	if !strings.Contains(text, " distance ospf intra-area 90 external 150\n") || !strings.Contains(text, " distance ospf inter-area 115\n") {
		t.Fatal(text)
	}
	if d, e := parseIOS(text); e != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(text, e)
	}
	o := c.OSPF.IGPOptions
	if o.routeDistance(true, false) != 90 || o.routeDistance(false, true) != 100 || o.routeDistance(false, false) != 150 {
		t.Fatal("route distances")
	}
	if (&IGPOptions{}).routeDistance(false, false) != distOSPF {
		t.Fatal("default")
	}
	if _, e := parseIOS("router-id 1.1.1.1\nrouter ospf 1\n distance ospf intra-area 256\nend\n"); e == nil {
		t.Fatal("256 accepted")
	}
}

func TestOSPFDistanceLab(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{Redistribute: []string{"static"}},
		labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "10.255.0.1/32", loop: true})
	cfg := OSPFConfig{}
	cfg.DistanceOSPF = &OSPFDistance{IntraArea: 90, External: 170}
	r2 := l.router("r2", "2.2.2.2", cfg, labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10})
	addStatic(r1, "172.16.0.0/16")
	if r := ospfWantRoute(t, r2, "172.16.0.0/16", 0); r.Distance != 170 {
		t.Fatal("external", r.Distance)
	}
	if r := ospfWantRoute(t, r2, "10.255.0.1/32", 0); r.Distance != 90 {
		t.Fatal("intra-area", r.Distance)
	}
}

func TestVRFBGPDistanceIOS(t *testing.T) {
	c, e := parseIOS(`router-id 10.0.0.1
vrf definition RED
 rd 65010:1
router bgp 65010
 distance bgp 30 190 200
 address-family ipv4 vrf RED
  neighbor 10.0.0.2 remote-as 65020
  distance bgp 25 180 220
 exit-address-family
end
`)
	if e != nil {
		t.Fatal(e)
	}
	if d := c.VRFs[0].BGP.Distance; d == nil || *d != (BGPDistance{25, 180, 220}) || c.BGP.Distance.External != 30 {
		t.Fatalf("%+v %+v", c.VRFs[0].BGP, c.BGP.Distance)
	}
	if d := c.vrfBGPConfig(&c.VRFs[0]).Distance; d == nil || d.External != 25 {
		t.Fatal("instance", d)
	}
	text := renderIOS(c)
	if !strings.Contains(text, "  distance bgp 25 180 220\n") {
		t.Fatal(text)
	}
	if d, e := parseIOS(text); e != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(text, e)
	}
}

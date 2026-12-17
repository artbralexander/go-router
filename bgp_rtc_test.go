package main

import (
	"context"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestRTCIOS(t *testing.T) {
	c, e := parseIOS(`router-id 1.1.1.1
router bgp 65001
 neighbor 10.40.0.2 remote-as 65007
 address-family rtfilter unicast
  neighbor 10.40.0.2 activate
  neighbor 10.40.0.2 default-originate
 exit-address-family
end
`)
	if e != nil {
		t.Fatal(e)
	}
	s := renderIOS(c)
	d, e := parseIOS(s)
	if !c.BGP.Neighbors[0].RTCDefault || e != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(s, e)
	}
}

func TestRTCWire(t *testing.T) {
	rt, _ := parseRouteTarget("65000:100")
	n := rtcNLRI(4200000000, rt)
	ns := []nlri{n, {Fam: famRTC, Prefix: netip.PrefixFrom(n.Prefix.Addr(), 73).Masked()}, {Fam: famRTC, Prefix: pfx("::/0")}}
	u, e := decodeUpdate(encodeMPUpdate(famRTC, peAttrs(), ns, nil, true, nil)[bgpHeaderLen:], true)
	if e != nil || u.MPReach == nil || !reflect.DeepEqual(ns, u.MPReach.NLRI) {
		t.Fatal(e, u)
	}
	for _, v := range [][]byte{{1, 0}, {31, 0, 0, 0, 0}, {97}, {96, 0}} {
		if _, e := decodeRTC(v); e == nil {
			t.Fatal(v)
		}
	}
	var f rtcFilter
	f.change(ns[1].Prefix, true)
	if !f.permits([]uint64{rt + 1}) || f.permits([]uint64{rt + (1 << 32)}) || f.permits(nil) {
		t.Fatal("partial match")
	}
	f.change(ns[2].Prefix, true)
	if !f.permits(nil) {
		t.Fatal("default")
	}
}

func TestRTCVPN(t *testing.T) {
	r := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}}, &PolicyConfig{})
	b, s := r.global, r.pe
	s.families[famRTC] = true
	b.sessionUp(s)
	p := pfx("192.168.1.0/24")
	r.v.bgp.addPath(r.ce, prefixNLRI(p), ceAttrs(), nil)
	r.m.drain()
	n := nlri{Fam: famVPNv4, RD: r.v.p.rd, Prefix: p}
	check := func(w bool) {
		t.Helper()
		if _, ok := s.adjOut[n]; ok != w {
			t.Fatal(s.adjOut)
		}
	}
	check(false)
	rt, _ := parseRouteTarget("65000:100")
	x, y := rtcNLRI(65001, rt), rtcNLRI(65002, rt)
	b.addPath(s, x, peAttrs(), nil)
	check(true)
	b.addPath(s, y, peAttrs(), nil)
	b.withdrawPath(s, x)
	check(true)
	b.withdrawPath(s, y)
	check(false)
	z := rtcNLRI(65000, rt)
	refs := map[uint64]bool{rt: true}
	b.rtcVRF(refs, 1)
	b.rtcVRF(refs, -1)
	if _, ok := s.adjOut[z]; !ok {
		t.Fatal("lost shared RT")
	}
	b.rtcVRF(refs, -1)
	if _, ok := s.adjOut[z]; ok {
		t.Fatal("stale RT")
	}
}
func TestRTCLive(t *testing.T) {
	t.Parallel()
	port := freePort(t, "127.0.0.2")
	mk := func(local, peer string, asn, remote uint32, passive bool) *BGP {
		n := NeighborConfig{Address: peer, LocalAddress: local, RemoteAS: remote, Passive: passive, Port: port, Families: []string{"rtfilter"}}
		c := &BGPConfig{ASN: asn, HoldTime: 9, ConnectRetry: 1, Neighbors: []NeighborConfig{n}, Listen: local + ":" + strconv.Itoa(port)}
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
	rt, _ := parseRouteTarget("65000:100")
	refs := map[uint64]bool{rt: true}
	a.rtcVRF(refs, 1)
	waitFor(t, 12*time.Second, "membership", func() bool { return len(b.RIBStatus()) == 1 })
	a.rtcVRF(refs, -1)
	waitFor(t, 5*time.Second, "withdraw", func() bool { return len(b.RIBStatus()) == 0 })
}

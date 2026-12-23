package main

import (
	"encoding/binary"
	"net"
	"reflect"
	"testing"
	"time"

	"io"
)

func TestRPKIPolicy(t *testing.T) {
	b, s, i := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.cfg.RPKICache = "127.0.0.1:3323"
	b.cfg.RejectInvalid = true
	b.sessions[s] = struct{}{}
	n := prefixNLRI(pfx("192.0.2.0/24"))
	b.addPath(s, n, ceAttrs(), nil)
	if b.RIBStatus()[0].Validation != "not-found" {
		t.Fatal("initial")
	}
	b.installROAs(roaTable{n.Prefix: {{65009, 24}}})
	if b.dests[n] != nil {
		t.Fatal("invalid retained")
	}
	b.installROAs(roaTable{n.Prefix: {{65009, 24}, {65002, 24}}})
	if b.RIBStatus()[0].Validation != "valid" {
		t.Fatal("valid missing")
	}
	b.installROAs(roaTable{pfx("192.0.0.0/16"): {{65002, 23}}})
	if b.dests[n] != nil {
		t.Fatal("length")
	}
	b.withdrawPath(s, n)
	b.installROAs(nil)
	if b.dests[n] != nil {
		t.Fatal("resurrected withdrawn route")
	}
	b.cfg.RequirePolicy = true
	b.addPath(s, n, ceAttrs(), nil)
	if b.dests[n] != nil {
		t.Fatal("missing import policy")
	}
	b.addPath(i, n, peAttrs(), nil)
	if b.dests[n] == nil || b.exportAttrs(s, b.dests[n].best) != nil {
		t.Fatal("missing export policy")
	}
	s.peer.cfg.DefaultOriginate = true
	b.defaultOriginate(s)
	if len(s.adjOut) > 0 {
		t.Fatal("default leak")
	}
	v := roaTable{pfx("2001:db8::/32"): {{0, 64}, {65002, 48}}}
	if v.validate(pfx("2001:db8:2::/48"), 65002) != "valid" || v.validate(pfx("2001:db8:2::/48"), 0) != "invalid" {
		t.Fatal("v6 or AS0")
	}
}

func TestRPKIConfig(t *testing.T) {
	c, e := parseIOS(`router-id 1.1.1.1
router bgp 65001
 bgp ebgp-requires-policy
 bgp rpki cache 127.0.0.1:3323
 bgp rpki reject-invalid
end
`)
	if e != nil {
		t.Fatal(e)
	}
	text := renderIOS(c)
	d, e := parseIOS(text)
	if e != nil || !reflect.DeepEqual(c, d) || !c.BGP.RejectInvalid || !c.BGP.RequirePolicy || c.BGP.RPKICache != "127.0.0.1:3323" {
		t.Fatal(text, e)
	}
}

func TestRPKIRTR(t *testing.T) {
	var s rtrState
	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	go func() {
		defer d.Close()
		for i := 0; i < 3; i++ {
			q, e := readRTR(d)
			if e != nil || i == 0 && q[1] != 2 || i > 0 && q[1] != 1 {
				return
			}
			p := []byte{1, 3, 0, 5, 0, 0, 0, 8, 1, 4, 0, 0, 0, 0, 0, 20, 1, 24, 24, 0, 192, 0, 2, 0, 0, 0, 0, 10}
			if i == 1 {
				p[16] = 0
			}
			if _, e = d.Write(p); e != nil || i == 2 {
				return
			}
			end := []byte{1, 7, 0, 5, 0, 0, 0, 24}
			for _, x := range []uint32{uint32(i + 1), 3600, 600, 7200} {
				end = binary.BigEndian.AppendUint32(end, x)
			}
			d.Write(end)
		}
	}()
	for i := 0; i < 2; i++ {
		if e := s.query(c, 1, i == 0); e != nil || s.count != 1-i || s.serial != uint32(i+1) {
			t.Fatal(s, e)
		}
	}
	if e := s.query(c, 1, false); e != io.EOF || s.count != 0 || len(s.table) != 0 {
		t.Fatal("partial batch committed", e)
	}
}

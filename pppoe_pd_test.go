package main

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestPPPoEPDConfig(t *testing.T) {
	cfg, err := parseIOS(`router-id 192.0.2.1
pppoe server eth1 192.0.2.1 192.0.2.2 2 ipv6 2001:db8:42::/56 pd 2001:db8:100::/48 56
pppoe client eth0 dial0 subscriber ipv6 default-route
interface dial0
 ipv6 dhcp client pd hint ::/56
!
interface lan0
 ipv6 address dhcp-pd subnet-id 7
 ipv6 nd ra
`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WAN.Mode != "pppoe" || cfg.WAN.pppParent != "eth0" || cfg.WAN.PDLength != 56 || cfg.WAN.PDLAN[0].SubnetID != 7 {
		t.Fatal(cfg.WAN)
	}
	p := cfg.PPPoE[0]
	if got := p.delegatedPrefix(1).String(); got != "2001:db8:100:100::/56" {
		t.Fatal(got)
	}
	text := renderIOS(cfg)
	back, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(cfg.PPPoE, back.PPPoE) || !reflect.DeepEqual(cfg.WAN, back.WAN) {
		t.Fatalf("%s: %v", text, err)
	}
	for _, pool := range []string{"2001:db8:42::/56", "2001:db8:123::/56", "2001:db8:123::1/48", "192.0.2.0/24", "fe80::/64"} {
		bad := p
		bad.PDPool = pool
		if err := validatePPPoE([]PPPoEConfig{bad}); err == nil {
			t.Errorf("accepted %s", pool)
		}
	}
}

func TestPPPoEPDLease(t *testing.T) {
	now := time.Unix(100, 0)
	var ops []bool
	l := pppPDLease{prefix: netip.MustParsePrefix("2001:db8:100::/56"), server: []byte{0, 3, 0, 1, 0, 1, 2, 3, 4, 5}, route: func(add bool) error { ops = append(ops, add); return nil }}
	c := dhcp6Client{duid: []byte{0, 3, 0, 1, 0, 1, 2, 3, 4, 6}, iaid: 7, hint: 56}
	ask := func(typ uint8) *dh6Msg {
		t.Helper()
		server := l.server
		if typ == dh6Solicit || typ == dh6Rebind {
			server = nil
		}
		msg := c.msg(typ, server, nil)
		got, err := l.reply(msg, now)
		if err != nil || got == nil || got.XID != msg.XID {
			t.Fatalf("type %d: %v %v", typ, got, err)
		}
		return got
	}
	short := c.msg(dh6Solicit, nil, nil)
	data := short.get(o6IAPD)
	data[14], data[15] = 0, 30
	if r, _ := l.reply(short, now); r != nil {
		t.Fatal("accepted truncated prefix hint")
	}
	if ask(dh6Solicit).Type != dh6Advertise || len(ops) != 0 {
		t.Fatal("solicit installed a route")
	}
	if r, _ := l.reply(c.msg(dh6Request, []byte("other"), nil), now); r != nil {
		t.Fatal("wrong server")
	}
	for _, typ := range []uint8{dh6Request, dh6Request, dh6Renew, dh6Rebind} {
		now = now.Add(time.Minute)
		r := ask(typ)
		ia, err := parseIAPD(r.get(o6IAPD))
		if err != nil || ia.Prefix != l.prefix || ia.IAID != 7 || ia.T1 != 15*time.Minute || ia.T2 != 24*time.Minute || ia.Valid != time.Hour || l.expires != now.Add(time.Hour) {
			t.Fatal(ia, err)
		}
	}
	c.iaid++
	if _, err := parseIAPD(ask(dh6Request).get(o6IAPD)); err == nil {
		t.Fatal("duplicate lease")
	}
	c.iaid--
	ask(dh6Release)
	ask(dh6Request)
	now = now.Add(time.Hour)
	ask(dh6Solicit)
	if !reflect.DeepEqual(ops, []bool{true, false, true, false}) {
		t.Fatal(ops)
	}
	l.route = func(bool) error { return errors.New("no route") }
	if r, err := l.reply(c.msg(dh6Request, l.server, nil), now); r != nil || err == nil || l.client != nil {
		t.Fatal("acknowledged an unrouted lease")
	}
}

// What a client asks beside its prefix gets an answer too: there are no single addresses.
func TestPPPoEPDNoAddresses(t *testing.T) {
	l := pppPDLease{prefix: netip.MustParsePrefix("2001:db8:100::/56"), server: []byte{0, 3, 0, 1, 0, 1, 2, 3, 4, 5}, route: func(bool) error { return nil }}
	c := dhcp6Client{duid: []byte{0, 3, 0, 1, 0, 1, 2, 3, 4, 6}, iaid: 7, hint: 56}
	for _, tc := range []struct {
		typ    uint8
		status byte
	}{{dh6Solicit, dh6StNoAddrsAvail}, {dh6Request, dh6StNoAddrsAvail}, {dh6Renew, dh6StNoBinding}, {dh6Rebind, dh6StNoBinding}, {dh6Release, dh6StNoBinding}} {
		server := l.server
		if tc.typ == dh6Solicit || tc.typ == dh6Rebind {
			server = nil
		}
		m := c.msg(tc.typ, server, nil)
		m.add(o6IANA, []byte{0, 0, 0, 9, 1, 1, 1, 1, 2, 2, 2, 2})
		m.add(o6IATA, []byte{0, 0, 0, 5})
		m.add(o6IANA, []byte{1, 2}) // broken: no answer
		r, err := l.reply(m, time.Unix(100, 0))
		if err != nil || r == nil {
			t.Fatal(tc.typ, r, err)
		}
		want := append([]byte{0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0}, 0, o6Status, 0, 2, 0, tc.status)
		if got := r.get(o6IANA); !bytes.Equal(got, want) {
			t.Errorf("type %d: IA_NA %x, not %x", tc.typ, got, want)
		}
		if got := r.get(o6IATA); !bytes.Equal(got, append([]byte{0, 0, 0, 5}, 0, o6Status, 0, 2, 0, tc.status)) {
			t.Errorf("type %d: IA_TA %x", tc.typ, got)
		}
		if tc.typ != dh6Release {
			if ia, err := parseIAPD(r.get(o6IAPD)); err != nil || ia.Prefix != l.prefix {
				t.Errorf("type %d: %+v %v", tc.typ, ia, err)
			}
		}
		n := 0
		for _, o := range r.Opts {
			if o.Code == o6IANA {
				n++
			}
		}
		if n != 1 {
			t.Errorf("type %d: %d IA_NA", tc.typ, n)
		}
	}
	{ // no more answers than a client can mean
		m := c.msg(dh6Solicit, nil, nil)
		for range 50 {
			m.add(o6IATA, []byte{0, 0, 0, 5})
		}
		if r, _ := l.reply(m, time.Unix(100, 0)); r == nil || len(r.Opts) > 3+8 {
			t.Fatal(r)
		}
	}
}

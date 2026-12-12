package main

import (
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

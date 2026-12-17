package main

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func TestTCPAOConfig(t *testing.T) {
	txt := `router-id 1.1.1.1
router bgp 65001
 neighbor 192.0.2.1 remote-as 65002
 neighbor 192.0.2.1 tcp-ao hmac-sha-1-96 5 9 example-only-key
 address-family ipv4 unicast
  neighbor 192.0.2.1 activate
 exit-address-family
end
`
	c, e := parseIOS(txt)
	if e != nil {
		t.Fatal(e)
	}
	v := renderIOS(c)
	d, e := parseIOS(v)
	if e != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(v, e)
	}
	k := c.BGP.Neighbors[0].TCPAO
	for _, s := range []string{"192.0.2.1", "2001:db8::1"} {
		a := ip(s)
		data, e := tcpAOKey(a, k, a.Is6(), false)
		if e != nil || len(data) != 288 || data[202] != byte(a.BitLen()) || data[203] != 5 || data[204] != 9 || data[205] != 12 || int(data[207]) != len(k.Key) || !bytes.Equal(data[208:208+len(k.Key)], []byte(k.Key)) {
			t.Fatal("bad key layout", e)
		}
		del, e := tcpAOKey(a, k, true, true)
		if e != nil || len(del) != 144 || del[138] != byte(a.BitLen()) || del[139] != 5 || del[140] != 9 || bytes.Contains(del, []byte(k.Key)) {
			t.Fatal("bad delete", e)
		}
	}
	for _, bad := range []string{"no-such-alg 5 9 hello", "hmac-sha-1-96 256 1 key", "hmac-sha-1-96 1 2 " + strings.Repeat("a", 81), "hmac-sha-1-96 1 2 key\n neighbor 192.0.2.1 password abc"} {
		if _, e := parseIOS(strings.Replace(txt, "hmac-sha-1-96 5 9 example-only-key", bad, 1)); e == nil {
			t.Fatal("invalid TCP-AO config accepted")
		}
	}
}

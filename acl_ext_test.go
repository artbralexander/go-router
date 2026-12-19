package main

import (
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

const aclExtIOS = `router-id 1.1.1.1
time-range WORK
 absolute start 08:00 01 january 2026 end 18:00 31 december 2030
 periodic weekdays 08:00 to 18:00
 periodic saturday 22:00 to 02:00
object-group mac PRINTERS
 0011.2233.4455
ip access-list extended EDGE
 5 remark allow the office
 10 permit tcp any any eq 22 time-range WORK
 20 permit tcp any any match-all +syn -ack log NEWCONN
 30 deny tcp any any syn fin
 40 permit tcp any any match-any +rst +fin
 50 permit udp any any dscp ef ttl lt 5
 60 permit ip any any packet-length range 64 128 dscp 10 log-input
 70 deny ip any any mac-source 0011.2233.4455 inactive
 80 permit ip any any mac-source object-group PRINTERS
 100 deny ip any any log
ipv6 access-list V6
 remark first
 permit tcp any any eq 443
 sequence 25 permit udp any any ttl range 1 2
 deny ipv6 any any
access-list 101 remark numbered
access-list 101 permit ip any any
interface eth0
 ip access-group EDGE in
 ipv6 traffic-filter V6 in
firewall
 log-level info
`

func TestACLExtRoundTrip(t *testing.T) {
	c := aclConfig(t, aclExtIOS)
	f := c.Firewall
	if f.LogLevel != "info" || len(f.TimeRanges) != 1 {
		t.Fatalf("%+v", f)
	}
	tr := f.TimeRanges[0]
	if tr.Start != "2026-01-01 08:00" || tr.End != "2030-12-31 18:00" || len(tr.Periodic) != 2 || tr.Periodic[0].From != "08:00" {
		t.Errorf("time range %+v", tr)
	}
	e := f.ExtAccessLists[0].Entries
	if e[0].Action != "remark" || e[0].Sequence != 5 || e[1].TimeRange != "WORK" || e[2].TCPFlags != "match-all +syn -ack" ||
		e[2].LogCookie != "NEWCONN" || e[3].TCPFlags != "match-all +syn +fin" || *e[5].DSCP != 46 || e[5].TTL != "lt 5" ||
		e[6].Length != "range 64 128" || !e[6].Log || !e[7].Inactive || e[7].MACSource != "00:11:22:33:44:55" ||
		e[8].MACSource != "object-group PRINTERS" {
		t.Fatalf("entries %+v", e)
	}
	v6 := f.IPv6AccessLists[0].Entries
	if v6[0].Sequence != 10 || v6[1].Sequence != 20 || v6[2].Sequence != 25 || v6[3].Sequence != 35 {
		t.Errorf("ipv6 sequences %+v", v6)
	}
	out := renderIOS(c)
	wantLines(t, out, "time-range WORK", " absolute start 08:00 01 january 2026 end 18:00 31 december 2030",
		" periodic weekdays 08:00 to 18:00", " 5 remark allow the office", " 10 permit tcp any any eq 22 time-range WORK",
		" 20 permit tcp any any match-all +syn -ack log NEWCONN", " 30 deny tcp any any match-all +syn +fin",
		" 50 permit udp any any dscp ef ttl lt 5", " 60 permit ip any any dscp af11 packet-length range 64 128 log",
		" 70 deny ip any any mac-source 0011.2233.4455 inactive", " 80 permit ip any any mac-source object-group PRINTERS",
		" remark first", " sequence 25 permit udp any any ttl range 1 2", "access-list 101 remark numbered", " log-level info")
	d, err := parseIOS(out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !reflect.DeepEqual(c, d) {
		t.Errorf("round trip differs:\n%s\n%s", out, renderIOS(d))
	}
}

func TestACLExtNftables(t *testing.T) {
	c := aclConfig(t, aclExtIOS)
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, s,
		`tcp dport 22 meta time >= "2026-01-01 08:00" meta time < "2030-12-31 18:00" meta day { 1, 2, 3, 4, 5 } meta hour "08:00"-"17:59:59" counter accept comment "ip EDGE seq 10"`,
		`meta day { 6 } meta hour "22:00"-"23:59:59" counter accept comment "ip EDGE seq 10/2"`,
		`meta day { 0 } meta hour "00:00"-"01:59:59" counter accept comment "ip EDGE seq 10/3"`,
		`tcp flags & (syn | ack) == syn log prefix "NEWCONN: " level info counter accept comment "ip EDGE seq 20"`,
		`tcp flags & (fin | syn) == fin | syn counter drop comment "ip EDGE seq 30"`,
		`tcp flags & (fin | rst) != 0 counter accept comment "ip EDGE seq 40"`,
		`ip dscp 46 ip ttl < 5 counter accept comment "ip EDGE seq 50"`,
		`meta length 64-128 log prefix "acl EDGE permit: " level info counter accept comment "ip EDGE seq 60"`,
		`ether saddr @ogmac_PRINTERS counter accept comment "ip EDGE seq 80"`,
		"set ogmac_PRINTERS {",
		`ip6 hoplimit 1-2 counter accept comment "ipv6 V6 seq 25"`)
	for _, bad := range []string{"seq 5\"", "seq 70\"", "remark"} {
		if strings.Contains(s, `"ip EDGE `+bad) {
			t.Errorf("remark or inactive entry %q compiled:\n%s", bad, s)
		}
	}
	// these entries keep an interface out of the flowtable and are left to nftables by XDP
	pol, _ := buildFWPolicy(c.Firewall, nil)
	for _, r := range pol.binding("eth0", false, false).Prog.Rules {
		if r.Seq != 100 && r.XDPDefer == "" {
			t.Errorf("seq %d not deferred", r.Seq)
		}
	}
}

func TestACLExtEval(t *testing.T) {
	c := aclConfig(t, aclExtIOS)
	pol, err := buildFWPolicy(c.Firewall, nil)
	if err != nil {
		t.Fatal(err)
	}
	prog := pol.binding("eth0", false, false).Prog
	wed10 := time.Date(2027, 3, 3, 10, 0, 0, 0, time.Local)
	wed20 := time.Date(2027, 3, 3, 20, 0, 0, 0, time.Local)
	sun01 := time.Date(2027, 3, 7, 1, 0, 0, 0, time.Local)
	base := func() aclPkt {
		return aclPkt{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("10.0.0.2"), Proto: 6, SPort: 999, DPort: 22,
			ICMPType: -1, ICMPCode: -1, TTL: 64, Length: 1000, Time: wed10, TCPFlags: 0x10}
	}
	seqOf := func(k aclPkt) int {
		i, _ := prog.eval(k)
		if i >= len(prog.Rules) {
			return -1
		}
		return prog.Rules[i].Seq
	}
	k := base()
	if s := seqOf(k); s != 10 {
		t.Errorf("ssh at work: seq %d", s)
	}
	k.Time = wed20
	k.DPort = 23
	if s := seqOf(k); s != 100 {
		t.Errorf("telnet in the evening: seq %d", s)
	}
	k.DPort, k.Time = 22, sun01
	if s := seqOf(k); s != 10 {
		t.Errorf("past-midnight period: seq %d", s)
	}
	k = base()
	k.DPort, k.TCPFlags = 80, 0x02
	if s := seqOf(k); s != 20 {
		t.Errorf("syn: seq %d", s)
	}
	k.TCPFlags = 0x13 // syn fin ack: not 20 (ack), but 30
	if s := seqOf(k); s != 30 {
		t.Errorf("syn fin: seq %d", s)
	}
	k.TCPFlags = 0x14
	if s := seqOf(k); s != 40 {
		t.Errorf("rst: seq %d", s)
	}
	k = base()
	k.Proto, k.DPort, k.DSCP, k.TTL = 17, 53, 46, 3
	if s := seqOf(k); s != 50 {
		t.Errorf("udp ef ttl 3: seq %d", s)
	}
	k.TTL, k.Length, k.DSCP = 64, 100, 10
	if s := seqOf(k); s != 60 {
		t.Errorf("length 100 dscp 10: seq %d", s)
	}
	k.Length = 1000
	k.MAC, _ = net.ParseMAC("00:11:22:33:44:55")
	if s := seqOf(k); s != 80 { // 70 is inactive
		t.Errorf("printer: seq %d", s)
	}
}

func TestTimeRangeActive(t *testing.T) {
	tr := TimeRange{Name: "N", Periodic: []TimePeriodic{{Days: []string{"friday"}, From: "23:00", To: "01:00"}}}
	for when, want := range map[time.Time]bool{
		time.Date(2027, 3, 5, 23, 30, 0, 0, time.Local): true,  // Friday
		time.Date(2027, 3, 6, 0, 30, 0, 0, time.Local):  true,  // Saturday morning, from Friday
		time.Date(2027, 3, 6, 1, 0, 0, 0, time.Local):   false, // the end is exclusive
		time.Date(2027, 3, 6, 23, 30, 0, 0, time.Local): false, // Saturday
	} {
		if got := tr.active(when); got != want {
			t.Errorf("%v: %v", when, got)
		}
	}
}

func TestACLExtErrors(t *testing.T) {
	for text, want := range map[string]string{
		"ip access-list extended X\n permit udp any any match-all +syn\n":                                                   "Invalid input",
		"ip access-list extended X\n permit tcp any any match-any +syn -ack\n":                                              "+FLAG only",
		"ip access-list extended X\n permit tcp any any match-all +syn +syn\n":                                              "twice",
		"ip access-list extended X\n permit tcp any any match-all +bogus\n":                                                 "bad TCP flag",
		"ip access-list extended X\n permit ip any any time-range NOPE\n":                                                   "not configured",
		"ip access-list extended X\n 10 permit ip any any\n 10 deny ip any any\n":                                           "used twice",
		"ip access-list extended X\n permit ip any any mac-source object-group NOPE\n":                                      "not configured",
		"time-range T\n periodic monday 08:00 to 08:00\n":                                                                   "empty",
		"time-range T\n periodic monday 25:00 to 08:00\n":                                                                   "bad periodic",
		"time-range T\n absolute start 08:00 01 january 2027 end 08:00 01 january 2026\n":                                   "ends before",
		"time-range T\n absolute start 08:00 31 february 2027\n":                                                            "bad date",
		"ip access-list extended X\n permit ip any any mac-source 0011.2233.4455\ninterface eth0\n ip access-group X out\n": "inbound packets only",
	} {
		_, err := parseIOS("router-id 1.1.1.1\n" + text)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
	for _, e := range []ACE{
		{Action: "permit", Source: "any", Destination: "any", DSCP: func() *int { v := 64; return &v }()},
		{Action: "permit", Source: "any", Destination: "any", TTL: "eq 300"},
		{Action: "permit", Source: "any", Destination: "any", Length: "foo 1"},
		{Action: "permit", Source: "any", Destination: "any", LogCookie: "x"},
		{Action: "permit", Source: "any", Destination: "any", Log: true, LogCookie: `a"b`},
		{Action: "permit", Source: "any", Destination: "any", MACSource: "zz"},
		{Action: "remark"},
		{Action: "permit", Remark: "x", Source: "any", Destination: "any"},
		{Action: "permit", Source: "any", Destination: "any", Sequence: -1},
	} {
		if _, err := aceRule(e, false); err == nil {
			t.Errorf("%+v accepted", e)
		}
	}
	f := &FirewallConfig{LogLevel: "loud"}
	if err := f.normalize(); err == nil {
		t.Errorf("bad log level accepted")
	}
}

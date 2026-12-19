package main

import (
	"strings"
	"testing"
)

const reseqBase = `hostname r
router-id 10.0.0.1
ip access-list extended WEB
 10 permit tcp any any eq 80
 15 remark the API
 20 permit tcp any any eq 443
 40 deny ip any any log
ipv6 access-list V6
 permit tcp any any eq 22
 sequence 25 deny ipv6 any any
ip access-list standard STD
 permit 10.0.0.0 0.255.255.255
`

// TestACLResequenceFile: in a configuration file the entries read so far are
// renumbered, and the line itself is not kept.
func TestACLResequenceFile(t *testing.T) {
	c, err := parseIOS(reseqBase + "ip access-list resequence WEB 100 5\nipv6 access-list resequence V6 1 1\n")
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(c)
	for _, want := range []string{" 100 permit tcp any any eq 80\n", " 105 remark the API\n", " 110 permit tcp any any eq 443\n",
		" 115 deny ip any any log\n", " sequence 1 permit tcp any any eq 22\n", " sequence 2 deny ipv6 any any\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "resequence") {
		t.Errorf("the action was kept:\n%s", out)
	}
	for _, bad := range []string{"ip access-list resequence NONE 10 10", "ip access-list resequence STD 10 10",
		"ip access-list resequence WEB 2147483640 10", "ip access-list resequence WEB 0 10", "ip access-list resequence WEB 10"} {
		if _, err := parseIOS(reseqBase + bad + "\n"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestACLResequenceCLI: configure terminal rewrites the entries and the running
// configuration shows the new numbers; errors leave the list as it was.
func TestACLResequenceCLI(t *testing.T) {
	e := newE2ERig(t, reseqBase)
	running := func() string {
		e.r.cfgMu.Lock()
		defer e.r.cfgMu.Unlock()
		return renderIOS(e.r.cfg)
	}
	out := e.session(t, "ip access-list resequence WEB 50 50", "ipv6 access-list resequence V6 100 100",
		"ip access-list extended WEB", "75 permit udp any any eq 53", "end")
	if strings.Contains(out, "% Invalid") || strings.Contains(out, "is not") {
		t.Fatalf("errors:\n%s", out)
	}
	run := running()
	for _, want := range []string{" 50 permit tcp any any eq 80\n", " 100 remark the API\n", " 75 permit udp any any eq 53\n",
		" 150 permit tcp any any eq 443\n", " 200 deny ip any any log\n", " sequence 100 permit tcp any any eq 22\n", " sequence 200 deny ipv6 any any\n"} {
		if !strings.Contains(run, want) {
			t.Errorf("missing %q in\n%s", want, run)
		}
	}
	if strings.Contains(run, "resequence") {
		t.Errorf("the action was kept:\n%s", run)
	}
	for _, bad := range []string{"ip access-list resequence NONE 10 10", "ip access-list resequence STD 10 10",
		"ip access-list resequence WEB 2147483600 20"} {
		out := e.session(t, bad, "end")
		if !strings.Contains(out, "access list") && !strings.Contains(out, "exceed") {
			t.Errorf("%q: no error:\n%s", bad, out)
		}
	}
	if running() != run {
		t.Errorf("a rejected resequence changed the configuration")
	}
}

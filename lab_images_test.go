package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestLabImagePackages: the image of the lab endpoints installs the router's packages
// itself (its packages are kept apart from the router, so that a build needs no network).
// The two lists have to stay the same, or the labs test a router with other tools.
func TestLabImagePackages(t *testing.T) {
	re := regexp.MustCompile(`(?m)^RUN apk add --no-cache ([^\n\\]*)`)
	lists := map[string]string{}
	for _, f := range []string{"Dockerfile", "lab/scenarios/Dockerfile"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Skipf("%v (the image build copies no Dockerfile)", err)
		}
		m := re.FindSubmatch(b)
		if m == nil {
			t.Fatalf("%s: no apk line", f)
		}
		lists[f] = strings.TrimSpace(string(m[1]))
	}
	if a, b := lists["Dockerfile"], lists["lab/scenarios/Dockerfile"]; a != b {
		t.Errorf("router image:   %s\nendpoint image: %s", a, b)
	}
}

// TestEveryLabHasASuite: a lab that no suite of lab/test.sh runs is forgotten, and what it
// guards breaks unnoticed. Add new labs to a suite there, or here with the reason.
func TestEveryLabHasASuite(t *testing.T) {
	b, err := os.ReadFile("lab/test.sh")
	if err != nil {
		t.Skip(err)
	}
	runner := string(b)
	// the names in "for l in ${2:-a b c}"
	names := map[string]bool{}
	for _, m := range regexp.MustCompile(`for l in \$\{2:-([^}]*)\}`).FindAllStringSubmatch(runner, -1) {
		for _, n := range strings.Fields(m[1]) {
			names[n] = true
		}
	}
	exempt := map[string]string{
		"frr-flap/verify.sh": "a long search for one production problem, run by hand",
		"interas/run.sh":     "the inter-AS scenarios take hours in the VM, run by hand",
		"l2vpn/run.sh":       "takes the VM image with two FRR versions, run by hand",
		"l2vpn-xdp/run.sh":   "a benchmark, it passes no judgement, run by hand",
	}
	var labs []string
	for _, g := range []string{"lab/*/verify.sh", "lab/*/run.sh", "lab/*/vm.sh"} {
		m, _ := filepath.Glob(g)
		labs = append(labs, m...)
	}
	for _, f := range []string{"mtu", "loopback", "gre", "vrf-access", "wireguard", "wg-vrf", "secondary-addr", "udp-forward", "dhcp-dns", "qos", "tunnels",
		"pki", "system", "sflow", "monitoring", "routing", "pppoe-default", "pppoe-server", "reconfig"} {
		labs = append(labs, "lab/"+f+".sh")
	}
	for _, f := range labs {
		f = strings.TrimPrefix(filepath.ToSlash(f), "lab/")
		dir, _, _ := strings.Cut(f, "/")
		if strings.Contains(runner, f) || names[dir] && strings.HasSuffix(f, "/verify.sh") || names[strings.TrimSuffix(f, ".sh")] {
			if exempt[f] != "" {
				t.Errorf("%s has a suite now: remove its exemption", f)
			}
			continue
		}
		if exempt[f] == "" {
			t.Errorf("no suite of lab/test.sh runs lab/%s", f)
		}
	}
}

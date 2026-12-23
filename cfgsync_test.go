package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// A command added to the grammar must be given a section (csRules): shared, or local.
func TestCfgSyncClassifiesEveryCommand(t *testing.T) {
	for _, c := range iosGrammar()[modeGlobal].children {
		if _, ok := csClassify(c.word); ok || c.param || c.word == "end" || c.word == "exit" || c.word == "no" {
			continue
		}
		if len(c.children) == 0 {
			t.Errorf("%q has no section: add it to csRules in cfgsync.go", c.word)
		}
		for _, k := range c.children {
			if _, ok := csClassify(c.word + " " + k.word); !ok {
				t.Errorf("%q has no section: add it to csRules in cfgsync.go (a csSections name if both routers of an HA pair should have it, else a csLocal one)", c.word+" "+k.word)
			}
		}
	}
	known := map[string]bool{}
	for _, s := range append(append([]csSection{}, csSections...), csLocal...) {
		known[s.name] = true
	}
	for p, s := range csRules {
		if !known[s] {
			t.Errorf("rule %q names an unknown section %q", p, s)
		}
	}
}

// Taking a configuration apart and putting it together again changes nothing, whatever
// the configuration.
func TestCfgSyncMergeOwnSectionsIsIdentity(t *testing.T) {
	for name, cfg := range consistencyCorpus(t) {
		p := csSplit(cfg)
		got, err := csMerge(cfg, p.items)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if a, b := renderIOS(cfg), renderIOS(got); a != b {
			t.Errorf("%s: changed:\n%s", name, strings.Join(contextualDiff(a, b, true), "\n"))
		}
		// one by one too, and through the quick path
		for item, text := range p.items {
			if _, err := csMerge(cfg, map[string]string{item: text}); err != nil {
				t.Errorf("%s: %s: %v", name, item, err)
			}
		}
	}
}

const csTestBase = `router-id 10.0.0.1
hostname r1
interface eth0
 ip address 10.1.0.1 255.255.255.0
 vrrp 1 address-family ipv4
  address 10.1.0.254 primary
  priority 150
interface eth1
 ip address 192.0.2.1 255.255.255.0
interface sync
 ip address 10.255.0.1 255.255.255.252
redundancy
 config sync interface sync peer 10.255.0.2
 config sync key config-sync-key-0001
`

func mustIOS(t *testing.T, s string) *Config {
	t.Helper()
	c, err := parseIOS(s)
	if err != nil {
		t.Fatalf("%v\n%s", err, s)
	}
	return c
}

func TestCfgSyncMergeKeepsWhatIsLocal(t *testing.T) {
	src := mustIOS(t, csTestBase+`access-list 1 permit 10.1.0.0 0.0.0.255
ip nat pool PUB 192.0.2.9 192.0.2.9 netmask 255.255.255.0
ip nat inside source list 1 pool PUB overload
router bgp 65000
 bgp cluster-id 1.1.1.1
 neighbor 192.0.2.7 remote-as 65001
interface eth0
 ip nat inside
interface eth1
 ip nat outside
interface eth5
 ip nat outside
`)
	dst := mustIOS(t, strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(csTestBase, "10.0.0.1", "10.0.0.2"), "hostname r1", "hostname r2\nservice interface-naming cisco"), "priority 150", "priority 90")+`router bgp 65000
 bgp cluster-id 2.2.2.2
access-list 7 permit 10.9.0.0 0.0.0.255
`)
	p := csSplit(src)
	texts := map[string]string{}
	for item, s := range p.items {
		if csItemIface(item) != "eth5" {
			texts[item] = s
		}
	}
	got, err := csMerge(dst, texts)
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(got)
	for _, want := range []string{"hostname r2", "router-id 10.0.0.2", "priority 90", "bgp cluster-id 2.2.2.2", "neighbor 192.0.2.7 remote-as 65001",
		"ip nat pool PUB", "service interface-naming cisco", "interface GigabitEthernet0/0/0", " ip nat inside", "access-list 1 permit"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	for _, not := range []string{"1.1.1.1", "access-list 7"} {
		if strings.Contains(out, not) {
			t.Errorf("has %q:\n%s", not, out)
		}
	}
	if _, err := csMerge(dst, map[string]string{"interface-policy eth5": p.items["interface-policy eth5"]}); err == nil || !strings.Contains(err.Error(), "eth5 is not configured") {
		t.Errorf("interface only on the peer: %v", err)
	}
}

// Trustpoints, ACME accounts and DNS update methods stay each router's own, whatever is
// synchronised, and a synchronised change does not touch the receiver's.
func TestCfgSyncLeavesACMEAlone(t *testing.T) {
	acme := func(eab, method string) string {
		return "ip ddns update method " + method + "\n DDNS\n  server 192.0.2.53\n  zone example.net\n" +
			"crypto pki trustpoint WEB\n enrollment protocol acme url https://ca.example/dir\n enrollment protocol acme eab " + eab + "\n" +
			" enrollment protocol acme authentication dns01 " + method + "\n subject-alt-name gw.example.net\n eckeypair WEB\n auto-enroll\n"
	}
	src := mustIOS(t, csTestBase+"access-list 7 permit 10.9.0.0 0.0.0.255\n"+acme("kid-1 c291cmNlc291cmNlc291cmNl", "ONE"))
	dst := mustIOS(t, csTestBase+acme("kid-2 cmVjZWl2ZXJyZWNlaXZlcg", "TWO"))
	texts := csSplit(src).items // every section there is, also those off by default
	for item, text := range texts {
		for _, not := range []string{"crypto", "acme", "ddns", "c291cmNl"} {
			if strings.Contains(text, not) {
				t.Errorf("section %s sends %q:\n%s", item, not, text)
			}
		}
	}
	got, err := csMerge(dst, texts)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(renderIOS(got), "access-list 7 permit") {
		t.Error("the shared line did not arrive")
	}
	if !reflect.DeepEqual(got.PKI, dst.PKI) {
		t.Errorf("the receiver's trustpoint changed: %+v", got.PKI)
	}
	for item, text := range map[string]string{"dns": "ip ddns update method X\n DDNS\n  server 192.0.2.66\n", "users": "crypto pki trustpoint WEB\n auto-enroll\n"} {
		if _, err := csMerge(dst, map[string]string{item: text}); err == nil {
			t.Errorf("%s accepted %q", item, text)
		}
	}
}

// The peer cannot reach a section by hiding its lines in another one.
func TestCfgSyncMergeRefusesForeignLines(t *testing.T) {
	c := mustIOS(t, csTestBase)
	for item, text := range map[string]string{
		"nat":                   "hostname evil\n",
		"access-lists":          "username x privilege 15 secret abcdefgh1\n",
		"qos":                   "interface eth0\n ip address 1.2.3.4 255.255.255.0\n",
		"interface-policy eth0": "interface eth0\n ip address 1.2.3.4 255.255.255.0\n",
		"interface-policy eth1": "interface eth0\n ip nat inside\n",
		"firewall":              "redundancy\n config sync key other-key-00000000\n",
		"bgp":                   "router bgp 65000\n bgp cluster-id 9.9.9.9\n",
		"dns":                   "no ip routing\n",
		"users":                 "crypto key generate rsa\n",
		"nosuch":                "hostname x\n",
	} {
		if _, err := csMerge(c, map[string]string{item: text}); err == nil {
			t.Errorf("%s accepted %q", item, text)
		}
	}
}

func TestCfgSyncMergeErrors(t *testing.T) {
	c := mustIOS(t, csTestBase)
	var un *csUnreadable
	_, err := csMerge(c, map[string]string{"nat": "ip nat frobnicate 7\n", "dns": "ip domain name example.com\n"})
	if !errors.As(err, &un) || un.items["nat"] == "" || len(un.items) != 1 {
		t.Errorf("unknown command: %v", err)
	}
	// valid lines, invalid configuration: the section is named
	_, err = csMerge(c, map[string]string{
		"access-lists": "ip access-list extended E\n permit ip object-group NOPE any\n",
		"policy":       "route-map R permit 10\n"})
	if err == nil || errors.As(err, &un) || !strings.Contains(err.Error(), "section access-lists") {
		t.Errorf("invalid: %v", err)
	}
	for i := range 2000 {
		junk := randomConfigText(i)
		_, _ = csMerge(c, map[string]string{"nat": junk, "access-lists": junk})
	}
}

// randomConfigText is broken configuration text made of real words.
func randomConfigText(seed int) string {
	words := []string{"ip", "nat", "inside", "source", "list", "1", "pool", "access-list", "permit", "any", "\n", "\n ", "no", "!", "\x00", "10.0.0.0", "0.0.0.255", "\"", "overload", "interface", "eth0"}
	var b strings.Builder
	x := uint32(seed)*2654435761 + 1
	for range int(x%17) + 3 {
		x = x*1664525 + 1013904223
		b.WriteString(words[(x>>8)%uint32(len(words))] + " ")
	}
	return b.String()
}

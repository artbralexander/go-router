package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestSysctlConfig(t *testing.T) {
	text := "router-id 192.0.2.1\nsysctl net.ipv4.tcp_syncookies 1\nsysctl net.ipv4.ip_local_port_range 32768   60999\nsysctl net/ipv4/conf/eth0.100/arp_filter 1\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	want := []SysctlSetting{{"net.ipv4.tcp_syncookies", "1"}, {"net.ipv4.ip_local_port_range", "32768 60999"}, {"net/ipv4/conf/eth0.100/arp_filter", "1"}}
	if !reflect.DeepEqual(c.Sysctls, want) {
		t.Fatalf("got %+v", c.Sysctls)
	}
	out := renderIOS(c)
	wantLines(t, out, "sysctl net.ipv4.ip_local_port_range 32768 60999", "sysctl net/ipv4/conf/eth0.100/arp_filter 1")
	d, err := parseIOS(out)
	if err != nil || !reflect.DeepEqual(d.Sysctls, c.Sysctls) {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	// a second line for the same parameter replaces the first, as IOS settings do
	c, err = parseIOS("router-id 192.0.2.1\nsysctl vm.swappiness 10\nsysctl vm/swappiness 20\n")
	if err != nil || len(c.Sysctls) != 1 || c.Sysctls[0].Value != "20" {
		t.Fatalf("replace: %v %+v", err, c.Sysctls)
	}
	if p := sysctlPath("net.ipv4.conf.all.arp_filter"); p != "net/ipv4/conf/all/arp_filter" {
		t.Errorf("path %s", p)
	}
}

func TestSysctlRejects(t *testing.T) {
	for _, line := range []string{
		"sysctl net.ipv4.ip_forward 1",                                           // ip routing
		"sysctl net.ipv6.conf.all.forwarding 1",                                  // ipv6 unicast-routing
		"sysctl net.ipv4.conf.eth0.rp_filter 2",                                  // the router
		"sysctl net/ipv4/conf/eth0.10/proxy_arp 1",                               // ip proxy-arp
		"sysctl net.netfilter.nf_conntrack_max 10",                               // ip nat translation
		"sysctl net.mpls.platform_labels 100",                                    // mpls ip
		"sysctl kernel.hostname x",                                               // hostname
		"sysctl ../../etc/passwd 1",                                              // not a parameter
		"sysctl net/../../etc/shadow 1",                                          // escapes /proc/sys
		"sysctl bogus.thing 1",                                                   // unknown tree
		"sysctl net.ipv4.tcp_syncookies 1\nsysctl net/ipv4/tcp_syncookies\x01 2", // control character
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + line + "\n"); err == nil {
			t.Errorf("%q accepted", line)
		} else {
			t.Logf("%q: %v", line, err)
		}
	}
	if err := validateSysctls([]SysctlSetting{{"vm.swappiness", "1"}, {"vm/swappiness", "2"}}); err == nil {
		t.Error("duplicate accepted")
	}
	if err := validateSysctls([]SysctlSetting{{"net.ipv4.tcp_syncookies", ""}}); err == nil {
		t.Error("empty value accepted")
	}
}

func TestSysctlApplyRestores(t *testing.T) {
	dir := t.TempDir()
	oldRoot, oldSaved := sysctlRoot, sysctlSaved
	sysctlRoot, sysctlSaved = dir, filepath.Join(dir, "saved.json")
	defer func() { sysctlRoot, sysctlSaved = oldRoot, oldSaved }()
	write := func(p, v string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755)
		if err := os.WriteFile(filepath.Join(dir, p), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string { v, _ := sysctlRead(p); return v }
	write("net/ipv4/tcp_syncookies", "0\n")
	write("net/ipv4/ip_local_port_range", "32768\t60999\n")
	sysctlApply([]SysctlSetting{{"net.ipv4.tcp_syncookies", "1"}, {"net.ipv4.ip_local_port_range", "1024 65000"}, {"net.ipv4.nope", "1"}})
	if read("net/ipv4/tcp_syncookies") != "1" || read("net/ipv4/ip_local_port_range") != "1024 65000" {
		t.Fatal("not applied")
	}
	vs := sysctlViews([]SysctlSetting{{"net.ipv4.tcp_syncookies", "1"}, {"net.ipv4.nope", "1"}})
	if vs[0].Current != "1" || vs[0].Original != "0" || vs[1].Error == "" {
		t.Errorf("views %+v", vs)
	}
	// a restart of the daemon applies again from the saved file: originals are kept
	sysctlApply([]SysctlSetting{{"net.ipv4.tcp_syncookies", "1"}})
	if read("net/ipv4/ip_local_port_range") != "32768 60999" {
		t.Errorf("removed setting not restored: %q", read("net/ipv4/ip_local_port_range"))
	}
	sysctlApply(nil)
	if read("net/ipv4/tcp_syncookies") != "0" {
		t.Errorf("syncookies not restored")
	}
	if _, err := os.Stat(sysctlSaved); !os.IsNotExist(err) {
		t.Errorf("saved file left behind: %v", err)
	}
}

// Two daemons on one filesystem keep their own saved values: a peer that applies an
// empty list must not restore (and delete) what the router saved.
func TestSysctlSavedPerAPISocket(t *testing.T) {
	dir := t.TempDir()
	oldRoot, oldSaved := sysctlRoot, sysctlSaved
	defer func() { sysctlRoot, sysctlSaved = oldRoot, oldSaved }()
	sysctlRoot = dir
	p := sysctlPath("net.ipv4.tcp_syncookies")
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, p), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	router, peer := filepath.Join(dir, "a.sock"), filepath.Join(dir, "b.sock")
	sysctlUseAPI(router)
	sysctlApply([]SysctlSetting{{Name: "net.ipv4.tcp_syncookies", Value: "0"}})
	sysctlUseAPI(peer)
	sysctlApply(nil) // the peer has nothing configured
	if _, err := os.Stat(router + ".sysctl-saved.json"); err != nil {
		t.Fatalf("the peer removed the router's saved values: %v", err)
	}
	if v, _ := sysctlRead(p); v != "0" {
		t.Fatalf("the peer restored the router's setting: %q", v)
	}
	sysctlUseAPI(router)
	sysctlApply(nil)
	if v, _ := sysctlRead(p); v != "1" {
		t.Fatalf("removal did not restore the original: %q", v)
	}
}

package main

import (
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestSRv6Kernel runs the runtime against a real kernel. It needs root, iproute2, nftables
// and a kernel with CONFIG_IPV6_SEG6_LWTUNNEL, which WSL2 has not. It changes the network
// namespace it runs in, so it wants a VM of its own:
//
//	bash lab/srv6/vm.sh --test TestSRv6Kernel
func TestSRv6Kernel(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SRV6_KERNEL") == "" {
		t.Skip("needs root in a disposable VM: bash lab/srv6/vm.sh --test TestSRv6Kernel")
	}
	try := func(cmd string) (string, error) {
		out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	sh := func(cmd string) string {
		t.Helper()
		out, err := try(cmd)
		if err != nil {
			t.Fatalf("%s: %v: %s", cmd, err, out)
		}
		return out
	}
	// core and outside send packets with the kernel's own SRv6; cust is a customer
	for _, x := range []struct{ ns, dev, us, them string }{
		{"core", "tcore", "fc01::1/64", "fc01::2/64"}, {"outside", "tout", "fc09::1/64", "fc09::2/64"}, {"cust", "tcust", "fd01::1/64", "fd01::2/64"}} {
		sh("ip netns add " + x.ns + " && ip link add " + x.dev + " type veth peer name e0 netns " + x.ns)
		sh("ip netns exec " + x.ns + " sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv6.conf.e0.accept_dad=0 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0")
		sh("sysctl -qw net.ipv6.conf." + x.dev + ".accept_dad=0")
		if x.ns == "cust" {
			sh("ip link add tred type vrf table 1001 && ip link set tred up && ip link set tcust master tred")
			sh("ip addr add 10.1.0.1/24 dev tcust && ip -n cust addr add 10.1.0.2/24 dev e0")
		}
		sh("ip link set " + x.dev + " up && ip -n " + x.ns + " link set e0 up && ip -n " + x.ns + " link set lo up")
		sh("ip addr add " + x.us + " dev " + x.dev + " && ip -n " + x.ns + " addr add " + x.them + " dev e0")
		sh("ip -n " + x.ns + " route add default via " + strings.TrimSuffix(x.us, "/64"))
	}
	t.Cleanup(func() {
		_, _ = try("for n in core outside cust; do ip netns del $n; done; ip link del tred")
	})
	sh("ip -n cust route add default via 10.1.0.1; sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv4.ip_forward=1; sysctl -qw net.vrf.strict_mode=0")
	sh("ip -6 route add fc00:0:2::/48 via fc01::2")
	before := map[string]string{}
	snapshot := func() map[string]string {
		m := map[string]string{}
		for _, c := range []string{"ip -6 rule", "ip -6 route show table all | grep -v ' metric 256 \\| expires \\|^local\\|^multicast\\|^anycast'", "ip -o link | grep -v tred | sed 's/^[0-9]*: //'", "nft list ruleset", "sysctl net.vrf.strict_mode"} {
			m[c], _ = try(c)
		}
		return m
	}
	before = snapshot()

	dp, err := openSRv6Dataplane()
	if err != nil {
		t.Fatal(err)
	}
	s := newSRv6(dp, newSRv6Alloc(""))
	w := srv6Want{Locators: []srv6Loc{testLoc("A", "fc00:0:1::/48", false), testLoc("U", "fcbb:bb00:1::/48", true)}, Source: ip("fc01::1"), Domain: []string{"tcore"},
		VRFPorts: []string{"tred", "tcust"}, Ports: []string{"tcust"}, VRFs: []srv6VRFWant{{Name: "tred", Table: 1001, IP4: "A", IP6: "A"}}}
	s.configure(w)
	s.setRemote("bgp", []netip.Prefix{pfx("fc00:0:2::/48")})
	ll := sh("ip -n core -6 -o addr show dev e0 scope link | awk '{print $4}' | cut -d/ -f1")
	s.setAdjacencies("isis", []string{"A", "U"}, []srv6Adj{{"tcore", ip(ll), "000000000002"}})
	s.sync()
	st := s.state()
	if !st.Ready || len(st.Problems) != 0 {
		t.Fatalf("%+v", st)
	}
	for _, x := range st.SIDs {
		if !x.Installed {
			t.Errorf("%s %s: %s", x.SID, x.Name, x.Why)
		}
	}
	t.Log(sh("ip -6 route show table " + strconv.Itoa(srv6Table) + "; ip -6 rule; ip -d link show srv6"))
	routes, err := dp.Routes()
	if err != nil || len(routes) != 7 {
		t.Fatalf("routes %v %v", routes, err)
	}
	if v := sh("sysctl -n net.vrf.strict_mode"); v != "1" {
		t.Errorf("strict mode %s", v)
	}

	// packets: core sends to the customer through the VRF's SID, and gets the answers
	// through a SID of its own
	fib, err := newTableFIB(1001)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*Route{{Prefix: pfx("10.9.0.0/24")}, {Prefix: pfx("fd09::/64")}} {
		r.Ifindex, r.SID, r.SIDSrc, r.Encap = st.Ifindex, ip("fc00:0:2:40::"), st.Source, "srv6"
		if err := fib.Replace(r); err != nil {
			t.Fatal(err)
		}
	}
	sh("ip -n core link add v type vrf table 1001 && ip -n core link set v up && ip netns exec core sysctl -qw net.vrf.strict_mode=1")
	sh("ip -n core addr add 10.9.0.1/24 dev v && ip -n core addr add fd09::1/64 dev v nodad")
	sh("ip -n core -6 route add fc00:0:2:40::/128 encap seg6local action End.DT46 vrftable 1001 dev v")
	svc, _ := st.service("tred", false)
	sh("ip -n core route add vrf v 10.1.0.0/24 encap seg6 mode encap.red segs " + svc.SID.String() + " via inet6 fc01::1 dev e0")
	sh("ip -n core -6 route add vrf v fd01::/64 encap seg6 mode encap segs " + svc.SID.String() + " via fc01::1 dev e0")
	ping := func(ns, dst string, more ...string) bool {
		_, err := try("ip netns exec " + ns + " ping -c3 -i0.3 -W1 " + strings.Join(more, " ") + " " + dst)
		return err == nil
	}
	if !ping("core", "10.1.0.2", "-I", "v") || !ping("core", "fd01::2", "-I", "v") {
		out, _ := try("nft list ruleset; ip -s link show srv6; ip -6 route show table 1000320; nstat -az | grep -i seg6")
		t.Fatalf("no traffic through the SID of the VRF\n%s", out)
	}
	s.sync()
	count := func() uint64 {
		for _, x := range s.state().SIDs {
			if x.VRF != "" {
				return x.Packets
			}
		}
		return 0
	}
	c := count()
	if c < 6 {
		t.Errorf("counter %d: the route was written again, or not counted", c)
	}

	// too big for the device: the customer is told, over IPv6 by the router itself
	for _, x := range []struct{ size, dst string }{{"1440", "10.9.0.1"}, {"1440", "fd09::1"}} {
		out, _ := try("ip netns exec cust ping -c2 -i0.3 -W1 -M do -s " + x.size + " " + x.dst)
		if !strings.Contains(strings.ReplaceAll(out, " ", ""), "mtu=1460") {
			t.Errorf("no \"packet too big\" from %s:\n%s", x.dst, out)
		}
	}

	// Segments in a routing header: End.X back to core, then its own SID
	hdr := map[string]string{"End": "fc00:0:1:1::"}
	for _, x := range st.SIDs {
		if x.Behavior == sidEndX {
			hdr["End.X"] = x.SID.String()
		}
	}
	sh("ip -n core -6 route add fc00:0:1::/48 via fc01::1")
	for name, first := range hdr {
		sh("ip -n core -6 route replace fd0a::/64 encap seg6 mode encap segs " + first + ",fc00:0:2:41:: via fc01::1 dev e0")
		sh("ip -n core addr replace fd0a::1/128 dev v nodad; ip -n core -6 route replace fc00:0:2:41::/128 encap seg6local action End.DT46 vrftable 1001 dev v")
		if !ping("core", "fd0a::1") {
			t.Logf("%s: no answer (the answer needs a way back that this test does not promise)", name)
		}
		s.sync()
		for _, x := range s.state().SIDs {
			if x.SID.String() == first && x.Packets == 0 {
				t.Errorf("%s: no packet used the SID", name)
			}
			if x.SID.String() == first && x.Errors != 0 {
				t.Errorf("%s: %d errors", name, x.Errors)
			}
		}
	}

	// The border: the same packets from an interface outside the domain
	c = count()
	sh("ip -n outside link add v type vrf table 1001 && ip -n outside link set v up && ip -n outside addr add 10.9.0.1/24 dev v")
	sh("ip -n outside route add vrf v 10.1.0.0/24 encap seg6 mode encap.red segs " + svc.SID.String() + " via inet6 fc09::1 dev e0")
	sh("ip netns exec cust timeout 5 tcpdump -lni e0 -c1 'icmp and src 10.9.0.1' > /tmp/leak 2>/dev/null & sleep 1")
	if ping("outside", "10.1.0.2", "-I", "v") {
		t.Error("answers from outside")
	}
	time.Sleep(4 * time.Second)
	if out := sh("cat /tmp/leak"); out != "" {
		t.Errorf("a packet from outside reached the customer: %s", out)
	}
	s.sync()
	if n := count(); n != c {
		t.Errorf("the SID counted %d packets from outside", n-c)
	}
	if out := sh("nft list table inet bgprouter_srv6"); strings.Contains(out, `packets 0 bytes 0 drop comment "from-outside"`) {
		t.Errorf("the border did not count them:\n%s", out)
	}
	// without the border the rules alone keep them out
	sh("nft delete table inet bgprouter_srv6")
	ping("outside", "10.1.0.2", "-I", "v")
	s.sync()
	if n := count(); n != c {
		t.Error("with nftables out of the way a packet from outside used the SID")
	}
	// the table that somebody removed is not noticed (the script did not change): a new
	// configuration writes it
	w.Domain = []string{"tcore", "tnone"}
	s.configure(w)
	s.sync()
	sh("nft list table inet bgprouter_srv6")

	// the VRF goes and comes back
	sh("ip link del tred")
	s.sync()
	if _, ok := s.state().service("tred", false); ok {
		t.Error("the SID of a VRF that is gone")
	}
	sh("ip link add tred type vrf table 1001 && ip link set tred up && ip link set tcust master tred")
	s.sync()
	if x, ok := s.state().service("tred", false); !ok || x.SID != svc.SID {
		t.Errorf("after the VRF came back: %+v %v", x, ok)
	}

	s.stop(false)
	after := snapshot()
	for _, k := range slices.Sorted(maps.Keys(before)) {
		if before[k] != after[k] {
			t.Errorf("%s\nbefore:\n%s\nafter:\n%s", k, before[k], after[k])
		}
	}
}

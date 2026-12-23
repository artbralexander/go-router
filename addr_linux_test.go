package main

import (
	"net/netip"
	"os/exec"
	"strings"
	"testing"
)

// An IPv6 host address of a loopback in a VRF stays the router's own when the interfaces
// are applied again (every change to an interface does that, and a restart of VPP). Needs
// root and iproute2; the command is in fibwatch_linux_test.go.
func TestKernelAddrReplaceKeepsLocalRoute(t *testing.T) {
	sh := func(cmd string) (string, error) {
		out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
		return string(out), err
	}
	clean := func() { _, _ = sh("ip link del addrlo0; ip link del addrvrf0") }
	clean()
	t.Cleanup(clean)
	if out, err := sh("ip link add addrvrf0 type vrf table 7391 && ip link set addrvrf0 up && ip link add addrlo0 type dummy && ip link set addrlo0 master addrvrf0 up"); err != nil {
		t.Skipf("no VRF devices here: %s", out)
	}
	for _, a := range []string{"2001:db8:83::1/128", "2001:db8:84::1/64", "198.51.100.1/32"} {
		p := netip.MustParsePrefix(a)
		for i := 1; i <= 3; i++ {
			if err := addrReplace("addrlo0", p, 0, 0); err != nil {
				t.Fatalf("%s, time %d: %v", a, i, err)
			}
			out, _ := sh("ip route show table 7391 type local; ip -6 route show table 7391 type local")
			if !strings.Contains(out, "local "+p.Addr().String()+" ") {
				t.Fatalf("%s, time %d: the local route is gone:\n%s", a, i, out)
			}
		}
	}
}

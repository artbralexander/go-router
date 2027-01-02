package main

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestPPPDefaultKernel asks a real kernel which default routes the PPPoE client may take. It
// needs root and iproute2 (TestFIBMonitorKernel has the command).
func TestPPPDefaultKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2")
	}
	sh := func(cmd string) string {
		t.Helper()
		out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v: %s", cmd, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	idx := map[string]int{}
	for _, n := range []string{"pppdef0", "pppdef1"} {
		_ = exec.Command("ip", "link", "del", n).Run()
		if out, err := exec.Command("ip", "link", "add", n, "type", "dummy").CombinedOutput(); err != nil {
			t.Skipf("no dummy interfaces here: %s", out)
		}
		t.Cleanup(func() { _ = exec.Command("ip", "link", "del", n).Run() })
		sh("ip link set " + n + " up")
		ifc, err := net.InterfaceByName(n)
		if err != nil {
			t.Fatal(err)
		}
		idx[n] = ifc.Index
	}
	sh("ip addr add 192.0.2.2/24 dev pppdef1 && ip -6 addr add 2001:db8:1::2/64 dev pppdef1 nodad")
	const table = 1977
	for i, fam := range []string{"-4", "-6"} {
		gw := []string{"192.0.2.1", "2001:db8:1::1"}[i]
		r := &Route{Prefix: pppDefaults[i], Proto: protoPPPoE, Ifindex: idx["pppdef0"]}
		at := " table 1977"
		show := func() string { return sh("ip " + fam + " route show default" + at) }
		if !claimRoute(r, table) || !strings.Contains(show(), "dev pppdef0") {
			t.Fatalf("%s: an empty table: %q", fam, show())
		}
		if !claimRoute(r, table) { // the next process finds it
			t.Errorf("%s: our own route is taken for a foreign one: %q", fam, show())
		}
		fib, err := newTableFIB(table)
		if err != nil {
			t.Fatal(err)
		}
		if err := fib.Replace(r); err != nil || strings.Count(show(), "default") != 1 {
			t.Errorf("%s: written again: %v, %q", fam, err, show())
		}
		if err := fib.Delete(r); err != nil || show() != "" {
			t.Errorf("%s: deleted: %v, %q", fam, err, show())
		}
		for _, other := range []string{"dev pppdef0", "dev pppdef1 proto static", "via " + gw + " dev pppdef1 proto static", "via " + gw + " dev pppdef1 proto ra"} {
			sh("ip " + fam + " route add default " + other + at)
			was := show()
			if claimRoute(r, table) {
				t.Errorf("%s: %q is taken over", fam, other)
			}
			if show() != was {
				t.Errorf("%s: %q became %q", fam, was, show())
			}
			sh("ip " + fam + " route del default" + at)
		}
	}
}

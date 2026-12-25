package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The tables of VRF devices are read from the kernel, and a device with another table is
// made again. Needs root and iproute2 (command: see TestFIBMonitorKernel).
func TestVRFDeviceTableKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2")
	}
	const name = "vrfnum0"
	_ = exec.Command("ip", "link", "del", name).Run()
	if out, err := exec.Command("ip", "link", "add", name, "type", "vrf", "table", "2101").CombinedOutput(); err != nil {
		t.Skipf("no VRF devices here: %s", out)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", name).Run() })
	if got := vrfDeviceTables()[name]; got != 2101 {
		t.Fatalf("table %d", got)
	}
	dp, err := newVRFDataplane()
	if err != nil {
		t.Fatal(err)
	}
	first, err := dp.EnsureVRF(name, 2101)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := dp.EnsureVRF(name, 2101); err != nil || again != first {
		t.Fatalf("the same table: index %d, was %d, %v", again, first, err)
	}
	moved, err := dp.EnsureVRF(name, 2102)
	if err != nil || moved == first || vrfDeviceTables()[name] != 2102 {
		t.Fatalf("index %d (was %d), table %d, %v", moved, first, vrfDeviceTables()[name], err)
	}
	if out, _ := exec.Command("ip", "route", "show", "table", "2101").CombinedOutput(); strings.Contains(string(out), "unreachable") {
		t.Errorf("left in the old table: %s", out)
	}
	if err := dp.DeleteVRF(name); err != nil {
		t.Fatal(err)
	}
	if out, _ := exec.Command("ip", "route", "show", "table", "2102").CombinedOutput(); strings.Contains(string(out), "unreachable") {
		t.Errorf("left in the table: %s", out)
	}
}

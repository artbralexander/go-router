package main

import (
	"os"
	"syscall"
	"testing"
)

func TestFlowSpecKernel(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("FLOW_KERNEL") == "" {
		t.Skip("set FLOW_KERNEL=1 in a privileged container")
	}
	r, _ := localFlow("192.0.2.0/24,6,443")
	rule, _ := parseFlow(r)
	// Only use the disposable private loopback in this opt-in container test.
	if err := applyFlows("lo", []flowRule{rule}); err != nil {
		t.Fatal(err)
	}
	defer applyFlows("lo", nil)
	if err := applyFlows("lo", []flowRule{rule, rule}); err != nil {
		t.Fatal(err)
	}
	if err := applyFlows("lo", nil); err != nil {
		t.Fatal(err)
	}
	code, frames := flowFrames(t)
	fd, e := bpfProgNew(bpfProgSchedCl, code, "bgp_flow")
	if e != nil {
		t.Fatal(e)
	}
	defer syscall.Close(fd)
	for _, fr := range frames {
		v, _, e := bpfTestRun(fd, fr)
		if e != nil || v != tcActShot {
			t.Fatal(v, e)
		}
	}
}

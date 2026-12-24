//go:build linux

package main

import (
	"net"
	"testing"
)

// The names and indexes that are read without the kernel's list of links are those of the list.
func TestKernelIfIndex(t *testing.T) {
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) == 0 {
		t.Skip("no interfaces: ", err)
	}
	for _, i := range ifs {
		if n, err := kernelIfName(i.Index); n != i.Name || err != nil {
			t.Errorf("index %d: %q, %v, want %q", i.Index, n, err, i.Name)
		}
		if n, err := kernelIfIndex(i.Name); n != i.Index || err != nil {
			t.Errorf("%s: %d, %v, want %d", i.Name, n, err, i.Index)
		}
	}
	for _, n := range []string{"", "nosuchif0", "aninterfacenamethatistoolong"} {
		if i, err := kernelIfIndex(n); i != 0 || err == nil {
			t.Errorf("%q: %d, %v", n, i, err)
		}
	}
	if n, err := kernelIfName(1 << 30); n != "" || err == nil {
		t.Errorf("an index nobody has: %q, %v", n, err)
	}
}

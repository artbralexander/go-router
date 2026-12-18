//go:build linux

package main

import (
	"net"
	"os"
	"os/exec"
	"testing"
)

// TestConntrackKernel lists and deletes a real conntrack entry. It needs root
// and nft(8), for example in the lab image:
//
//	GOOS=linux go test -c -o ct.test . && docker run --rm --privileged -v $PWD:/t alpine:3.21 \
//	  sh -c "apk add -q nftables && /t/ct.test -test.run ConntrackKernel -test.v"
func TestConntrackKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("needs nft")
	}
	// a rule that uses conntrack makes the kernel track loopback traffic
	script := "table ip ct_test {\n chain out {\n  type filter hook output priority 0; policy accept;\n  ct state new counter\n }\n}\n"
	if err := applyFirewall(script); err != nil {
		t.Skip("cannot load nftables:", err)
	}
	defer applyFirewall("delete table ip ct_test\n")
	c, err := net.Dial("udp4", "127.0.0.1:39999")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("x"))
	f := anyFilter()
	f.Proto, f.DPort = 17, 39999
	es, err := conntrackList(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 1 || es[0].Original.Dst.String() != "127.0.0.1" || es[0].Timeout == 0 {
		t.Fatalf("entries: %+v", es)
	}
	n, err := conntrackDelete(f)
	if err != nil || n != 1 {
		t.Fatalf("deleted %d: %v", n, err)
	}
	if es, _ := conntrackList(f); len(es) != 0 {
		t.Fatalf("still there: %+v", es)
	}
	if count, max := conntrackLimits(); count < 0 || max <= 0 {
		t.Errorf("limits %d %d", count, max)
	}
}

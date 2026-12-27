//go:build linux

package main

// The switching features' classifiers in a kernel. Needs root and creates interfaces, so
// run it in a disposable container:
//
//	docker run --rm --privileged --network none -v "$(pwd -W):/src" -w /src golang:1.24 \
//	  go test -count=1 -run SwitchingKernel .
//
// The kernel's verifier must accept every program, and each goes on a port, is found
// there, and leaves nothing behind. lab/switching checks what they do to real frames.

import (
	"encoding/binary"
	"syscall"
	"testing"
)

func TestSwitchingKernelPrograms(t *testing.T) {
	pwKernelRoot(t)
	for _, set := range []struct {
		name  string
		maps  []guardMapDef
		progs []tcProg
	}{
		{"mirror", spanMaps, spanProgs},
		{"storm", stormMaps, stormProgs},
		{"private VLAN", pvlanMaps, pvlanProgs},
		{"cdp udld", snapMaps, snapProgs},
		{"lisp", lispMaps[:], lispProgs},
		{"MACsec", macsecMaps, macsecProgs},
		{"Ethernet CFM", cfmMaps, cfmProgs},
		{"OAM send", nil, oamProgs},
		{"link OAM loopback", linkOAMMaps, linkOAMProgs},
		{"ring protection", erpsMaps, erpsProgs},
		{"subscribers", subMapDefs, subPrograms(1)},
	} {
		t.Run(set.name, func(t *testing.T) {
			be, err := openTCBackend()
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()
			const port = "swkt0"
			m := rtattr(make([]byte, 16), 3, []byte(port+"\x00"))
			m = rtattr(m, 18|0x8000, rtattr(nil, 1, []byte("dummy\x00")))
			nl := be.(*tcKernel).nl
			if err := nl.request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, m); err != nil && err != syscall.EEXIST {
				t.Skipf("no dummy interface: %v", err)
			}
			defer func() {
				d := make([]byte, 16)
				binary.NativeEndian.PutUint32(d[4:], uint32(be.Index(port)))
				nl.request(syscall.RTM_DELLINK, 0, d)
			}()
			if err := be.Load(set.maps, set.progs); err != nil {
				t.Fatalf("the kernel refuses the programs: %v", err)
			}
			for i, p := range set.progs {
				if err := be.Attach(i, port); err != nil {
					t.Fatalf("%s: attach: %v", p.name, err)
				}
				if !be.Attached(i, port) {
					t.Errorf("%s: not found after attaching", p.name)
				}
			}
			for i, p := range set.progs {
				be.Detach(i, port)
				if be.Attached(i, port) {
					t.Errorf("%s: still there after detaching", p.name)
				}
			}
			// what an earlier run left
			for i := range set.progs {
				be.Attach(i, port)
			}
			for i, p := range set.progs {
				be.Sweep(i, map[string]bool{port: true})
				if !be.Attached(i, port) {
					t.Errorf("%s: swept from a port that keeps it", p.name)
				}
				be.Sweep(i, nil)
				if be.Attached(i, port) {
					t.Errorf("%s: the sweep left it", p.name)
				}
			}
		})
	}
}

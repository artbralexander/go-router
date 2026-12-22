//go:build linux

package main

// The LAN guard's program in a kernel. It needs root and creates interfaces, so run it
// in a disposable container:
//
//	docker run --rm --privileged --network none -v "$(pwd -W):/src" -w /src golang:1.24 \
//	  go test -count=1 -run LANGuard .
//
// Every frame of languard_test.go's scenarios then goes through the verifier-approved
// program as well (BPF_PROG_TEST_RUN), with real maps, and must get the same verdict as
// in the interpreter.

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"testing"
)

func init() {
	if os.Getuid() != 0 {
		return
	}
	guardKernelTwin = func(t *testing.T, f *fakeGuard) guardTwin {
		be, err := openGuardBackend()
		if err != nil {
			t.Logf("no kernel: %v", err)
			return nil
		}
		k := &kernelTwin{k: be.(*guardKernel), f: f}
		t.Cleanup(k.k.Close)
		for p, idx := range f.ifs {
			// a real interface with the rig's index: a test run may only name one that exists
			m := make([]byte, 16)
			binary.NativeEndian.PutUint32(m[4:], uint32(idx))
			m = rtattr(m, 3, []byte(fmt.Sprintf("lg-%s\x00", p)))
			m = rtattr(m, 18|0x8000, rtattr(nil, 1, []byte("dummy\x00")))
			if err := k.k.nl.request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, m); err != nil && err != syscall.EEXIST {
				t.Logf("no kernel run: dummy %s: %v", p, err)
				return nil
			}
		}
		if err := k.k.Load(nil); err != nil {
			t.Fatalf("the kernel refuses the program: %v", err)
		}
		return k
	}
}

type kernelTwin struct {
	k *guardKernel
	f *fakeGuard
	n int
}

func (k *kernelTwin) Load(f []guardFilter) error       { return k.k.Load(f) }
func (k *kernelTwin) Put(m int, key, val []byte) error { return k.k.Put(m, key, val) }
func (k *kernelTwin) Del(m int, key []byte) error      { return k.k.Del(m, key) }
func (k *kernelTwin) Run(ifindex int, frame []byte) (uint32, error) {
	ctx := make([]byte, 192)
	binary.NativeEndian.PutUint32(ctx[40:], uint32(ifindex))
	attr := make([]byte, 128)
	binary.NativeEndian.PutUint32(attr[0:], uint32(k.k.prog))
	binary.NativeEndian.PutUint32(attr[8:], uint32(len(frame)))
	binary.NativeEndian.PutUint64(attr[16:], ptr(frame))
	binary.NativeEndian.PutUint32(attr[32:], 1)
	binary.NativeEndian.PutUint32(attr[40:], uint32(len(ctx)))
	binary.NativeEndian.PutUint64(attr[48:], ptr(ctx))
	_, err := bpfSys(bpfProgTestRn, attr)
	runtime.KeepAlive(frame)
	runtime.KeepAlive(ctx)
	return binary.NativeEndian.Uint32(attr[4:]), err
}

// TestLANGuardKernelLargeLists loads the program with as many access list entries as the
// configuration accepts.
func TestLANGuardKernelLargeLists(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	// root without privileges (the image build, a plain container): no eBPF
	fd, err := bpfMapNew(bpfMapArray, 4, 4, 1)
	if err != nil {
		t.Skipf("no eBPF maps here: %v", err)
	}
	syscall.Close(fd)
	be, err := openGuardBackend()
	if err != nil {
		t.Skip(err)
	}
	defer be.Close()
	if err := be.Load(guardLargeFilters()); err != nil {
		t.Fatal(err)
	}
}

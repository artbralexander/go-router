package main

import (
	"slices"
	"testing"
)

func TestLabelAllocatorOwners(t *testing.T) {
	a := newLabelSpace()
	a.SetRange(100, 104)
	if !a.Reserve(labelOwnerVRF("red"), 101) || !a.Reserve(labelOwnerVRF("red"), 101) {
		t.Fatal("reserve of a free label, or again by its owner, failed")
	}
	if a.Reserve(labelOwnerLDP, 101) {
		t.Fatal("another owner took a reserved label")
	}
	var got []uint32
	for {
		v, ok := a.Alloc(labelOwnerBGPVPN)
		if !ok {
			break
		}
		got = append(got, v)
	}
	if !slices.Equal(got, []uint32{100, 102, 103, 104}) {
		t.Fatalf("allocated %v", got)
	}
	a.Free(labelOwnerLDP, 100) // not the owner: kept
	if o, _ := a.Owner(100); o != labelOwnerBGPVPN {
		t.Fatalf("owner of 100: %q", o)
	}
	a.Free(labelOwnerBGPVPN, 102)
	if v, ok := a.Alloc(labelOwnerBGPLU); !ok || v != 102 {
		t.Fatalf("realloc %d %v", v, ok)
	}
	a.FreeOwner(labelOwnerBGPVPN)
	if h := a.Held(labelOwnerBGPVPN); len(h) != 0 {
		t.Fatalf("held after FreeOwner %v", h)
	}
	a.FreeOwner("vrf:")
	if _, ok := a.Owner(101); ok {
		t.Fatal("vrf label kept by the prefix release")
	}
	// 102 is still held (bgp-lu): blocks of two fit at 100 and 103 only
	if b, ok := a.AllocBlock(labelOwnerL2VPN, 2); !ok || b != 100 {
		t.Fatalf("block %d %v", b, ok)
	}
	if b, ok := a.AllocBlock(labelOwnerL2VPN, 2); !ok || b != 103 {
		t.Fatalf("second block %d %v", b, ok)
	}
	if _, ok := a.AllocBlock(labelOwnerL2VPN, 1); ok {
		t.Fatal("the space is full")
	}
	if n := len(a.Snapshot()); n != 5 {
		t.Fatalf("snapshot %d", n)
	}
}

// Round robin: a freed label is not handed out again at once.
func TestLabelAllocatorRoundRobin(t *testing.T) {
	a := newLabelSpace()
	a.SetRange(16, 20)
	v, _ := a.Alloc(labelOwnerLDP)
	a.Free(labelOwnerLDP, v)
	if w, _ := a.Alloc(labelOwnerLDP); w == v {
		t.Fatalf("label %d reused at once", v)
	}
}

package main

import (
	"errors"
	"net/netip"
	"os"
	"syscall"
	"testing"
)

// TestVRFUnreachableKernel checks in a real kernel that a VRF created by the
// router does not fall through to the main table, and that removing the VRF
// takes its unreachable defaults away. It needs root:
//
//	docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 go test -count=1 -run VRFUnreachableKernel -v .
func TestVRFUnreachableKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	vd, err := newVRFDataplane()
	if err != nil {
		t.Fatal(err)
	}
	const table = 4251
	idx, err := vd.EnsureVRF("vrfiso0", table)
	if err != nil {
		t.Skipf("no VRF support: %v", err)
	}
	defer vd.DeleteVRF("vrfiso0")
	// idempotent: a second start replaces the routes
	if _, err := vd.EnsureVRF("vrfiso0", table); err != nil {
		t.Fatal(err)
	}
	match := func(dst string) (FwdLookup, error) {
		s, err := newNLSock()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		var l FwdLookup
		b, err := s.query(syscall.RTM_GETROUTE, routeGetMsg(routeGetReq{Dst: netip.MustParseAddr(dst), OIF: idx, FibMatch: true}))
		if err == nil {
			err = parseRouteGet(b, &l, ifNameOf)
		}
		return l, err
	}
	for _, dst := range []string{"192.0.2.1", "2001:db8::1"} {
		v6 := dst == "2001:db8::1"
		// the lookup in the VRF ends at the unreachable route, not in the main table
		l, err := match(dst)
		if err == nil && (l.Type != "unreachable" || l.Table != table) {
			t.Errorf("%s in the VRF: %+v", dst, l)
		} else if err != nil && !errors.Is(err, syscall.EHOSTUNREACH) && !errors.Is(err, syscall.ENETUNREACH) {
			if v6 {
				t.Logf("IPv6: %v", err)
				continue
			}
			t.Errorf("%s in the VRF: %v", dst, err)
		}
		// and it is exactly the route the router installs
		s, err := newNLSock()
		if err != nil {
			t.Fatal(err)
		}
		err = s.request(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, vrfUnreachableMsg(rtmNewRoute, table, v6))
		s.Close()
		if !errors.Is(err, syscall.EEXIST) {
			t.Errorf("%s: unreachable default with metric %d not in table %d: %v", dst, uint32(vrfUnreachableMetric), table, err)
		}
	}
	if err := vd.DeleteVRF("vrfiso0"); err != nil {
		t.Fatal(err)
	}
	// gone with the VRF: nothing is left in the table
	s, err := newNLSock()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b := vrfUnreachableMsg(rtmDelRoute, table, false)
	if err := s.request(syscall.RTM_DELROUTE, 0, b); err == nil {
		t.Error("the IPv4 unreachable default outlived the VRF")
	}
}

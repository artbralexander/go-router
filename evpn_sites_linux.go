//go:build linux

package main

import (
	"net"
	"os/exec"
	"regexp"
)

// The kernel side of the VNIs of other fabrics (evpn_sites.go). They have the devices, the
// gate, the next hops and the socket of a dataplane of their own; what an earlier run left
// behind is removed by the one of our fabric, which starts first.
//
// A VNI number is one device in the kernel. Where both fabrics use the same one, the far
// device has a number that nobody uses: its entries name the real one (NDA_VNI, see tunnel),
// and nftables rewrites the number of what comes from the VTEPs of the other fabric.

type linuxFarDataplane struct {
	*linuxEVPNDataplane
	rules string // in the kernel
}

func (d *linuxEVPNDataplane) FarDataplane() (evpnDataplane, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	d.hasFar = true
	return &linuxFarDataplane{linuxEVPNDataplane: &linuxEVPNDataplane{nl: nl}}, nil
}

func (d *linuxFarDataplane) StartMH([]string) error {
	d.mh = newLinuxMH()
	d.mh.baseNH = mhGroupBase | 0xc00000
	return nil
}

// SetBlocked: only the VNIs of our fabric have access ports.
func (d *linuxFarDataplane) SetBlocked([]mhBlock) error { return nil }

func (d *linuxFarDataplane) SetSources(l []farSources, v6 bool) error {
	script := ""
	if len(l) > 0 {
		script = farRules(l, v6)
	}
	if script == d.rules {
		return nil
	}
	if err := applyFirewall(orStr(script, farRules(nil, v6))); err != nil {
		return err
	}
	d.rules = script
	return nil
}

var farDeviceRE = regexp.MustCompile(`^vxlan[0-9]+s$`)

// sweepFar removes the devices of other fabrics that an earlier run left. The rules stay if
// there will be new ones: a VTEP of the other fabric may still send to this router, and its
// frames must not pass for those of ours.
func sweepFar(d *linuxEVPNDataplane) {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if farDeviceRE.MatchString(i.Name) && ownedDevice(i.Name, evpnBridgeAlias) {
			_ = d.deleteLink(i.Name)
		}
	}
	if !d.hasFar {
		for _, fam := range []string{"ip", "ip6"} { // there is none, as nearly always
			_ = exec.Command("nft", "delete", "table", fam, farNFTTable).Run()
		}
	}
}

var (
	_ gwDataplane        = (*linuxFarDataplane)(nil)
	_ mhDataplane        = (*linuxFarDataplane)(nil)
	_ farSourceDataplane = (*linuxFarDataplane)(nil)
)

//go:build linux

package main

import (
	"net"
	"net/netip"
	"slices"
	"syscall"
)

// Static MACs in the kernel's bridge (evpn_mobility.go).

const ntfSticky = 0x40 // the entry does not move to another port

func (d *linuxEVPNDataplane) AccessPort(v *evpnVNI, port string) (int, bool) {
	i, err := net.InterfaceByName(port)
	if err != nil || !slices.Contains(v.ports, port) {
		return 0, false
	}
	return i.Index, i.Flags&net.FlagUp != 0 && i.Flags&net.FlagRunning != 0
}

func (d *linuxEVPNDataplane) AddStaticMAC(_ *evpnVNI, port string, mac net.HardwareAddr) error {
	idx, err := ifIndex(port)
	if err != nil {
		return err
	}
	return d.neigh(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, idx,
		nudNoARP, ntfMaster|ntfSticky, mac, netip.Addr{})
}

func (d *linuxEVPNDataplane) DelStaticMAC(v *evpnVNI, port string, mac net.HardwareAddr) error {
	return d.DelSegmentMAC(v, port, mac)
}

package main

import "net/netip"

// mrouteDP is the multicast forwarding plane: virtual interfaces plus the
// kernel multicast forwarding cache (MFC). On Linux it is the MRT_* socket API;
// tests use an in-memory fake.
type mrouteDP interface {
	// AddVIF registers an interface. A register VIF delivers whole packets to
	// the daemon for PIM-SM Register encapsulation.
	AddVIF(vif int, ifc *ifaceInfo, register bool) error
	DelVIF(vif int) error
	// SetMFC adds or replaces the entry for (src, grp): packets arriving on iif
	// are copied to every VIF in oifs.
	SetMFC(src, grp netip.Addr, iif int, oifs []int) error
	DelMFC(src, grp netip.Addr) error
	// Packets is the number of packets that arrived for (src, grp) on the right interface.
	Packets(src, grp netip.Addr) (uint64, error)
	// Events delivers kernel upcalls.
	Events() <-chan mrEvent
	Close() error
}

const (
	mrNoCache  = 1 // no MFC entry for a packet
	mrWrongVIF = 2 // a packet arrived on a VIF other than the entry's iif
	mrWholePkt = 3 // a packet for a register VIF
	mrIGMP     = 4 // an IGMP message to a group the router has not joined (Pkt, Ifindex)
)

type mrEvent struct {
	Kind     int
	Src, Grp netip.Addr
	Vif      int
	Ifindex  int
	Pkt      []byte // mrWholePkt, mrIGMP: the complete IP packet
}

// maxVIFs is the kernel's MAXVIFS.
const maxVIFs = 32

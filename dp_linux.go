//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
)

// Linux bridge + VXLAN data plane for EVPN, programmed over rtnetlink.

const (
	iflaInfoKind  = 1
	iflaInfoData  = 2
	ndaDst        = 1
	ndaLLAddr     = 2
	ndaMaster     = 9
	ndaVNI        = 7
	ntfSelf       = 0x02
	ntfMaster     = 0x04
	ntfExtLearned = 0x10
	nudReachable  = 0x02
	nudNoARP      = 0x40
	nudPermanent  = 0x80
)

type linuxEVPNDataplane struct {
	nl *nlSock

	mu     sync.Mutex
	tables map[string]uint32 // VRF device -> the table its unreachable defaults are in

	mh     *linuxMH   // Ethernet segments (evpn_mh_linux.go)
	ports  *portWatch // EVPN access ports, used by the EVPN goroutine only
	hasFar bool       // VNIs of other fabrics have a dataplane of their own (evpn_sites_linux.go)

	gw gwLinux // evpn_multisite_linux.go
	// evpn_single_linux.go, evpn_lease_linux.go
	saSwept, saStopped, saMPLS bool
	gate                       evGateMaps

	mcOnce sync.Once
	mc     *linuxMcast // evpn_mcast_linux.go
}

func newEVPNDataplane() (evpnDataplane, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	return &linuxEVPNDataplane{nl: nl}, nil
}

func ifinfomsg(index int, flags, change uint32) []byte {
	b := make([]byte, 16)
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	binary.NativeEndian.PutUint32(b[8:], flags)
	binary.NativeEndian.PutUint32(b[12:], change)
	return b
}

func (d *linuxEVPNDataplane) createLink(name, kind string, data []byte) error {
	body := ifinfomsg(0, 0, 0)
	body = rtattr(body, syscall.IFLA_IFNAME, append([]byte(name), 0))
	info := rtattr(nil, iflaInfoKind, []byte(kind))
	if data != nil {
		info = rtattr(info, iflaInfoData, data)
	}
	body = rtattr(body, syscall.IFLA_LINKINFO, info)
	err := d.nl.request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, body)
	if errors.Is(err, syscall.EEXIST) {
		return nil
	}
	return err
}

// setMasterUp brings a link up, in the given master. master 0 leaves the link where it
// is; Enslave takes one out.
func (d *linuxEVPNDataplane) setMasterUp(idx, master int) error {
	body := ifinfomsg(idx, syscall.IFF_UP, syscall.IFF_UP)
	if master > 0 {
		body = rtattr(body, syscall.IFLA_MASTER, nlU32(uint32(master)))
	}
	return d.nl.request(syscall.RTM_NEWLINK, 0, body)
}

func ifIndex(name string) (int, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return i.Index, nil
}

// ensureVXLAN creates the VXLAN device of a VNI. One left with another VTEP address or
// VNI is made again: the kernel does not change the local address of a device.
func (d *linuxEVPNDataplane) ensureVXLAN(name string, vni uint32, vtep netip.Addr) error {
	if idx, err := ifIndex(name); err == nil {
		b, err := d.nl.query(syscall.RTM_GETLINK, ifinfomsg(idx, 0, 0))
		if err != nil || len(b) < syscall.SizeofIfInfomsg || !vxlanMoved(b[syscall.SizeofIfInfomsg:], vni, vtep) {
			return nil
		}
		if err := d.deleteLink(name); err != nil {
			return fmt.Errorf("replace vxlan %s: %w", name, err)
		}
	}
	if err := d.createLink(name, "vxlan", vxlanLinkData(vni, vtep)); err != nil {
		return fmt.Errorf("create vxlan %s: %w", name, err)
	}
	return nil
}

func (d *linuxEVPNDataplane) EnsureVNI(v *evpnVNI, vtep netip.Addr) error {
	if _, err := ifIndex(v.bridge); err != nil {
		if err := d.createLink(v.bridge, "bridge", nil); err != nil {
			return fmt.Errorf("create bridge %s: %w", v.bridge, err)
		}
		if idx, err := ifIndex(v.bridge); err == nil { // ReleaseBridge asks for it
			_ = d.nl.request(syscall.RTM_NEWLINK, 0, linkAliasBody(idx, evpnBridgeAlias))
		}
	}
	if err := d.ensureVXLAN(v.vxlan, v.vni, vtep); err != nil {
		return err
	}
	var err error
	if v.brIdx, err = ifIndex(v.bridge); err != nil {
		return err
	}
	if v.vxIdx, err = ifIndex(v.vxlan); err != nil {
		return err
	}
	if err := d.setMasterUp(v.brIdx, 0); err != nil {
		return fmt.Errorf("bridge up: %w", err)
	}
	if err := d.unfence(v.vxIdx); err != nil { // it was in a bridge domain
		return err
	}
	if err := d.setMasterUp(v.vxIdx, v.brIdx); err != nil {
		return fmt.Errorf("enslave %s: %w", v.vxlan, err)
	}
	for _, p := range v.ports {
		idx, err := ifIndex(p)
		if err != nil {
			return err
		}
		if err := d.setMasterUp(idx, v.brIdx); err != nil {
			return fmt.Errorf("enslave %s: %w", p, err)
		}
		if d.ports == nil {
			d.ports = newPortWatch("EVPN access port")
		}
		d.ports.done(p, idx)
	}
	return nil
}

// KeepPorts puts access ports that were recreated back into their VNI's bridge
// (l2_keeper.go has the rules).
func (d *linuxEVPNDataplane) KeepPorts(vnis []*evpnVNI) {
	if d.ports == nil {
		return // no VNI has access ports
	}
	links := linkIndexes()
	want, of := map[string]string{}, map[string]*evpnVNI{}
	for _, v := range vnis {
		if links[v.bridge] != v.brIdx {
			continue // not the bridge the VNI runs on
		}
		for _, p := range v.ports {
			want[p], of[p] = v.bridge, v
		}
	}
	for _, p := range d.ports.check(want, links, ifaceMaster, func(string) bool { return false }) {
		v := of[p]
		err := d.nl.request(syscall.RTM_NEWLINK, 0, setMasterMsg(links[p], v.brIdx))
		if err == nil && !kernelLinks.shut(p) {
			err = d.setMasterUp(links[p], 0)
		}
		if err != nil {
			if d.ports.once(p, err.Error()) {
				slog.Warn("evpn: access port came back but cannot join its bridge, will retry", "proto", "evpn", "vni", v.vni, "interface", p, "err", err)
			}
			continue
		}
		d.ports.done(p, links[p])
		slog.Info("evpn: access port is back in its bridge", "proto", "evpn", "vni", v.vni, "interface", p, "bridge", v.bridge)
	}
}

func ndmsg(ifindex int, state uint16, flags uint8) []byte {
	b := make([]byte, 12)
	b[0] = syscall.AF_BRIDGE
	binary.NativeEndian.PutUint32(b[4:], uint32(ifindex))
	binary.NativeEndian.PutUint16(b[8:], state)
	b[10] = flags
	return b
}

func (d *linuxEVPNDataplane) LocalMACs(v *evpnVNI) ([]net.HardwareAddr, error) {
	msgs, err := d.nl.dump(syscall.RTM_GETNEIGH, ndmsg(0, 0, 0))
	if err != nil {
		return nil, err
	}
	var out []net.HardwareAddr
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWNEIGH || len(m.Data) < 12 || m.Data[0] != syscall.AF_BRIDGE {
			continue
		}
		idx := int(binary.NativeEndian.Uint32(m.Data[4:8]))
		state := binary.NativeEndian.Uint16(m.Data[8:10])
		flags := m.Data[10]
		attrs := parseAttrs(m.Data[12:])
		mac, master := attrs[ndaLLAddr], attrs[ndaMaster]
		if len(mac) != 6 || len(master) != 4 || int(binary.NativeEndian.Uint32(master)) != v.brIdx {
			continue
		}
		if idx == v.vxIdx || idx == v.brIdx || state&(nudPermanent|nudNoARP) != 0 || flags&ntfExtLearned != 0 {
			continue
		}
		out = append(out, net.HardwareAddr(append([]byte(nil), mac...)))
	}
	return out, nil
}

// tunnel is neigh for an entry of the VXLAN device: where frames for a MAC go.
func (d *linuxEVPNDataplane) tunnel(typ, flags uint16, v *evpnVNI, state uint16, mac net.HardwareAddr, dst netip.Addr) error {
	body := ndmsg(v.vxIdx, state, ntfSelf)
	body = rtattr(rtattr(body, ndaLLAddr, mac), ndaDst, dst.AsSlice())
	if v.dev != 0 {
		body = rtattr(body, ndaVNI, nlU32(v.vni)) // not the device's own (evpn_sites_linux.go)
	}
	return d.nl.request(typ, flags, body)
}

func (d *linuxEVPNDataplane) neigh(typ, flags uint16, ifindex int, state uint16, ntf uint8, mac net.HardwareAddr, dst netip.Addr) error {
	body := ndmsg(ifindex, state, ntf)
	body = rtattr(body, ndaLLAddr, mac)
	if dst.IsValid() {
		body = rtattr(body, ndaDst, dst.AsSlice())
	}
	return d.nl.request(typ, flags, body)
}

var zeroMAC = net.HardwareAddr{0, 0, 0, 0, 0, 0}

func (d *linuxEVPNDataplane) AddRemoteMAC(v *evpnVNI, mac net.HardwareAddr, vtep netip.Addr) error {
	// VXLAN FDB: where to tunnel frames for this MAC
	if err := d.tunnel(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, v,
		nudPermanent|nudNoARP, mac, vtep); err != nil {
		return err
	}
	// bridge FDB: the MAC lives behind the VXLAN port (control-plane learned)
	return d.neigh(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, v.vxIdx,
		nudReachable, ntfMaster|ntfExtLearned, mac, netip.Addr{})
}

func (d *linuxEVPNDataplane) DelRemoteMAC(v *evpnVNI, mac net.HardwareAddr, vtep netip.Addr) error {
	err1 := d.neigh(syscall.RTM_DELNEIGH, 0, v.vxIdx, 0, ntfSelf, mac, vtep)
	if v.dev != 0 {
		err1 = d.tunnel(syscall.RTM_DELNEIGH, 0, v, 0, mac, vtep)
	}
	err2 := d.neigh(syscall.RTM_DELNEIGH, 0, v.vxIdx, 0, ntfMaster, mac, netip.Addr{})
	if err1 != nil {
		return err1
	}
	return err2
}

func (d *linuxEVPNDataplane) AddFlood(v *evpnVNI, vtep netip.Addr) error {
	return d.tunnel(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE|syscall.NLM_F_APPEND, v, nudPermanent|nudNoARP, zeroMAC, vtep)
}

func (d *linuxEVPNDataplane) DelFlood(v *evpnVNI, vtep netip.Addr) error {
	return d.tunnel(syscall.RTM_DELNEIGH, 0, v, 0, zeroMAC, vtep)
}

// ---------------------------------------------------------------- VRFs and L3VNIs

const (
	iflaVrfTable = 1
	iflaAddress  = 1 // IFLA_ADDRESS
)

func newVRFDataplane() (vrfDataplane, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	return &linuxEVPNDataplane{nl: nl}, nil
}

func (d *linuxEVPNDataplane) createLinkAttrs(name, kind string, data []byte, mac net.HardwareAddr) error {
	body := ifinfomsg(0, 0, 0)
	body = rtattr(body, syscall.IFLA_IFNAME, append([]byte(name), 0))
	if mac != nil {
		body = rtattr(body, iflaAddress, mac)
	}
	info := rtattr(nil, iflaInfoKind, []byte(kind))
	if data != nil {
		info = rtattr(info, iflaInfoData, data)
	}
	body = rtattr(body, syscall.IFLA_LINKINFO, info)
	err := d.nl.request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, body)
	if errors.Is(err, syscall.EEXIST) {
		return nil
	}
	return err
}

func (d *linuxEVPNDataplane) deleteLink(name string) error {
	idx, err := ifIndex(name)
	if err != nil {
		return nil // already gone
	}
	return d.nl.request(syscall.RTM_DELLINK, 0, ifinfomsg(idx, 0, 0))
}

func (d *linuxEVPNDataplane) EnsureVRF(name string, table uint32) (int, error) {
	if idx, err := ifIndex(name); err == nil {
		// a device of an earlier process with another table: the kernel does not change it
		b, err := d.nl.query(syscall.RTM_GETLINK, ifinfomsg(idx, 0, 0))
		if err == nil && len(b) >= syscall.SizeofIfInfomsg {
			if t, ok := linkVRFTable(b[syscall.SizeofIfInfomsg:]); ok && t != table {
				slog.Info("vrf device made again: its table changed", "vrf", name, "was", t, "table", table)
				for _, v6 := range []bool{false, true} { // its unreachable defaults
					_ = d.nl.request(syscall.RTM_DELROUTE, 0, vrfUnreachableMsg(rtmDelRoute, t, v6))
				}
				if err := d.deleteLink(name); err != nil {
					return 0, fmt.Errorf("replace vrf %s: %w", name, err)
				}
			}
		}
	}
	if _, err := ifIndex(name); err != nil {
		if err := d.createLinkAttrs(name, "vrf", rtattr(nil, iflaVrfTable, nlU32(table)), nil); err != nil {
			return 0, fmt.Errorf("create vrf %s: %w", name, err)
		}
	}
	idx, err := ifIndex(name)
	if err != nil {
		return 0, err
	}
	if err := d.vrfUnreachable(name, table, true); err != nil {
		return 0, err
	}
	return idx, d.setMasterUp(idx, 0)
}

// vrfUnreachable adds (or removes) the unreachable IPv4 and IPv6 defaults of a
// VRF table, which keep its lookups from falling through to the main table
// (see vrfUnreachableMsg). Unreachable routes have no device, so they outlive
// the VRF device and are removed explicitly. A kernel without IPv6 has no IPv6
// table to protect.
func (d *linuxEVPNDataplane) vrfUnreachable(name string, table uint32, add bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !add {
		t, ok := d.tables[name]
		if !ok {
			return nil
		}
		delete(d.tables, name)
		var errs []error
		for _, v6 := range []bool{false, true} {
			err := d.nl.request(syscall.RTM_DELROUTE, 0, vrfUnreachableMsg(rtmDelRoute, t, v6))
			if err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.EAFNOSUPPORT) {
				errs = append(errs, fmt.Errorf("vrf %s: remove unreachable default: %w", name, err))
			}
		}
		return errors.Join(errs...)
	}
	for _, v6 := range []bool{false, true} {
		err := d.nl.request(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, vrfUnreachableMsg(rtmNewRoute, table, v6))
		if err != nil && !(v6 && errors.Is(err, syscall.EAFNOSUPPORT)) {
			return fmt.Errorf("vrf %s: unreachable default in table %d: %w", name, table, err)
		}
	}
	if d.tables == nil {
		d.tables = map[string]uint32{}
	}
	d.tables[name] = table
	return nil
}

func (d *linuxEVPNDataplane) DeleteVRF(name string) error {
	return errors.Join(d.vrfUnreachable(name, 0, false), d.deleteLink(name))
}

func (d *linuxEVPNDataplane) Enslave(ifname string, vrfIdx int, up bool) error {
	idx, err := ifIndex(ifname)
	if err != nil {
		return err
	}
	if err := d.nl.request(syscall.RTM_NEWLINK, 0, setMasterMsg(idx, vrfIdx)); err != nil || !up {
		return err
	}
	// a subinterface cannot come up while its port is down; it does when the port does
	if err := d.setMasterUp(idx, 0); err != nil && !errors.Is(err, syscall.ENETDOWN) {
		return err
	}
	return nil
}

func (d *linuxEVPNDataplane) EnsureL3VNI(vrfIdx int, _, vni uint32, vtep netip.Addr, rmac net.HardwareAddr) (int, int, error) {
	br, vx := l3vniNames(vni)
	if _, err := ifIndex(br); err != nil {
		if err := d.createLinkAttrs(br, "bridge", nil, rmac); err != nil {
			return 0, 0, fmt.Errorf("create %s: %w", br, err)
		}
	}
	if err := d.ensureVXLAN(vx, vni, vtep); err != nil {
		return 0, 0, err
	}
	brIdx, err := ifIndex(br)
	if err != nil {
		return 0, 0, err
	}
	vxIdx, err := ifIndex(vx)
	if err != nil {
		return 0, 0, err
	}
	if err := d.setMasterUp(brIdx, vrfIdx); err != nil {
		return 0, 0, fmt.Errorf("%s into vrf: %w", br, err)
	}
	if err := d.setMasterUp(vxIdx, brIdx); err != nil {
		return 0, 0, fmt.Errorf("enslave %s: %w", vx, err)
	}
	// The bridge has no address, and there even the loose reverse path filter drops what
	// another interface leads back to: the answers of a host behind a gateway in a VNI, for
	// example. The interface's value is not enough when "all" is set.
	if err := writeSysctl("net/ipv4/conf/"+br+"/rp_filter", "0"); err != nil {
		slog.Warn("cannot turn the reverse path filter off: packets that return another way are dropped", "proto", "evpn", "interface", br, "err", err)
	}
	return brIdx, vxIdx, nil
}

func (d *linuxEVPNDataplane) DeleteL3VNI(vni uint32) error {
	br, vx := l3vniNames(vni)
	err1 := d.deleteLink(vx)
	err2 := d.deleteLink(br)
	return errors.Join(err1, err2)
}

func ndmsgFamily(family uint8, ifindex int, state uint16, flags uint8) []byte {
	b := ndmsg(ifindex, state, flags)
	b[0] = family
	return b
}

// AddRMAC makes a remote VTEP reachable as an on-link router in the VRF:
// a neighbor entry VTEP -> router MAC on the L3VNI bridge, and VXLAN FDB
// entries sending that MAC to the VTEP.
func (d *linuxEVPNDataplane) AddRMAC(brIdx, vxIdx int, vtep netip.Addr, rmac net.HardwareAddr) error {
	if err := d.AddRemoteMAC(&evpnVNI{brIdx: brIdx, vxIdx: vxIdx}, rmac, vtep); err != nil {
		return err
	}
	for _, nh := range vtepNextHops(vtep) {
		fam := uint8(syscall.AF_INET)
		if nh.Is6() {
			fam = syscall.AF_INET6
		}
		body := ndmsgFamily(fam, brIdx, nudNoARP|nudPermanent, 0)
		body = rtattr(body, ndaDst, nh.AsSlice())
		body = rtattr(body, ndaLLAddr, rmac)
		if err := d.nl.request(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, body); err != nil {
			return err
		}
	}
	return nil
}

func (d *linuxEVPNDataplane) DelRMAC(brIdx, vxIdx int, vtep netip.Addr, rmac net.HardwareAddr) error {
	var err1 error
	for _, nh := range vtepNextHops(vtep) {
		fam := uint8(syscall.AF_INET)
		if nh.Is6() {
			fam = syscall.AF_INET6
		}
		body := ndmsgFamily(fam, brIdx, 0, 0)
		body = rtattr(body, ndaDst, nh.AsSlice())
		err1 = errors.Join(err1, d.nl.request(syscall.RTM_DELNEIGH, 0, body))
	}
	err2 := d.DelRemoteMAC(&evpnVNI{brIdx: brIdx, vxIdx: vxIdx}, rmac, vtep)
	return errors.Join(err1, err2)
}

// DeleteVNI removes the VXLAN device of an L2 VNI. The bridge stays: it may hold ports
// the router did not add.
func (d *linuxEVPNDataplane) DeleteVNI(v *evpnVNI) error { return d.deleteLink(v.vxlan) }

// evpnBridgeAlias marks the bridges that EVPN created.
const evpnBridgeAlias = "bgprouter:evpn"

// ReleaseBridge removes the VNI's bridge when EVPN moves to VPP, whose interface takes
// the name. A bridge that EVPN did not create, or that holds other ports, stays.
func (d *linuxEVPNDataplane) ReleaseBridge(v *evpnVNI) error {
	if _, err := ifIndex(v.bridge); err != nil {
		return nil // already gone
	}
	if !ownedDevice(v.bridge, evpnBridgeAlias) {
		return fmt.Errorf("bridge %s was not created by EVPN and stays: VPP needs its name, remove it", v.bridge)
	}
	ports, err := os.ReadDir("/sys/class/net/" + v.bridge + "/brif")
	if err != nil {
		return err
	}
	for _, p := range ports {
		if p.Name() != v.vxlan && !slices.Contains(v.ports, p.Name()) {
			return fmt.Errorf("bridge %s stays, it also holds port %s: VPP needs its name, remove it", v.bridge, p.Name())
		}
	}
	return d.deleteLink(v.bridge)
}

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The VXLAN device in the bridge of a bridge domain, and the probes (evpn_multisite.go).
// The bridge belongs to the instance over MPLS or to the pseudowire manager; the device's
// alias tells linuxL2DP to leave it there.

type gwLinux struct {
	s     *sockFD
	ports map[string]gwPorts // of a bridge, for the probes
}

type gwPorts struct {
	at  time.Time
	idx []int
	mpl []bool
}

func (d *linuxEVPNDataplane) JoinBridge(v *evpnVNI, vtep netip.Addr) (fresh bool, err error) {
	br, err := ifIndex(v.bridge)
	if err != nil || !ownedDevice(v.bridge, l2vpnAlias) {
		return false, fmt.Errorf("the bridge %s is not there", v.bridge)
	}
	if err := d.ensureVXLAN(v.vxlan, v.device(), vtep); err != nil {
		return false, err
	}
	vx, err := ifIndex(v.vxlan)
	if err != nil {
		return false, err
	}
	if v.brIdx == br && v.vxIdx == vx && l2linkMaster(vx) == br {
		return false, nil
	}
	if !ownedDevice(v.vxlan, evpnBridgeAlias) {
		if err := d.nl.request(syscall.RTM_NEWLINK, 0, linkAliasBody(vx, evpnBridgeAlias)); err != nil {
			return false, err
		}
	}
	if err := l2nlSetUp(d.nl, vx, false); err != nil { // until the gateway may forward
		return false, err
	}
	if l2linkMaster(vx) != br {
		if err := l2nlSetMaster(d.nl, vx, br); err != nil {
			return false, fmt.Errorf("%s into %s: %w", v.vxlan, v.bridge, err)
		}
	}
	// the routes say what is behind the tunnels
	if err := l2nlBrport(d.nl, vx, false, true); err != nil {
		return false, err
	}
	v.brIdx, v.vxIdx = br, vx
	return true, nil
}

func (d *linuxEVPNDataplane) OpenVNI(v *evpnVNI, up bool) error {
	idx, err := ifIndex(v.vxlan)
	if err != nil {
		if up {
			return err
		}
		return nil
	}
	return l2nlSetUp(d.nl, idx, up)
}

const gwFenceName = "bgpr_evpn_fence"

// Fence puts the gate on both directions of the VXLAN device (evpn_lease.go). One that a
// daemon before this one left is replaced or removed: it is shut for good.
func (d *linuxEVPNDataplane) Fence(v *evpnVNI, on bool) error {
	if !on {
		return d.unfence(v.vxIdx)
	}
	if err := d.gate.open(); err != nil {
		return err
	}
	code, err := saOpenProgram(nil, d.gate.lease, d.gate.progs).assemble()
	if err != nil {
		return err
	}
	prog, err := bpfProgNew(bpfProgSchedCl, code, gwFenceName)
	if err != nil {
		return fmt.Errorf("the program that closes %s without this process: %w", v.vxlan, err)
	}
	defer syscall.Close(prog) // the classifier holds it
	for _, parent := range []uint32{tcIngressParent, tcEgressParent} {
		if err := l2tcAttachAt(d.nl, v.vxIdx, parent, prog, gwFenceName, saTCPrio, saTCProto); err != nil {
			return fmt.Errorf("%s: %w", v.vxlan, err)
		}
	}
	return nil
}

func (d *linuxEVPNDataplane) unfence(vx int) error {
	for _, parent := range []uint32{tcEgressParent, tcIngressParent} {
		if !l2tcHasAt(d.nl, vx, parent, gwFenceName) {
			continue
		}
		if err := d.nl.request(syscall.RTM_DELTFILTER, 0, tcMsg(vx, 1, parent, saTCPrio<<16|uint32(htons(saTCProto)))); err != nil {
			return fmt.Errorf("remove the program that closed the device: %w", err)
		}
	}
	return nil
}

// probePorts are the ports of a bridge toward other routers.
func (d *linuxEVPNDataplane) probePorts(v *evpnVNI) gwPorts {
	p := d.gw.ports[v.bridge]
	if time.Since(p.at) < 2*time.Second {
		return p
	}
	p = gwPorts{at: time.Now()}
	home := v.homeDevice() // with two fabrics
	names, _ := os.ReadDir("/sys/class/net/" + v.bridge + "/brif")
	for _, n := range names {
		m := isPWPort(n.Name()) || strings.HasPrefix(n.Name(), "l2et") || n.Name() == home
		if !m && n.Name() != v.vxlan {
			continue
		}
		if i, err := net.InterfaceByName(n.Name()); err == nil && i.Flags&net.FlagUp != 0 {
			p.idx, p.mpl = append(p.idx, i.Index), append(p.mpl, m)
		}
	}
	if d.gw.ports == nil {
		d.gw.ports = map[string]gwPorts{}
	}
	d.gw.ports[v.bridge] = p
	return p
}

func (d *linuxEVPNDataplane) SendProbe(v *evpnVNI, frame func(side uint8) []byte) {
	if d.gw.s == nil {
		return
	}
	p := d.probePorts(v)
	for i, idx := range p.idx {
		b := frame(gwSideX)
		if p.mpl[i] {
			b = frame(gwSideM)
		}
		to := &syscall.SockaddrLinklayer{Ifindex: idx, Halen: 6, Protocol: htons(gwEtherType)}
		copy(to.Addr[:], gwGroup[:])
		// a frame that is lost is followed by the next
		_ = d.gw.s.control(func(fd int) error { return syscall.Sendto(fd, b, syscall.MSG_DONTWAIT, to) })
	}
}

func (d *linuxEVPNDataplane) ListenProbes(heard func(bridge string, side uint8, frame []byte)) (stop func()) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(gwEtherType)))
	if err != nil {
		return nil
	}
	s, err := newSockFD(fd)
	if err != nil {
		return nil
	}
	d.gw.s = s
	go func() {
		b := make([]byte, 256)
		for {
			n, from, err := s.recvfrom(b)
			if errors.Is(err, os.ErrClosed) {
				return
			}
			ll, ok := from.(*syscall.SockaddrLinklayer)
			if err != nil || !ok {
				time.Sleep(100 * time.Millisecond) // a device that went down
				continue
			}
			i, err1 := net.InterfaceByIndex(ll.Ifindex)
			m, err2 := net.InterfaceByIndex(l2linkMaster(ll.Ifindex))
			if err1 != nil || err2 != nil {
				continue // the outer end of a pair
			}
			side := uint8(gwSideX)
			if isL2VPNDevice(i.Name) {
				side = gwSideM
			}
			heard(m.Name, side, b[:n])
		}
	}()
	return func() { s.Close(); d.gw.s = nil }
}

// SideMTU is the size of the packets that fit through each side, 0 if not known.
func (d *linuxEVPNDataplane) SideMTU(v *evpnVNI) (vxlan, mpls int) {
	mtu := func(n string) int {
		b, _ := os.ReadFile("/sys/class/net/" + n + "/mtu")
		m, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		return m
	}
	vxlan = mtu(v.vxlan)
	if home := v.homeDevice(); home != "" {
		return vxlan, mtu(home)
	}
	names, _ := os.ReadDir("/sys/class/net/" + v.bridge + "/brif")
	for _, n := range names {
		if !isPWPort(n.Name()) && !strings.HasPrefix(n.Name(), "l2ev") {
			continue
		}
		// the device has room for the frame's header and two tags (linuxL2DP.SetPW)
		if m := mtu(n.Name()) - 14 - 4 - 4; m > 0 && (mpls == 0 || m < mpls) {
			mpls = m
		}
	}
	return vxlan, mpls
}

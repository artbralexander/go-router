package main

import (
	"bufio"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Linux side of the BFD echo function: the echo packet is built by hand and sent on an
// AF_PACKET socket to the neighbor's MAC address, because its destination IP is our own
// address and the kernel would otherwise deliver it locally. The neighbor's kernel routes
// it back (it has to forward IPv4); to accept it here the interface needs accept_local=1
// and a relaxed rp_filter, which dialBFDEcho sets.

type pktEchoer struct {
	fd      int
	idx     int
	iface   string
	srcMAC  [6]byte
	local   netip.Addr
	peer    netip.Addr
	port    uint16
	mu      sync.Mutex
	dstMAC  [6]byte
	haveMAC bool
	macAt   time.Time
}

func dialBFDEcho(peer, local netip.Addr, iface string) (bfdEchoer, error) {
	if !peer.Is4() || !local.Is4() {
		return nil, fmt.Errorf("echo needs IPv4")
	}
	ifc, err := echoInterface(local, iface)
	if err != nil {
		return nil, err
	}
	sysctls := [][2]string{
		{"net/ipv4/conf/" + ifc.Name + "/accept_local", "1"},
		{"net/ipv4/conf/" + ifc.Name + "/rp_filter", "0"},
		{"net/ipv4/conf/all/rp_filter", "0"},
	}
	if vrf, _ := deviceVRF(ifc.Name); vrf != "" {
		// a packet that arrives in a VRF is checked against the VRF device's settings
		sysctls = append(sysctls, [2]string{"net/ipv4/conf/" + vrf + "/accept_local", "1"},
			[2]string{"net/ipv4/conf/" + vrf + "/rp_filter", "0"})
	}
	for _, kv := range sysctls {
		if err := writeSysctl(kv[0], kv[1]); err != nil {
			slog.Default().Warn("bfd echo: cannot set sysctl, returned echo packets may be dropped", "sysctl", kv[0], "err", err)
		}
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(0x0800)))
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	e := &pktEchoer{fd: fd, idx: ifc.Index, iface: ifc.Name, local: local, peer: peer, port: uint16(49152 + rand.Intn(16384))}
	copy(e.srcMAC[:], ifc.HardwareAddr)
	return e, nil
}

// echoInterface finds the interface for the session: the named one, or the one in the
// session's VRF (the default table without a name) that owns local.
func echoInterface(local netip.Addr, name string) (*net.Interface, error) {
	if vrf, _ := deviceVRF(name); name == vrf {
		if name = interfaceOwning(local, vrf); name == "" {
			return nil, fmt.Errorf("no interface owns %s", local)
		}
	}
	return net.InterfaceByName(name)
}

// neighborMAC reads the neighbor's MAC address from the ARP table (the control packets
// have already made the kernel resolve it).
func (e *pktEchoer) neighborMAC() ([6]byte, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.haveMAC && time.Since(e.macAt) < 10*time.Second {
		return e.dstMAC, true
	}
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return e.dstMAC, e.haveMAC
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 6 && fs[0] == e.peer.String() && fs[5] == e.iface {
			if hw, err := net.ParseMAC(fs[3]); err == nil && len(hw) == 6 {
				copy(e.dstMAC[:], hw)
				e.haveMAC, e.macAt = true, time.Now()
				break
			}
		}
	}
	return e.dstMAC, e.haveMAC
}

func (e *pktEchoer) SendEcho(payload []byte) error {
	mac, ok := e.neighborMAC()
	if !ok {
		return fmt.Errorf("no ARP entry for %s on %s", e.peer, e.iface)
	}
	fr := buildEchoFrame(e.srcMAC, mac, e.local, e.port, payload)
	var a [8]byte
	copy(a[:], mac[:])
	// SOCK_DGRAM adds the Ethernet header itself: send from the IP header on
	return syscall.Sendto(e.fd, fr[14:], 0, &syscall.SockaddrLinklayer{Ifindex: e.idx, Halen: 6, Addr: a, Protocol: htons(0x0800)})
}

func (e *pktEchoer) Close() { syscall.Close(e.fd) }

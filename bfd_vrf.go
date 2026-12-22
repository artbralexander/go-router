package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// BFD in VRFs.
//
// A session belongs to one routing table. Its key names the device its sockets are
// bound to: an interface, or the VRF device for a session with no interface (a BGP
// neighbor or static route in a VRF, "peer X vrf NAME"). So the same peer address in two
// VRFs is two sessions, and the VRF of a session named by an interface follows the
// interface.
//
// There is one listener per port, in no VRF: net.ipv4.udp_l3mdev_accept lets it take the
// packets of every VRF. The kernel says on which interface each packet arrived, and a
// packet is only given to a session of that interface's VRF. The one exception is route
// leaking ("nexthop-vrf"): a session whose peer is reached through an interface of
// another VRF also takes the packets that arrive in that VRF.
//
// Nothing has to be undone when a VRF or interface goes away: sending fails, the socket is
// opened again every second, and the device is looked up again.

// bfdArrival is where a packet arrived. The zero value means the platform does not say;
// such a packet is matched by address alone.
type bfdArrival struct {
	vrf   string // "" for the default table
	known bool
	dst   netip.Addr // the packet's destination address, when known
}

// bfdTo is what the listening socket says about a packet's arrival: the interface (0 when
// unknown) and the destination address.
type bfdTo struct {
	ifindex int
	addr    netip.Addr
}

// bfdVRFTTL is how long the answers about devices are remembered.
const bfdVRFTTL = time.Second

type arrivalCache struct {
	mu sync.Mutex
	m  map[int]arrivalEntry
}

type arrivalEntry struct {
	name string
	in   bfdArrival
	ok   bool
	at   time.Time
}

// arrival finds the VRF of the interface with an index. ok is false when the interface no
// longer exists: the packet belongs to nobody.
func (b *BFD) arrival(idx int) (in bfdArrival, ok bool) {
	if idx <= 0 {
		return bfdArrival{}, true
	}
	c := &b.arrivals
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if e, hit := c.m[idx]; hit && now.Sub(e.at) < bfdVRFTTL {
		return e.in, e.ok
	}
	e := arrivalEntry{at: now, name: c.m[idx].name}
	if e.name == "" || sysfsIfindex(e.name) != idx { // new, renamed or gone
		e.name = ""
		if ifc, err := net.InterfaceByIndex(idx); err == nil {
			e.name = ifc.Name
		}
	}
	if e.name != "" {
		e.in.vrf, e.ok = b.vrfOf(e.name)
		e.in.known = e.ok
	}
	if c.m == nil || len(c.m) > 4096 {
		c.m = map[int]arrivalEntry{}
	}
	c.m[idx] = e
	return e.in, e.ok
}

// sessionVRF is the VRF a session is in; ok is false while its device does not exist.
// b.mu must be held.
func (b *BFD) sessionVRF(s *bfdSession, now time.Time) (string, bool) {
	if s.key.iface == "" {
		return "", true
	}
	if s.vrfAt.IsZero() || now.Sub(s.vrfAt) >= bfdVRFTTL {
		s.vrfAt = now
		var v string
		if v, s.vrfOK = b.vrfOf(s.key.iface); s.vrfOK {
			s.vrf = v // the last answer stays for show while the device is missing
		}
	}
	return s.vrf, s.vrfOK
}

// takes reports whether a session accepts a packet that arrived at in, and whether that is
// the session's own VRF rather than one its route leaks into. b.mu must be held.
func (b *BFD) takes(s *bfdSession, in bfdArrival, now time.Time) (ok, own bool) {
	if !in.known {
		return true, true
	}
	vrf, exists := b.sessionVRF(s, now)
	if !exists {
		return false, false
	}
	if vrf == in.vrf {
		return true, true
	}
	if s.key.iface != vrf || b.egress == nil {
		return false, false // bound to an interface: only its own VRF
	}
	if s.viaAt.IsZero() || now.Sub(s.viaAt) >= bfdVRFTTL {
		s.viaAt = now
		s.via, s.viaOK = "", false
		if dev := b.egress(s.key.peer, s.key.iface); dev != "" {
			s.via, s.viaOK = b.vrfOf(dev)
		}
	}
	return s.viaOK && s.via == in.vrf, false
}

// bfdPeerDevice is the device a configured peer's session is bound to.
func (p BFDPeerConf) device() string {
	if p.Interface != "" {
		return p.Interface
	}
	return p.VRF
}

func (p BFDPeerConf) key() bfdKey {
	a, _ := netip.ParseAddr(p.Address)
	la, _ := netip.ParseAddr(p.LocalAddress)
	return bfdKey{a, la, p.device(), p.Multihop}
}

// bfdErrKind is an error without what differs between two attempts: the net package puts
// the random source port in the text.
func bfdErrKind(err error) string {
	var en syscall.Errno
	if errors.As(err, &en) {
		return en.Error()
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		return op.Err.Error()
	}
	return err.Error()
}

// bfdWarnEvery is how often one session repeats the same problem in the log.
const bfdWarnEvery = 5 * time.Minute

// mayWarn limits a repeated message about one session and problem. b.mu must be held.
func (b *BFD) mayWarn(k bfdKey, problem string, now time.Time) bool {
	id := bfdWarnKey{k, problem}
	if at, ok := b.warned[id]; ok && now.Sub(at) < bfdWarnEvery {
		return false
	}
	if len(b.warned) > 1000 {
		for x, at := range b.warned {
			if now.Sub(at) >= bfdWarnEvery {
				delete(b.warned, x)
			}
		}
	}
	b.warned[id] = now
	return true
}

type bfdWarnKey struct {
	key     bfdKey
	problem string
}

// deviceVRF returns the VRF a device belongs to: the device itself when it is a VRF, "" for
// the default table. ok is false when there is no such device.
func deviceVRF(name string) (vrf string, ok bool) {
	idx := sysfsIfindex(name)
	if idx == 0 {
		return "", false
	}
	if m := ifaceMaster(name); m != "" {
		if vrfDevices.is(m, sysfsIfindex(m)) {
			return m, true
		}
		return "", true
	}
	if vrfDevices.is(name, idx) {
		return name, true
	}
	return "", true
}

// connVRF is the VRF an accepted connection arrived in, "" for the default table or when
// unknown. A connection from a link-local address is bound to its interface, others in a
// VRF to the VRF device.
func connVRF(conn net.Conn) string {
	dev := connDevice(conn)
	if dev == "" {
		return ""
	}
	vrf, _ := deviceVRF(dev)
	return vrf
}

// sysfsIfindex is the index of a device, 0 when it does not exist. The net package dumps
// every link to answer that, which is too much for something asked every second.
func sysfsIfindex(name string) int {
	b, err := os.ReadFile("/sys/class/net/" + name + "/ifindex")
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// vrfDevices remembers which devices are VRFs: asking the kernel takes a dump of all links,
// and a device never changes its kind. A "no" is asked again after a while, because a failed
// dump looks the same.
var vrfDevices vrfKinds

type vrfKinds struct {
	mu sync.Mutex
	m  map[string]vrfKind
}

type vrfKind struct {
	idx int
	vrf bool
	at  time.Time
}

func (v *vrfKinds) is(name string, idx int) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.m[name]; ok && k.idx == idx && (k.vrf || time.Since(k.at) < 30*time.Second) {
		return k.vrf
	}
	if v.m == nil || len(v.m) > 4096 {
		v.m = map[string]vrfKind{}
	}
	k := vrfKind{idx, isVRFDevice(name), time.Now()}
	v.m[name] = k
	return k.vrf
}

// egressDevice is the interface the kernel uses toward dst in a VRF ("" for the default
// table), or "" when there is no route.
func egressDevice(dst netip.Addr, vrf string) string {
	q := routeGetReq{Dst: dst}
	if vrf != "" {
		if q.OIF = sysfsIfindex(vrf); q.OIF == 0 {
			return ""
		}
	}
	var l FwdLookup
	if err := kernelRouteGet(q, &l); err != nil || l.Type != "unicast" {
		return ""
	}
	return l.Iface
}

// interfaceOwning is the interface in a VRF ("" for the default table) that has an address:
// two VRFs may use the same one.
func interfaceOwning(a netip.Addr, vrf string) string {
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		addrs, err := interfaceAddrs(ifc.Name)
		if err != nil || !slices.Contains(addrs, a) {
			continue
		}
		if v, ok := deviceVRF(ifc.Name); ok && v == vrf {
			return ifc.Name
		}
	}
	return ""
}

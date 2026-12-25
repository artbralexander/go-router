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

// bfdVRFTTL is how long an answer about a device is used before it is asked for again.
const bfdVRFTTL = time.Second

// bfdFactsMax is how many answers are kept before old ones are thrown away.
const bfdFactsMax = 4096

// bfdFacts are the answers about devices. The kernel may take a second or more for one:
// a list of all links waits for whatever is changing links, in any network namespace. BFD
// cannot wait that long, so the last answer is used until the new one is there.
type bfdFacts struct {
	mu sync.Mutex
	m  map[bfdQuestion]*bfdFact
}

type bfdQuestion struct {
	about string     // "dev", "index" or "via"
	name  string     // a device
	idx   int        // an interface index
	peer  netip.Addr // the peer whose egress interface is wanted
}

type bfdFact struct {
	name   string // index: the name of the interface
	vrf    string
	ok     bool
	asked  bool // there was an answer
	at     time.Time
	asking bool
	ready  chan struct{} // closed when the first answer is there
}

// fact returns the last answer to a question, and has ask bring a new one when it is old:
// in the background while the engine runs (wait is false). asked is false when there was
// no answer yet.
func (f *bfdFacts) fact(q bfdQuestion, wait bool, ask func(last bfdFact) bfdFact) bfdFact {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.m[q]
	if e == nil {
		if f.m == nil {
			f.m = map[bfdQuestion]*bfdFact{}
		}
		if len(f.m) >= bfdFactsMax { // only what nobody asks any more: without an answer packets are dropped
			for k, o := range f.m {
				if !o.asking && time.Since(o.at) > 10*bfdVRFTTL {
					delete(f.m, k)
				}
			}
		}
		e = &bfdFact{ready: make(chan struct{})}
		f.m[q] = e
	}
	if e.asking || e.asked && time.Since(e.at) < bfdVRFTTL {
		return *e
	}
	last := *e
	if wait {
		e.answer(ask(last))
		return *e
	}
	e.asking = true
	go func() {
		a := ask(last)
		f.mu.Lock()
		e.answer(a)
		f.mu.Unlock()
	}()
	return last
}

func (e *bfdFact) answer(a bfdFact) {
	if !e.asked {
		close(e.ready)
	}
	e.name, e.vrf, e.ok, e.asked, e.at, e.asking = a.name, a.vrf, a.ok, true, time.Now(), false
}

// arrival finds the VRF of the interface with an index. ok is false when the interface no
// longer exists: the packet belongs to nobody. Of an interface that is not known yet, ready
// says when to ask again.
func (b *BFD) arrival(idx int) (in bfdArrival, ok bool, ready <-chan struct{}) {
	if idx <= 0 {
		return bfdArrival{}, true, nil
	}
	a := b.facts.fact(bfdQuestion{about: "index", idx: idx}, false, func(last bfdFact) (a bfdFact) {
		a.name = last.name
		if a.name == "" || sysfsIfindex(a.name) != idx { // new, renamed or gone
			a.name = ""
			if ifc, err := net.InterfaceByIndex(idx); err == nil {
				a.name = ifc.Name
			}
		}
		if a.name != "" {
			a.vrf, a.ok = b.vrfOf(a.name)
		}
		return a
	})
	if !a.asked {
		return bfdArrival{}, false, a.ready
	}
	return bfdArrival{vrf: a.vrf, known: a.ok}, a.ok, nil
}

// accept passes on a packet with where it arrived. The first packets of a new interface
// wait for the kernel's answer, and nothing else waits with them.
func (b *BFD) accept(idx int, deliver func(in bfdArrival)) {
	in, ok, ready := b.arrival(idx)
	if ok {
		deliver(in)
		return
	}
	if ready == nil {
		return
	}
	if b.waiting.Add(1) > 64 { // the peers send again
		b.waiting.Add(-1)
		return
	}
	go func() {
		defer b.waiting.Add(-1)
		<-ready
		if in, ok, _ := b.arrival(idx); ok {
			deliver(in)
		}
	}()
}

// sessionVRF is the VRF a session is in; ok is false while its device does not exist, or is
// not known yet. b.mu must be held.
func (b *BFD) sessionVRF(s *bfdSession) (string, bool) {
	if s.key.iface == "" {
		return "", true
	}
	a := b.facts.fact(bfdQuestion{about: "dev", name: s.key.iface}, !b.running, func(last bfdFact) (a bfdFact) {
		if a.vrf, a.ok = b.vrfOf(s.key.iface); !a.ok {
			a.vrf = last.vrf // the last answer stays for show while the device is missing
		}
		return a
	})
	return a.vrf, a.ok
}

// takes reports whether a session accepts a packet that arrived at in, and whether that is
// the session's own VRF rather than one its route leaks into. b.mu must be held.
func (b *BFD) takes(s *bfdSession, in bfdArrival) (ok, own bool) {
	if !in.known {
		return true, true
	}
	vrf, exists := b.sessionVRF(s)
	if !exists {
		return false, false
	}
	if vrf == in.vrf {
		return true, true
	}
	if s.key.iface != vrf || b.egress == nil {
		return false, false // bound to an interface: only its own VRF
	}
	via := b.facts.fact(bfdQuestion{about: "via", name: s.key.iface, peer: s.key.peer}, !b.running, func(bfdFact) (a bfdFact) {
		if dev := b.egress(s.key.peer, s.key.iface); dev != "" {
			a.vrf, a.ok = b.vrfOf(dev)
		}
		return a
	})
	return via.ok && via.vrf == in.vrf, false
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

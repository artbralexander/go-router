package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The kernel side of a vPC domain (mlag_run.go): classifiers, links and their state, the
// control VLAN device, and the MAC table of the switch.

type linuxVPC struct {
	be     tcBackend // the fast worker's
	nl     *nlSock
	fdb    *nlSock // the slow worker's
	mac    [6]byte // what the domain knows this router by
	space  byte    // LACP port numbers
	loaded [2]int  // peer link and VLAN of the programs
	at     map[string]*vpcAt
	hold   map[string]bool // members of static port-channels that are kept down
	wrote  map[vpcMACKey]time.Time
	swept  bool

	replayMu sync.Mutex
	replays  *sockFD
	replayTo map[string]int // legs whose classifier is on, by index
}

// vpcAt is what is on a port, as this run put it there.
type vpcAt struct {
	idx     int
	leg     bool // a port-channel; otherwise a member link or the peer link
	marked  bool
	pass    bool
	gate    int
	cut     bool
	ports   bool // the LACP port numbers' program
	replay  bool
	checked time.Time
}

func openVPCKernel(p vpcPlan) (vpcKernel, [6]byte, error) {
	mac := vpcOwnMAC(p, netFile)
	if mac == [6]byte{} {
		return nil, mac, fmt.Errorf("the peer link %s does not exist", p.PeerLink)
	}
	k := &linuxVPC{mac: mac, space: vpcPortSpace(net.HardwareAddr(mac[:]).String()), at: map[string]*vpcAt{}, hold: map[string]bool{}, wrote: map[vpcMACKey]time.Time{}, replayTo: map[string]int{}}
	var err error
	if k.be, err = openTCBackend(); err != nil {
		return nil, mac, err
	}
	if k.nl, err = newNLSock(); err == nil {
		k.fdb, err = newNLSock()
	}
	if err != nil {
		k.Close()
		return nil, mac, err
	}
	return k, mac, nil
}

func (k *linuxVPC) Close() {
	k.be.Close()
	k.replayMu.Lock()
	if k.replays != nil {
		k.replays.Close()
	}
	k.replayMu.Unlock()
	for _, s := range []*nlSock{k.nl, k.fdb} {
		if s != nil {
			s.Close()
		}
	}
}

func netFile(dev, file string) string { return readTrim("/sys/class/net/" + dev + "/" + file) }

func (k *linuxVPC) Setup(p vpcPlan) error {
	idx := k.be.Index(p.PeerLink)
	if idx == 0 {
		return fmt.Errorf("the peer link %s does not exist", p.PeerLink)
	}
	if want := [2]int{idx, p.VLAN}; k.loaded != want {
		if err := k.be.Load(nil, vpcPrograms(idx, p.VLAN, k.space)); err != nil {
			return fmt.Errorf("vpc classifiers: %w", err)
		}
		k.loaded = want
		for port, a := range k.at { // the new ones take the place of the old ones
			a.marked, a.ports, a.replay, a.idx = false, false, false, 0
			if !a.leg {
				delete(k.at, port)
			}
		}
	}
	if !k.swept { // of ports that a run before this one looked after
		k.swept = true
		legs, members := map[string]bool{}, map[string]bool{}
		for _, l := range p.Legs {
			if l.Reason == "" {
				legs[l.Port] = true
				for _, m := range slices.Concat(l.Members, l.Off) {
					members[m] = true
				}
			}
		}
		for i := range vpcPrograms(0, 0, 0) {
			switch i {
			case vpcProgBlock, vpcProgPass, vpcProgReplay:
				k.be.Sweep(i, legs)
			case vpcProgLinkIn, vpcProgLinkOut:
				k.be.Sweep(i, map[string]bool{p.PeerLink: true})
			default:
				k.be.Sweep(i, members)
			}
		}
	}
	// addresses behind the other router come from it, not from what passes here; and it gets
	// all multicast, for the receivers on its own ports
	setBrport(p.PeerLink, "learning", "0")
	setBrport(p.PeerLink, "multicast_router", "2")
	return k.controlVLAN(p, idx)
}

// setBrport changes a bridge port's setting where it differs.
func setBrport(dev, file, want string) {
	f := "/sys/class/net/" + dev + "/brport/" + file
	if have := readTrim(f); have != "" && have != want {
		_ = os.WriteFile(f, []byte(want), 0)
	}
}

// controlVLAN makes the device the routers talk through: a VLAN of the peer link that the
// bridge does not see.
func (k *linuxVPC) controlVLAN(p vpcPlan, link int) error {
	ip := func(a ...string) error {
		if out, err := exec.Command("ip", a...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip %s: %s", strings.Join(a, " "), strings.TrimSpace(string(out)))
		}
		return nil
	}
	if have := k.be.Index(vpcDev); have != 0 {
		vid := ""
		if b, err := os.ReadFile("/proc/net/vlan/" + vpcDev); err == nil {
			if _, s, ok := strings.Cut(string(b), "VID: "); ok {
				vid = strings.Fields(s)[0]
			}
		}
		if netFile(vpcDev, "iflink") == strconv.Itoa(link) && (vid == "" || vid == strconv.Itoa(p.VLAN)) {
			if netFile(vpcDev, "operstate") == "down" && netFile(p.PeerLink, "carrier") == "1" {
				return ip("link", "set", "dev", vpcDev, "up")
			}
			return nil
		}
		if !strings.HasPrefix(netFile(vpcDev, "ifalias"), vpcAlias) {
			return fmt.Errorf("the interface %s is not this feature's", vpcDev)
		}
		if err := ip("link", "del", "dev", vpcDev); err != nil {
			return err
		}
	}
	if err := ip("link", "add", "link", p.PeerLink, "name", vpcDev, "type", "vlan", "id", strconv.Itoa(p.VLAN)); err != nil {
		return err
	}
	if err := ip("link", "set", "dev", vpcDev, "alias", vpcAlias+" "+net.HardwareAddr(k.mac[:]).String()); err != nil {
		return err
	}
	_ = writeSysctl("net/ipv6/conf/"+vpcDev+"/disable_ipv6", "0")
	_ = writeSysctl("net/ipv6/conf/"+vpcDev+"/addr_gen_mode", "0")
	_ = writeSysctl("net/ipv6/conf/"+vpcDev+"/accept_ra", "0")
	_ = writeSysctl("net/ipv6/conf/"+vpcDev+"/accept_dad", "0")
	_ = writeSysctl("net/ipv6/conf/"+vpcDev+"/keep_addr_on_down", "1")
	return ip("link", "set", "dev", vpcDev, "up")
}

// port is the record of a port, made new when the device was made again.
func (k *linuxVPC) port(name string, leg bool) *vpcAt {
	idx := k.be.Index(name)
	if idx == 0 {
		delete(k.at, name)
		return nil
	}
	a := k.at[name]
	if a != nil && a.idx == idx && time.Since(a.checked) < 5*time.Second {
		return a
	}
	on := func(prog int) bool { return k.be.Attached(prog, name) }
	n := &vpcAt{idx: idx, leg: leg, checked: time.Now()}
	if leg {
		n.pass = on(vpcProgPass)
		n.marked = n.pass || on(vpcProgBlock)
		n.replay = a != nil && a.idx == idx && a.replay && on(vpcProgReplay)
	} else {
		n.gate = vpcGateOpen
		if on(vpcProgGateIn) && on(vpcProgGateOut) {
			n.gate = vpcGateClosed
		} else if on(vpcProgJoinIn) && on(vpcProgJoinOut) {
			n.gate = vpcGateJoin
		}
		n.cut = on(vpcProgLinkIn) && on(vpcProgLinkOut)
		n.ports = a != nil && a.idx == idx && on(vpcProgPortIn) && on(vpcProgPortOut)
	}
	k.at[name] = n
	return n
}

// swap attaches one pair of programs and takes others off, in that order.
func (k *linuxVPC) swap(port string, on, off []int) error {
	for _, p := range on {
		if err := k.be.Attach(p, port); err != nil {
			return fmt.Errorf("%s: %w", port, err)
		}
	}
	for _, p := range off {
		k.be.Detach(p, port)
	}
	return nil
}

func (k *linuxVPC) setGate(m string, gate int) error {
	a := k.port(m, false)
	if a == nil || a.gate == gate {
		return nil
	}
	closed, join := []int{vpcProgGateIn, vpcProgGateOut}, []int{vpcProgJoinIn, vpcProgJoinOut}
	var err error
	switch gate {
	case vpcGateClosed:
		err = k.swap(m, closed, join)
	case vpcGateJoin:
		err = k.swap(m, join, closed)
	default:
		err = k.swap(m, nil, slices.Concat(closed, join))
	}
	if err == nil {
		a.gate = gate
	}
	return err
}

func (k *linuxVPC) setPass(port string, pass bool) error {
	a := k.port(port, true)
	if a == nil {
		return nil
	}
	if !a.replay {
		if err := k.be.Attach(vpcProgReplay, port); err != nil {
			return fmt.Errorf("%s: %w", port, err)
		}
		a.replay = true
		k.replayMu.Lock()
		k.replayTo[port] = a.idx
		k.replayMu.Unlock()
	}
	if a.marked && a.pass == pass {
		return nil
	}
	on, off := vpcProgBlock, vpcProgPass
	if pass {
		on, off = off, on
	}
	if err := k.swap(port, []int{on}, []int{off}); err != nil {
		return err
	}
	a.marked, a.pass = true, pass
	return nil
}

func (k *linuxVPC) setCut(port string, cut bool) error {
	a := k.port(port, false)
	if a == nil || a.cut == cut {
		return nil
	}
	ps := []int{vpcProgLinkIn, vpcProgLinkOut}
	var err error
	if cut {
		err = k.swap(port, ps, nil)
	} else {
		err = k.swap(port, nil, ps)
	}
	if err == nil {
		a.cut = cut
	}
	return err
}

func linkIsUp(dev string) bool {
	v, err := strconv.ParseUint(strings.TrimPrefix(netFile(dev, "flags"), "0x"), 16, 32)
	return err == nil && v&syscall.IFF_UP != 0
}

func (k *linuxVPC) setLink(nl *nlSock, dev string, up bool) error {
	idx := k.be.Index(dev)
	if idx == 0 || linkIsUp(dev) == up {
		return nil
	}
	flags := uint32(0)
	if up {
		flags = syscall.IFF_UP
	}
	if err := nl.request(syscall.RTM_NEWLINK, 0, ifinfomsg(idx, flags, syscall.IFF_UP)); err != nil {
		return fmt.Errorf("%s: %w", dev, err)
	}
	return nil
}

// Apply does first what takes away, then what gives.
func (k *linuxVPC) Apply(p vpcPlan, w vpcWants) error {
	if k.loaded == [2]int{} {
		return nil // Setup has said why
	}
	var errs []error
	do := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	used := map[string]bool{p.PeerLink: true}
	for _, l := range w.Legs {
		used[l.Port] = true
		if !l.Pass {
			do(k.setPass(l.Port, false))
		}
	}
	for _, l := range w.Legs {
		for _, m := range l.Members {
			used[m] = true
			if l.Down {
				do(k.setLink(k.nl, m, false))
			}
			if a := k.port(m, false); a != nil && a.gate > l.Gate {
				do(k.setGate(m, l.Gate))
			}
		}
		// a port-channel that is shut down keeps its member links up otherwise, and would
		// carry frames before this worker hears that it is in use again
		for _, m := range l.Off {
			used[m] = true
			do(k.setLink(k.nl, m, false))
			do(k.setGate(m, vpcGateClosed))
		}
	}
	if w.Cut {
		do(k.setCut(p.PeerLink, true))
	}
	if len(errs) > 0 {
		return errors.Join(errs...) // nothing opens while something did not close
	}
	held := errDisabled.held()
	for _, l := range w.Legs {
		for _, m := range l.Members {
			if a := k.port(m, false); a != nil && !a.ports {
				if err := k.swap(m, []int{vpcProgPortIn, vpcProgPortOut}, nil); err != nil {
					do(err)
				} else {
					a.ports = true
				}
			}
			do(k.setGate(m, l.Gate))
			if !l.Down && !held[m] {
				do(k.setLink(k.nl, m, true))
			}
		}
		do(k.setPass(l.Port, l.Pass))
	}
	if !w.Cut {
		do(k.setCut(p.PeerLink, false))
	}
	for _, m := range w.Hold {
		k.hold[m] = true
		do(k.setLink(k.nl, m, false))
	}
	for m := range k.hold {
		if !slices.Contains(w.Hold, m) {
			delete(k.hold, m)
			if !used[m] {
				k.release(p, m)
			}
		}
	}
	for port := range k.at { // legs and links that are none any more
		if !used[port] {
			leg := k.at[port].leg
			k.clean(port)
			if !leg {
				k.release(p, port)
			}
		}
	}
	return errors.Join(errs...)
}

// release brings up a link that is none of a leg any more, unless something else has it down.
func (k *linuxVPC) release(p vpcPlan, port string) {
	if !slices.Contains(p.Down, port) && k.be.Index(port) != 0 && !linkIsUp(port) {
		go func() { _ = errDisabled.raise(port) }() // it waits for the layer 2 planner
	}
}

func (k *linuxVPC) clean(port string) {
	if k.be.Index(port) != 0 {
		for i := range vpcPrograms(0, 0, 0) {
			k.be.Detach(i, port)
		}
		setBrport(port, "multicast_router", "1")
	}
	k.replayMu.Lock()
	delete(k.replayTo, port)
	k.replayMu.Unlock()
	delete(k.at, port)
}

func (k *linuxVPC) Observe(p vpcPlan, ver uint64) vpcObs {
	o := vpcObs{Applied: ver, At: time.Now(), Link: netFile(p.PeerLink, "carrier") == "1", Legs: map[int]vpcObsLeg{}}
	if k.loaded == [2]int{} {
		return vpcObs{Legs: o.Legs}
	}
	if a := k.port(p.PeerLink, false); a != nil {
		o.Cut = a.cut
	}
	for _, l := range p.Legs {
		if l.Reason != "" {
			continue
		}
		x := vpcObsLeg{Down: true}
		if a := k.port(l.Port, true); a != nil {
			x.Exists, x.Marked, x.Pass = true, a.marked, a.pass
		}
		first := true
		for _, m := range l.Members {
			a := k.port(m, false)
			if a == nil {
				continue
			}
			x.Mixed = x.Mixed || !first && a.gate != x.Gate
			x.Gate = max(x.Gate, a.gate)
			first = false
			x.Down = x.Down && !linkIsUp(m)
			x.Carrier = x.Carrier || netFile(m, "carrier") == "1"
		}
		for _, m := range l.Off {
			a := k.port(m, false)
			x.Loose = x.Loose || a != nil && a.gate != vpcGateClosed && linkIsUp(m)
		}
		x.LACP = x.Carrier && sysLACPUp(l.Members)
		o.Legs[l.ID] = x
	}
	return o
}

// ---------------------------------------------------------------- multicast

func (k *linuxVPC) Listen(port string, fn func(tagged bool, tci uint16, frame []byte)) (io.Closer, error) {
	return listenFrames(port, vpcSnoopFilter, false, fn)
}

// Replay gives a frame to the bridge as if the port had received it: the classifier
// bgpr_vpc_replay turns it around.
func (k *linuxVPC) Replay(r vpcReplay) error {
	idx, err := ifIndex(r.Port)
	if err != nil {
		return err
	}
	k.replayMu.Lock()
	defer k.replayMu.Unlock()
	if k.replayTo[r.Port] != idx {
		return fmt.Errorf("%s: no classifier for frames that are played back", r.Port) // it would leave
	}
	if k.replays == nil {
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("packet socket: %w", err)
		}
		if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, vpcReplayMark); err != nil {
			syscall.Close(fd)
			return fmt.Errorf("SO_MARK: %w", err)
		}
		if k.replays, err = newSockFD(fd); err != nil {
			return err
		}
	}
	f := r.Frame
	if r.VLAN != 0 {
		f = slices.Concat(f[:12], []byte{0x81, 0, byte(r.VLAN >> 8), byte(r.VLAN)}, f[12:])
	}
	return k.replays.sendto(f, &syscall.SockaddrLinklayer{Protocol: binary.NativeEndian.Uint16(f[12:14]), Ifindex: idx, Halen: 6, Addr: [8]byte{f[0], f[1], f[2], f[3], f[4], f[5]}})
}

// Flood gives a port all multicast, or only what its receivers ask for.
func (k *linuxVPC) Flood(port string, on bool) {
	setBrport(port, "multicast_router", map[bool]string{true: "2", false: "1"}[on])
}

func (k *linuxVPC) Shut(name string, down bool) error {
	if down {
		return k.setLink(k.fdb, name, false)
	}
	return errDisabled.raise(name)
}

// ---------------------------------------------------------------- MAC table

func vpcFDBMsg(idx int, k vpcMACKey, state uint16, flags uint8) []byte {
	b := rtattr(ndmsg(idx, state, flags), ndaLLAddr, k.MAC[:])
	return rtattr(b, ndaVLAN, binary.NativeEndian.AppendUint16(nil, uint16(k.VLAN)))
}

func (k *linuxVPC) Place(m vpcMACKey, port string) error {
	idx, err := ifIndex(port)
	if err != nil {
		return err
	}
	k.wrote[m] = time.Now()
	return k.fdb.request(syscall.RTM_NEWNEIGH, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, vpcFDBMsg(idx, m, nudReachable, ntfMaster|ntfExtLearned))
}

func (k *linuxVPC) Unplace(m vpcMACKey, port string) error {
	delete(k.wrote, m)
	idx, err := ifIndex(port)
	if err != nil {
		return nil // it went with the port
	}
	if err := k.fdb.request(syscall.RTM_DELNEIGH, 0, vpcFDBMsg(idx, m, 0, ntfMaster)); err != nil && !errors.Is(err, syscall.ENOENT) {
		return err
	}
	return nil
}

func (k *linuxVPC) Heard(p vpcPlan, now time.Time) ([]vpcHeard, map[vpcMACKey]vpcEntry, error) {
	have := map[vpcMACKey]vpcEntry{}
	sw, err := ifIndex(switchBridge)
	if err != nil {
		return nil, have, nil
	}
	ports := map[int]string{}
	ds, _ := os.ReadDir("/sys/class/net/" + switchBridge + "/brif")
	for _, d := range ds {
		if i := k.be.Index(d.Name()); i != 0 {
			ports[i] = d.Name()
		}
	}
	shared := map[string]bool{p.PeerLink: true}
	for _, l := range p.Legs {
		shared[l.Port] = shared[l.Port] || l.Reason == ""
	}
	msgs, err := k.fdb.dump(syscall.RTM_GETNEIGH, ndmsg(0, 0, 0))
	if err != nil {
		return nil, have, err
	}
	var out []vpcHeard
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWNEIGH || len(m.Data) < 12 || m.Data[0] != syscall.AF_BRIDGE {
			continue
		}
		port := ports[int(binary.NativeEndian.Uint32(m.Data[4:8]))]
		state := binary.NativeEndian.Uint16(m.Data[8:10])
		at := parseAttrs(m.Data[12:])
		if port == "" || len(at[ndaLLAddr]) != 6 || len(at[ndaVLAN]) < 2 || len(at[ndaMaster]) != 4 ||
			int(binary.NativeEndian.Uint32(at[ndaMaster])) != sw || state&nudPermanent != 0 {
			continue
		}
		key := vpcMACKey{[6]byte(at[ndaLLAddr]), int(binary.NativeEndian.Uint16(at[ndaVLAN]))}
		h := vpcHeard{vpcMACKey: key, Port: port, At: now, Ext: m.Data[10]&ntfExtLearned != 0}
		static := state&nudNoARP != 0
		if ci := at[ndaCacheInfo]; len(ci) >= 12 && !static {
			h.At = now.Add(-time.Duration(binary.NativeEndian.Uint32(ci[8:])) * time.Second / clockTicksPerSec)
		}
		if shared[port] {
			have[key] = vpcEntry{Port: port, Ext: h.Ext}
		}
		if port == p.PeerLink {
			continue
		}
		if h.Ext { // written by us; since then the device may have been heard here too
			w, ok := k.wrote[key]
			if !ok {
				w = now
				k.wrote[key] = now
			}
			if !h.At.After(w.Add(time.Second)) || now.Sub(h.At) > p.Aging {
				continue
			}
		}
		out = append(out, h)
	}
	// this router's own addresses in the VLANs
	macs, _, _ := vpcOwnMACs()
	for _, g := range macs { // the virtual ones too
		hw, _ := net.ParseMAC(g.MAC)
		out = append(out, vpcHeard{vpcMACKey: vpcMACKey{[6]byte(hw), g.VLAN}, At: now})
	}
	for key := range k.wrote {
		if _, ok := have[key]; !ok {
			delete(k.wrote, key)
		}
	}
	return out, have, nil
}

func (k *linuxVPC) Remove(p vpcPlan) {
	for _, l := range p.Legs {
		if l.Reason == "" {
			for _, m := range slices.Concat(l.Members, l.Off) {
				_ = k.setLink(k.nl, m, false)
			}
		}
	}
	if _, have, err := k.Heard(p, time.Now()); err == nil {
		for m, e := range have {
			if e.Ext {
				_ = k.Unplace(m, e.Port)
			}
		}
	}
	for port := range k.at {
		k.clean(port)
	}
	setBrport(p.PeerLink, "learning", "1")
	for m := range k.hold {
		if !slices.Contains(p.Down, m) {
			_ = errDisabled.raise(m)
		}
	}
	if strings.HasPrefix(netFile(vpcDev, "ifalias"), vpcAlias) {
		_ = exec.Command("ip", "link", "del", "dev", vpcDev).Run()
	}
}

// addrsByIndex are the addresses of all interfaces, by index.
func addrsByIndex() map[int][]netip.Addr {
	out := map[int][]netip.Addr{}
	data, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_UNSPEC)
	if err != nil {
		return out
	}
	msgs, _ := syscall.ParseNetlinkMessage(data)
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWADDR || len(m.Data) < syscall.SizeofIfAddrmsg {
			continue
		}
		at := parseAttrs(m.Data[syscall.SizeofIfAddrmsg:])
		b := at[syscall.IFA_LOCAL]
		if b == nil {
			b = at[syscall.IFA_ADDRESS]
		}
		if a, ok := netip.AddrFromSlice(b); ok {
			i := int(binary.NativeEndian.Uint32(m.Data[4:]))
			out[i] = append(out[i], a)
		}
	}
	return out
}

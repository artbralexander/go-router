package main

// XDP classifiers on Linux: maps, program load, attachment over rtnetlink
// (IFLA_XDP), the conntrack dump of offloaded flows, and kernel probes.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

const (
	bpfMapPerCPUArray = 6
	bpfMapLPMTrie     = 11
	bpfProgXDP        = 6
	bpfFNoPrealloc    = 1

	bpfProgGetFDByID = 13
	bpfObjGetInfo    = 15

	xdpFlagsSKB = 2
	xdpFlagsDrv = 4

	iflaXDP       = 43
	iflaXDPFD     = 1
	iflaXDPAttach = 2
	iflaXDPFlags  = 3
	iflaXDPProgID = 4
	iflaLinkInfo  = 18

	xdpProgName = "bgpr_acl"
)

func linkIndexByName(name string) (int, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return ifc.Index, nil
}

func init() {
	fwLinkPresent = func(name string) bool {
		_, err := net.InterfaceByName(name)
		return err == nil
	}
}

func bpfMapNewFlags(typ, key, value, entries, flags uint32) (int, error) {
	memlockOnce.Do(func() {
		inf := ^uint64(0)
		_ = syscall.Setrlimit(8, &syscall.Rlimit{Cur: inf, Max: inf})
	})
	attr := make([]byte, 128)
	binary.NativeEndian.PutUint32(attr[0:], typ)
	binary.NativeEndian.PutUint32(attr[4:], key)
	binary.NativeEndian.PutUint32(attr[8:], value)
	binary.NativeEndian.PutUint32(attr[12:], entries)
	binary.NativeEndian.PutUint32(attr[16:], flags)
	copy(attr[28:43], "bgpr_acl") // map_name
	fd, err := bpfSys(bpfMapCreate, attr)
	if err != nil {
		return -1, fmt.Errorf("bpf map create (type %d): %w", typ, err)
	}
	return fd, nil
}

var possibleCPUs = sync.OnceValue(func() int {
	b, err := os.ReadFile("/sys/devices/system/cpu/possible")
	if err != nil {
		return runtime.NumCPU()
	}
	n := 0
	for _, part := range strings.Split(strings.TrimSpace(string(b)), ",") {
		lo, hi, ok := strings.Cut(part, "-")
		l, _ := strconv.Atoi(lo)
		h := l
		if ok {
			h, _ = strconv.Atoi(hi)
		}
		n += h - l + 1
	}
	return max(n, 1)
})

// bpfProgInfo returns a program's id and name.
func bpfProgInfo(fd int) (uint32, string, error) {
	info := make([]byte, 256)
	attr := make([]byte, 128)
	binary.NativeEndian.PutUint32(attr[0:], uint32(fd))
	binary.NativeEndian.PutUint32(attr[4:], uint32(len(info)))
	binary.NativeEndian.PutUint64(attr[8:], ptr(info))
	_, err := bpfSys(bpfObjGetInfo, attr)
	runtime.KeepAlive(info)
	if err != nil {
		return 0, "", err
	}
	name := info[64:80]
	if i := strings.IndexByte(string(name), 0); i >= 0 {
		name = name[:i]
	}
	return binary.NativeEndian.Uint32(info[4:]), string(name), nil
}

func bpfProgNameByID(id uint32) (string, error) {
	attr := make([]byte, 128)
	binary.NativeEndian.PutUint32(attr[0:], id)
	fd, err := bpfSys(bpfProgGetFDByID, attr)
	if err != nil {
		return "", err
	}
	defer syscall.Close(fd)
	_, name, err := bpfProgInfo(fd)
	return name, err
}

func ifinfo(index int) []byte {
	b := make([]byte, 16)
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	return b
}

// linkAttrs reads a link's attributes.
func linkAttrs(index int) (map[uint16][]byte, error) {
	s, err := newNLSock()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	resp, err := s.query(syscall.RTM_GETLINK, ifinfo(index))
	if err != nil {
		return nil, err
	}
	if len(resp) < 16 {
		return nil, errors.New("short RTM_NEWLINK")
	}
	return parseAttrs(resp[16:]), nil
}

func attrKind(a map[uint16][]byte) string {
	if li, ok := a[iflaLinkInfo]; ok {
		if k, ok := parseAttrs(li)[iflaInfoKind]; ok {
			return strings.TrimRight(string(k), "\x00")
		}
	}
	return ""
}

// xdpAttached returns the program attached to a device and its mode flags.
func xdpAttached(index int) (id uint32, flags uint32, err error) {
	a, err := linkAttrs(index)
	if err != nil {
		return 0, 0, err
	}
	x, ok := a[iflaXDP]
	if !ok {
		return 0, 0, nil
	}
	xa := parseAttrs(x)
	if v, ok := xa[iflaXDPProgID]; ok && len(v) >= 4 {
		id = binary.NativeEndian.Uint32(v)
	}
	if v, ok := xa[iflaXDPAttach]; ok && len(v) >= 1 {
		switch v[0] {
		case 1:
			flags = xdpFlagsDrv
		case 2:
			flags = xdpFlagsSKB
		}
	}
	return id, flags, nil
}

// xdpSet attaches fd (or detaches with -1) in a mode.
func xdpSet(index, fd int, flags uint32) error {
	s, err := newNLSock()
	if err != nil {
		return err
	}
	defer s.Close()
	var x []byte
	x = rtattr(x, iflaXDPFD, nlU32(uint32(int32(fd))))
	x = rtattr(x, iflaXDPFlags, nlU32(flags))
	msg := rtattr(ifinfo(index), iflaXDP|0x8000, x)
	return s.request(syscall.RTM_SETLINK, 0, msg)
}

// xdpDeviceCheck refuses devices whose traffic nftables would see under another
// interface name, or that have no Ethernet header.
func xdpDeviceCheck(name string, index int) error {
	if t, err := os.ReadFile("/sys/class/net/" + name + "/type"); err == nil && strings.TrimSpace(string(t)) != "1" {
		return fmt.Errorf("not an Ethernet device (type %s)", strings.TrimSpace(string(t)))
	}
	a, err := linkAttrs(index)
	if err != nil {
		return err
	}
	switch k := attrKind(a); k {
	case "bridge", "bond", "team", "vrf", "openvswitch":
		return fmt.Errorf("a %s device: its traffic arrives on member ports", k)
	}
	if m, ok := a[iflaMaster]; ok && len(m) >= 4 {
		mi := int(binary.NativeEndian.Uint32(m))
		ma, err := linkAttrs(mi)
		if err != nil {
			return err
		}
		if k := attrKind(ma); k != "vrf" {
			return fmt.Errorf("a port of a %s device: nftables sees its packets on the master", k)
		}
	}
	uppers, _ := filepath.Glob("/sys/class/net/" + name + "/upper_*")
	for _, u := range uppers {
		up := strings.TrimPrefix(filepath.Base(u), "upper_")
		if ui, err := net.InterfaceByName(up); err == nil {
			if ua, err := linkAttrs(ui.Index); err == nil && attrKind(ua) == "vrf" {
				continue
			}
		}
		return fmt.Errorf("has the upper device %s (VLAN, macvlan or similar): XDP would see that device's traffic", up)
	}
	return nil
}

// xdpACL is an attached classifier.
type xdpACL struct {
	iface        string
	index        int
	mode         uint32
	prog         int
	progID       uint32
	maps         [5]int // lpm, idx, bm, cnt, stats
	cntN         int
	words, insns int
	disasm       []string
}

func (x *xdpACL) Ifindex() int { return x.index }
func (x *xdpACL) Mode() string {
	if x.mode == xdpFlagsDrv {
		return "native"
	}
	return "generic"
}

func (x *xdpACL) Info() XDPProgram {
	return XDPProgram{Mode: x.Mode(), ProgID: x.progID, Instructions: x.insns, Words: x.words,
		Maps: []string{"lpm_trie", "index array", "bitmap array", "per-cpu rule counters", "per-cpu statistics"}, Disassembly: x.disasm}
}

func (x *xdpACL) percpu(fd, key, size int) []uint64 {
	n := possibleCPUs()
	v := make([]byte, size*n)
	k := make([]byte, 4)
	binary.NativeEndian.PutUint32(k, uint32(key))
	out := make([]uint64, size/8)
	if bpfMapOp(bpfMapLookup, fd, k, v) != nil {
		return out
	}
	for c := range n {
		for i := range out {
			out[i] += binary.NativeEndian.Uint64(v[c*size+8*i:])
		}
	}
	return out
}

func (x *xdpACL) Counters() (map[string]uint64, []uint64PairCount) {
	stats := map[string]uint64{}
	for i, name := range xdpStatNames {
		stats[name] = x.percpu(x.maps[4], i, 8)[0]
	}
	rules := make([]uint64PairCount, x.cntN)
	for i := range rules {
		v := x.percpu(x.maps[3], i, 16)
		rules[i] = uint64PairCount{v[0], v[1]}
	}
	return stats, rules
}

func (x *xdpACL) closeFDs() {
	for _, fd := range append([]int{x.prog}, x.maps[:]...) {
		if fd > 0 {
			syscall.Close(fd)
		}
	}
	x.prog, x.maps = -1, [5]int{-1, -1, -1, -1, -1}
}

// Close detaches the program if the device still runs it, and frees the maps.
func (x *xdpACL) Close() {
	if id, flags, err := xdpAttached(x.index); err == nil && id == x.progID && id != 0 {
		if err := xdpSet(x.index, -1, flags); err != nil {
			slog.Warn("xdp: detach failed", "interface", x.iface, "err", err)
		}
	}
	x.closeFDs()
}

// newXDPACL creates and fills the maps of a classifier and loads its program.
func newXDPACL(t *xdpTables) (_ *xdpACL, err error) {
	x := &xdpACL{words: t.W, cntN: t.Cnt}
	defer func() {
		if err != nil {
			x.closeFDs()
		}
	}()
	maps := []struct{ typ, key, val, n, flags uint32 }{
		{bpfMapLPMTrie, xdpLPMKey, uint32(8 * t.W), uint32(len(t.LPM)), bpfFNoPrealloc},
		{bpfMapArray, 4, 4, 6 * 65536, 0},
		{bpfMapArray, 4, uint32(8 * t.W), uint32(len(t.BM)), 0},
		{bpfMapPerCPUArray, 4, 16, uint32(t.Cnt), 0},
		{bpfMapPerCPUArray, 4, 8, xdpStatCount, 0},
	}
	for i := range x.maps {
		x.maps[i] = -1
	}
	x.prog = -1
	for i, m := range maps {
		if x.maps[i], err = bpfMapNewFlags(m.typ, m.key, m.val, m.n, m.flags); err != nil {
			return nil, err
		}
	}
	words := func(ws []uint64) []byte {
		b := make([]byte, 8*len(ws))
		for i, w := range ws {
			binary.NativeEndian.PutUint64(b[8*i:], w)
		}
		return b
	}
	for _, e := range t.LPM {
		if err := bpfMapOp(bpfMapUpdate, x.maps[0], e.Key[:], words(e.Val)); err != nil {
			return nil, fmt.Errorf("lpm update: %w", err)
		}
	}
	k, v := make([]byte, 4), make([]byte, 4)
	for key, val := range t.Idx {
		binary.NativeEndian.PutUint32(k, key)
		binary.NativeEndian.PutUint32(v, val)
		if err := bpfMapOp(bpfMapUpdate, x.maps[1], k, v); err != nil {
			return nil, fmt.Errorf("index update: %w", err)
		}
	}
	for i, bm := range t.BM {
		binary.NativeEndian.PutUint32(k, uint32(i))
		if err := bpfMapOp(bpfMapUpdate, x.maps[2], k, words(bm)); err != nil {
			return nil, fmt.Errorf("bitmap update: %w", err)
		}
	}
	a := xdpACLProgram(xdpProgSpec{t: t, lpm: x.maps[0], idx: x.maps[1], bm: x.maps[2], cnt: x.maps[3], stats: x.maps[4]})
	if err := a.validate(); err != nil {
		return nil, err
	}
	code, err := a.assemble()
	if err != nil {
		return nil, err
	}
	x.insns = len(code) / 8
	x.disasm = a.disassemble()
	if x.prog, err = bpfProgNew(bpfProgXDP, code, xdpProgName); err != nil {
		return nil, err
	}
	if x.progID, _, err = bpfProgInfo(x.prog); err != nil {
		return nil, err
	}
	return x, nil
}

// xdpAttachACL builds the maps and program for a plan and attaches it,
// replacing old (or a program a previous run of the router left) atomically
// when the mode allows. Any failure leaves the device as it was, except that a
// mode change detaches the old program first.
func xdpAttachACL(p xdpIfPlan, old xdpAttachment) (xdpAttachment, error) {
	ifc, err := net.InterfaceByName(p.Iface)
	if err != nil {
		return nil, err
	}
	if err := xdpDeviceCheck(p.Iface, ifc.Index); err != nil {
		return nil, err
	}
	t, err := buildXDPTables(p.In4, p.In6)
	if err != nil {
		return nil, err
	}
	x, err := newXDPACL(t)
	if err != nil {
		return nil, err
	}
	x.iface, x.index = p.Iface, ifc.Index
	ok := false
	defer func() {
		if !ok {
			x.closeFDs()
		}
	}()
	// what is attached now
	curID, curFlags, err := xdpAttached(x.index)
	if err != nil {
		return nil, err
	}
	if curID != 0 {
		var oldID uint32
		if o, isOurs := old.(*xdpACL); isOurs && o != nil {
			oldID = o.progID
		}
		if curID != oldID {
			if name, err := bpfProgNameByID(curID); err != nil || name != xdpProgName {
				return nil, fmt.Errorf("another XDP program (id %d, %q) is attached; not replacing it", curID, name)
			}
		}
	}
	modes := []uint32{xdpFlagsDrv, xdpFlagsSKB}
	switch p.Mode {
	case "native":
		modes = modes[:1]
	case "generic":
		modes = modes[1:]
	}
	var errs []error
	for _, m := range modes {
		if curID != 0 && curFlags != 0 && curFlags != m {
			// the kernel will not hold a native and a generic program at once
			if err := xdpSet(x.index, -1, curFlags); err != nil {
				errs = append(errs, err)
				continue
			}
			curID, curFlags = 0, 0
		}
		if err := xdpSet(x.index, x.prog, m); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", map[uint32]string{xdpFlagsDrv: "native", xdpFlagsSKB: "generic"}[m], err))
			continue
		}
		x.mode = m
		ok = true
		if o, isOurs := old.(*xdpACL); isOurs && o != nil {
			o.closeFDs() // replaced: the old program is no longer attached
		}
		return x, nil
	}
	return nil, fmt.Errorf("attach: %w", errors.Join(errs...))
}

// xdpDetachStale removes this router's classifiers from devices not in keep:
// what a previous run left after a crash.
func xdpDetachStale(keep map[string]bool) {
	ifs, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, ifc := range ifs {
		if keep[ifc.Name] {
			continue
		}
		id, flags, err := xdpAttached(ifc.Index)
		if err != nil || id == 0 {
			continue
		}
		if name, err := bpfProgNameByID(id); err == nil && name == xdpProgName {
			if err := xdpSet(ifc.Index, -1, flags); err == nil {
				slog.Info("xdp: removed a classifier left by an earlier run", "interface", ifc.Name)
			}
		}
	}
}

// ftSetup turns on connection accounting, so offloaded flows have counters.
func ftSetup() {
	const p = "/proc/sys/net/netfilter/nf_conntrack_acct"
	if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) == "0" {
		if err := os.WriteFile(p, []byte("1"), 0o644); err != nil {
			slog.Debug("flowtable: cannot enable conntrack accounting", "err", err)
		}
	}
}

// conntrackOffloaded lists the connections the flowtable forwards.
func conntrackOffloaded() ([]FlowEntry, error) {
	s, err := newNLSockProto(12) // NETLINK_NETFILTER
	if err != nil {
		return nil, err
	}
	defer s.Close()
	var out []FlowEntry
	for _, fam := range []byte{syscall.AF_INET, syscall.AF_INET6} {
		msgs, err := s.dump(1<<8|1, []byte{fam, 0, 0, 0}) // IPCTNL_MSG_CT_GET
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if e, ok := parseCTFlow(m.Data); ok {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

var kernelCaps = sync.OnceValue(func() map[string]string {
	caps := map[string]string{}
	var u syscall.Utsname
	if syscall.Uname(&u) == nil {
		b := make([]byte, 0, 65)
		for _, c := range u.Release {
			if c == 0 {
				break
			}
			b = append(b, byte(c))
		}
		caps["kernel"] = string(b)
	}
	yes := func(err error) string {
		if err != nil {
			return "no: " + err.Error()
		}
		return "yes"
	}
	fd, err := bpfMapNewFlags(bpfMapLPMTrie, xdpLPMKey, 8, 1, bpfFNoPrealloc)
	caps["bpf_lpm_trie"] = yes(err)
	if err == nil {
		syscall.Close(fd)
	}
	a := newBPFAsm()
	a.movK(r0, xdpPass)
	a.exit()
	code, _ := a.assemble()
	fd, err = bpfProgNew(bpfProgXDP, code, "bgpr_probe")
	caps["xdp_program"] = yes(err)
	if err == nil {
		syscall.Close(fd)
	}
	_, err = os.Stat("/sys/module/nf_flow_table")
	caps["nf_flow_table_module"] = yes(err)
	return caps
})

func kernelAccelCaps() map[string]string { return kernelCaps() }

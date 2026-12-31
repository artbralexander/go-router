package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"sort"
	"testing"
)

// fakePorts runs the classifiers of any number of features in the interpreter: a port has
// its programs in the order of their priorities, as the kernel has.
type fakePorts struct {
	t    testing.TB
	ifs  map[string]int
	on   map[tcAt]*tcLoaded // shared by the backends of a test
	vm   *bpfVM
	base int
	keep []tcLoaded
	defs []guardMapDef
	fail error // of Load
}

type tcAt struct {
	port, name string
	egress     bool
}

type tcLoaded struct {
	tcProg
	code []byte
}

// newFakePorts gives ports the interface indexes 10, 11, ...
func newFakePorts(t testing.TB, ports ...string) *fakePorts {
	f := &fakePorts{t: t, ifs: map[string]int{}, on: map[tcAt]*tcLoaded{}, vm: &bpfVM{maps: map[int]*vmMap{}, now: 1e12}}
	for i, p := range ports {
		f.ifs[p] = 10 + i
	}
	return f
}

// open returns a backend of its own on the same ports.
func (f *fakePorts) open() (tcBackend, error) {
	g := *f
	g.base = 1000 * (1 + len(f.vm.maps))
	return &g, nil
}

func (f *fakePorts) Load(maps []guardMapDef, progs []tcProg) error {
	if f.fail != nil {
		return f.fail
	}
	if f.defs == nil {
		for i, d := range maps {
			if d.typ == 2 { // an array
				f.vm.maps[f.base+i] = newVMArray(int(d.entries), int(d.value))
				continue
			}
			f.vm.maps[f.base+i] = newVMHash(int(d.key), int(d.value))
			if d.typ == guardMapLPM {
				f.vm.maps[f.base+i].typ = guardMapLPM
			}
		}
		f.defs = maps
	}
	fds := make([]int, len(maps))
	for i := range fds {
		fds[i] = f.base + i
	}
	f.keep = nil
	for _, p := range progs {
		if len(p.name) > 15 {
			return fmt.Errorf("program name %s is too long", p.name)
		}
		a := p.build(fds)
		a.prune()
		if err := a.validate(); err != nil {
			return fmt.Errorf("%s: %w", p.name, err)
		}
		code, err := a.assemble()
		if err != nil {
			return fmt.Errorf("%s: %w", p.name, err)
		}
		f.keep = append(f.keep, tcLoaded{p, code})
	}
	return nil
}
func (f *fakePorts) Index(p string) int { return f.ifs[p] }
func (f *fakePorts) at(prog int, port string) tcAt {
	return tcAt{port, f.keep[prog].name, f.keep[prog].egress}
}
func (f *fakePorts) Attach(prog int, port string) error {
	if f.ifs[port] == 0 {
		return errNoIface
	}
	p := f.keep[prog]
	f.on[f.at(prog, port)] = &p
	return nil
}
func (f *fakePorts) Attached(prog int, port string) bool { return f.on[f.at(prog, port)] != nil }
func (f *fakePorts) Detach(prog int, port string)        { delete(f.on, f.at(prog, port)) }
func (f *fakePorts) Sweep(prog int, keep map[string]bool) {
	for k := range f.on {
		if k == f.at(prog, k.port) && !keep[k.port] {
			delete(f.on, k)
		}
	}
}
func (f *fakePorts) Put(m int, key, val []byte) error {
	d, h := f.defs[m], f.vm.maps[f.base+m].hash
	if len(key) != int(d.key) || len(val) != int(d.value) {
		return fmt.Errorf("map %s: key %d, value %d octets", d.name, len(key), len(val))
	}
	if arr := f.vm.maps[f.base+m].arr; arr != nil {
		copy(arr[binary.NativeEndian.Uint32(key)], val)
		return nil
	}
	if h[string(key)] == nil && len(h) >= int(d.entries) {
		return fmt.Errorf("map %s is full", d.name)
	}
	h[string(key)] = bytes.Clone(val)
	return nil
}
func (f *fakePorts) Get(m int, key []byte) []byte {
	if h := f.vm.maps[f.base+m]; h.arr != nil {
		return bytes.Clone(h.lookup(key))
	}
	return bytes.Clone(f.vm.maps[f.base+m].hash[string(key)])
}
func (f *fakePorts) Del(m int, key []byte) error {
	delete(f.vm.maps[f.base+m].hash, string(key))
	return nil
}
func (f *fakePorts) Dump(m int) ([]guardKV, error) {
	var out []guardKV
	for i, v := range f.vm.maps[f.base+m].arr {
		out = append(out, guardKV{binary.NativeEndian.AppendUint32(nil, uint32(i)), bytes.Clone(v)})
	}
	for k, v := range f.vm.maps[f.base+m].hash {
		out = append(out, guardKV{[]byte(k), bytes.Clone(v)})
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].Key, out[j].Key) < 0 })
	return out, nil
}
func (f *fakePorts) Close() {}

func (f *fakePorts) name(idx int) string {
	for n, i := range f.ifs {
		if i == idx {
			return n
		}
	}
	return ""
}

// attached lists "port program" of what is on the ports.
func (f *fakePorts) attached() []string {
	out := []string{}
	for k := range f.on {
		out = append(out, k.port+" "+k.name)
	}
	slices.Sort(out)
	return out
}

// tcFrame is a frame at a port, with the tag beside it.
type tcFrame struct {
	b       []byte
	vlan    int // tag, -1 for none
	tcIndex uint32
	prio    uint32
	iif     string // egress: the port it came in on
	mark    uint32
	hash    uint32
}

type tcSent struct {
	port string
	rx   bool // it arrives there
	tcFrame
}

// run passes a frame through a port's classifiers and returns it as they left it, whether
// it passed, and the frames that left other ports: copies, which go through those ports'
// egress classifiers.
func (f *fakePorts) run(port string, egress bool, fr tcFrame) (tcFrame, bool, []tcSent) {
	f.t.Helper()
	var ps []*tcLoaded
	for k, p := range f.on {
		if k.port == port && k.egress == egress {
			ps = append(ps, p)
		}
	}
	slices.SortFunc(ps, func(a, b *tcLoaded) int { return int(a.prio) - int(b.prio) })
	var sent []tcSent
	for _, p := range ps {
		in := vmRun{frame: fr.b, tc: true, ifindex: f.ifs[port], iif: f.ifs[port], tcIndex: fr.tcIndex, prio: fr.prio, mark: fr.mark, hash: fr.hash, vlanPresent: fr.vlan >= 0}
		if egress {
			in.iif = f.ifs[fr.iif]
		}
		if fr.vlan >= 0 {
			in.vlanTCI, in.vlanProto = uint16(fr.vlan), 0x0081
		}
		res, err := f.vm.runProg(p.code, in)
		if err != nil {
			f.t.Fatalf("%s on %s: %v", p.name, port, err)
		}
		fr.b, fr.tcIndex, fr.prio, fr.mark, fr.hash, fr.vlan = res.frame, res.tcIndex, res.prio, res.mark, res.hash, -1
		if res.vlanPresent {
			fr.vlan = int(res.vlanTCI)
		}
		for _, c := range res.clones {
			cf := tcFrame{b: c.frame, vlan: -1, tcIndex: c.tcIndex, iif: port}
			if c.vlanPresent {
				cf.vlan = int(c.vlanTCI)
			}
			out := f.name(c.ifindex)
			if c.ingress {
				sent = append(sent, tcSent{out, true, cf})
				continue
			}
			cf, ok, more := f.run(out, true, cf)
			if ok {
				sent = append(sent, tcSent{out, false, cf})
			}
			sent = append(sent, more...)
		}
		switch int32(res.verdict) {
		case tcActUnspec:
		case tcActShot, tcActStolen:
			return fr, false, sent
		case tcActRedirect:
			out := f.name(res.redirect)
			if res.ingress {
				return fr, false, append(sent, tcSent{out, true, fr})
			}
			fr.iif = port
			cf, ok, more := f.run(out, true, fr)
			if ok {
				sent = append(sent, tcSent{out, false, cf})
			}
			return fr, false, append(sent, more...)
		case tcActOK:
			if p.name == "bgpr_lkoam_out" { // a frame of a loopback leaves at once
				return fr, true, sent
			}
			f.t.Fatalf("%s on %s keeps the next classifiers from running", p.name, port)
		default:
			f.t.Fatalf("%s on %s: verdict %d keeps the next classifiers from running", p.name, port, int32(res.verdict))
		}
	}
	return fr, true, sent
}

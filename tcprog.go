package main

import "time"

// Classifiers the switching features put on ports (port mirroring, storm control,
// private VLANs, CDP and UDLD): several eBPF programs with shared maps, each attached to
// the tc ingress or egress of the ports a feature names. The kernel side is in
// tcprog_linux.go; the tests run the programs in the interpreter (tcprog_test.go).
//
// The order on a port, by priority:
//
//	ingress  1      link OAM, during a loopback    egress  1      link OAM, during a loopback
//	ingress  2, 3   vPC: LACP ports, closed links  egress  2, 3   vPC, likewise
//	         4      MACsec                                 4      MACsec: encrypted, leaves
//	         5      port access control                    5      port access control
//	         6      GETVPN
//	         9      subscriber sessions                    7      EVPN multihoming
//	                                                       8      vPC: frames from the peer link
//	         0x0500 mirror                                 9      subscriber sessions
//	                                                       10     EVPN selective multicast
//	         0x0580 mirror destination (drops)             0x4e50 NPTv6
//	         0x05c0 Ethernet CFM                           0x8000 private VLANs
//	         0x05e0 ring protection                        0xb000 ring protection
//	         0x0600 storm control                          0xb800 Ethernet CFM
//	         0x0700 CDP and UDLD frames                    0xe000 DF bit of L2TPv3
//	                                                       0xe800 QoS: a tunnel's classes
//	         0x0800 private VLANs                          0xf000 mirror
//	         0x0b67 LAN guard                              0xf100 mirror destination
//	         0x0c00 vPC: peer-gateway, then the others     0xf180 GETVPN
//	                                                       0xf200 MACsec
//
// MACsec (macsec_bpf.go) is around all of them: they see what was decrypted, and what is
// not encrypted yet. It is also an exception to the last rule below: it ends the
// classification of a frame that goes to be encrypted or comes back from it. A frame of a
// remote loopback (linkoam_run.go) leaves the port at once as well: it is no traffic.
//
// Port access control (dot1x_bpf.go) comes before the switching features, so what a closed port refuses is not
// mirrored, not counted as a storm and not marked; mirroring sees what really leaves.
//
// Every program answers tcActUnspec for a frame it lets pass: anything else would end
// the classification, and the programs behind it would not see the frame.

const (
	fnCloneRedirect = 13
	fnSkbVlanPush   = 18

	skbProtocol       = 16
	skbVlanPresent    = 20
	skbVlanTCI        = 24
	skbVlanProto      = 28
	skbIngressIfindex = 36
	skbIfindex        = 40
	skbTCIndex        = 44
)

type tcProg struct {
	name   string // at most 15 octets: the kernel's limit
	egress bool
	prio   uint16
	build  func(fds []int) *bpfAsm
}

// tcBackend is the kernel, or the tests' model of it. Programs and maps are named by
// their index in what Load was given.
type tcBackend interface {
	Load(maps []guardMapDef, progs []tcProg) error
	Index(port string) int // interface index, 0 when it does not exist
	Attach(prog int, port string) error
	Attached(prog int, port string) bool
	Detach(prog int, port string)
	// Sweep removes programs an earlier run left on ports not in keep
	Sweep(prog int, keep map[string]bool)
	Put(m int, key, val []byte) error
	Get(m int, key []byte) []byte // nil when there is no such entry
	Del(m int, key []byte) error
	Dump(m int) ([]guardKV, error)
	Close()
}

// tcPorts keeps one program on a set of ports: it attaches it where it is missing (a
// port that is new, or was created again), and takes it off the others.
type tcPorts struct {
	prog  int
	index map[string]int
}

// sync returns why the program is missing on some of the ports it belongs on.
func (p *tcPorts) sync(be tcBackend, want map[string]bool, check bool) map[string]error {
	if p.index == nil {
		p.index = map[string]int{}
	}
	bad := map[string]error{}
	for port := range p.index {
		if !want[port] {
			be.Detach(p.prog, port)
			delete(p.index, port)
		}
	}
	for port := range want {
		idx := be.Index(port)
		if idx == 0 {
			delete(p.index, port)
			bad[port] = errNoIface
			continue
		}
		if p.index[port] == idx && (!check || be.Attached(p.prog, port)) {
			continue
		}
		if err := be.Attach(p.prog, port); err != nil {
			delete(p.index, port)
			bad[port] = err
			continue
		}
		p.index[port] = idx
	}
	return bad
}

// tcTable writes the entries of a map that differ from what was written last.
type tcTable struct {
	m    int
	have map[string]string
}

func (t *tcTable) sync(be tcBackend, want map[string][]byte) error {
	if t.have == nil {
		t.have = map[string]string{}
	}
	for k := range t.have {
		if _, ok := want[k]; !ok {
			if err := be.Del(t.m, []byte(k)); err != nil {
				return err
			}
			delete(t.have, k)
		}
	}
	for k, v := range want {
		if old, ok := t.have[k]; ok && old == string(v) {
			continue
		}
		if err := be.Put(t.m, []byte(k), v); err != nil {
			return err
		}
		t.have[k] = string(v)
	}
	return nil
}

type tcError string

func (e tcError) Error() string { return string(e) }

const errNoIface = tcError("no such interface")

// tcLoop calls tick every second until stop is closed.
func tcLoop(stop, done chan struct{}, tick func()) {
	defer close(done)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			tick()
		}
	}
}

// bpfLookup emits a map lookup with the key at an offset of the stack.
func bpfLookup(a *bpfAsm, fd int, key int32) {
	a.ldMapFD(r1, fd)
	a.movX(r2, rFP)
	a.addK(r2, key)
	a.call(fnMapLookup)
}

// bpfCount adds one, and the frame's length if bytes, to 64-bit counters at base.
func bpfCount(a *bpfAsm, base bpfReg, packets, bytes int16) {
	a.movK(r1, 1)
	a.xadd(base, packets, r1)
	if bytes >= 0 {
		a.ldx(bpfW, r1, r6, 0)
		a.xadd(base, bytes, r1)
	}
}

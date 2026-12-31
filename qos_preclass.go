package main

// "qos pre-classify" (docs/qos.md): the policy of the interface that sends a WireGuard
// tunnel's packets chooses their class by what is inside them.
//
// WireGuard clears a packet's mark and priority when it encrypts, and nothing about the
// inside may be written into the outer packet. But it keeps the packet's flow hash, a field
// of the kernel's that never leaves the machine. So the class travels there:
//
//	postrouting, packet to wg0      nftables runs it through the policy of the port below
//	                                and writes the number of its class into the mark
//	tc egress of wg0 (qos_pre_in)   the mark goes into the low half of the flow hash
//	WireGuard                       encrypts
//	postrouting, packet to eth0     nftables knows the tunnel's packets by their source
//	                                port and type, and gives them the priority qosPreTag
//	tc egress of eth0 (qos_pre_out) the priority becomes that of the class in the hash
//	the queues of eth0
//
// Several ports can have different policies, and nobody knows yet which one a packet will
// leave through: the low half holds one number per policy, side by side. The upper half keeps
// the flows apart for fq_codel and cake. A packet without a class (WireGuard's keepalives, or
// everything while the programs are missing) goes to the queue of class-default.

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"math/bits"
	"regexp"
	"slices"
	"strings"
)

const (
	qosMajorPre = 0x4247
	qosPreTag   = qosMajorPre<<16 | 1
	qosPreBits  = 16 // of the mark and of the hash
	qosPreMask  = 1<<qosPreBits - 1

	fnSetHash = 48 // makes it the hash of a transport flow, which nothing computes again
	skbHash   = 68

	qosPrePrio = 0xe800 // among the classifiers of a port, see tcprog.go
)

// qosTunnel is a WireGuard device whose packets are classified before encryption.
type qosTunnel struct {
	Dev  string
	Port int // its UDP source port, 0 when the kernel chose it
}

// qosPreTunnels are the interfaces with "qos pre-classify" and the devices of a mesh that
// has it.
func qosPreTunnels(c *Config) []qosTunnel {
	var out []qosTunnel
	if c.QoS != nil {
		for _, qi := range c.QoS.Interfaces {
			if !qi.PreClassify {
				continue
			}
			t := qosTunnel{Dev: qi.Name}
			for _, ic := range c.Interfaces {
				if ic.Name == qi.Name && ic.WireGuard != nil {
					t.Port = ic.WireGuard.ListenPort
				}
			}
			out = append(out, t)
		}
	}
	if m := c.WGMesh; m != nil && m.QoSPreClassify {
		out = append(out, qosTunnel{"wg-ctl", m.listenPort()})
		for _, v := range c.VRFs {
			if v.WG != nil && v.WG.ListenPort != 0 {
				out = append(out, qosTunnel{"wg-" + v.Name, v.WG.ListenPort})
			}
		}
	}
	return out
}

// qosPreField is one policy's part of the mark and the hash.
type qosPreField struct {
	Iface  string
	Shift  int
	Mask   uint32   // in place
	Leaves []string // the paths of its classes with a queue: number 1, 2, ...
}

type qosPre struct {
	Tunnels []qosTunnel
	Fields  []qosPreField
	Skipped map[string]string // interface -> why its policy does not see inside
}

func (p *qosPre) field(iface string) *qosPreField {
	if p == nil {
		return nil
	}
	for i := range p.Fields {
		if p.Fields[i].Iface == iface {
			return &p.Fields[i]
		}
	}
	return nil
}

func qosLeaves(nodes []*qosNode) []*qosNode {
	var out []*qosNode
	for _, nd := range nodes {
		if nd.leaf() {
			out = append(out, nd)
		} else {
			out = append(out, qosLeaves(nd.Children)...)
		}
	}
	return out
}

// planQoSPre is nil when nothing is to be done.
func planQoSPre(c *Config) *qosPre {
	q := c.QoS
	p := &qosPre{Skipped: map[string]string{}}
	for _, t := range qosPreTunnels(c) {
		if t.Port != 0 {
			p.Tunnels = append(p.Tunnels, t)
		}
	}
	if q == nil || len(p.Tunnels) == 0 {
		return nil
	}
	shift := 0
	for _, qi := range q.Interfaces {
		pm := q.policyMap(qi.Output)
		if pm == nil || !qosQueued(q, pm) || slices.ContainsFunc(p.Tunnels, func(t qosTunnel) bool { return t.Dev == qi.Name }) {
			continue
		}
		leaves := qosLeaves(qosTree(q, pm))
		if len(leaves) < 2 {
			continue // one queue for everything
		}
		n := bits.Len(uint(len(leaves)))
		if shift+n > qosPreBits {
			p.Skipped[qi.Name] = "qos pre-classify: the policies of all interfaces together have too many classes: packets of the tunnels are in class-default here"
			continue
		}
		f := qosPreField{Iface: qi.Name, Shift: shift, Mask: (1<<n - 1) << shift}
		for _, nd := range leaves {
			f.Leaves = append(f.Leaves, nd.Path)
		}
		p.Fields = append(p.Fields, f)
		shift += n
	}
	if len(p.Fields) == 0 && len(p.Skipped) == 0 {
		return nil
	}
	return p
}

// ---------------------------------------------------------------- nftables

func (p *qosPre) devs() string {
	var s []string
	for _, t := range p.Tunnels {
		s = append(s, nftQuote(t.Dev))
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

var qosPreLeafRE = regexp.MustCompile(fmt.Sprintf(`^meta priority set %x:([0-9a-f]+) accept$`, qosMajor))

// preRules adapts the chains of a port's policy (w.chains from index from on) to packets of
// the tunnels, which pass them as well, so that they share its counters and policers: the end
// of a class writes its number, and nothing is marked, since no DSCP may tell what is inside.
func (w *qosNftWriter) preRules(from int, f *qosPreField, nodes []*qosNode) {
	num := map[string]int{}
	for i, nd := range qosLeaves(nodes) {
		num[fmt.Sprintf("%x", nd.Minor)] = i + 1
	}
	tun := w.st.pre.devs()
	for i := from; i < len(w.chains); i++ {
		var out []string
		for _, r := range w.chains[i].rules {
			if m := qosPreLeafRE.FindStringSubmatch(r); m != nil {
				out = append(out, fmt.Sprintf("oifname %s meta mark set meta mark and %#x or %#x accept", tun, ^f.Mask, num[m[1]]<<f.Shift))
			} else if strings.Contains(r, " dscp set ") {
				r = "oifname != " + tun + " " + r
			}
			out = append(out, r)
		}
		w.chains[i].rules = out
	}
}

// tagRule marks the encrypted packets of the tunnels that leave through a port: transport
// data messages, whose first four octets are 4, 0, 0, 0.
func (p *qosPre) tagRule(set, iface string) string {
	var s []string
	for _, t := range p.Tunnels {
		s = append(s, fmt.Sprint(t.Port))
	}
	return fmt.Sprintf("oifname %s udp sport { %s } @th,64,32 0x04000000 counter meta priority set %x:1 accept comment %s",
		set, strings.Join(s, ", "), qosMajorPre, nftQuote(qosKey(qosDirOut, iface, "tunnels", "tagged")))
}

// ---------------------------------------------------------------- the programs

const (
	qpPorts   = iota // interface index -> the port's bits of the hash
	qpClasses        // interface index, those bits -> packet priority
)

var qosPreMaps = []guardMapDef{
	{name: "qos_pre_ports", typ: 1, key: 4, value: 4, entries: 64},
	{name: "qos_pre_class", typ: 1, key: 8, value: 4, entries: 8192},
}

const (
	qpIn = iota
	qpOut
)

var qosPreProgs = []tcProg{
	{name: "qos_pre_in", egress: true, prio: qosPrePrio, build: qosPreIn},
	{name: "qos_pre_out", egress: true, prio: qosPrePrio, build: qosPreOut},
}

// qosPreIn: hash = the flow's upper half, and the mark's lower one.
func qosPreIn(_ []int) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.call(fnGetHashRecalc)
	a.rshK(r0, qosPreBits)
	a.lshK(r0, qosPreBits)
	a.movX(r7, r0)
	a.ldx(bpfW, r2, r6, skbMark)
	a.andK(r2, qosPreMask)
	a.orX(r2, r7)
	a.movX(r1, r6)
	a.call(fnSetHash)
	a.mov32K(r0, tcActUnspec)
	a.exit()
	return a
}

// qosPreOut: the priority of the class in the hash, and a hash that is spread over all bits
// again: cake takes the low ones.
func qosPreOut(fds []int) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r1, r6, skbPriority)
	a.jK(bpfJNE, r1, qosPreTag, "pass")
	a.ldx(bpfW, r7, r6, skbHash)
	a.ldx(bpfW, r1, r6, skbIfindex)
	a.stx(bpfW, rFP, -8, r1)
	bpfLookup(a, fds[qpPorts], -8)
	a.movK(r8, 0) // class-default
	a.jK(bpfJEQ, r0, 0, "set")
	a.ldx(bpfW, r1, r0, 0)
	a.andX(r1, r7)
	a.stx(bpfW, rFP, -4, r1)
	bpfLookup(a, fds[qpClasses], -8)
	a.jK(bpfJEQ, r0, 0, "set")
	a.ldx(bpfW, r8, r0, 0)
	a.label("set")
	a.stx(bpfW, r6, skbPriority, r8)
	a.rshK(r7, qosPreBits)
	a.movX(r2, r7)
	a.lshK(r2, qosPreBits)
	a.orX(r2, r7)
	a.movX(r1, r6)
	a.call(fnSetHash)
	a.label("pass")
	a.mov32K(r0, tcActUnspec)
	a.exit()
	return a
}

// ---------------------------------------------------------------- the runtime

type qosPreRT struct {
	be      tcBackend
	in, out tcPorts
	ports   tcTable
	classes tcTable
	err     string
}

// openQoSPre is replaced by the tests.
var openQoSPre = openTCBackend

// open loads the programs.
func (x *qosPreRT) open() error {
	if x.be != nil {
		return nil
	}
	be, err := openQoSPre()
	if err == nil {
		if err = be.Load(qosPreMaps, qosPreProgs); err != nil {
			be.Close()
		}
	}
	if err != nil {
		err = fmt.Errorf("qos pre-classify: the classifiers cannot be loaded: %w", err)
		if x.err != err.Error() {
			slog.Warn(err.Error())
		}
		x.err = err.Error()
		return err
	}
	*x = qosPreRT{be: be, in: tcPorts{prog: qpIn}, out: tcPorts{prog: qpOut}, ports: tcTable{m: qpPorts}, classes: tcTable{m: qpClasses}}
	return nil
}

func (x *qosPreRT) close() {
	if x.be != nil {
		x.in.sync(x.be, nil, false)
		x.out.sync(x.be, nil, false)
		x.be.Close()
	}
	*x = qosPreRT{}
}

// sync attaches the programs and tells them the classes. minor gives a class its number.
func (x *qosPreRT) sync(p *qosPre, minor func(iface, path string) uint32) {
	if p == nil || x.be == nil {
		return
	}
	in, out := map[string]bool{}, map[string]bool{}
	ports, classes := map[string][]byte{}, map[string][]byte{}
	u32 := func(v ...uint32) []byte {
		var b []byte
		for _, x := range v {
			b = binary.NativeEndian.AppendUint32(b, x)
		}
		return b
	}
	for _, t := range p.Tunnels {
		in[t.Dev] = true
	}
	for _, f := range p.Fields {
		out[f.Iface] = true
		idx := uint32(x.be.Index(f.Iface))
		if idx == 0 {
			continue
		}
		ports[string(u32(idx))] = u32(f.Mask)
		for i, path := range f.Leaves {
			classes[string(u32(idx, uint32(i+1)<<f.Shift))] = u32(qosMajor<<16 | minor(f.Iface, path))
		}
	}
	err := x.classes.sync(x.be, classes)
	if err == nil {
		err = x.ports.sync(x.be, ports)
	}
	for _, m := range []map[string]error{x.in.sync(x.be, in, true), x.out.sync(x.be, out, true)} {
		for port, e := range m {
			if e != errNoIface && err == nil { // the keeper looks again
				err = fmt.Errorf("%s: %w", port, e)
			}
		}
	}
	x.err = ""
	if err != nil {
		x.err = "qos pre-classify: " + err.Error()
		slog.Warn(x.err)
	}
}

// ---------------------------------------------------------------- grammar and checks

func qosPreNode(set func(b *iosB, t []string) error) *cliNode {
	return kw("qos", "Quality of service of the tunnel's packets",
		kw("pre-classify", "The policy of the interface below chooses the class by what is inside").set(set))
}

func (q *QoSConfig) validatePre(c *Config, qi QoSInterface) error {
	if qi.PreClassify && !slices.ContainsFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == qi.Name && ic.WireGuard != nil }) {
		return fmt.Errorf("interface %s: qos pre-classify works on WireGuard interfaces", qi.Name)
	}
	return nil
}

// qosPreNotes says what of pre-classification cannot work for the policy on an interface.
func qosPreNotes(c *Config, p *qosPre, iface string) []string {
	var out []string
	if p != nil && p.Skipped[iface] != "" {
		out = append(out, p.Skipped[iface])
	}
	for _, t := range qosPreTunnels(c) {
		if t.Port == 0 {
			out = append(out, fmt.Sprintf("qos pre-classify on %s needs a wireguard listen-port: its packets cannot be recognised here", t.Dev))
		}
	}
	return out
}

package main

// A small eBPF interpreter for the instructions the router generates, so the XDP
// classifier can be run against packets on every platform. It decodes the
// assembled bytes (testing the encoder too) and fails on any memory access out of
// bounds, which the kernel's verifier would also refuse.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"
)

type vmMem struct {
	name string
	b    []byte
	ptrs map[int64]vmVal // pointers spilled to this memory (the stack)
}

type vmVal struct {
	mem *vmMem
	off int64
	n   uint64
	mfd int // a map reference from ld_imm64
}

type vmMap struct {
	typ      int
	key, val int
	arr      [][]byte
	lpm      []vmLPM
	hash     map[string][]byte
}

func newVMHash(key, val int) *vmMap {
	return &vmMap{typ: 1, key: key, val: val, hash: map[string][]byte{}}
}

type vmLPM struct {
	key []byte
	val []byte
}

func newVMArray(n, val int) *vmMap {
	m := &vmMap{typ: 2, key: 4, val: val, arr: make([][]byte, n)}
	for i := range m.arr {
		m.arr[i] = make([]byte, val)
	}
	return m
}

func (m *vmMap) lookup(k []byte) []byte {
	switch m.typ {
	case 1:
		return m.hash[string(k)]
	case 2, 6:
		i := binary.NativeEndian.Uint32(k)
		if int(i) >= len(m.arr) {
			return nil
		}
		return m.arr[i]
	case 11:
		if len(m.hash) > 0 { // fakePorts writes the entries as in a hash, guardVM into lpm
			plen := int(binary.NativeEndian.Uint32(k))
			for n := plen; n >= 0; n-- {
				e := binary.NativeEndian.AppendUint32(nil, uint32(n))
				e = append(e, k[4:]...)
				for b := n; b < 8*(len(k)-4); b++ {
					e[4+b/8] &^= 0x80 >> (b % 8)
				}
				if v := m.hash[string(e)]; v != nil {
					return v
				}
			}
			return nil
		}
		plen := int(binary.NativeEndian.Uint32(k))
		best, bl := []byte(nil), -1
		for _, e := range m.lpm {
			el := int(binary.NativeEndian.Uint32(e.key))
			if el > plen || el <= bl {
				continue
			}
			ok := true
			for b := 0; b < el; b++ {
				if (e.key[4+b/8]^k[4+b/8])&(0x80>>(b%8)) != 0 {
					ok = false
					break
				}
			}
			if ok {
				best, bl = e.val, el
			}
		}
		return best
	}
	return nil
}

type bpfVM struct {
	maps  map[int]*vmMap
	steps int
	// fib answers bpf_fib_lookup: it fills the 64-byte parameters in place and
	// returns the result code
	fib func(params []byte, flags int64) int64
	now uint64 // bpf_ktime_get_ns
	// program arrays by descriptor: whether there is a program in it, which passes everything
	progs map[int]bool
	tails map[int][]int32 // the same for programs that answer with a verdict, by slot
	// tunnel is bpf_skb_get_tunnel_key: the struct bpf_tunnel_key of the packet and
	// whether its addresses are IPv6
	tunnel  []byte
	tunnel6 bool
	oldKey  bool // a kernel whose bpf_tunnel_key has no local address
}

// vmRun is one packet for runProg.
type vmRun struct {
	frame   []byte
	tc      bool // a tc classifier (struct __sk_buff); otherwise XDP
	ifindex int
	iif     int // tc: skb->ingress_ifindex
	mark    uint32
	prio    uint32 // skb->priority
	gso     bool
	// an accelerated VLAN tag (skb->vlan_tci, outside the packet data)
	vlanPresent bool
	vlanTCI     uint16
	vlanProto   uint16 // network order as the kernel keeps it
	tcIndex     uint32
	l3          uint16 // skb->protocol of a frame without an Ethernet header, as the kernel keeps it
	noClone     bool   // bpf_clone_redirect fails
	hash        uint32 // bpf_get_hash_recalc
	xfrm        []byte // bpf_skb_get_xfrm_state: struct bpf_xfrm_state, nil if IPsec did not see it
}

// vmClone is a copy bpf_clone_redirect sent.
type vmClone struct {
	ifindex     int
	frame       []byte
	vlanPresent bool
	vlanTCI     uint16
	tcIndex     uint32
	ingress     bool // it is to arrive there, not to leave
}

type vmResult struct {
	verdict  uint64
	frame    []byte // the packet as the program left it
	redirect int    // the device bpf_redirect named
	ingress  bool   // and that the frame is to arrive there, not to leave
	mark     uint32 // skb->mark and skb->priority as the program left them
	prio     uint32
	hash     uint32 // skb->hash
	toHost   bool   // bpf_skb_change_type made it a packet for this host
	vlanPop  bool   // bpf_skb_vlan_pop removed the accelerated tag
	// the accelerated tag and skb->tc_index as the program left them
	vlanPresent bool
	vlanTCI     uint16
	tcIndex     uint32
	clones      []vmClone
	// what the program gave to bpf_skb_set_tunnel_key
	tunnel      []byte
	tunnelFlags uint64
}

type vmInsn struct {
	op       uint8
	dst, src uint8
	off      int16
	imm      int32
}

func decodeBPF(code []byte) []vmInsn {
	out := make([]vmInsn, len(code)/8)
	for i := range out {
		b := code[8*i:]
		out[i] = vmInsn{op: b[0], dst: b[1] & 0xf, src: b[1] >> 4, off: int16(binary.LittleEndian.Uint16(b[2:])), imm: int32(binary.LittleEndian.Uint32(b[4:]))}
	}
	return out
}

// runXDP runs a program on a frame and returns its verdict.
func (vm *bpfVM) runXDP(code []byte, frame []byte) (uint64, error) {
	res, err := vm.runProg(code, vmRun{frame: frame})
	return res.verdict, err
}

// runProg runs a program on a packet. Packet pointers taken before a helper that
// moves the packet's head point into memory that no longer exists, so a program
// that uses one fails here as the verifier would refuse it.
func (vm *bpfVM) runProg(code []byte, in vmRun) (vmResult, error) {
	const headroom = 256
	res := vmResult{vlanPresent: in.vlanPresent, vlanTCI: in.vlanTCI, tcIndex: in.tcIndex, mark: in.mark, prio: in.prio, hash: in.hash}
	vm.steps = 0
	buf := make([]byte, headroom+len(in.frame))
	copy(buf[headroom:], in.frame)
	start := headroom
	prog := decodeBPF(code)
	pkt := &vmMem{name: "packet", b: buf[start:]}
	ctx := &vmMem{name: "ctx", b: make([]byte, 192)}
	newHead := func(delta int) bool {
		if start+delta < 0 || len(buf)-(start+delta) < 14 {
			return false
		}
		start += delta
		pkt.b, pkt.name = nil, "stale packet"
		pkt = &vmMem{name: "packet", b: buf[start:]}
		return true
	}
	stack := &vmMem{name: "stack", b: make([]byte, 512), ptrs: map[int64]vmVal{}}
	var r [11]vmVal
	r[1] = vmVal{mem: ctx}
	r[10] = vmVal{mem: stack, off: 512}
	load := func(p vmVal, off int16, size int) (vmVal, error) {
		if p.mem == nil {
			return vmVal{}, fmt.Errorf("load through a scalar")
		}
		at := p.off + int64(off)
		if p.mem == ctx {
			if in.tc {
				switch at {
				case 0:
					return vmVal{n: uint64(len(pkt.b))}, nil
				case 8:
					return vmVal{n: uint64(res.mark)}, nil
				case 16:
					if len(pkt.b) >= 14 && in.l3 == 0 {
						return vmVal{n: uint64(binary.LittleEndian.Uint16(pkt.b[12:]))}, nil
					}
					return vmVal{n: uint64(in.l3)}, nil
				case 32:
					return vmVal{n: uint64(res.prio)}, nil
				case skbHash:
					return vmVal{n: uint64(res.hash)}, nil
				case 36:
					return vmVal{n: uint64(in.iif)}, nil
				case 40:
					return vmVal{n: uint64(in.ifindex)}, nil
				case 20:
					return vmVal{n: uint64(b2i(res.vlanPresent))}, nil
				case 24:
					return vmVal{n: uint64(res.vlanTCI)}, nil
				case 28:
					return vmVal{n: uint64(in.vlanProto)}, nil
				case 44:
					return vmVal{n: uint64(res.tcIndex)}, nil
				case 76:
					return vmVal{mem: pkt}, nil
				case 80:
					return vmVal{mem: pkt, off: int64(len(pkt.b))}, nil
				case 164:
					return vmVal{n: uint64(3 * b2i(in.gso))}, nil
				case 176:
					if in.gso {
						return vmVal{n: 1400}, nil
					}
					return vmVal{}, nil
				}
				return vmVal{}, fmt.Errorf("ctx load at %d", at)
			}
			switch at {
			case 0:
				return vmVal{mem: pkt}, nil
			case 4:
				return vmVal{mem: pkt, off: int64(len(pkt.b))}, nil
			case 12:
				return vmVal{n: uint64(in.ifindex)}, nil
			}
			return vmVal{}, fmt.Errorf("ctx load at %d", at)
		}
		if at < 0 || at+int64(size) > int64(len(p.mem.b)) {
			return vmVal{}, fmt.Errorf("%s load at %d+%d out of bounds (%d)", p.mem.name, at, size, len(p.mem.b))
		}
		if p.mem.ptrs != nil && at%int64(size) != 0 { // the stack: the verifier refuses it
			return vmVal{}, fmt.Errorf("misaligned stack load at %d+%d", at, size)
		}
		if size == 8 && p.mem.ptrs != nil {
			if v, ok := p.mem.ptrs[at]; ok {
				return v, nil
			}
		}
		b := p.mem.b[at : at+int64(size)]
		var v uint64
		switch size {
		case 1:
			v = uint64(b[0])
		case 2:
			v = uint64(binary.LittleEndian.Uint16(b))
		case 4:
			v = uint64(binary.LittleEndian.Uint32(b))
		case 8:
			v = binary.LittleEndian.Uint64(b)
		}
		return vmVal{n: v}, nil
	}
	store := func(p vmVal, off int16, size int, v vmVal) error {
		if p.mem == ctx && in.tc && p.off+int64(off) == 44 && size == 4 && v.mem == nil {
			res.tcIndex = uint32(uint16(v.n)) // skb->tc_index has 16 bits
			return nil
		}
		if p.mem == ctx && in.tc && size == 4 && v.mem == nil {
			switch p.off + int64(off) {
			case 8:
				res.mark = uint32(v.n)
				return nil
			case 32:
				res.prio = uint32(v.n)
				return nil
			}
		}
		if p.mem == nil || p.mem == ctx {
			return fmt.Errorf("store to %v", p.mem)
		}
		at := p.off + int64(off)
		if at < 0 || at+int64(size) > int64(len(p.mem.b)) {
			return fmt.Errorf("%s store at %d+%d out of bounds", p.mem.name, at, size)
		}
		if p.mem.ptrs != nil && at%int64(size) != 0 {
			return fmt.Errorf("misaligned stack store at %d+%d", at, size)
		}
		if p.mem.ptrs != nil {
			for k := range p.mem.ptrs {
				if k < at+int64(size) && k+8 > at {
					delete(p.mem.ptrs, k)
				}
			}
			if v.mem != nil || v.mfd != 0 {
				if size != 8 || at%8 != 0 {
					return fmt.Errorf("misaligned pointer spill")
				}
				p.mem.ptrs[at] = v
				return nil
			}
		} else if v.mem != nil {
			return fmt.Errorf("pointer stored to %s", p.mem.name)
		}
		b := p.mem.b[at:]
		switch size {
		case 1:
			b[0] = byte(v.n)
		case 2:
			binary.LittleEndian.PutUint16(b, uint16(v.n))
		case 4:
			binary.LittleEndian.PutUint32(b, uint32(v.n))
		case 8:
			binary.LittleEndian.PutUint64(b, v.n)
		}
		return nil
	}
	sizes := map[uint8]int{bpfW: 4, bpfH: 2, bpfB: 1, bpfDW: 8}
	for pc := 0; pc < len(prog); pc++ {
		vm.steps++
		if vm.steps > 1_000_000 {
			return res, fmt.Errorf("too many steps")
		}
		i := prog[pc]
		class := i.op & 7
		switch class {
		case bpfALU, bpfALU64:
			op := i.op & 0xf0
			src := vmVal{n: uint64(int64(i.imm))}
			if i.op&bpfX != 0 {
				src = r[i.src]
			}
			d := r[i.dst]
			if op == bpfEND {
				v := d.n
				switch i.imm {
				case 16:
					v = uint64(bits.ReverseBytes16(uint16(v)))
				case 32:
					v = uint64(bits.ReverseBytes32(uint32(v)))
				case 64:
					v = bits.ReverseBytes64(v)
				}
				r[i.dst] = vmVal{n: v}
				continue
			}
			if op == bpfMOV {
				if class == bpfALU {
					r[i.dst] = vmVal{n: uint64(uint32(src.n))}
				} else {
					r[i.dst] = src
				}
				continue
			}
			if d.mem != nil || src.mem != nil {
				switch {
				case op == bpfADD && d.mem != nil && src.mem == nil && class == bpfALU64:
					d.off += int64(src.n)
					r[i.dst] = d
				case op == bpfSUB && d.mem != nil && src.mem == nil && class == bpfALU64:
					d.off -= int64(src.n)
					r[i.dst] = d
				case op == bpfSUB && d.mem != nil && d.mem == src.mem:
					r[i.dst] = vmVal{n: uint64(d.off - src.off)}
				default:
					return res, fmt.Errorf("pc %d: pointer arithmetic %#x", pc, i.op)
				}
				continue
			}
			a, b := d.n, src.n
			var v uint64
			switch op {
			case bpfADD:
				v = a + b
			case bpfSUB:
				v = a - b
			case bpfMUL:
				v = a * b
			case bpfOR:
				v = a | b
			case bpfAND:
				v = a & b
			case bpfXOR:
				v = a ^ b
			case bpfLSH:
				v = a << (b & 63)
			case bpfRSH:
				v = a >> (b & 63)
			default:
				return res, fmt.Errorf("pc %d: ALU op %#x", pc, op)
			}
			if class == bpfALU {
				v = uint64(uint32(v))
			}
			r[i.dst] = vmVal{n: v}
		case bpfLDX:
			v, err := load(r[i.src], i.off, sizes[i.op&0x18])
			if err != nil {
				return res, fmt.Errorf("pc %d: %w", pc, err)
			}
			r[i.dst] = v
		case bpfST:
			if err := store(r[i.dst], i.off, sizes[i.op&0x18], vmVal{n: uint64(int64(i.imm))}); err != nil {
				return res, fmt.Errorf("pc %d: %w", pc, err)
			}
		case bpfSTX:
			if i.op&0xe0 == bpfATOMIC {
				if i.imm != bpfADD {
					return res, fmt.Errorf("pc %d: atomic op %#x", pc, i.imm)
				}
				size := sizes[i.op&0x18]
				old, err := load(r[i.dst], i.off, size)
				if err != nil {
					return res, fmt.Errorf("pc %d: %w", pc, err)
				}
				if err := store(r[i.dst], i.off, size, vmVal{n: old.n + r[i.src].n}); err != nil {
					return res, fmt.Errorf("pc %d: %w", pc, err)
				}
				continue
			}
			if err := store(r[i.dst], i.off, sizes[i.op&0x18], r[i.src]); err != nil {
				return res, fmt.Errorf("pc %d: %w", pc, err)
			}
		case bpfLD:
			if i.src == bpfPseudoMapFD {
				r[i.dst] = vmVal{mfd: int(i.imm)}
			} else {
				r[i.dst] = vmVal{n: uint64(uint32(prog[pc+1].imm))<<32 | uint64(uint32(i.imm))}
			}
			pc++
		case bpfJMP, 0x06:
			op := i.op & 0xf0
			switch op {
			case bpfEXIT:
				res.verdict, res.frame = r[0].n, bytes.Clone(pkt.b)
				return res, nil
			case bpfCALL:
				clobber := func(v vmVal) {
					for j := 1; j <= 5; j++ {
						r[j] = vmVal{}
					}
					r[0] = v
				}
				switch i.imm {
				case fnMapLookup, fnMapUpdate:
				case fnKtimeGetNS:
					clobber(vmVal{n: vm.now})
					continue
				case fnTailCall:
					if t, ok := vm.tails[r[2].mfd]; ok && in.tc && r[1].mem == ctx {
						if r[3].n < uint64(len(t)) {
							res.verdict, res.frame = uint64(uint32(t[r[3].n])), bytes.Clone(pkt.b)
							return res, nil
						}
						clobber(vmVal{})
						continue
					}
					alive, ok := vm.progs[r[2].mfd]
					if !in.tc || r[1].mem != ctx || !ok || r[3].n != 0 {
						return res, fmt.Errorf("pc %d: bpf_tail_call", pc)
					}
					if alive {
						pass := int32(tcActUnspec)
						res.verdict, res.frame = uint64(uint32(pass)), bytes.Clone(pkt.b)
						return res, nil
					}
					clobber(vmVal{})
					continue
				case fnFibLookup:
					p := r[2]
					if p.mem == nil || p.off < 0 || p.off+64 > int64(len(p.mem.b)) || r[3].n != 64 {
						return res, fmt.Errorf("pc %d: bad fib parameters", pc)
					}
					if vm.fib == nil {
						return res, fmt.Errorf("pc %d: no fib", pc)
					}
					clobber(vmVal{n: uint64(vm.fib(p.mem.b[p.off:p.off+64], int64(r[4].n)))})
					continue
				case fnGetCPU:
					clobber(vmVal{n: 1})
					continue
				case fnGetXfrmState: // (skb, index, state, size, flags)
					p, n := r[3], int64(r[4].n)
					if !in.tc || r[1].mem != ctx || r[2].n != 0 || p.mem != stack || p.off < 0 || p.off+n > 512 {
						return res, fmt.Errorf("pc %d: bpf_skb_get_xfrm_state", pc)
					}
					v := uint64(1<<64 - 22) // -EINVAL
					clear(p.mem.b[p.off : p.off+n])
					if in.xfrm != nil {
						copy(p.mem.b[p.off:p.off+n], in.xfrm)
						v = 0
					}
					clobber(vmVal{n: v})
					continue
				case fnRedirect:
					res.redirect, res.ingress = int(r[1].n), in.tc && r[2].n&bpfFIngress != 0
					v := uint64(xdpRedirect)
					if in.tc {
						v = tcActRedirect
					}
					clobber(vmVal{n: v})
					continue
				case fnSkbGetTunnelKey, fnSkbSetTunnelKey:
					// (skb, key, size, flags)
					p, n := r[2], int64(r[3].n)
					if !in.tc || r[1].mem != ctx || p.mem != stack || p.off < 0 || p.off+n > 512 {
						return res, fmt.Errorf("pc %d: tunnel key helper %d", pc, i.imm)
					}
					v := uint64(1<<64 - 22) // -EINVAL
					if i.imm == fnSkbGetTunnelKey {
						if vm.tunnel != nil && vm.tunnel6 == (r[4].n&bpfFTunnelIPv6 != 0) {
							copy(p.mem.b[p.off:p.off+n], vm.tunnel)
							v = 0
						}
					} else if n == tunnelKeyOldLen || n == tunnelKeyLen && !vm.oldKey {
						res.tunnel, res.tunnelFlags, v = bytes.Clone(p.mem.b[p.off:p.off+n]), r[4].n, 0
					}
					clobber(vmVal{n: v})
					continue
				case fnXDPAdjustHead:
					if in.tc || r[1].mem != ctx {
						return res, fmt.Errorf("pc %d: bpf_xdp_adjust_head", pc)
					}
					v := uint64(0)
					if !newHead(int(int32(r[2].n))) {
						v = uint64(1<<64 - 22) // -EINVAL
					}
					clobber(vmVal{n: v})
					continue
				case fnSkbChangeHead:
					if !in.tc || r[1].mem != ctx {
						return res, fmt.Errorf("pc %d: bpf_skb_change_head", pc)
					}
					v := uint64(0)
					if !newHead(-int(r[2].n)) {
						v = uint64(1<<64 - 22)
					} else {
						clear(pkt.b[:r[2].n])
					}
					clobber(vmVal{n: v})
					continue
				case fnSkbChangeType: // to PACKET_HOST only (fhrp_vmac.go)
					if !in.tc || r[1].mem != ctx || r[2].n != 0 {
						return res, fmt.Errorf("pc %d: bpf_skb_change_type", pc)
					}
					res.toHost = true
					clobber(vmVal{})
					continue
				case fnSkbVlanPop:
					if !in.tc || r[1].mem != ctx {
						return res, fmt.Errorf("pc %d: bpf_skb_vlan_pop", pc)
					}
					res.vlanPop, res.vlanPresent, res.vlanTCI = true, false, 0
					newHead(0)
					clobber(vmVal{})
					continue
				case fnSkbVlanPush:
					if !in.tc || r[1].mem != ctx || res.vlanPresent {
						return res, fmt.Errorf("pc %d: bpf_skb_vlan_push", pc)
					}
					res.vlanPresent, res.vlanTCI = true, uint16(r[3].n)
					in.vlanProto = uint16(r[2].n)
					newHead(0)
					clobber(vmVal{})
					continue
				case fnCloneRedirect:
					if !in.tc || r[1].mem != ctx {
						return res, fmt.Errorf("pc %d: bpf_clone_redirect", pc)
					}
					v := uint64(1<<64 - 90)
					if !in.noClone {
						v = 0
						res.clones = append(res.clones, vmClone{int(r[2].n), bytes.Clone(pkt.b), res.vlanPresent, res.vlanTCI, res.tcIndex, r[3].n&bpfFIngress != 0})
					}
					newHead(0)
					clobber(vmVal{n: v})
					continue
				case fnSkbLoadBytes, fnSkbStoreBytes:
					// (skb, offset, buffer, length[, flags]): the buffer is on the stack
					if !in.tc || r[1].mem != ctx {
						return res, fmt.Errorf("pc %d: helper %d outside tc", pc, i.imm)
					}
					off, p, n := int64(r[2].n), r[3], int64(r[4].n)
					if p.mem == nil || p.mem == ctx || n <= 0 || p.off < 0 || p.off+n > int64(len(p.mem.b)) {
						return res, fmt.Errorf("pc %d: helper %d: bad buffer", pc, i.imm)
					}
					v := uint64(1<<64 - 14) // -EFAULT
					if off >= 0 && off+n <= int64(len(pkt.b)) {
						v = 0
						if i.imm == fnSkbLoadBytes {
							copy(p.mem.b[p.off:p.off+n], pkt.b[off:off+n])
							for k := range p.mem.ptrs {
								if k < p.off+n && k+8 > p.off {
									delete(p.mem.ptrs, k)
								}
							}
						} else {
							copy(pkt.b[off:off+n], p.mem.b[p.off:p.off+n])
							newHead(0) // packet pointers are invalid after a store
						}
					}
					clobber(vmVal{n: v})
					continue
				case fnL3CsumReplace, fnL4CsumReplace:
					// (skb, offset, from, to, flags): from and to are 2 or 4 bytes of the packet
					off, n := int64(r[2].n), int(r[5].n&15)
					if !in.tc || r[1].mem != ctx || n != 2 && n != 4 || i.imm == fnL3CsumReplace && r[5].n>>4 != 0 {
						return res, fmt.Errorf("pc %d: checksum helper %d", pc, i.imm)
					}
					v := uint64(1<<64 - 14)
					if off >= 0 && off+2 <= int64(len(pkt.b)) {
						v = 0
						ck := pkt.b[off : off+2]
						mangled0 := i.imm == fnL4CsumReplace && r[5].n&bpfFMangled0 != 0
						if !mangled0 || ck[0]|ck[1] != 0 {
							var from, to [4]byte
							binary.LittleEndian.PutUint32(from[:], uint32(r[3].n))
							binary.LittleEndian.PutUint32(to[:], uint32(r[4].n))
							sum := uint32(^binary.BigEndian.Uint16(ck))
							for k := 0; k < n; k += 2 {
								sum += uint32(^binary.BigEndian.Uint16(from[k:])) + uint32(binary.BigEndian.Uint16(to[k:]))
							}
							for sum>>16 != 0 {
								sum = sum&0xffff + sum>>16
							}
							out := ^uint16(sum)
							if mangled0 && out == 0 {
								out = 0xffff
							}
							binary.BigEndian.PutUint16(ck, out)
						}
						newHead(0)
					}
					clobber(vmVal{n: v})
					continue
				case fnSkbChangeTail:
					if !in.tc || r[1].mem != ctx {
						return res, fmt.Errorf("pc %d: bpf_skb_change_tail", pc)
					}
					n := int(r[2].n)
					v := uint64(1<<64 - 22)
					if n >= 14 && n <= len(pkt.b) { // shrinking only
						buf = buf[:start+n]
						newHead(0)
						v = 0
					}
					clobber(vmVal{n: v})
					continue
				case fnSkbAdjustRoom: // room between the Ethernet header and an IP packet
					// skb->protocol stays what it was when the packet came
					ip := len(in.frame) >= 14 && (binary.BigEndian.Uint16(in.frame[12:]) == 0x0800 || binary.BigEndian.Uint16(in.frame[12:]) == 0x86dd)
					if !in.tc || r[1].mem != ctx || r[3].n != bpfAdjRoomMAC || r[4].n&^(bpfRoomFixedGSO|bpfRoomEncapIPv6) != 0 {
						return res, fmt.Errorf("pc %d: bpf_skb_adjust_room", pc)
					}
					delta := int(int32(r[2].n))
					v := uint64(1<<64 - 524) // -ENOTSUPP
					if ip && delta != 0 && len(pkt.b)-14+delta >= 20 {
						p := bytes.Clone(pkt.b[:14])
						if delta > 0 {
							p = append(append(p, bytes.Repeat([]byte{0xaa}, delta)...), pkt.b[14:]...)
						} else {
							p = append(p, pkt.b[14-delta:]...)
						}
						buf = append(buf[:start:start], p...)
						newHead(0)
						v = 0
					}
					clobber(vmVal{n: v})
					continue
				case fnGetHashRecalc:
					if !in.tc {
						return res, fmt.Errorf("pc %d: bpf_get_hash_recalc in XDP", pc)
					}
					clobber(vmVal{n: uint64(in.hash)})
					continue
				case fnSetHash:
					if !in.tc {
						return res, fmt.Errorf("pc %d: bpf_set_hash in XDP", pc)
					}
					res.hash = uint32(r[2].n)
					clobber(vmVal{})
					continue
				case fnSkbPullData:
					if !in.tc {
						return res, fmt.Errorf("pc %d: bpf_skb_pull_data in XDP", pc)
					}
					newHead(0) // the helper invalidates packet pointers
					clobber(vmVal{})
					continue
				default:
					return res, fmt.Errorf("pc %d: helper %d", pc, i.imm)
				}
				m := vm.maps[r[1].mfd]
				if m == nil {
					return res, fmt.Errorf("pc %d: no map %d", pc, r[1].mfd)
				}
				kp := r[2]
				if kp.mem == nil || kp.off < 0 || kp.off+int64(m.key) > int64(len(kp.mem.b)) {
					return res, fmt.Errorf("pc %d: bad key pointer", pc)
				}
				if i.imm == fnMapUpdate {
					vp := r[3]
					if m.hash == nil || vp.mem == nil || vp.off < 0 || vp.off+int64(m.val) > int64(len(vp.mem.b)) {
						return res, fmt.Errorf("pc %d: bad map update", pc)
					}
					m.hash[string(kp.mem.b[kp.off:kp.off+int64(m.key)])] = bytes.Clone(vp.mem.b[vp.off : vp.off+int64(m.val)])
					clobber(vmVal{})
					continue
				}
				v := m.lookup(kp.mem.b[kp.off : kp.off+int64(m.key)])
				for j := 1; j <= 5; j++ {
					r[j] = vmVal{}
				}
				if v == nil {
					r[0] = vmVal{}
				} else {
					r[0] = vmVal{mem: &vmMem{name: "map value", b: v}}
				}
				continue
			case bpfJA:
				pc += int(i.off)
				continue
			}
			a, b := r[i.dst], vmVal{n: uint64(int64(i.imm))}
			if i.op&bpfX != 0 {
				b = r[i.src]
			}
			var x, y uint64
			switch {
			case a.mem != nil && b.mem != nil:
				if a.mem != b.mem {
					return res, fmt.Errorf("pc %d: comparing pointers to different memory", pc)
				}
				x, y = uint64(a.off), uint64(b.off)
			case a.mem != nil: // a map value against NULL
				x, y = 1, b.n
			default:
				x, y = a.n, b.n
			}
			if class == 0x06 {
				x, y = uint64(uint32(x)), uint64(uint32(y))
			}
			var t bool
			switch op {
			case bpfJEQ:
				t = x == y
			case bpfJNE:
				t = x != y
			case bpfJGT:
				t = x > y
			case bpfJGE:
				t = x >= y
			case bpfJLT:
				t = x < y
			case bpfJLE:
				t = x <= y
			case bpfJSET:
				t = x&y != 0
			default:
				return res, fmt.Errorf("pc %d: jump op %#x", pc, op)
			}
			if t {
				pc += int(i.off)
			}
		default:
			return res, fmt.Errorf("pc %d: class %#x", pc, class)
		}
	}
	return res, fmt.Errorf("ran off the end")
}

// vmXDP is a classifier loaded into the interpreter.
type vmXDP struct {
	vm   *bpfVM
	code []byte
	t    *xdpTables
}

const (
	vmFdLPM = iota + 100
	vmIdx
	vmBM
	vmCnt
	vmStats
)

func newVMXDP(t *xdpTables) (*vmXDP, error) {
	lpm := &vmMap{typ: 11, key: xdpLPMKey, val: 8 * t.W}
	words := func(ws []uint64) []byte {
		b := make([]byte, 8*len(ws))
		for i, w := range ws {
			binary.NativeEndian.PutUint64(b[8*i:], w)
		}
		return b
	}
	for _, e := range t.LPM {
		lpm.lpm = append(lpm.lpm, vmLPM{key: bytes.Clone(e.Key[:]), val: words(e.Val)})
	}
	idx := newVMArray(6*65536, 4)
	for k, v := range t.Idx {
		binary.NativeEndian.PutUint32(idx.arr[k], v)
	}
	bm := newVMArray(len(t.BM), 8*t.W)
	for i, b := range t.BM {
		copy(bm.arr[i], words(b))
	}
	vm := &bpfVM{maps: map[int]*vmMap{vmFdLPM: lpm, vmIdx: idx, vmBM: bm, vmCnt: newVMArray(t.Cnt, 16), vmStats: newVMArray(xdpStatCount, 8)}}
	vm.maps[vmCnt].typ, vm.maps[vmStats].typ = 6, 6
	a := xdpACLProgram(xdpProgSpec{t: t, lpm: vmFdLPM, idx: vmIdx, bm: vmBM, cnt: vmCnt, stats: vmStats})
	if err := a.validate(); err != nil {
		return nil, err
	}
	code, err := a.assemble()
	if err != nil {
		return nil, err
	}
	return &vmXDP{vm: vm, code: code, t: t}, nil
}

func (x *vmXDP) run(frame []byte) (uint64, error) { return x.vm.runXDP(x.code, frame) }

func (x *vmXDP) stat(i int) uint64 {
	return binary.NativeEndian.Uint64(x.vm.maps[vmStats].arr[i])
}

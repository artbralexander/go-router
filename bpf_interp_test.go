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
	case 2, 6:
		i := binary.NativeEndian.Uint32(k)
		if int(i) >= len(m.arr) {
			return nil
		}
		return m.arr[i]
	case 11:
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
	prog := decodeBPF(code)
	pkt := &vmMem{name: "packet", b: frame}
	ctx := &vmMem{name: "ctx", b: make([]byte, 24)}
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
			switch at {
			case 0:
				return vmVal{mem: pkt}, nil
			case 4:
				return vmVal{mem: pkt, off: int64(len(frame))}, nil
			}
			return vmVal{}, fmt.Errorf("ctx load at %d", at)
		}
		if at < 0 || at+int64(size) > int64(len(p.mem.b)) {
			return vmVal{}, fmt.Errorf("%s load at %d+%d out of bounds (%d)", p.mem.name, at, size, len(p.mem.b))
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
		if p.mem == nil || p.mem == ctx || p.mem == pkt {
			return fmt.Errorf("store to %v", p.mem)
		}
		at := p.off + int64(off)
		if at < 0 || at+int64(size) > int64(len(p.mem.b)) {
			return fmt.Errorf("%s store at %d+%d out of bounds", p.mem.name, at, size)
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
			return 0, fmt.Errorf("too many steps")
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
					return 0, fmt.Errorf("pc %d: pointer arithmetic %#x", pc, i.op)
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
				return 0, fmt.Errorf("pc %d: ALU op %#x", pc, op)
			}
			if class == bpfALU {
				v = uint64(uint32(v))
			}
			r[i.dst] = vmVal{n: v}
		case bpfLDX:
			v, err := load(r[i.src], i.off, sizes[i.op&0x18])
			if err != nil {
				return 0, fmt.Errorf("pc %d: %w", pc, err)
			}
			r[i.dst] = v
		case bpfST:
			if err := store(r[i.dst], i.off, sizes[i.op&0x18], vmVal{n: uint64(int64(i.imm))}); err != nil {
				return 0, fmt.Errorf("pc %d: %w", pc, err)
			}
		case bpfSTX:
			if err := store(r[i.dst], i.off, sizes[i.op&0x18], r[i.src]); err != nil {
				return 0, fmt.Errorf("pc %d: %w", pc, err)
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
				return r[0].n, nil
			case bpfCALL:
				if i.imm != fnMapLookup {
					return 0, fmt.Errorf("pc %d: helper %d", pc, i.imm)
				}
				m := vm.maps[r[1].mfd]
				if m == nil {
					return 0, fmt.Errorf("pc %d: no map %d", pc, r[1].mfd)
				}
				kp := r[2]
				if kp.mem == nil || kp.off < 0 || kp.off+int64(m.key) > int64(len(kp.mem.b)) {
					return 0, fmt.Errorf("pc %d: bad key pointer", pc)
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
					return 0, fmt.Errorf("pc %d: comparing pointers to different memory", pc)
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
				return 0, fmt.Errorf("pc %d: jump op %#x", pc, op)
			}
			if t {
				pc += int(i.off)
			}
		default:
			return 0, fmt.Errorf("pc %d: class %#x", pc, class)
		}
	}
	return 0, fmt.Errorf("ran off the end")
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

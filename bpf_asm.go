package main

// A small eBPF assembler: instruction encoding, symbolic jumps and the helper
// calls the router's programs use. Without third-party modules there is no
// compiler to lean on, so programs are written as Go code that emits
// instructions (see nat64_bpf.go). The encoding is portable and unit tested;
// loading needs Linux (bpf_linux.go).

import (
	"encoding/binary"
	"fmt"
)

type bpfReg uint8

const (
	r0 bpfReg = iota
	r1
	r2
	r3
	r4
	r5
	r6
	r7
	r8
	r9
	rFP // r10, read-only frame pointer
)

// instruction classes, sizes, modes and operations (linux/bpf_common.h, linux/bpf.h)
const (
	bpfLD    = 0x00
	bpfLDX   = 0x01
	bpfST    = 0x02
	bpfSTX   = 0x03
	bpfALU   = 0x04
	bpfJMP   = 0x05
	bpfALU64 = 0x07

	bpfW  = 0x00
	bpfH  = 0x08
	bpfB  = 0x10
	bpfDW = 0x18

	bpfIMM    = 0x00
	bpfMEM    = 0x60
	bpfATOMIC = 0xc0

	bpfK = 0x00
	bpfX = 0x08

	bpfADD  = 0x00
	bpfSUB  = 0x10
	bpfMUL  = 0x20
	bpfOR   = 0x40
	bpfAND  = 0x50
	bpfLSH  = 0x60
	bpfRSH  = 0x70
	bpfXOR  = 0xa0
	bpfMOV  = 0xb0
	bpfEND  = 0xd0
	bpfToBE = 0x08

	bpfJA   = 0x00
	bpfJEQ  = 0x10
	bpfJGT  = 0x20
	bpfJGE  = 0x30
	bpfJSET = 0x40
	bpfJNE  = 0x50
	bpfCALL = 0x80
	bpfEXIT = 0x90
	bpfJLT  = 0xa0
	bpfJLE  = 0xb0

	bpfPseudoMapFD = 1
)

// helper function numbers (enum bpf_func_id)
const (
	fnMapLookup     = 1
	fnKtimeGetNS    = 5
	fnPrandomU32    = 7
	fnSkbStoreBytes = 9
	fnL4CsumReplace = 11
	fnRedirect      = 23
	fnSkbLoadBytes  = 26
	fnCsumDiff      = 28
	fnSkbChangeProt = 31
)

// tc actions and helper flags
const (
	tcActOK        = 0
	tcActShot      = 2
	tcActStolen    = 4
	tcActRedirect  = 7
	bpfFPseudoHdr  = 1 << 4
	bpfFMangled0   = 1 << 5
	bpfFIngress    = 1
	bpfProgSchedCl = 3
)

type bpfInsn struct {
	op       uint8
	dst, src bpfReg
	off      int16
	imm      int32
	jump     string // label a jump goes to, resolved by assemble
}

type bpfAsm struct {
	insns  []bpfInsn
	labels map[string]int
	n      int // for unique labels
}

func newBPFAsm() *bpfAsm { return &bpfAsm{labels: map[string]int{}} }

func (a *bpfAsm) emit(i bpfInsn) { a.insns = append(a.insns, i) }

// label marks the next instruction.
func (a *bpfAsm) label(name string) {
	if _, dup := a.labels[name]; dup {
		panic("bpf: duplicate label " + name)
	}
	a.labels[name] = len(a.insns)
}

// unique returns a fresh label name.
func (a *bpfAsm) unique(prefix string) string {
	a.n++
	return fmt.Sprintf("%s_%d", prefix, a.n)
}

func (a *bpfAsm) alu64K(op uint8, dst bpfReg, imm int32) {
	a.emit(bpfInsn{op: bpfALU64 | op | bpfK, dst: dst, imm: imm})
}
func (a *bpfAsm) alu64X(op uint8, dst, src bpfReg) {
	a.emit(bpfInsn{op: bpfALU64 | op | bpfX, dst: dst, src: src})
}
func (a *bpfAsm) movK(dst bpfReg, imm int32) { a.alu64K(bpfMOV, dst, imm) }
func (a *bpfAsm) movX(dst, src bpfReg)       { a.alu64X(bpfMOV, dst, src) }
func (a *bpfAsm) addK(dst bpfReg, imm int32) { a.alu64K(bpfADD, dst, imm) }
func (a *bpfAsm) addX(dst, src bpfReg)       { a.alu64X(bpfADD, dst, src) }
func (a *bpfAsm) andK(dst bpfReg, imm int32) { a.alu64K(bpfAND, dst, imm) }
func (a *bpfAsm) andX(dst, src bpfReg)       { a.alu64X(bpfAND, dst, src) }
func (a *bpfAsm) orX(dst, src bpfReg)        { a.alu64X(bpfOR, dst, src) }
func (a *bpfAsm) orK(dst bpfReg, imm int32)  { a.alu64K(bpfOR, dst, imm) }
func (a *bpfAsm) lshK(dst bpfReg, imm int32) { a.alu64K(bpfLSH, dst, imm) }
func (a *bpfAsm) rshK(dst bpfReg, imm int32) { a.alu64K(bpfRSH, dst, imm) }
func (a *bpfAsm) xorK(dst bpfReg, imm int32) { a.alu64K(bpfXOR, dst, imm) }
func (a *bpfAsm) subX(dst, src bpfReg)       { a.alu64X(bpfSUB, dst, src) }
func (a *bpfAsm) subK(dst bpfReg, imm int32) { a.alu64K(bpfSUB, dst, imm) }
func (a *bpfAsm) mov32K(dst bpfReg, imm int32) {
	a.emit(bpfInsn{op: bpfALU | bpfMOV | bpfK, dst: dst, imm: imm})
}
func (a *bpfAsm) and32K(dst bpfReg, imm int32) {
	a.emit(bpfInsn{op: bpfALU | bpfAND | bpfK, dst: dst, imm: imm})
}

// be converts the low bits of dst between host and network byte order.
func (a *bpfAsm) be(dst bpfReg, bits int32) {
	a.emit(bpfInsn{op: bpfALU | bpfEND | bpfToBE, dst: dst, imm: bits})
}

func (a *bpfAsm) ldx(size uint8, dst, src bpfReg, off int16) {
	a.emit(bpfInsn{op: bpfLDX | bpfMEM | size, dst: dst, src: src, off: off})
}
func (a *bpfAsm) stx(size uint8, dst bpfReg, off int16, src bpfReg) {
	a.emit(bpfInsn{op: bpfSTX | bpfMEM | size, dst: dst, src: src, off: off})
}
func (a *bpfAsm) st(size uint8, dst bpfReg, off int16, imm int32) {
	a.emit(bpfInsn{op: bpfST | bpfMEM | size, dst: dst, off: off, imm: imm})
}

// xadd atomically adds src to the 64-bit word at dst+off.
func (a *bpfAsm) xadd(dst bpfReg, off int16, src bpfReg) {
	a.emit(bpfInsn{op: bpfSTX | bpfATOMIC | bpfDW, dst: dst, src: src, off: off, imm: bpfADD})
}

// ldImm64 loads a 64-bit constant.
func (a *bpfAsm) ldImm64(dst bpfReg, v uint64) {
	a.emit(bpfInsn{op: bpfLD | bpfDW | bpfIMM, dst: dst, imm: int32(uint32(v))})
	a.emit(bpfInsn{imm: int32(uint32(v >> 32))})
}

// ldMapFD loads a map's file descriptor; the kernel replaces it with the map.
func (a *bpfAsm) ldMapFD(dst bpfReg, fd int) {
	a.emit(bpfInsn{op: bpfLD | bpfDW | bpfIMM, dst: dst, src: bpfPseudoMapFD, imm: int32(fd)})
	a.emit(bpfInsn{})
}

func (a *bpfAsm) jK(op uint8, dst bpfReg, imm int32, to string) {
	a.emit(bpfInsn{op: bpfJMP | op | bpfK, dst: dst, imm: imm, jump: to})
}
func (a *bpfAsm) jX(op uint8, dst, src bpfReg, to string) {
	a.emit(bpfInsn{op: bpfJMP | op | bpfX, dst: dst, src: src, jump: to})
}
func (a *bpfAsm) ja(to string)      { a.emit(bpfInsn{op: bpfJMP | bpfJA, jump: to}) }
func (a *bpfAsm) call(helper int32) { a.emit(bpfInsn{op: bpfJMP | bpfCALL, imm: helper}) }
func (a *bpfAsm) exit()             { a.emit(bpfInsn{op: bpfJMP | bpfEXIT}) }

// assemble resolves jumps and encodes the program.
func (a *bpfAsm) assemble() ([]byte, error) {
	out := make([]byte, 0, 8*len(a.insns))
	for pc, i := range a.insns {
		if i.jump != "" {
			to, ok := a.labels[i.jump]
			if !ok {
				return nil, fmt.Errorf("bpf: undefined label %s", i.jump)
			}
			d := to - pc - 1
			if d < -32768 || d > 32767 {
				return nil, fmt.Errorf("bpf: jump to %s too far", i.jump)
			}
			i.off = int16(d)
		}
		var b [8]byte
		b[0] = i.op
		b[1] = uint8(i.src)<<4 | uint8(i.dst)&0x0f
		binary.LittleEndian.PutUint16(b[2:], uint16(i.off))
		binary.LittleEndian.PutUint32(b[4:], uint32(i.imm))
		out = append(out, b[:]...)
	}
	return out, nil
}

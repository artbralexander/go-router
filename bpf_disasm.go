package main

// Checking and printing generated eBPF. validate catches what the generator can
// get wrong before the kernel sees the program (so a bug is reported with the
// instruction, not as an opaque verifier refusal); disassemble prints a program
// the way the kernel's verifier log does, for "show firewall acceleration
// programs" and for reading verifier errors against the source.

import (
	"fmt"
	"sort"
)

const bpfMaxInsns = 1_000_000

var aluNames = map[uint8]string{bpfADD: "+=", bpfSUB: "-=", bpfMUL: "*=", 0x30: "/=", bpfOR: "|=", bpfAND: "&=",
	bpfLSH: "<<=", bpfRSH: ">>=", 0x80: "neg", 0x90: "%=", bpfXOR: "^=", bpfMOV: "=", 0xc0: "s>>="}
var jmpNames = map[uint8]string{bpfJEQ: "==", bpfJGT: ">", bpfJGE: ">=", bpfJSET: "&", bpfJNE: "!=", 0x60: "s>",
	0x70: "s>=", bpfJLT: "<", bpfJLE: "<=", 0xc0: "s<", 0xd0: "s<="}
var sizeNames = map[uint8]string{bpfW: "u32", bpfH: "u16", bpfB: "u8", bpfDW: "u64"}

func (r bpfReg) String() string { return fmt.Sprintf("r%d", uint8(r)) }

// reachable marks the instructions control can reach from the first.
func (a *bpfAsm) reachable() []bool {
	seen := make([]bool, len(a.insns))
	work := []int{0}
	for len(work) > 0 {
		pc := work[len(work)-1]
		work = work[:len(work)-1]
		if pc < 0 || pc >= len(a.insns) || seen[pc] {
			continue
		}
		seen[pc] = true
		i := a.insns[pc]
		if i.op == bpfLD|bpfDW|bpfIMM {
			if pc+1 < len(a.insns) {
				seen[pc+1] = true
			}
			work = append(work, pc+2)
			continue
		}
		class, op := i.op&0x07, i.op&0xf0
		if class == bpfJMP || class == 0x06 {
			switch op {
			case bpfEXIT:
				continue
			case bpfCALL:
				work = append(work, pc+1)
				continue
			}
			if to, ok := a.labels[i.jump]; ok {
				work = append(work, to)
			}
			if op == bpfJA {
				continue
			}
		}
		work = append(work, pc+1)
	}
	return seen
}

// prune removes instructions control never reaches, which the kernel refuses.
func (a *bpfAsm) prune() {
	live := a.reachable()
	newPC := make([]int, len(a.insns)+1)
	var out []bpfInsn
	for pc, in := range a.insns {
		newPC[pc] = len(out)
		if live[pc] {
			out = append(out, in)
		}
	}
	newPC[len(a.insns)] = len(out)
	for l, pc := range a.labels {
		a.labels[l] = newPC[pc]
	}
	a.insns = out
}

// validate checks registers, opcodes, jump targets and the program's end.
func (a *bpfAsm) validate() error {
	n := len(a.insns)
	if n == 0 {
		return fmt.Errorf("bpf: empty program")
	}
	if n > bpfMaxInsns {
		return fmt.Errorf("bpf: %d instructions, the kernel takes at most %d", n, bpfMaxInsns)
	}
	second := map[int]bool{} // the second half of a 16-byte load
	for pc := 0; pc < n; pc++ {
		if a.insns[pc].op == bpfLD|bpfDW|bpfIMM {
			if pc+1 >= n {
				return fmt.Errorf("bpf %d: 64-bit load without its second half", pc)
			}
			second[pc+1] = true
			pc++
		}
	}
	bad := func(pc int, f string, args ...any) error {
		return fmt.Errorf("bpf %d (%s): %s", pc, a.insnText(pc), fmt.Sprintf(f, args...))
	}
	for pc, i := range a.insns {
		if second[pc] {
			if i.op != 0 || i.dst != 0 || i.src != 0 || i.off != 0 {
				return bad(pc, "malformed second half of a 64-bit load")
			}
			continue
		}
		if i.dst > rFP || i.src > rFP {
			return bad(pc, "no such register")
		}
		class := i.op & 0x07
		switch class {
		case bpfALU, bpfALU64:
			if _, ok := aluNames[i.op&0xf0]; !ok && i.op&0xf0 != bpfEND {
				return bad(pc, "unknown ALU operation")
			}
			if i.dst == rFP {
				return bad(pc, "r10 is read-only")
			}
		case bpfLDX:
			if i.dst == rFP {
				return bad(pc, "r10 is read-only")
			}
			if i.op&0xe0 != bpfMEM {
				return bad(pc, "unsupported load mode")
			}
		case bpfST, bpfSTX:
			if m := i.op & 0xe0; m != bpfMEM && m != bpfATOMIC {
				return bad(pc, "unsupported store mode")
			}
		case bpfLD:
			if i.op != bpfLD|bpfDW|bpfIMM {
				return bad(pc, "legacy packet loads are not used")
			}
		case bpfJMP, 0x06:
			op := i.op & 0xf0
			switch op {
			case bpfEXIT, bpfCALL:
				continue
			}
			if _, ok := jmpNames[op]; !ok && op != bpfJA {
				return bad(pc, "unknown jump")
			}
			if i.jump == "" {
				return bad(pc, "jump without a label")
			}
			to, ok := a.labels[i.jump]
			if !ok {
				return bad(pc, "undefined label %s", i.jump)
			}
			if to >= n || second[to] {
				return bad(pc, "jump to %s lands outside the program", i.jump)
			}
		default:
			return bad(pc, "unknown instruction class")
		}
	}
	for pc, ok := range a.reachable() {
		if !ok {
			return bad(pc, "unreachable instruction (call prune)")
		}
	}
	last := a.insns[n-1]
	if last.op != bpfJMP|bpfEXIT && last.op != bpfJMP|bpfJA {
		return fmt.Errorf("bpf: the program can run past its last instruction")
	}
	return nil
}

func (a *bpfAsm) insnText(pc int) string {
	i := a.insns[pc]
	src := func() string {
		if i.op&bpfX != 0 {
			return i.src.String()
		}
		return fmt.Sprint(i.imm)
	}
	target := func() string {
		if to, ok := a.labels[i.jump]; ok {
			return fmt.Sprintf("goto pc%+d <%s>", to-pc-1, i.jump)
		}
		return fmt.Sprintf("goto pc%+d", i.off)
	}
	mem := func(reg bpfReg) string { return fmt.Sprintf("*(%s *)(%s %+d)", sizeNames[i.op&0x18], reg, i.off) }
	switch class := i.op & 0x07; class {
	case bpfALU, bpfALU64:
		w := ""
		if class == bpfALU {
			w = "w"
		}
		op := i.op & 0xf0
		if op == bpfEND {
			return fmt.Sprintf("%s = be%d %s", i.dst, i.imm, i.dst)
		}
		if op == 0x80 {
			return fmt.Sprintf("%s%d = -%s%d", w, i.dst, w, i.dst)
		}
		d := i.dst.String()
		if w != "" {
			d = fmt.Sprintf("w%d", i.dst)
		}
		return fmt.Sprintf("%s %s %s", d, aluNames[op], src())
	case bpfLDX:
		return fmt.Sprintf("%s = %s", i.dst, mem(i.src))
	case bpfST:
		return fmt.Sprintf("%s = %d", mem(i.dst), i.imm)
	case bpfSTX:
		if i.op&0xe0 == bpfATOMIC {
			return fmt.Sprintf("lock %s += %s", mem(i.dst), i.src)
		}
		return fmt.Sprintf("%s = %s", mem(i.dst), i.src)
	case bpfLD:
		if pc+1 < len(a.insns) {
			if i.src == bpfPseudoMapFD {
				return fmt.Sprintf("%s = map[fd %d] ll", i.dst, i.imm)
			}
			v := uint64(uint32(a.insns[pc+1].imm))<<32 | uint64(uint32(i.imm))
			return fmt.Sprintf("%s = %#x ll", i.dst, v)
		}
	case bpfJMP, 0x06:
		w := ""
		if class == 0x06 {
			w = "w"
		}
		switch op := i.op & 0xf0; op {
		case bpfEXIT:
			return "exit"
		case bpfCALL:
			return fmt.Sprintf("call %s", helperName(i.imm))
		case bpfJA:
			return target()
		default:
			d := i.dst.String()
			if w != "" {
				d = fmt.Sprintf("w%d", i.dst)
			}
			return fmt.Sprintf("if %s %s %s %s", d, jmpNames[op], src(), target())
		}
	}
	return fmt.Sprintf("(%#02x)", i.op)
}

func helperName(id int32) string {
	switch id {
	case fnMapLookup:
		return "bpf_map_lookup_elem#1"
	case fnKtimeGetNS:
		return "bpf_ktime_get_ns#5"
	case fnRedirect:
		return "bpf_redirect#23"
	case fnSkbLoadBytes:
		return "bpf_skb_load_bytes#26"
	}
	return fmt.Sprintf("helper#%d", id)
}

// disassemble prints the program, one instruction per line, labels included.
func (a *bpfAsm) disassemble() []string {
	at := map[int][]string{}
	for l, pc := range a.labels {
		at[pc] = append(at[pc], l)
	}
	var out []string
	for pc := 0; pc < len(a.insns); pc++ {
		ls := at[pc]
		sort.Strings(ls)
		for _, l := range ls {
			out = append(out, l+":")
		}
		out = append(out, fmt.Sprintf("%5d: %s", pc, a.insnText(pc)))
		if a.insns[pc].op == bpfLD|bpfDW|bpfIMM {
			pc++
		}
	}
	return out
}

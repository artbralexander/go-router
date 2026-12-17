package main

import (
	"fmt"
	"net/netip"
)

// The program runs on Ethernet at clsact ingress. All supported actions
// discard, so a match ends evaluation and rule order cannot affect a verdict.
func flowProgram(rules []flowRule) ([]byte, error) {
	if len(rules) > 128 {
		return nil, fmt.Errorf("FlowSpec exceeds 128 installed rules")
	}
	a := newBPFAsm()
	a.ldx(bpfW, r7, r1, 76)
	a.ldx(bpfW, r8, r1, 80)
	for i, r := range rules {
		fail := fmt.Sprintf("next%d", i)
		start := int16(34)
		proto := int16(23)
		src, dst := int16(26), int16(30)
		eth := int32(0x0800)
		v6 := r.dst.Addr().Is6()
		if v6 {
			start, proto, src, dst, eth = 54, 20, 22, 38, 0x86dd
		}
		bound := func(n int16) {
			a.movX(r2, r7)
			a.addK(r2, int32(n))
			a.jX(bpfJGT, r2, r8, fail)
		}
		bound(start)
		load := func(off int16, wide bool) {
			if wide {
				a.ldx(bpfH, r3, r7, off)
				a.be(r3, 16)
			} else {
				a.ldx(bpfB, r3, r7, off)
			}
		}
		load(12, true)
		a.jK(bpfJNE, r3, eth, fail)
		load(14, false)
		a.rshK(r3, 4)
		if v6 {
			a.jK(bpfJNE, r3, 6, fail)
		} else {
			a.jK(bpfJNE, r3, 4, fail)
		}
		check := func(off int16, p netip.Prefix) {
			for j := 0; j < p.Bits(); j += 8 {
				mask := byte(255 << (8 - min(p.Bits()-j, 8)))
				load(off+int16(j/8), false)
				if mask != 255 {
					a.andK(r3, int32(mask))
				}
				a.jK(bpfJNE, r3, int32(p.Addr().AsSlice()[j/8]&mask), fail)
			}
		}
		check(src, r.src)
		check(dst, r.dst)
		for j, t := range r.tests {
			label := fmt.Sprintf("L%d_%d", i, j)
			if t.kind >= 4 && t.kind <= 8 {
				if !v6 {
					load(14, false)
					a.jK(bpfJNE, r3, 0x45, fail)
					load(20, true)
					a.jK(bpfJSET, r3, 0x1fff, fail)
				}
				bound(start + 4)
				load(proto, false)
				if t.kind >= 7 {
					if v6 {
						a.jK(bpfJNE, r3, 58, fail)
					} else {
						a.jK(bpfJNE, r3, 1, fail)
					}
				} else {
					a.jK(bpfJEQ, r3, 6, label)
					a.jK(bpfJNE, r3, 17, fail)
					a.label(label)
				}
			}
			switch t.kind {
			case 3:
				load(proto, false)
			case 4, 5:
				load(start+2, true)
			case 6:
				load(start, true)
			case 7, 8:
				load(start+int16(t.kind-7), false)
			case 10:
				if v6 {
					load(18, true)
					a.addK(r3, 40)
				} else {
					load(16, true)
				}
			case 11:
				if v6 {
					load(14, true)
					a.rshK(r3, 6)
					a.andK(r3, 63)
				} else {
					load(15, false)
					a.rshK(r3, 2)
				}
			default:
				return nil, fmt.Errorf("unknown FlowSpec component")
			}
			if t.kind == 4 {
				if t.op != 1 {
					return nil, fmt.Errorf("either-port requires equality")
				}
				a.jK(bpfJEQ, r3, int32(t.value), label+"ok")
				load(start, true)
			}
			inverse := [...]uint8{0, bpfJNE, bpfJLE, bpfJLT, bpfJGE, bpfJGT, bpfJEQ}
			a.jK(inverse[t.op], r3, int32(t.value), fail)
			if t.kind == 4 {
				a.label(label + "ok")
			}
		}
		a.movK(r0, tcActShot)
		a.exit()
		a.label(fail)
	}
	a.movK(r0, tcActUnspec)
	a.exit()
	return a.assemble()
}

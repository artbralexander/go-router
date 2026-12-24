package main

// MD4 (RFC 1320), which the standard library does not have. It is broken as a hash; the
// only use here is the NT password hash that MS-CHAPv2 prescribes (eap_mschapv2.go).

import (
	"encoding/binary"
	"math/bits"
)

func md4Sum(msg []byte) [16]byte {
	b := append(append(make([]byte, 0, len(msg)+72), msg...), 0x80)
	for len(b)%64 != 56 {
		b = append(b, 0)
	}
	b = binary.LittleEndian.AppendUint64(b, uint64(len(msg))*8)
	h := [4]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476}
	order := [3][16]int{{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
		{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15},
		{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}}
	shift := [3][4]int{{3, 7, 11, 19}, {3, 5, 9, 13}, {3, 9, 11, 15}}
	for ; len(b) > 0; b = b[64:] {
		v := h
		for round := range 3 {
			for i, k := range order[round] {
				x, y, z := v[1], v[2], v[3]
				var f uint32
				switch round {
				case 0:
					f = x&y | ^x&z
				case 1:
					f = (x&y | x&z | y&z) + 0x5a827999
				default:
					f = (x ^ y ^ z) + 0x6ed9eba1
				}
				t := bits.RotateLeft32(v[0]+f+binary.LittleEndian.Uint32(b[4*k:]), shift[round][i%4])
				v = [4]uint32{z, t, x, y}
			}
		}
		for i := range h {
			h[i] += v[i]
		}
	}
	var out [16]byte
	for i, x := range h {
		binary.LittleEndian.PutUint32(out[4*i:], x)
	}
	return out
}

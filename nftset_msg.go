package main

// nf_tables messages that change the elements of interval sets. "nft -f" needs about
// 1.5 KB of memory per element and tens of microseconds to build the same messages; a
// list of several hundred thousand prefixes is written here instead (nftset.go says
// which sets). One batch is one transaction: packets see the old or the new members.

import (
	"encoding/binary"
	"fmt"
)

const (
	nfnlSubsysNFT    = 10
	nfnlMsgBegin     = 0x10
	nfnlMsgEnd       = 0x11
	nftMsgNewSetElem = nfnlSubsysNFT<<8 | 12
	nftMsgDelSetElem = nfnlSubsysNFT<<8 | 14

	nftaElemListTable    = 1
	nftaElemListSet      = 2
	nftaElemListElements = 3
	nftaListElem         = 1
	nftaElemKey          = 1
	nftaElemFlags        = 3
	nftaDataValue        = 1
	nftElemIntervalEnd   = 1

	nlmRequest = 0x1
	nlmAck     = 0x4
	nlmCreate  = 0x400

	// the elements attribute has a 16-bit length
	nftElemsMax = 60000
)

// nftFamilies are the address family numbers of nftables' table families.
var nftFamilies = map[string]byte{"inet": 1, "ip": 2, "ip6": 10, "bridge": 7}

// nftSetOp changes one set: it empties it first (Flush), then removes Del and adds
// Add. Ranges are merged ones, without overlaps.
type nftSetOp struct {
	Family, Table, Set string
	V6                 bool
	Flush              bool
	Del, Add           []ipSpan
}

// nftElem appends one element: the first address of a range, or the address after it
// with the "interval end" flag. That is how the kernel stores a range.
func nftElem(b []byte, k ip128, v6, end bool) []byte {
	klen := 4
	if v6 {
		klen = 16
	}
	l := 4 + 4 + 4 + klen
	if end {
		l += 8
	}
	put := func(n int, typ uint16) {
		b = binary.NativeEndian.AppendUint16(b, uint16(n))
		b = binary.NativeEndian.AppendUint16(b, typ)
	}
	put(l, nftaListElem|nlaNested)
	if end {
		put(8, nftaElemFlags)
		b = binary.BigEndian.AppendUint32(b, nftElemIntervalEnd)
	}
	put(8+klen, nftaElemKey|nlaNested)
	put(4+klen, nftaDataValue)
	if v6 {
		b = binary.BigEndian.AppendUint64(b, k.hi)
		return binary.BigEndian.AppendUint64(b, k.lo)
	}
	return binary.BigEndian.AppendUint32(b, uint32(k.lo))
}

// nftSetBatch encodes the changes as one batch. The last message before the end asks
// for an acknowledgement; its sequence number is returned.
func nftSetBatch(ops []nftSetOp) ([]byte, uint32, error) {
	size := 64
	for _, o := range ops {
		per := 52
		if o.V6 {
			per = 76
		}
		size += 200 + (len(o.Del)+len(o.Add))*(per+1)
	}
	b := make([]byte, 0, size)
	seq := uint32(0)
	start := func(typ, flags uint16, fam byte, res uint16) int {
		seq++
		at := len(b)
		b = append(b, 0, 0, 0, 0)
		b = binary.NativeEndian.AppendUint16(b, typ)
		b = binary.NativeEndian.AppendUint16(b, nlmRequest|flags)
		b = binary.NativeEndian.AppendUint32(b, seq)
		b = append(b, 0, 0, 0, 0, fam, 0)
		b = binary.BigEndian.AppendUint16(b, res)
		return at
	}
	end := func(at int) { binary.NativeEndian.PutUint32(b[at:], uint32(len(b)-at)) }
	end(start(nfnlMsgBegin, 0, 0, nfnlSubsysNFT))
	last := -1
	for _, o := range ops {
		fam, ok := nftFamilies[o.Family]
		if !ok {
			return nil, 0, fmt.Errorf("nftables family %q", o.Family)
		}
		head := func(typ, flags uint16) int {
			last = start(typ, flags, fam, 0)
			b = rtattr(b, nftaElemListTable, append([]byte(o.Table), 0))
			b = rtattr(b, nftaElemListSet, append([]byte(o.Set), 0))
			return last
		}
		if o.Flush {
			end(head(nftMsgDelSetElem, 0))
		}
		write := func(typ, flags uint16, ss []ipSpan) {
			for i := 0; i < len(ss); {
				at := head(typ, flags)
				list := len(b)
				b = append(b, 0, 0, 0, 0)
				for i < len(ss) && len(b)-list < nftElemsMax {
					b = nftElem(b, ss[i].lo, o.V6, false)
					if ss[i].hi != ipLast(o.V6) {
						b = nftElem(b, ss[i].hi.next(), o.V6, true)
					}
					i++
				}
				binary.NativeEndian.PutUint16(b[list:], uint16(len(b)-list))
				binary.NativeEndian.PutUint16(b[list+2:], nftaElemListElements|nlaNested)
				end(at)
			}
		}
		write(nftMsgDelSetElem, 0, o.Del)
		write(nftMsgNewSetElem, nlmCreate, o.Add)
	}
	if last < 0 {
		return nil, 0, nil
	}
	binary.NativeEndian.PutUint16(b[last+6:], binary.NativeEndian.Uint16(b[last+6:])|nlmAck)
	ack := binary.NativeEndian.Uint32(b[last+8:])
	end(start(nfnlMsgEnd, 0, 0, nfnlSubsysNFT))
	return b, ack, nil
}

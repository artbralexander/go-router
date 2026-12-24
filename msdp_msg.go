package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// MSDP messages (RFC 3618 section 12): TLVs over TCP port 639, with the type, the length
// of the whole TLV, and the value.

const (
	msdpPort      = 639
	msdpSA        = 1
	msdpKeepalive = 4
	msdpSAMax     = 100 // sources in one message; the count is one byte
)

var errMSDP = errors.New("malformed MSDP message")

func encodeMSDP(typ byte, value []byte) []byte {
	b := binary.BigEndian.AppendUint16([]byte{typ}, uint16(len(value)+3))
	return append(b, value...)
}

// encodeMSDPSA announces active sources of the RP; at most msdpSAMax of them.
func encodeMSDPSA(rp netip.Addr, sources []sgKey) []byte {
	b := append([]byte{byte(len(sources))}, rp.AsSlice()...)
	for _, k := range sources {
		b = append(b, 0, 0, 0, 32)
		b = append(b, k.G.AsSlice()...)
		b = append(b, k.S.AsSlice()...)
	}
	return encodeMSDP(msdpSA, b)
}

// parseMSDPSA reads the value of an SA message. A data packet after the sources is ignored:
// receivers get the stream through the tree.
func parseMSDPSA(b []byte) (rp netip.Addr, sources []sgKey, err error) {
	defer recoverInput("msdp source active", &err)
	if len(b) < 5 || len(b) < 5+12*int(b[0]) {
		return rp, nil, errMSDP
	}
	rp = addr4(b[1:5])
	for e := b[5 : 5+12*int(b[0])]; len(e) > 0; e = e[12:] {
		sources = append(sources, sgKey{S: addr4(e[8:12]), G: addr4(e[4:8])})
	}
	return rp, sources, nil
}

// readMSDP reads one TLV from the session.
func readMSDP(r io.Reader) (typ byte, value []byte, err error) {
	var h [3]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(h[1:]))
	if n < 3 {
		return 0, nil, fmt.Errorf("%w: length %d", errMSDP, n)
	}
	value = make([]byte, n-3)
	_, err = io.ReadFull(r, value)
	return h[0], value, err
}

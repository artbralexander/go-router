package main

// EAPOL (IEEE 802.1X-2010 clause 11) and the outer layer of EAP (RFC 3748), as the
// authenticator needs them: it asks for the identity itself and passes everything else
// between the host and the RADIUS server without looking inside. Portable, no I/O.

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	ethPPAE = 0x888e

	eapolVersion = 2 // 802.1X-2004, which every supplicant accepts

	eapolEAP    = 0
	eapolStart  = 1
	eapolLogoff = 2
	eapolKey    = 3
	eapolMKA    = 5

	eapTypeMD5 = 4
)

// paeGroup is the address EAPOL goes to when the host's is not known; bridges never
// forward it.
var paeGroup = [6]byte{0x01, 0x80, 0xc2, 0, 0, 3}

// eapolFrame is one EAPOL PDU, without its Ethernet header.
type eapolFrame struct {
	Version, Type byte
	Body          []byte
}

func (f eapolFrame) marshal() []byte {
	b := []byte{f.Version, f.Type, 0, 0}
	binary.BigEndian.PutUint16(b[2:], uint16(len(f.Body)))
	return append(b, f.Body...)
}

// parseEAPOL reads a PDU; what follows it is the padding of a short Ethernet frame.
func parseEAPOL(b []byte) (f eapolFrame, err error) {
	defer recoverInput("eapol", &err)
	if len(b) < 4 {
		return f, errors.New("EAPOL frame shorter than its header")
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if 4+n > len(b) {
		return f, fmt.Errorf("EAPOL body of %d bytes in a frame with %d", n, len(b)-4)
	}
	return eapolFrame{b[0], b[1], b[4 : 4+n]}, nil
}

// parsePaddedEAP reads the EAP packet (eap.go) of a frame and returns it with the bytes it
// consists of: octets behind its length are padding (RFC 3748 section 4).
func parsePaddedEAP(b []byte) (p eapPacket, raw []byte, err error) {
	defer recoverInput("eap", &err)
	if len(b) >= 4 {
		if n := int(binary.BigEndian.Uint16(b[2:])); n >= 4 && n < len(b) {
			b = b[:n]
		}
	}
	p, err = parseEAP(b)
	return p, b, err
}

// eapFragments cuts a packet into EAP-Message attributes (RFC 3579 section 3.1).
func eapFragments(b []byte) (out [][]byte) {
	for len(b) > 253 {
		out, b = append(out, b[:253]), b[253:]
	}
	return append(out, b)
}

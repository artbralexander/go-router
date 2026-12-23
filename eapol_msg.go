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

	eapRequest  = 1
	eapResponse = 2
	eapSuccess  = 3
	eapFailure  = 4

	eapTypeIdentity = 1
	eapTypeNak      = 3
	eapTypeMD5      = 4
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

// eapPacket is an EAP packet; Type is 0 for Success and Failure.
type eapPacket struct {
	Code, ID, Type byte
	Data           []byte
}

func (p eapPacket) marshal() []byte {
	b := []byte{p.Code, p.ID, 0, 0}
	if p.Code == eapRequest || p.Code == eapResponse {
		b = append(append(b, p.Type), p.Data...)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

// parseEAP reads a packet and returns it with the bytes it consists of: octets behind
// its length are padding (RFC 3748 section 4).
func parseEAP(b []byte) (p eapPacket, raw []byte, err error) {
	defer recoverInput("eap", &err)
	if len(b) < 4 {
		return p, nil, errors.New("EAP packet shorter than its header")
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n < 4 || n > len(b) {
		return p, nil, fmt.Errorf("EAP length %d in a packet of %d bytes", n, len(b))
	}
	p.Code, p.ID = b[0], b[1]
	switch p.Code {
	case eapRequest, eapResponse:
		if n < 5 {
			return p, nil, errors.New("EAP request or response without a type")
		}
		p.Type, p.Data = b[4], b[5:n]
	case eapSuccess, eapFailure:
		if n != 4 {
			return p, nil, errors.New("EAP success or failure with data")
		}
	default:
		return p, nil, fmt.Errorf("unknown EAP code %d", p.Code)
	}
	return p, b[:n], nil
}

// eapFragments cuts a packet into EAP-Message attributes (RFC 3579 section 3.1).
func eapFragments(b []byte) (out [][]byte) {
	for len(b) > 253 {
		out, b = append(out, b[:253]), b[253:]
	}
	return append(out, b)
}

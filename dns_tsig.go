package main

// TSIG (RFC 8945): HMAC signatures of DNS messages, for the dynamic DNS client's
// RFC 2136 updates.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"
	"time"
)

const tsigFudge = 300

func tsigHash(alg string) func() hash.Hash {
	switch strings.TrimSuffix(strings.ToLower(alg), ".") {
	case "", "hmac-sha256":
		return sha256.New
	case "hmac-sha512":
		return sha512.New
	}
	return nil
}

func tsigAlgName(alg string) string {
	if alg == "" {
		return "hmac-sha256"
	}
	return strings.TrimSuffix(strings.ToLower(alg), ".")
}

// tsigVars are the TSIG variables covered by the MAC (RFC 8945 section 4.3.3).
func tsigVars(key, alg string, signed uint64, fudge, rcode uint16, other []byte) []byte {
	b := mustNameWire(strings.ToLower(key))
	b = binary.BigEndian.AppendUint16(b, dnsClassANY)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = append(b, mustNameWire(tsigAlgName(alg))...)
	b = append(b, byte(signed>>40), byte(signed>>32), byte(signed>>24), byte(signed>>16), byte(signed>>8), byte(signed))
	b = binary.BigEndian.AppendUint16(b, fudge)
	b = binary.BigEndian.AppendUint16(b, rcode)
	b = binary.BigEndian.AppendUint16(b, uint16(len(other)))
	return append(b, other...)
}

// tsigSign appends a TSIG record to a message and returns it with the MAC.
func tsigSign(msg []byte, key, alg string, secret []byte, now time.Time) ([]byte, []byte) {
	signed := uint64(now.Unix())
	h := hmac.New(tsigHash(alg), secret)
	h.Write(msg)
	h.Write(tsigVars(key, alg, signed, tsigFudge, 0, nil))
	mac := h.Sum(nil)
	out := append([]byte(nil), msg...)
	out = append(out, mustNameWire(strings.ToLower(key))...)
	out = binary.BigEndian.AppendUint16(out, dnsTypeTSIG)
	out = binary.BigEndian.AppendUint16(out, dnsClassANY)
	out = binary.BigEndian.AppendUint32(out, 0)
	rd := mustNameWire(tsigAlgName(alg))
	rd = append(rd, byte(signed>>40), byte(signed>>32), byte(signed>>24), byte(signed>>16), byte(signed>>8), byte(signed))
	rd = binary.BigEndian.AppendUint16(rd, tsigFudge)
	rd = binary.BigEndian.AppendUint16(rd, uint16(len(mac)))
	rd = append(rd, mac...)
	rd = append(rd, msg[0], msg[1]) // original ID
	rd = binary.BigEndian.AppendUint16(rd, 0)
	rd = binary.BigEndian.AppendUint16(rd, 0)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rd)))
	out = append(out, rd...)
	binary.BigEndian.PutUint16(out[10:], binary.BigEndian.Uint16(out[10:])+1)
	return out, mac
}

// lastRecord returns the offset of the last record of a message.
func lastRecord(b []byte) (_ int, err error) {
	defer recoverInput("dns records", &err)
	if len(b) < 12 {
		return 0, errors.New("short message")
	}
	off := 12
	for i := 0; i < int(binary.BigEndian.Uint16(b[4:])); i++ {
		_, end, err := readWireName(b, off)
		if err != nil {
			return 0, err
		}
		off = end + 4
	}
	n := int(binary.BigEndian.Uint16(b[6:])) + int(binary.BigEndian.Uint16(b[8:])) + int(binary.BigEndian.Uint16(b[10:]))
	last := -1
	for i := 0; i < n; i++ {
		last = off
		_, end, err := readWireName(b, off)
		if err != nil || end+10 > len(b) {
			return 0, errors.New("bad record")
		}
		off = end + 10 + int(binary.BigEndian.Uint16(b[end+8:]))
		if off > len(b) {
			return 0, errors.New("rdata out of range")
		}
	}
	if last < 0 || off != len(b) {
		return 0, errors.New("no records")
	}
	return last, nil
}

// tsigVerify checks the TSIG record that ends a response to a request signed
// with reqMAC (RFC 8945 section 5.3).
func tsigVerify(resp []byte, key, alg string, secret, reqMAC []byte, now time.Time) error {
	at, err := lastRecord(resp)
	if err != nil || binary.BigEndian.Uint16(resp[10:]) == 0 {
		return errors.New("tsig: the response is not signed")
	}
	m, err := parseDNSMsg(resp)
	if err != nil || len(m.Extra) == 0 || !m.tsigSeen {
		return errors.New("tsig: the response is not signed")
	}
	t := m.Extra[len(m.Extra)-1]
	if t.Type != dnsTypeTSIG || nameKey(t.Name) != strings.Trim(strings.ToLower(key), ".") {
		return errors.New("tsig: the response is not signed with our key")
	}
	d := t.Data
	algw, end, err := readWireName(d, 0)
	if err != nil || end+10 > len(d) {
		return errors.New("tsig: bad record")
	}
	if nameKey(algw) != tsigAlgName(alg) {
		return errors.New("tsig: other algorithm")
	}
	signed := uint64(d[end])<<40 | uint64(d[end+1])<<32 | uint64(d[end+2])<<24 | uint64(d[end+3])<<16 | uint64(d[end+4])<<8 | uint64(d[end+5])
	fudge := binary.BigEndian.Uint16(d[end+6:])
	macLen := int(binary.BigEndian.Uint16(d[end+8:]))
	p := end + 10
	if p+macLen+6 > len(d) {
		return errors.New("tsig: bad record")
	}
	mac := d[p : p+macLen]
	origID := d[p+macLen : p+macLen+2]
	rcode := binary.BigEndian.Uint16(d[p+macLen+2:])
	otherLen := int(binary.BigEndian.Uint16(d[p+macLen+4:]))
	if p+macLen+6+otherLen > len(d) {
		return errors.New("tsig: bad record")
	}
	other := d[p+macLen+6 : p+macLen+6+otherLen]
	if rcode != 0 {
		return fmt.Errorf("tsig: the server says %s", map[uint16]string{16: "BADSIG", 17: "BADKEY", 18: "BADTIME", 22: "BADTRUNC"}[rcode])
	}
	stripped := append([]byte(nil), resp[:at]...)
	copy(stripped, origID)
	binary.BigEndian.PutUint16(stripped[10:], binary.BigEndian.Uint16(stripped[10:])-1)
	h := hmac.New(tsigHash(alg), secret)
	h.Write(binary.BigEndian.AppendUint16(nil, uint16(len(reqMAC))))
	h.Write(reqMAC)
	h.Write(stripped)
	h.Write(tsigVars(key, alg, signed, fudge, rcode, other))
	if !hmac.Equal(h.Sum(nil), mac) {
		return errors.New("tsig: bad signature on the response")
	}
	if diff := now.Unix() - int64(signed); diff > int64(fudge) || -diff > int64(fudge) {
		return errors.New("tsig: the response's time is outside the fudge")
	}
	return nil
}

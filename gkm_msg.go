package main

// The messages of G-IKEv2 (RFC 9838) that IKEv2 does not have: the group's identity and
// policy (GSA) and its keys (KD), wrapped with AES (RFC 5649). Portable and pure; what
// arrives is outside data, though only from a peer that has authenticated.

import (
	"bytes"
	"crypto/aes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

const (
	gsaAuth         = 39 // exchanges
	gsaRegistration = 40
	gsaRekey        = 41 // multicast: not used
	gsaInbandRekey  = 42

	ikePIDg = 50 // payloads; SAg is SA
	ikePGSA = 51
	ikePKD  = 52

	gikeUpdate = 6 // protocol: the group's own IKE SA

	ikeTKeyWrap   = 13 // transforms
	ikeTGroupAuth = 14

	kw5649_128 = 1
	kw5649_192 = 2
	kw5649_256 = 3

	espSN32Unspecified = 2 // sequence numbers that say nothing: many senders

	ikeNInvalidGroupID      = 45
	ikeNGroupUnauthorized   = 46
	ikeNRegistrationFailed  = 49
	ikeNGroupSender         = 16429
	ikeNBgprouterExceptions = 41071 // private use: what the group's policy leaves in clear

	gsaKeyLifetime = 1 // attributes
	gwpATD         = 1
	gwpDTD         = 2
	kdSAKey        = 1

	gkmMaxSAs   = 32
	gkmMaxItems = 512
)

func init() {
	ikeExchangeNames[gsaAuth], ikeExchangeNames[gsaRegistration] = "GSA_AUTH", "GSA_REGISTRATION"
	ikeExchangeNames[gsaRekey], ikeExchangeNames[gsaInbandRekey] = "GSA_REKEY", "GSA_INBAND_REKEY"
	ikeNotifyNames[ikeNInvalidGroupID], ikeNotifyNames[ikeNGroupUnauthorized] = "INVALID_GROUP_ID", "AUTHORIZATION_FAILED"
	ikeNotifyNames[ikeNRegistrationFailed] = "REGISTRATION_FAILED"
}

// ---------------------------------------------------------------- key wrapping

var errKeyWrap = errors.New("a wrapped key does not verify")

// wrapKey is AES key wrap with padding, RFC 5649.
func wrapKey(kek, key []byte) ([]byte, error) {
	c, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	if len(key) == 0 || len(key) > 1024 {
		return nil, errors.New("no key of this size is wrapped")
	}
	b := append([]byte{0xa6, 0x59, 0x59, 0xa6}, binary.BigEndian.AppendUint32(nil, uint32(len(key)))...)
	b = append(b, key...)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	n := len(b)/8 - 1
	if n == 1 {
		c.Encrypt(b, b)
		return b, nil
	}
	x := make([]byte, 16)
	for j := range 6 {
		for i := 1; i <= n; i++ {
			copy(x, b[:8])
			copy(x[8:], b[8*i:8*i+8])
			c.Encrypt(x, x)
			binary.BigEndian.PutUint64(b, binary.BigEndian.Uint64(x)^uint64(n*j+i))
			copy(b[8*i:], x[8:])
		}
	}
	return b, nil
}

func unwrapKey(kek, wrapped []byte) ([]byte, error) {
	c, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	if len(wrapped) < 16 || len(wrapped)%8 != 0 || len(wrapped) > 1040 {
		return nil, errKeyWrap
	}
	b := bytes.Clone(wrapped)
	n := len(b)/8 - 1
	if n == 1 {
		c.Decrypt(b, b)
	} else {
		x := make([]byte, 16)
		for j := 5; j >= 0; j-- {
			for i := n; i >= 1; i-- {
				binary.BigEndian.PutUint64(x, binary.BigEndian.Uint64(b)^uint64(n*j+i))
				copy(x[8:], b[8*i:8*i+8])
				c.Decrypt(x, x)
				copy(b, x[:8])
				copy(b[8*i:], x[8:])
			}
		}
	}
	size := int(binary.BigEndian.Uint32(b[4:]))
	ok := subtle.ConstantTimeCompare(b[:4], []byte{0xa6, 0x59, 0x59, 0xa6})
	if size <= 8*(n-1) || size > 8*n {
		ok, size = 0, 0
	}
	for _, p := range b[8+size:] {
		ok &= subtle.ConstantTimeByteEq(p, 0)
	}
	if ok != 1 {
		clear(b)
		return nil, errKeyWrap
	}
	return b[8 : 8+size], nil
}

func keyWrapLen(id uint16) int {
	return map[uint16]int{kw5649_128: 16, kw5649_192: 24, kw5649_256: 32}[id]
}

// gkmWrapKey is GSK_w, the key that the group's keys are wrapped with inside an IKE SA.
func gkmWrapKey(s ikeSuite, skd []byte) secretBytes {
	return ikePRFPlus(s.PRF, skd, keyWrapLen(s.KeyWrap), []byte("Key Wrap for G-IKEv2"))
}

// ---------------------------------------------------------------- policy and keys

// gkmPolicySA is one group SA as a key server hands it out.
type gkmPolicySA struct {
	SPI      uint32
	Suite    ikeSuite
	Src, Dst ikeTS
	Life     time.Duration // 0: not said
	Key      secretBytes   // for encryption, then for integrity
}

type gkmPolicy struct {
	SAs      []gkmPolicySA
	ATD, DTD time.Duration
	KEK      bool // the server also has a multicast rekey SA, which we do not use
}

func ikeAttrTV(b []byte, typ, v uint16) []byte {
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, typ|0x8000), v)
}

func ikeAttrTLV(b []byte, typ uint16, v []byte) []byte {
	b = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, typ), uint16(len(v)))
	return append(b, v...)
}

type ikeAttr struct {
	Type uint16
	Val  []byte
}

func parseIKEAttrs(b []byte) (out []ikeAttr, err error) {
	for len(b) > 0 {
		if len(b) < 4 || len(out) >= 64 {
			return nil, ikeBad("attribute")
		}
		t := binary.BigEndian.Uint16(b)
		if t&0x8000 != 0 {
			out = append(out, ikeAttr{t &^ 0x8000, b[2:4]})
			b = b[4:]
			continue
		}
		n := int(binary.BigEndian.Uint16(b[2:]))
		if n > len(b)-4 {
			return nil, ikeBad("attribute")
		}
		out = append(out, ikeAttr{t, b[4 : 4+n]})
		b = b[4+n:]
	}
	return out, nil
}

// gkmPart is a substructure of GSA and KD.
func gkmPart(proto uint8, spi, body []byte) []byte {
	b := []byte{proto, uint8(len(spi))}
	b = binary.BigEndian.AppendUint16(b, uint16(4+len(spi)+len(body)))
	return append(append(b, spi...), body...)
}

// gkmParts splits a payload; of protocol 0 the second octet is reserved, not an SPI size.
func gkmParts(b []byte, f func(proto uint8, spi, body []byte) error) error {
	for n := 0; len(b) > 0; n++ {
		if len(b) < 4 || n > 2*gkmMaxSAs {
			return ikeBad("group policy or key bag")
		}
		l, s := int(binary.BigEndian.Uint16(b[2:])), int(b[1])
		if b[0] == 0 {
			s = 0
		}
		if l < 4+s || l > len(b) {
			return ikeBad("group policy or key bag")
		}
		if err := f(b[0], b[4:4+s], b[4+s:l]); err != nil {
			return err
		}
		b = b[l:]
	}
	return nil
}

// encodeGKM makes the GSA and KD payloads.
func encodeGKM(p gkmPolicy, wrap []byte) ([]ikePayload, error) {
	var gsa, kd []byte
	for _, s := range p.SAs {
		ts := []ikeTransform{{Type: ikeTEncr, ID: s.Suite.Encr.ID, KeyLen: s.Suite.Encr.Bits}, {Type: ikeTInteg, ID: s.Suite.Integ},
			{Type: ikeTESN, ID: espSN32Unspecified}}
		// the transforms as in a proposal without its header, the selectors without theirs
		body := slices.Concat(encodeIKETS([]ikeTS{s.Src})[4:], encodeIKETS([]ikeTS{s.Dst})[4:],
			encodeIKESA([]ikeProposal{{Transforms: ts}})[8:])
		if s.Life > 0 {
			body = ikeAttrTLV(body, gsaKeyLifetime, binary.BigEndian.AppendUint32(nil, uint32(s.Life/time.Second)))
		}
		gsa = append(gsa, gkmPart(ikeProtoESP, spiBytes(s.SPI), body)...)
		w, err := wrapKey(wrap, s.Key)
		if err != nil {
			return nil, err
		}
		kd = append(kd, gkmPart(ikeProtoESP, spiBytes(s.SPI), ikeAttrTLV(nil, kdSAKey, append(make([]byte, 8), w...)))...)
	}
	sec := func(d time.Duration) uint16 { return uint16(min(max(d/time.Second, 0), 65535)) }
	gsa = append(gsa, gkmPart(0, nil, ikeAttrTV(ikeAttrTV(nil, gwpATD, sec(p.ATD)), gwpDTD, sec(p.DTD)))...)
	return []ikePayload{{Type: ikePGSA, Body: gsa}, {Type: ikePKD, Body: kd}}, nil
}

// parseGKMTransforms reads transforms up to the last and returns what follows them.
func parseGKMTransforms(b []byte) (ts []ikeTransform, rest []byte, err error) {
	for {
		if len(b) < 8 || len(ts) >= 32 {
			return nil, nil, ikeBad("group SA transform")
		}
		n := int(binary.BigEndian.Uint16(b[2:]))
		if n < 8 || n > len(b) || b[0] != 0 && b[0] != 3 {
			return nil, nil, ikeBad("group SA transform")
		}
		attrs, err := parseIKEAttrs(b[8:n])
		if err != nil {
			return nil, nil, err
		}
		t := ikeTransform{Type: b[4], ID: binary.BigEndian.Uint16(b[6:])}
		for _, a := range attrs {
			if a.Type == 14 && len(a.Val) == 2 {
				t.KeyLen = int(binary.BigEndian.Uint16(a.Val))
			} else {
				t.other = true
			}
		}
		ts = append(ts, t)
		last := b[0] == 0
		if b = b[n:]; last {
			return ts, b, nil
		}
	}
}

// errGKMPolicy is a policy that is well-formed and that this router cannot follow.
type errGKMPolicy string

func (e errGKMPolicy) Error() string { return "the group's policy cannot be used here: " + string(e) }

func gkmSuite(ts []ikeTransform) (s ikeSuite, err error) {
	seen := map[uint8]bool{}
	for _, t := range ts {
		if seen[t.Type] || t.other {
			return s, errGKMPolicy("it has an unknown transform attribute or a transform twice")
		}
		seen[t.Type] = true
		switch t.Type {
		case ikeTEncr:
			s.Encr = ikeEncr{t.ID, t.KeyLen}
		case ikeTInteg:
			s.Integ = t.ID
		case ikeTESN:
			if t.ID != espSN32Unspecified && t.ID != 0 {
				return s, errGKMPolicy("it wants extended sequence numbers")
			}
		default:
			return s, errGKMPolicy(fmt.Sprintf("transform type %d", t.Type))
		}
	}
	switch {
	case s.Encr.aead():
		return s, errGKMPolicy("AES-GCM with many senders is not safe with the kernel's IVs: only AES-CBC with SHA-2")
	case s.Encr.ID != encrAESCBC || s.Encr.Bits != 128 && s.Encr.Bits != 192 && s.Encr.Bits != 256:
		return s, errGKMPolicy(fmt.Sprintf("encryption algorithm %d", s.Encr.ID))
	case integKeyLen(s.Integ) == 0:
		return s, errGKMPolicy(fmt.Sprintf("integrity algorithm %d", s.Integ))
	}
	return s, nil
}

// parseGKM reads the GSA and KD payloads of a message.
func parseGKM(ps []ikePayload, wrap []byte) (p gkmPolicy, err error) {
	defer func() {
		if err != nil {
			p.wipe()
		}
	}()
	gsa, err := onePayload(ps, ikePGSA, "GSA")
	if err != nil {
		return p, err
	}
	kd, err := onePayload(ps, ikePKD, "KD")
	if err != nil {
		return p, err
	}
	wide := false
	err = gkmParts(gsa, func(proto uint8, spi, body []byte) error {
		switch proto {
		case 0:
			attrs, err := parseIKEAttrs(body)
			if err != nil || wide {
				return ikeBad("group-wide policy")
			}
			wide = true
			for _, a := range attrs {
				if len(a.Val) != 2 {
					continue
				}
				v := time.Duration(binary.BigEndian.Uint16(a.Val)) * time.Second
				switch a.Type {
				case gwpATD:
					p.ATD = v
				case gwpDTD:
					p.DTD = v
				}
			}
			return nil
		case gikeUpdate:
			p.KEK = true
			return nil
		case ikeProtoESP:
		default:
			return errGKMPolicy(fmt.Sprintf("security protocol %d", proto))
		}
		if len(spi) != 4 || len(p.SAs) >= gkmMaxSAs {
			return ikeBad("group SA policy")
		}
		s := gkmPolicySA{SPI: binary.BigEndian.Uint32(spi)}
		if s.SPI < 256 || slices.ContainsFunc(p.SAs, func(o gkmPolicySA) bool { return o.SPI == s.SPI }) {
			return ikeBad("group SA SPI")
		}
		var ts [2]ikeTS
		for i := range ts {
			if len(body) < 8 {
				return ikeBad("group SA traffic selector")
			}
			n := int(binary.BigEndian.Uint16(body[2:]))
			if n < 8 || n > len(body) {
				return ikeBad("group SA traffic selector")
			}
			l, err := parseIKETS(append([]byte{1, 0, 0, 0}, body[:n]...))
			if err != nil {
				return err
			}
			if len(l) != 1 {
				return errGKMPolicy("a traffic selector of an unknown type")
			}
			ts[i], body = l[0], body[n:]
		}
		s.Src, s.Dst = ts[0], ts[1]
		trans, rest, err := parseGKMTransforms(body)
		if err != nil {
			return err
		}
		if s.Suite, err = gkmSuite(trans); err != nil {
			return err
		}
		attrs, err := parseIKEAttrs(rest)
		if err != nil {
			return err
		}
		for _, a := range attrs {
			if a.Type == gsaKeyLifetime && len(a.Val) == 4 {
				s.Life = time.Duration(binary.BigEndian.Uint32(a.Val)) * time.Second
			}
		}
		p.SAs = append(p.SAs, s)
		return nil
	})
	if err != nil {
		return p, err
	}
	if len(p.SAs) == 0 {
		return p, errGKMPolicy("it has no ESP SA")
	}
	err = gkmParts(kd, func(proto uint8, spi, body []byte) error {
		if proto != ikeProtoESP {
			return nil // the KEK, and what is for the member alone: none of it is used
		}
		if len(spi) != 4 {
			return ikeBad("key bag")
		}
		i := slices.IndexFunc(p.SAs, func(s gkmPolicySA) bool { return s.SPI == binary.BigEndian.Uint32(spi) })
		attrs, err := parseIKEAttrs(body)
		if err != nil || i < 0 || len(attrs) != 1 || attrs[0].Type != kdSAKey || len(attrs[0].Val) < 8 || p.SAs[i].Key != nil {
			return ikeBad("key bag")
		}
		if !bytes.Equal(attrs[0].Val[:8], make([]byte, 8)) {
			return ikeBad("key bag of an ESP SA with an intermediate key")
		}
		key, err := unwrapKey(wrap, attrs[0].Val[8:])
		if err != nil {
			return err
		}
		if s := p.SAs[i].Suite; len(key) != s.Encr.keyLen()+integKeyLen(s.Integ) {
			clear(key)
			return ikeBad("group key of the wrong size")
		}
		p.SAs[i].Key = key
		return nil
	})
	if err == nil && slices.ContainsFunc(p.SAs, func(s gkmPolicySA) bool { return s.Key == nil }) {
		err = ikeBad("a group SA without a key")
	}
	return p, err
}

func (p *gkmPolicy) wipe() {
	for i := range p.SAs {
		clear(p.SAs[i].Key)
	}
}

// ---------------------------------------------------------------- exceptions

// gkmStep is a step of the group's ordered policy: SA is the position of the group SA in
// the GSA payload, or -1 for traffic that stays in clear.
type gkmStep struct {
	Box cmapBox
	SA  int
}

// RFC 9838 has no words for traffic that a group does not protect. IOS's lists have deny
// lines, and with G-IKEv2 a member would encrypt that traffic. This router's key server
// tells its policy, in order, in a notification for private use, which others ignore.
func encodeGKMSteps(steps []gkmStep) []byte {
	b := []byte{1} // version
	for _, s := range steps {
		x := s.Box
		b = append(b, uint8(int8(s.SA)), x.Proto, uint8(x.Local.Bits()), uint8(x.Remote.Bits()))
		b = binary.BigEndian.AppendUint16(b, x.LPort)
		b = binary.BigEndian.AppendUint16(b, x.RPort)
		b = append(append(b, x.Local.Addr().AsSlice()...), x.Remote.Addr().AsSlice()...)
	}
	return b
}

func parseGKMSteps(b []byte) ([]gkmStep, error) {
	if len(b) < 1 || b[0] != 1 || (len(b)-1)%16 != 0 || (len(b)-1)/16 > gkmMaxItems {
		return nil, ikeBad("group policy exceptions")
	}
	var out []gkmStep
	for b = b[1:]; len(b) > 0; b = b[16:] {
		s := gkmStep{SA: int(int8(b[0])), Box: cmapBox{Proto: b[1], LPort: binary.BigEndian.Uint16(b[4:]), RPort: binary.BigEndian.Uint16(b[6:]),
			Local:  netip.PrefixFrom(netip.AddrFrom4([4]byte(b[8:])), int(b[2])),
			Remote: netip.PrefixFrom(netip.AddrFrom4([4]byte(b[12:])), int(b[3]))}}
		if !s.Box.Local.IsValid() || !s.Box.Remote.IsValid() || s.Box.Local.Masked() != s.Box.Local || s.Box.Remote.Masked() != s.Box.Remote ||
			s.SA < -1 || s.SA >= gkmMaxSAs || s.Box.ports() && s.Box.Proto != protoTCP && s.Box.Proto != protoUDP {
			return nil, ikeBad("group policy exceptions")
		}
		out = append(out, s)
	}
	return out, nil
}

// gkmBoxes are the boxes of a pair of selectors, a range of addresses in several.
func gkmBoxes(src, dst ikeTS) ([]cmapBox, error) {
	if !src.From.Is4() || !dst.From.Is4() {
		return nil, errGKMPolicy("it protects IPv6")
	}
	if src.Proto != dst.Proto {
		return nil, errGKMPolicy("its selectors have two protocols")
	}
	port := func(t ikeTS) (uint16, error) {
		switch {
		case t.PortA == 0 && t.PortB == 65535:
			return 0, nil
		case t.PortA == t.PortB && t.PortA != 0 && (t.Proto == protoTCP || t.Proto == protoUDP):
			return t.PortA, nil
		}
		return 0, errGKMPolicy("it selects a range of ports, or ICMP types")
	}
	lp, err1 := port(src)
	rp, err2 := port(dst)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	if src.From.Compare(src.To) > 0 || dst.From.Compare(dst.To) > 0 {
		return nil, errGKMPolicy("an empty range of addresses")
	}
	var out []cmapBox
	for _, l := range rangePrefixes(src.From, src.To) {
		for _, r := range rangePrefixes(dst.From, dst.To) {
			if out = append(out, cmapBox{Local: l, Remote: r, Proto: src.Proto, LPort: lp, RPort: rp}); len(out) > gkmMaxItems {
				return nil, errGKMPolicy("its ranges of addresses are too many networks")
			}
		}
	}
	return out, nil
}

package main

// Negotiation of algorithms and traffic selectors: what is offered, what is accepted
// from an offer, and the check that an answer is one of the things offered.

import (
	"slices"
)

// ikePropConf is one "crypto ikev2 proposal" or one transform set. Lists are in order of
// preference. PRF and Groups are unused for ESP: the profile's PFS group is passed
// separately.
type ikePropConf struct {
	Encr   []ikeEncr
	Integ  []uint16
	PRF    []uint16
	Groups []uint16
	ESN    bool

	KeyWrap []uint16 // of a key server and its members
}

// ikeOffer turns proposals into the SA payload's. AEAD and other ciphers go in separate
// proposals (RFC 5282 section 8). groups replaces the groups of the proposals (ESP).
func ikeOffer(confs []ikePropConf, proto uint8, spi []byte, groups []uint16) []ikeProposal {
	var out []ikeProposal
	for _, c := range confs {
		if proto == ikeProtoIKE {
			groups = c.Groups
		}
		for _, aead := range []bool{c.Encr[0].aead(), !c.Encr[0].aead()} {
			p := ikeProposal{Num: uint8(len(out) + 1), Proto: proto, SPI: spi}
			for _, e := range c.Encr {
				if e.aead() == aead {
					p.Transforms = append(p.Transforms, ikeTransform{Type: ikeTEncr, ID: e.ID, KeyLen: e.Bits})
				}
			}
			if len(p.Transforms) == 0 {
				continue
			}
			if proto == ikeProtoIKE {
				for _, id := range c.PRF {
					p.Transforms = append(p.Transforms, ikeTransform{Type: ikeTPRF, ID: id})
				}
				for _, id := range c.KeyWrap {
					p.Transforms = append(p.Transforms, ikeTransform{Type: ikeTKeyWrap, ID: id})
				}
			}
			if !aead {
				for _, id := range c.Integ {
					p.Transforms = append(p.Transforms, ikeTransform{Type: ikeTInteg, ID: id})
				}
			}
			for _, g := range groups {
				p.Transforms = append(p.Transforms, ikeTransform{Type: ikeTDH, ID: g})
			}
			if proto == ikeProtoESP {
				if c.ESN {
					p.Transforms = append(p.Transforms, ikeTransform{Type: ikeTESN, ID: 1})
				}
				p.Transforms = append(p.Transforms, ikeTransform{Type: ikeTESN, ID: 0})
			}
			out = append(out, p)
		}
	}
	return out
}

func (p ikeProposal) has(typ uint8) bool {
	return slices.ContainsFunc(p.Transforms, func(t ikeTransform) bool { return t.Type == typ })
}

func (p ikeProposal) offers(typ uint8, id uint16, bits int) bool {
	return slices.Contains(p.Transforms, ikeTransform{Type: typ, ID: id, KeyLen: bits})
}

// dhRule is how the responder treats the Diffie-Hellman transform.
type dhRule struct {
	ignore  bool     // IKE_AUTH: the first child SA never has its own exchange
	groups  []uint16 // acceptable groups
	require bool     // refuse an offer without one
	prefer  uint16   // the group of the KE payload: taking it saves a round trip
}

// chooseProposal picks from a peer's offer by our order of preference. The answer
// carries one transform of each type the peer offered.
func chooseProposal(offer []ikeProposal, confs []ikePropConf, proto uint8, spiLen int, dh dhRule) (ikeProposal, ikeSuite, bool) {
	for _, c := range confs {
		for _, p := range offer {
			if p.Proto != proto || len(p.SPI) != spiLen {
				continue
			}
			if out, s, ok := c.accept(p, proto, dh); ok {
				return out, s, true
			}
		}
	}
	return ikeProposal{}, ikeSuite{}, false
}

func (c ikePropConf) accept(p ikeProposal, proto uint8, dh dhRule) (ikeProposal, ikeSuite, bool) {
	var s ikeSuite
	out := ikeProposal{Num: p.Num, Proto: proto}
	no := func() (ikeProposal, ikeSuite, bool) { return ikeProposal{}, ikeSuite{}, false }
	pick := func(typ uint8, ids []uint16) (uint16, bool) {
		for _, id := range ids {
			if p.offers(typ, id, 0) {
				out.Transforms = append(out.Transforms, ikeTransform{Type: typ, ID: id})
				return id, true
			}
		}
		return 0, false
	}
	for _, t := range p.Transforms {
		if (t.Type < ikeTEncr || t.Type > ikeTESN) && (t.Type != ikeTKeyWrap || c.KeyWrap == nil) {
			return no() // a transform type we do not know must not be ignored
		}
	}
	i := slices.IndexFunc(c.Encr, func(e ikeEncr) bool { return p.offers(ikeTEncr, e.ID, e.Bits) })
	if i < 0 {
		return no()
	}
	s.Encr = c.Encr[i]
	out.Transforms = append(out.Transforms, ikeTransform{Type: ikeTEncr, ID: s.Encr.ID, KeyLen: s.Encr.Bits})
	ok := false
	if proto == ikeProtoIKE {
		if s.PRF, ok = pick(ikeTPRF, c.PRF); !ok {
			return no()
		}
	} else if p.has(ikeTPRF) {
		return no()
	}
	if c.KeyWrap != nil && proto == ikeProtoIKE {
		if s.KeyWrap, ok = pick(ikeTKeyWrap, c.KeyWrap); !ok {
			return no()
		}
	}
	if s.Encr.aead() {
		if p.has(ikeTInteg) {
			if _, ok = pick(ikeTInteg, []uint16{integNone}); !ok {
				return no()
			}
		}
	} else if s.Integ, ok = pick(ikeTInteg, c.Integ); !ok {
		return no()
	}
	if proto == ikeProtoIKE {
		dh.groups, dh.require = c.Groups, true
	}
	if !dh.ignore {
		groups := dh.groups
		if slices.Contains(groups, dh.prefer) {
			groups = append([]uint16{dh.prefer}, groups...)
		}
		if s.Group, ok = pick(ikeTDH, groups); !ok {
			if _, none := pick(ikeTDH, []uint16{0}); dh.require || p.has(ikeTDH) && !none {
				return no()
			}
		}
	}
	if proto == ikeProtoESP {
		ids := []uint16{0}
		if c.ESN {
			ids = []uint16{1, 0}
		}
		id, ok := pick(ikeTESN, ids)
		if !ok && p.has(ikeTESN) {
			return no()
		}
		s.ESN = id == 1
	} else if p.has(ikeTESN) {
		return no()
	}
	return out, s, true
}

// checkAnswer verifies a responder's choice against what was offered: one proposal, with
// exactly one transform of each type offered, all of them ours.
func checkAnswer(offer, got []ikeProposal, spiLen int) (ikeSuite, bool) {
	var s ikeSuite
	if len(got) != 1 || len(got[0].SPI) != spiLen {
		return s, false
	}
	g := got[0]
	i := slices.IndexFunc(offer, func(p ikeProposal) bool { return p.Num == g.Num && p.Proto == g.Proto })
	if i < 0 {
		return s, false
	}
	seen := map[uint8]bool{}
	for _, t := range g.Transforms {
		if t.Type == ikeTInteg && t.ID == integNone || t.Type == ikeTDH && t.ID == 0 {
			continue // spelled out "none"
		}
		if seen[t.Type] || !slices.Contains(offer[i].Transforms, t) {
			return s, false
		}
		seen[t.Type] = true
		switch t.Type {
		case ikeTEncr:
			s.Encr = ikeEncr{t.ID, t.KeyLen}
		case ikeTPRF:
			s.PRF = t.ID
		case ikeTInteg:
			s.Integ = t.ID
		case ikeTDH:
			s.Group = t.ID
		case ikeTESN:
			s.ESN = t.ID == 1
		case ikeTKeyWrap:
			s.KeyWrap = t.ID
		}
	}
	for _, t := range offer[i].Transforms {
		// some peers leave out "no extended sequence numbers"
		if !seen[t.Type] && !(t.Type == ikeTESN && offer[i].offers(ikeTESN, 0, 0)) {
			return s, false
		}
	}
	return s, true
}

// narrowTS is a route-based tunnel's answer to a peer's selectors: everything, per IP
// version that both ends carry. Anything narrower is refused: routes decide what enters
// the tunnel, and packets outside a narrower selector would vanish.
func narrowTS(tsi, tsr []ikeTS, v4, v6 bool) (ok4, ok6 bool) {
	both := func(any ikeTS) bool { return slices.Contains(tsi, any) && slices.Contains(tsr, any) }
	return v4 && both(ikeTSAny4), v6 && both(ikeTSAny6)
}

func anyTS(v4, v6 bool) []ikeTS {
	var out []ikeTS
	if v4 {
		out = append(out, ikeTSAny4)
	}
	if v6 {
		out = append(out, ikeTSAny6)
	}
	return out
}

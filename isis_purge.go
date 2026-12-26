package main

import "time"

// "purge-originator" (RFC 6232, FRR's syntax; IOS has none): a purge, an LSP with no lifetime
// left, says who sent it. Without it a router whose LSPs keep vanishing cannot tell which
// other one removes them. Off by default: older routers may drop purges with a body when
// they authenticate LSPs (RFC 5304 forbids one, RFC 6233 allows this).

const tlvPurgeOriginator = 13

// purgeTLVs is the body of a purge that starts here.
func (s *ISIS) purgeTLVs() []byte {
	if !s.cfg.PurgeOriginator {
		return nil
	}
	b := appendTLV(nil, tlvPurgeOriginator, append([]byte{1}, s.sys[:]...))
	return appendTLV(b, tlvHostname, []byte(s.hostname))
}

// purgeSource reads the purge originator TLV: who made the purge, and, when another router
// had to add the TLV, the neighbor which that one had it from.
func purgeSource(l *isisLSP) (ids []sysID) {
	for _, t := range l.tlvs() {
		if t.t != tlvPurgeOriginator || len(t.v) < 7 {
			continue
		}
		for v := t.v[1:]; len(v) >= 6 && len(ids) < int(t.v[0]); v = v[6:] {
			ids = append(ids, sysID(v[:6]))
		}
	}
	return ids
}

// receivedPurge adds the TLV to a purge that has none, naming this router and the neighbor
// it came from (RFC 6232 section 3).
func (s *ISIS) receivedPurge(lv *isisLevel, c *isisCircuit, l *isisLSP, src []byte) *isisLSP {
	if !s.cfg.PurgeOriginator || len(purgeSource(l)) > 0 {
		return l
	}
	v := append([]byte{1}, s.sys[:]...)
	for _, a := range c.upAdjs(lv.n) {
		if !c.lan || string(a.mac) == string(src) {
			v = append(v, a.sys[:]...)
			v[0] = 2
			break
		}
	}
	b := appendTLV(nil, tlvPurgeOriginator, v)
	return s.makeLSP(lv, l.id, l.seq, 0, l.flags(), appendTLV(b, tlvHostname, []byte(s.hostname)))
}

// purgeText names the routers of the purge originator TLV.
func (s *ISIS) purgeText(ids []sysID) string {
	switch len(ids) {
	case 0:
		return "unknown"
	case 1:
		return s.name(ids[0])
	}
	return s.name(ids[0]) + ", received from " + s.name(ids[1])
}

func (s *ISIS) logPurge(l *isisLSP) {
	if time.Since(s.started) < purgeEcho && len(purgeSource(l)) == 0 {
		s.log.Info("an LSP was purged before this router started", "lsp", l.id)
		return
	}
	s.log.Warn("another router purged this router's LSP", "lsp", l.id, "originator", s.purgeText(purgeSource(l)))
}

// purgeEcho is how long after the start a purge can be the one this router sent when it
// stopped (igp_goodbye.go): its neighbors keep it for 60 s (ISO 10589 ZeroAgeLifetime).
const purgeEcho = 90 * time.Second

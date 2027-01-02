package main

// Revocation lists of the WireGuard mesh (docs/wg-mesh-internals.md, "Revocation lists"). The
// root, and nobody else, signs a numbered list of revoked serials. It is imported at any one
// router and passed from neighbor to neighbor over the discovery sessions. Each router keeps
// the newest list of each root in its key store, and never goes back to an older one. A list
// has no end: the last one stays in force until a newer one comes, and a router without any
// works with what is typed under "trust revoke".

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	keyKindCRL = "crl"

	crlNumber  = 1
	crlIssued  = 2
	crlRoot    = 3
	crlSerials = 4

	crlContext = "bgprouter-wgmesh-crl-v1\x00"

	// crlMaxLen leaves room for the rest of the one UPDATE that carries a list.
	crlMaxLen = 3500
)

var errCRL = errors.New("malformed revocation list")

// wgCRL is a list whose signature was checked. It is never changed.
type wgCRL struct {
	Number  uint64
	Issued  time.Time
	RootID  [8]byte
	Serials []uint64 // ascending
	raw     []byte
}

func (l *wgCRL) has(serial uint64) bool {
	if l == nil {
		return false
	}
	_, ok := slices.BinarySearch(l.Serials, serial)
	return ok
}

// newer says whether l replaces o. The root may by mistake have signed two lists with one
// number: then every router must still choose the same one.
func (l *wgCRL) newer(o *wgCRL) bool {
	switch {
	case o == nil:
		return true
	case l.Number != o.Number:
		return l.Number > o.Number
	case !l.Issued.Equal(o.Issued):
		return l.Issued.After(o.Issued)
	}
	return bytes.Compare(l.raw, o.raw) > 0
}

func signMeshCRL(l wgCRL, root ed25519.PrivateKey) ([]byte, error) {
	id := rootKeyID(root.Public().(ed25519.PublicKey))
	serials := slices.Clone(l.Serials)
	slices.Sort(serials)
	serials = slices.Compact(serials)
	b := appendInner(nil, crlNumber, binary.BigEndian.AppendUint64(nil, l.Number))
	b = appendCertTime(b, crlIssued, l.Issued)
	b = appendInner(b, crlRoot, id[:])
	var v []byte
	last := uint64(0)
	for _, s := range serials {
		v = binary.AppendUvarint(v, s-last) // ascending: what is stored is small
		last = s
	}
	if len(v) <= crlMaxLen {
		b = sealCert(crlContext, appendInner(b, crlSerials, v), root)
	}
	if len(v) > crlMaxLen || len(b) > crlMaxLen {
		return nil, fmt.Errorf("the list with %d serials has more than %d octets and would not fit one BGP message: remove serials whose certificates have ended", len(serials), crlMaxLen)
	}
	return b, nil
}

func parseMeshCRL(b []byte) (_ *wgCRL, tbs, sig []byte, err error) {
	defer recoverInput("wg-mesh revocation list", &err)
	if len(b) > crlMaxLen {
		return nil, nil, nil, errCRL
	}
	l, n := &wgCRL{raw: bytes.Clone(b)}, 0
	tbs, sig, err = certFields(b, errCRL, 0, func(typ uint8, x []byte) error {
		if size, ok := map[uint8]int{crlNumber: 8, crlIssued: 8, crlRoot: 8, crlSerials: len(x)}[typ]; !ok {
			if typ >= 128 {
				return fmt.Errorf("%w: unknown critical field %d", errCRL, typ)
			}
			return nil
		} else if len(x) != size {
			return errCRL
		}
		n++
		switch typ {
		case crlNumber:
			l.Number = binary.BigEndian.Uint64(x)
		case crlIssued:
			l.Issued = certTime(x)
		case crlRoot:
			l.RootID = [8]byte(x)
		case crlSerials:
			last := uint64(0)
			for first := true; len(x) > 0; first = false {
				d, used := binary.Uvarint(x)
				if used <= 0 || d == 0 && !first || last+d < last {
					return errCRL
				}
				last += d
				l.Serials = append(l.Serials, last)
				x = x[used:]
			}
		}
		return nil
	})
	if err == nil && (n != 4 || l.Number == 0) {
		err = errCRL
	}
	if err != nil {
		return nil, nil, nil, err
	}
	return l, tbs, sig, nil
}

// verifyCRL checks a list against the trusted roots.
func (t *meshTrust) verifyCRL(b []byte) (*wgCRL, error) {
	l, tbs, sig, err := parseMeshCRL(b)
	if err != nil {
		return nil, err
	}
	root := t.root(l.RootID)
	if root == nil {
		return nil, errors.New("the revocation list is from an unknown root")
	}
	if !ed25519.Verify(root, signedWith(crlContext, tbs), sig) {
		return nil, errors.New("the revocation list has a bad signature")
	}
	return l, nil
}

// ---------------------------------------------------------------- key store

// crlName is the file in the key store that has the list of a root.
func crlName(root [8]byte) string { return fmt.Sprintf("mesh-crl-%x", root[:]) }

// crl reads the list of a root: nil without an error when there is none.
func (s *keyStore) crl(root [8]byte, t *meshTrust) (*wgCRL, error) {
	p, err := s.path(crlName(root))
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	kind, data, err := s.read(crlName(root))
	if err != nil {
		return nil, err
	}
	if kind != keyKindCRL {
		return nil, fmt.Errorf("%s is a %s key, not a revocation list", crlName(root), kind)
	}
	l, err := t.verifyCRL(data)
	if err == nil && l.RootID != root {
		err = errors.New("the revocation list is another root's")
	}
	return l, err
}

// loadLists reads the lists of all trusted roots. What cannot be read is told by listPass.
func (t *meshTrust) loadLists(keys *keyStore) {
	for _, r := range t.Roots {
		if l, err := keys.crl(rootKeyID(r), t); err == nil && l != nil {
			t.addList(l)
		}
	}
}

func (t *meshTrust) addList(l *wgCRL) {
	m := maps.Clone(t.Lists)
	if m == nil {
		m = map[[8]byte]*wgCRL{}
	}
	m[l.RootID] = l
	t.Lists = m
}

// keepLists: a new configuration comes with the lists of the disk, which may be older than what
// this process has.
func (t *meshTrust) keepLists(old map[[8]byte]*wgCRL) {
	for id, l := range old {
		if t.root(id) != nil && l.newer(t.Lists[id]) {
			t.addList(l)
		}
	}
}

// ---------------------------------------------------------------- distribution

// A list travels in an UPDATE of the discovery family for the prefix of length 0, which is no
// site, in a container of its own. Routers of older versions refuse the route.

const wgInCRL = 13 // inner TLV

func (m *wgMesh) crlUpdate(l *wgCRL, s *session) []byte {
	fam, zero := famIPv4, netip.IPv4Unspecified()
	if m.id.Is6() {
		fam, zero = famIPv6, netip.IPv6Unspecified()
	}
	if !s.families[fam] || !s.peer.cfg.discoveryFamily(fam) {
		return nil
	}
	conf := m.cfg.WGMesh
	raw, err := encodeTunnelEncap([]tunnelTLV{{Type: conf.tunnelType(), Sub: []tunnelSubTLV{{Type: conf.containerCode(), Value: appendInner(nil, wgInCRL, l.raw)}}}})
	if err != nil {
		return nil
	}
	a := &pathAttrs{Origin: originIGP, TunnelEncap: raw, NextHop: m.id}
	a.prepend(m.b.cfg.ASN)
	msg := encodeMPUpdate(fam, a, []nlri{prefixNLRI(netip.PrefixFrom(zero, 0))}, nil, s.as4, func(nlri) []byte { return nil })
	if len(msg) > bgpMaxLen {
		return nil
	}
	return msg
}

// sendLists gives a discovery neighbor the lists that it has not had from us. Caller holds b.mu.
func (m *wgMesh) sendLists(s *session) {
	for id, l := range m.trust.Lists {
		if !s.wgRefresh && s.wgLists[id] == l {
			continue
		}
		if msg := m.crlUpdate(l, s); msg != nil {
			s.enqueue(msg)
			if s.wgLists == nil {
				s.wgLists = map[[8]byte]*wgCRL{}
			}
			s.wgLists[id] = l
		}
	}
}

// takeList is receive for a list. It only notes what is newer: the worker puts it in force.
// Caller holds b.mu.
func (m *wgMesh) takeList(s *session, n nlri, a *pathAttrs) (why string) {
	conf := m.cfg.WGMesh
	if !s.peer.cfg.discoveryFamily(n.Fam) {
		return "discovery not enabled for the family"
	}
	if a == nil || len(a.TunnelEncap) == 0 {
		return "not a host route"
	}
	tlvs, err := decodeTunnelEncap(a.TunnelEncap)
	if err != nil {
		return "tunnel encapsulation attribute: " + err.Error()
	}
	for _, t := range tlvs {
		if t.Type != conf.tunnelType() {
			continue
		}
		for _, sub := range t.Sub {
			if v := sub.Value; sub.Type == conf.containerCode() && len(v) > 3 && v[0] == wgInCRL && len(v) == 3+int(binary.BigEndian.Uint16(v[1:])) {
				return m.offerList(s, v[3:])
			}
		}
	}
	return "not a host route"
}

func (m *wgMesh) offerList(s *session, raw []byte) string {
	l, _, _, err := parseMeshCRL(raw)
	if err != nil {
		return err.Error()
	}
	have := m.trust.Lists[l.RootID]
	if p := m.newLists[l.RootID]; p != nil {
		have = p
	}
	if !l.newer(have) { // before the signature: most of what comes is known
		if have.newer(l) {
			delete(s.wgLists, l.RootID) // the neighbor has an older one
			m.signal()
		}
		return ""
	}
	if l, err = m.trust.verifyCRL(raw); err != nil {
		return err.Error()
	}
	if m.newLists == nil {
		m.newLists = map[[8]byte]*wgCRL{}
	}
	m.newLists[l.RootID] = l
	return ""
}

// listPass puts new lists in force: those of the neighbors, and those that an operator has put
// into the key store. What is in force and not on the disk is written there, at every pass
// until it works.
func (w *wgWorker) listPass() {
	m := w.wgMesh
	if m.cfg.WGMesh.SharedSecretKey != "" {
		return
	}
	m.b.mu.Lock()
	came := m.newLists
	m.newLists = nil
	m.b.mu.Unlock()
	for _, r := range m.trust.Roots {
		id := rootKeyID(r)
		was := m.trust.Lists[id]
		best := was
		disk, err := m.keys.crl(id, &m.trust)
		if err != nil {
			w.note("revocation list", err)
		}
		for _, l := range []*wgCRL{disk, came[id]} {
			if l != nil && l.newer(best) {
				if best != nil && l.Number == best.Number {
					slog.Warn("wireguard mesh: the root has signed two revocation lists with the same number: make a new one", "root", fmt.Sprintf("%x", id[:]), "number", l.Number)
				}
				best = l
			}
		}
		if best == nil {
			if n := w.state.Lists[fmt.Sprintf("%x", id[:])]; n != 0 {
				w.note("revocation list", fmt.Errorf("list %d was in force and is gone from the key store: import it, or wait until a neighbor sends it", n))
			}
			continue
		}
		if n := w.state.Lists[fmt.Sprintf("%x", id[:])]; best.Number < n {
			w.note("revocation list", fmt.Errorf("list %d was in force, and the key store has only number %d: import it, or wait until a neighbor sends it", n, best.Number))
		}
		if best != was {
			slog.Info("wireguard mesh: revocation list in force", "root", fmt.Sprintf("%x", id[:]), "number", best.Number, "serials", len(best.Serials), "issued", best.Issued)
			m.b.mu.Lock()
			m.trust.addList(best)
			if was != nil && slices.ContainsFunc(was.Serials, func(s uint64) bool { return !best.has(s) }) {
				m.b.askDiscovery() // a site was refused that is not revoked any more
			}
			m.b.mu.Unlock()
		}
		// A file that cannot be read is replaced, too: a list must not be lost with the next restart.
		if err != nil || disk == nil || best.newer(disk) {
			if err := m.keys.replace(crlName(id), keyKindCRL, best.raw); err != nil {
				w.note("revocation list", fmt.Errorf("list %d is in force, but cannot be stored: %w", best.Number, err))
			}
		}
	}
}

// listNumbers is what the state file remembers of the lists.
func (t *meshTrust) listNumbers(old map[string]uint64) map[string]uint64 {
	var out map[string]uint64
	set := func(id string, n uint64) {
		if out == nil {
			out = map[string]uint64{}
		}
		out[id] = max(out[id], n)
	}
	for id, n := range old {
		set(id, n)
	}
	for id, l := range t.Lists {
		set(fmt.Sprintf("%x", id[:]), l.Number)
	}
	return out
}

// wgInLists is the inner TLV with which a site says which lists it has in force: root and number
// of each. It is for the operator, who sees at any router where a new list has arrived.
const wgInLists = 14

func (t *meshTrust) listExtra() []byte {
	var v []byte
	for _, l := range t.listStatus() {
		x := t.Lists[l.root]
		v = binary.BigEndian.AppendUint64(append(v, x.RootID[:]...), x.Number)
	}
	if v == nil {
		return nil
	}
	return appendInner(nil, wgInLists, v)
}

// listOf is the number of the list of a root that a site has in force, 0 for none.
func (s *wgSiteAdvert) listOf(root [8]byte) uint64 {
	for b := s.Extra; len(b) >= 3; {
		l := int(binary.BigEndian.Uint16(b[1:]))
		if len(b) < 3+l {
			return 0
		}
		for v := b[3 : 3+l]; b[0] == wgInLists && len(v) >= 16; v = v[16:] {
			if [8]byte(v) == root {
				return binary.BigEndian.Uint64(v[8:])
			}
		}
		b = b[3+l:]
	}
	return 0
}

// ---------------------------------------------------------------- status

type wgListStatus struct {
	Root    string // the first octets of the hash of the root key
	Number  uint64
	Issued  time.Time
	Serials []uint64
	root    [8]byte
}

func (t *meshTrust) listStatus() (out []wgListStatus) {
	for _, l := range t.Lists {
		out = append(out, wgListStatus{fmt.Sprintf("%x", l.RootID[:]), l.Number, l.Issued, l.Serials, l.RootID})
	}
	slices.SortFunc(out, func(a, b wgListStatus) int { return cmp.Compare(a.Root, b.Root) })
	return out
}

func (c *cliCtx) showWGLists(lists []wgListStatus) {
	for _, l := range lists {
		text := make([]string, 0, len(l.Serials))
		for i, s := range l.Serials {
			if i == 20 {
				text = append(text, fmt.Sprintf("and %d more", len(l.Serials)-i))
				break
			}
			text = append(text, fmt.Sprint(s))
		}
		fmt.Fprintf(c.out, "  Revocation list %d of root %s, issued %s: %s\n", l.Number, l.Root, l.Issued.UTC().Format(time.RFC3339), orStr(strings.Join(text, ", "), "nothing revoked"))
	}
}

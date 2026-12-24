package main

// Outbound route filtering (RFC 5291) with prefix lists (RFC 5292): "neighbor X
// capability orf prefix-list send|receive|both". The router that filters what it
// receives tells the neighbor its inbound prefix-list, and the neighbor does not send
// what the list would refuse anyway.
//
// The entries travel in ROUTE-REFRESH messages. This router sends its whole list, after
// REMOVE-ALL, when the session comes up, whenever inbound policy changes and on "clear ip
// bgp X in prefix-filter"; without a list it sends REMOVE-ALL alone. A neighbor that said
// it will send a list gets no routes of the family until the first refresh, or after
// orfWait. The list is applied beside the outbound policy; the inbound one still is, too.

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	capORF         = 3
	orfPrefixList  = 64    // ORF type
	orfMaxEntries  = 50000 // per family; a longer list is not used
	orfActionAdd   = 0
	orfActionDel   = 1
	orfActionClear = 2

	orfRecv = 1 // the values of the capability's Send/Receive field
	orfSend = 2
)

var orfWait = 30 * time.Second

// orfEntry is one entry of a prefix list, as on the wire: ge and le are 0 when not given.
type orfEntry struct {
	Seq    uint32       `json:"seq"`
	Deny   bool         `json:"deny,omitempty"`
	Prefix netip.Prefix `json:"prefix"`
	GE     uint8        `json:"ge,omitempty"`
	LE     uint8        `json:"le,omitempty"`
}

type orfOp struct {
	action uint8
	e      orfEntry
}

// ---------------------------------------------------------------- codec

// orfCaps is what the neighbor's configuration offers, by family.
func (p *Peer) orfCaps() map[afiSafi]uint8 {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out map[afiSafi]uint8
	for _, f := range p.families {
		if f != famIPv4 && f != famIPv6 {
			continue
		}
		m := map[string]uint8{"receive": orfRecv, "send": orfSend, "both": orfRecv | orfSend}[p.cfg.afOptions(f).ORF]
		if m != 0 {
			if out == nil {
				out = map[afiSafi]uint8{}
			}
			out[f] = m
		}
	}
	return out
}

func appendORFCap(caps []byte, orf map[afiSafi]uint8) []byte {
	if len(orf) == 0 {
		return caps
	}
	fams := sortedFams(orf)
	caps = append(caps, capORF, byte(7*len(fams)))
	for _, f := range fams {
		caps = binary.BigEndian.AppendUint16(caps, f.afi())
		caps = append(caps, 0, f.safi(), 1, orfPrefixList, orf[f])
	}
	return caps
}

func sortedFams[V any](m map[afiSafi]V) []afiSafi {
	out := make([]afiSafi, 0, len(m))
	for f := range m {
		out = append(out, f)
	}
	slices.Sort(out)
	return out
}

// decodeORFCap returns the Send/Receive field for prefix lists by family. What it does
// not understand it leaves out.
func decodeORFCap(v []byte) map[afiSafi]uint8 {
	out := map[afiSafi]uint8{}
	for len(v) >= 5 {
		f, n := mkFam(binary.BigEndian.Uint16(v), v[3]), int(v[4])
		if v = v[5:]; len(v) < 2*n {
			break
		}
		for i := 0; i < n; i++ {
			if m := v[2*i+1]; v[2*i] == orfPrefixList && m >= 1 && m <= 3 {
				out[f] = m
			}
		}
		v = v[2*n:]
	}
	return out
}

// negotiateORF fixes, per family, whether we send our list and apply the neighbor's.
func (s *session) negotiateORF(mine, theirs map[afiSafi]uint8) {
	for f, m := range mine {
		if !s.families[f] || !s.refresh {
			continue
		}
		if m&orfSend != 0 && theirs[f]&orfRecv != 0 {
			s.orf.tx = mapPut(s.orf.tx, f, true)
		}
		if m&orfRecv != 0 && theirs[f]&orfSend != 0 {
			s.orf.rx = mapPut(s.orf.rx, f, true)
		}
	}
}

func mapPut[K comparable, V any](m map[K]V, k K, v V) map[K]V {
	if m == nil {
		m = map[K]V{}
	}
	m[k] = v
	return m
}

// appendORFEntry encodes one ADD of entry e.
func appendORFEntry(b []byte, e orfEntry) []byte {
	first := byte(orfActionAdd << 6)
	if e.Deny {
		first |= 1 << 5
	}
	b = append(b, first)
	b = binary.BigEndian.AppendUint32(b, e.Seq)
	b = append(b, e.GE, e.LE, byte(e.Prefix.Bits()))
	return append(b, e.Prefix.Addr().AsSlice()[:(e.Prefix.Bits()+7)/8]...)
}

// encodeORF builds the ROUTE-REFRESH messages that replace the neighbor's copy of the
// list. A long one is split; only the last message asks for the routes (IMMEDIATE), the
// others say DEFER. REMOVE-ALL has a message of its own: FRR (10.2.1) ignores whatever
// follows it in the same message.
func encodeORF(f afiSafi, list []orfEntry) [][]byte {
	const room = bgpMaxLen - bgpHeaderLen - 4 - 1 - 3
	chunks := [][]byte{{orfActionClear << 6}}
	if len(list) > 0 {
		chunks = append(chunks, nil)
	}
	for _, e := range list {
		x := appendORFEntry(nil, e)
		last := len(chunks) - 1
		if len(chunks[last])+len(x) > room {
			chunks = append(chunks, nil)
			last++
		}
		chunks[last] = append(chunks[last], x...)
	}
	out := make([][]byte, len(chunks))
	for i, c := range chunks {
		when := byte(2) // DEFER
		if i == len(chunks)-1 {
			when = 1 // IMMEDIATE
		}
		b := binary.BigEndian.AppendUint16(nil, f.afi())
		b = append(b, 0, f.safi(), when, orfPrefixList)
		b = binary.BigEndian.AppendUint16(b, uint16(len(c)))
		out[i] = bgpMessage(bgpRouteRefresh, append(b, c...))
	}
	return out
}

// decodeORF decodes the part of a ROUTE-REFRESH after the family. ORF types this router
// did not offer are skipped.
func decodeORF(b []byte, v6 bool) (immediate bool, ops []orfOp, err error) {
	defer recoverInput("bgp orf", &err)
	if len(b) < 1 || b[0] != 1 && b[0] != 2 {
		return false, nil, fmt.Errorf("bad When-to-refresh")
	}
	immediate = b[0] == 1
	maxBits := 32
	if v6 {
		maxBits = 128
	}
	for b = b[1:]; len(b) > 0; {
		if len(b) < 3 {
			return immediate, nil, fmt.Errorf("truncated ORF header")
		}
		typ, l := b[0], int(binary.BigEndian.Uint16(b[1:]))
		if b = b[3:]; len(b) < l {
			return immediate, nil, fmt.Errorf("truncated ORF entries")
		}
		v := b[:l]
		b = b[l:]
		if typ != orfPrefixList {
			continue
		}
		for len(v) > 0 {
			op := orfOp{action: v[0] >> 6}
			if op.action == orfActionClear {
				ops, v = append(ops, op), v[1:]
				continue
			}
			if op.action > orfActionClear || len(v) < 8 {
				return immediate, nil, fmt.Errorf("bad ORF entry")
			}
			bits := int(v[7])
			n := (bits + 7) / 8
			e := orfEntry{Seq: binary.BigEndian.Uint32(v[1:]), Deny: v[0]&(1<<5) != 0, GE: v[5], LE: v[6]}
			if bits > maxBits || len(v) < 8+n || int(e.GE) > maxBits || int(e.LE) > maxBits {
				return immediate, nil, fmt.Errorf("bad ORF prefix")
			}
			raw := make([]byte, maxBits/8)
			copy(raw, v[8:8+n])
			a, _ := netip.AddrFromSlice(raw)
			e.Prefix = netip.PrefixFrom(a, bits).Masked()
			op.e = e
			ops, v = append(ops, op), v[8+n:]
		}
	}
	return immediate, ops, nil
}

// ---------------------------------------------------------------- state

// orfState is a session's part, guarded by BGP.mu.
type orfState struct {
	tx, rx map[afiSafi]bool // negotiated
	wait   map[afiSafi]bool // no routes before the neighbor's first refresh
	lists  map[afiSafi][]orfEntry
	timer  *time.Timer
	sent   map[afiSafi][]orfEntry // the list sent last
}

func (o orfOp) apply(list []orfEntry) []orfEntry {
	at := func() (int, bool) {
		return slices.BinarySearchFunc(list, o.e, func(x, y orfEntry) int { return int(int64(x.Seq) - int64(y.Seq)) })
	}
	switch o.action {
	case orfActionClear:
		return nil
	case orfActionDel:
		if i, ok := at(); ok && list[i] == o.e {
			return slices.Delete(list, i, i+1)
		}
	case orfActionAdd:
		i, ok := at()
		if ok {
			list[i] = o.e
			return list
		}
		return slices.Insert(list, i, o.e)
	}
	return list
}

func (e orfEntry) matches(p netip.Prefix) bool {
	if p.Bits() < e.Prefix.Bits() || !e.Prefix.Contains(p.Addr()) {
		return false
	}
	if e.GE == 0 && e.LE == 0 {
		return p.Bits() == e.Prefix.Bits()
	}
	return (e.GE == 0 || p.Bits() >= int(e.GE)) && (e.LE == 0 || p.Bits() <= int(e.LE))
}

// orfPermits applies the neighbor's list: the first entry that matches decides, and
// nothing matching means no, unless the list is empty. Caller holds mu.
func (s *session) orfPermits(n nlri) bool {
	if len(s.orf.lists) == 0 {
		return true
	}
	list := s.orf.lists[n.Fam]
	if len(list) == 0 {
		return true
	}
	for _, e := range list {
		if e.matches(n.Prefix) {
			return !e.Deny
		}
	}
	return false
}

// orfStart sends this router's lists and holds back the routes of families whose list is
// still to come. Caller holds mu.
func (b *BGP) orfStart(s *session) {
	for f := range s.orf.rx {
		s.orf.wait = mapPut(s.orf.wait, f, true)
	}
	if len(s.orf.wait) > 0 {
		s.orf.timer = time.AfterFunc(orfWait, func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			if _, ok := b.sessions[s]; !ok {
				return
			}
			for _, f := range sortedFams(s.orf.wait) {
				b.log.Info("no outbound route filter received: sending the routes without one", "peer", s.peer.name(), "family", f)
				b.orfRelease(s, f)
			}
		})
	}
	for _, f := range sortedFams(s.orf.tx) {
		b.sendORF(s, f)
	}
}

// orfRelease ends the wait of a family: its routes, then End-of-RIB. Caller holds mu.
func (b *BGP) orfRelease(s *session, f afiSafi) {
	delete(s.orf.wait, f)
	if len(s.orf.wait) == 0 && s.orf.timer != nil {
		s.orf.timer.Stop()
	}
	b.resendFamily(s, f)
	if !s.eorOwed {
		s.enqueueEOR(f)
	}
}

func (s *session) enqueueEOR(f afiSafi) {
	if f == famIPv4 {
		s.enqueue(encodeUpdate(&bgpUpdateMsg{}, s.as4))
	} else {
		s.enqueue(encodeMPUpdate(f, nil, nil, nil, s.as4, nil))
	}
}

// sendORF gives the neighbor the inbound prefix-list of the family. Caller holds mu.
func (b *BGP) sendORF(s *session, f afiSafi) {
	list, ok := b.pol.orfList(s.peer.cfg.familyPolicy(f).PrefixListIn, f)
	if !ok {
		b.log.Warn("inbound prefix-list is too long or cannot be expressed as an outbound route filter: not sent", "peer", s.peer.name(), "family", f)
		list = nil
	}
	s.orf.sent = mapPut(s.orf.sent, f, list)
	for _, m := range encodeORF(f, list) {
		s.enqueue(m)
	}
}

// orfChanged sends the lists that differ from what the neighbor has. Caller holds mu.
func (b *BGP) orfChanged(s *session) {
	for _, f := range sortedFams(s.orf.tx) {
		if l, ok := b.pol.orfList(s.peer.cfg.familyPolicy(f).PrefixListIn, f); !ok || !slices.Equal(l, s.orf.sent[f]) {
			b.sendORF(s, f)
		}
	}
}

// orfList is prefix list name as ORF entries; ok is false when it cannot be sent.
func (p *routePolicy) orfList(name string, f afiSafi) (out []orfEntry, ok bool) {
	if name == "" || p == nil {
		return nil, true
	}
	lists := p.pl
	if f == famIPv6 {
		lists = p.pl6
	}
	es := lists[name]
	if len(es) > orfMaxEntries {
		return nil, false
	}
	for i, e := range es {
		// the order is what matters: the sequence numbers need not be ours
		out = append(out, orfEntry{Seq: uint32(i+1) * 5, Deny: !e.permit, Prefix: e.prefix.Masked(), GE: uint8(e.ge), LE: uint8(e.le)})
	}
	if len(out) == 0 { // a list with no entries denies everything; an empty ORF permits it
		all := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
		if f == famIPv6 {
			all = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
		}
		out = []orfEntry{{Seq: 5, Deny: true, Prefix: all, LE: uint8(all.Addr().BitLen())}}
	}
	return out, true
}

// orfReceived handles the ORF part of a ROUTE-REFRESH and reports whether the family's
// routes must be sent now. Caller holds mu.
func (b *BGP) orfReceived(s *session, f afiSafi, body []byte) (resend bool) {
	immediate, ops, err := decodeORF(body, f.is6p())
	if !s.orf.rx[f] {
		return immediate || err != nil // not negotiated: a plain refresh
	}
	list := s.orf.lists[f]
	if err == nil {
		for _, o := range ops {
			if list = o.apply(list); len(list) > orfMaxEntries {
				err = fmt.Errorf("more than %d entries", orfMaxEntries)
				break
			}
		}
	}
	if err != nil {
		// RFC 5291 section 5: a malformed ORF drops the whole list of that type
		b.log.Warn("outbound route filter ignored", "peer", s.peer.name(), "family", f, "err", err)
		list, immediate = nil, true
	}
	s.orf.lists = mapPut(s.orf.lists, f, list)
	b.log.Info("outbound route filter received", "peer", s.peer.name(), "family", f, "entries", len(list))
	return immediate
}

// ClearPrefixFilter is "clear ip bgp X in prefix-filter": sends the inbound prefix-list
// to the neighbor ("*": all that take it) again, which also asks for its routes.
func (b *BGP) ClearPrefixFilter(target string) error {
	found, sent := false, false
	b.mu.Lock()
	defer b.mu.Unlock()
	for a, p := range b.peerMap() {
		if target != "*" && peerName(a) != target {
			continue
		}
		found = true
		for s := range b.sessions {
			if s.peer != p {
				continue
			}
			for _, f := range sortedFams(s.orf.tx) {
				b.sendORF(s, f)
				sent = true
			}
		}
	}
	switch {
	case !found:
		return fmt.Errorf("no such neighbor %s", target)
	case !sent:
		return fmt.Errorf("neighbor %s does not accept a prefix-list (capability orf is not negotiated)", target)
	}
	return nil
}

// ---------------------------------------------------------------- status

// BGPNeighborORF is the outbound route filtering state of one family.
type BGPNeighborORF struct {
	Send     bool `json:"send"`    // our list is sent to the neighbor
	Receive  bool `json:"receive"` // the neighbor's list is applied
	Waiting  bool `json:"waiting,omitempty"`
	Sent     int  `json:"entries_sent"`
	Received int  `json:"entries_received"`
}

func (s *session) orfStatus() map[string]BGPNeighborORF {
	var out map[string]BGPNeighborORF
	for f := range s.families {
		if s.orf.tx[f] || s.orf.rx[f] {
			out = mapPut(out, f.String(), BGPNeighborORF{Send: s.orf.tx[f], Receive: s.orf.rx[f], Waiting: s.orf.wait[f],
				Sent: len(s.orf.sent[f]), Received: len(s.orf.lists[f])})
		}
	}
	return out
}

// ORFList is a prefix list a neighbor sent.
type ORFList struct {
	Family  string     `json:"family"`
	Entries []orfEntry `json:"entries"`
}

// ReceivedORF returns the lists a neighbor sent.
func (b *BGP) ReceivedORF(addr string) ([]ORFList, error) {
	s, _, err := b.session(addr)
	if err != nil {
		return nil, err
	}
	out := []ORFList{}
	if s == nil {
		return out, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, f := range sortedFams(s.orf.rx) {
		out = append(out, ORFList{f.String(), append([]orfEntry{}, s.orf.lists[f]...)})
	}
	return out, nil
}

func registerORFAPI(mux *apiMux, bgpFor func(http.ResponseWriter, *http.Request) *BGP, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/bgp/prefix-filter", func(w http.ResponseWriter, req *http.Request) {
		if b := bgpFor(w, req); b != nil {
			out, err := b.ReceivedORF(req.URL.Query().Get("neighbor"))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			js(w, out)
		}
	})
}

func (c *cliCtx) showNeighborORF(m map[string]BGPNeighborORF) {
	for _, f := range sortedKeys(m) {
		o := m[f]
		var l []string
		if o.Send {
			l = append(l, fmt.Sprintf("send (%d entries)", o.Sent))
		}
		if o.Receive {
			t := fmt.Sprintf("receive (%d entries)", o.Received)
			if o.Waiting {
				t = "receive (waiting for the list)"
			}
			l = append(l, t)
		}
		fmt.Fprintf(c.out, "    Outbound route filter, prefix-list, %s: %s negotiated\n", famTitle[f], strings.Join(l, ", "))
	}
}

// showReceivedORF is "show ip bgp neighbors X received prefix-filter".
func (c *cliCtx) showReceivedORF(addr string) error {
	var ls []ORFList
	if err := c.get("/api/bgp/prefix-filter?neighbor="+url.QueryEscape(addr), &ls); err != nil {
		return err
	}
	if len(ls) == 0 {
		fmt.Fprintln(c.out, "% No outbound route filter negotiated with this neighbor")
		return nil
	}
	for _, l := range ls {
		fmt.Fprintf(c.out, "Address family: %s\nprefix-list %s: %d entries\n", famTitle[l.Family], addr, len(l.Entries))
		for _, e := range l.Entries {
			t := "permit"
			if e.Deny {
				t = "deny"
			}
			t = fmt.Sprintf("   seq %d %s %s", e.Seq, t, e.Prefix)
			if e.GE != 0 {
				t += fmt.Sprintf(" ge %d", e.GE)
			}
			if e.LE != 0 {
				t += fmt.Sprintf(" le %d", e.LE)
			}
			fmt.Fprintln(c.out, t)
		}
	}
	return nil
}

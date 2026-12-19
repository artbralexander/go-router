package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"time"
)

const (
	dh6Confirm     = 4
	dh6Decline     = 9
	dh6InfoRequest = 11
	o6IANA         = 3
	o6IAAddr       = 5
	o6Rapid        = 14
	o6Domain       = 24
)

type dh6Binding struct {
	Interface string     `json:"interface"`
	Address   netip.Addr `json:"address"`
	DUID      string     `json:"duid"`
	IAID      uint32     `json:"iaid"`
	State     string     `json:"state"`
	Expires   time.Time  `json:"expires"`

	// prefix delegation (dhcp6_pd.go): the delegated prefix, the pool, and the next hop
	// of its route (Interface is then the interface towards it)
	Prefix netip.Prefix `json:"prefix,omitzero"`
	Pool   string       `json:"pool,omitempty"`
	Via    netip.Addr   `json:"via,omitzero"`
	VRF    string       `json:"vrf,omitempty"`
}

type dh6Pool struct {
	cfg                        DHCP6IfaceConf
	duid                       []byte
	start, end                 netip.Addr
	validUntil, preferredUntil time.Time
	local                      map[netip.Addr]bool
	leases                     map[netip.Addr]dh6Binding
	pd                         *dh6PDState // shared by all pools (dhcp6_pd.go)
	vrf                        string
}

func newDH6Pool(cfg DHCP6IfaceConf, duid []byte) *dh6Pool {
	p := &dh6Pool{cfg: cfg, duid: duid, local: map[netip.Addr]bool{}, leases: map[netip.Addr]dh6Binding{}}
	if !cfg.Delegated {
		p.start, p.end = dh6Address(cfg.RangeStart), dh6Address(cfg.RangeEnd)
	}
	return p
}

func (p *dh6Pool) setPrefix(prefix netip.Prefix, valid, pref time.Duration, now time.Time) {
	if !p.cfg.Delegated || prefix.Bits() != 64 {
		return
	}
	if valid <= 0 {
		if prefix.Contains(p.start) {
			p.start, p.end = netip.Addr{}, netip.Addr{}
			clear(p.leases)
		}
		return
	}
	address := func(host string) netip.Addr {
		a := prefix.Addr().As16()
		h := dh6Address(host).As16()
		copy(a[8:], h[8:])
		return netip.AddrFrom16(a)
	}
	start := address(p.cfg.RangeStart)
	if start != p.start {
		clear(p.leases)
	}
	p.start, p.end = start, address(p.cfg.RangeEnd)
	p.validUntil, p.preferredUntil = now.Add(valid), now.Add(pref)
	for a, l := range p.leases {
		if l.Expires.After(p.validUntil) {
			l.Expires = p.validUntil
			p.leases[a] = l
		}
	}
}

func (p *dh6Pool) expire(now time.Time) {
	for a, l := range p.leases {
		if !l.Expires.After(now) {
			delete(p.leases, a)
		}
	}
}

func (p *dh6Pool) usable(a netip.Addr) bool {
	return p.start.IsValid() && a.Compare(p.start) >= 0 && a.Compare(p.end) <= 0 && !p.local[a]
}

func (p *dh6Pool) choose(hint netip.Addr) netip.Addr {
	reserved := p.reservedSet()
	if _, used := p.leases[hint]; !used && p.usable(hint) && !reserved[hint] {
		return hint
	}
	for a := p.start; a.IsValid() && a.Compare(p.end) <= 0; a = a.Next() {
		if _, used := p.leases[a]; !used && !p.local[a] && !reserved[a] {
			return a
		}
	}
	return netip.Addr{}
}

type dh6NA struct {
	id   uint32
	hint netip.Addr
}

func parseDH6NA(data []byte) (dh6NA, bool) {
	if len(data) < 12 {
		return dh6NA{}, false
	}
	opts, err := parseDH6Opts(data[12:])
	if err != nil {
		return dh6NA{}, false
	}
	na := dh6NA{id: binary.BigEndian.Uint32(data)}
	for _, o := range opts {
		if o.Code != o6IAAddr {
			continue
		}
		if len(o.Data) < 24 {
			return dh6NA{}, false
		}
		if _, err := parseDH6Opts(o.Data[24:]); err != nil {
			return dh6NA{}, false
		}
		na.hint = netip.AddrFrom16([16]byte(o.Data[:16]))
	}
	return na, true
}

func dh6Status(code uint16) []byte { return binary.BigEndian.AppendUint16(nil, code) }

func (p *dh6Pool) assign(typ uint8, duid string, na dh6NA, now time.Time) []byte {
	data := make([]byte, 12)
	binary.BigEndian.PutUint32(data, na.id)
	status := func(code uint16) []byte { return appendDH6Opts(data, []dh6Opt{{o6Status, dh6Status(code)}}) }
	var current dh6Binding
	for _, l := range p.leases {
		if l.DUID == duid && l.IAID == na.id && l.State != "declined" {
			current = l
			break
		}
	}
	bound := current.State == "bound"
	match := bound && (!na.hint.IsValid() || na.hint == current.Address)
	switch typ {
	case dh6Release, dh6Decline:
		if !match || !na.hint.IsValid() {
			return status(3)
		}
		if typ == dh6Decline {
			current.State = "declined"
			current.Expires = now.Add(10 * time.Minute)
			p.leases[current.Address] = current
		} else {
			delete(p.leases, current.Address)
		}
		return status(0)
	case dh6Renew, dh6Rebind:
		if !match {
			return status(3) // NoBinding
		}
	}
	valid := uint32(p.cfg.LeaseTime)
	if valid == 0 {
		valid = 3600
	}
	pref := valid / 2
	if p.cfg.Delegated {
		if !p.validUntil.After(now) || !p.preferredUntil.After(now) {
			return status(2)
		}
		valid = min(valid, uint32(p.validUntil.Sub(now)/time.Second))
		pref = min(pref, uint32(p.preferredUntil.Sub(now)/time.Second))
		if valid < 2 || pref == 0 {
			return status(2)
		}
	}
	a := current.Address
	if r := p.reservedFor(duid); r.IsValid() && typ != dh6Renew && typ != dh6Rebind {
		if l, used := p.leases[r]; !used || l.DUID == duid {
			a = r // the reservation wins over a dynamic address
		}
	}
	if !a.IsValid() {
		a = p.choose(na.hint)
	}
	if !a.IsValid() {
		return status(2) // NoAddrsAvail
	}
	// A regular Solicit holds the address briefly without extending a lease.
	if typ != dh6Solicit || !bound {
		state, hold := "bound", valid
		if typ == dh6Solicit {
			state, hold = "offered", min(valid, 60)
		}
		p.leases[a] = dh6Binding{Interface: p.cfg.Name, Address: a, DUID: duid, IAID: na.id, State: state, Expires: now.Add(time.Duration(hold) * time.Second)}
	}
	binary.BigEndian.PutUint32(data[4:], pref/2)
	binary.BigEndian.PutUint32(data[8:], pref*4/5)
	addr := binary.BigEndian.AppendUint32(a.AsSlice(), pref)
	addr = binary.BigEndian.AppendUint32(addr, valid)
	return appendDH6Opts(data, []dh6Opt{{o6IAAddr, addr}})
}

// handle processes direct clients on this link. Validate all IA_NAs before
// reserving any addresses so malformed packets cannot leave partial offers.
func (p *dh6Pool) handle(m *dh6Msg, now time.Time) *dh6Msg { return p.handleFrom(m, now, dh6Peer{}) }

// handleFrom answers a client reached through peer (the next hop of delegated routes).
func (p *dh6Pool) handleFrom(m *dh6Msg, now time.Time, peer dh6Peer) *dh6Msg {
	client, server := m.get(o6ClientID), m.get(o6ServerID)
	if len(client) > 130 || (len(client) < 2 && (m.Type != dh6InfoRequest || client != nil)) {
		return nil
	}
	switch m.Type {
	case dh6Solicit, dh6Confirm, dh6Rebind:
		if server != nil {
			return nil
		}
	case dh6Request, dh6Renew, dh6Release, dh6Decline:
		if !bytes.Equal(server, p.duid) {
			return nil
		}
	case dh6InfoRequest:
		if server != nil && !bytes.Equal(server, p.duid) {
			return nil
		}
	default:
		return nil
	}
	var nas []dh6NA
	var pds []dh6IAPDReq
	seenPD := map[uint32]bool{}
	seen := map[uint32]bool{}
	seenID := map[uint16]bool{}
	for _, o := range m.Opts {
		if o.Code == o6ClientID || o.Code == o6ServerID {
			if seenID[o.Code] {
				return nil
			}
			seenID[o.Code] = true
		}
		if o.Code == o6IAPD {
			req, err := parseDH6PDReq(o.Data)
			if err != nil || seenPD[req.id] || len(pds) >= 8 {
				return nil
			}
			seenPD[req.id] = true
			pds = append(pds, req)
			continue
		}
		if o.Code != o6IANA {
			continue
		}
		na, ok := parseDH6NA(o.Data)
		if !ok || seen[na.id] || len(nas) >= 12 {
			return nil
		}
		seen[na.id] = true
		nas = append(nas, na)
	}
	if (m.Type == dh6InfoRequest && len(nas)+len(pds) != 0) || (m.Type != dh6InfoRequest && len(nas)+len(pds) == 0) ||
		(m.Type == dh6Confirm && len(nas) == 0) {
		return nil
	}
	p.expire(now)
	if p.pd != nil {
		p.pd.expire(now)
	}
	r := &dh6Msg{Type: dh6Reply, XID: m.XID}
	r.add(o6ServerID, p.duid)
	if client != nil {
		r.add(o6ClientID, client)
	}
	if m.Type == dh6Confirm {
		if !p.start.IsValid() || p.cfg.Delegated && !p.validUntil.After(now) {
			return nil
		}
		code := uint16(0)
		for _, na := range nas {
			if !na.hint.IsValid() {
				return nil
			}
			if !netip.PrefixFrom(p.start, 64).Contains(na.hint) {
				code = 4
			}
		}
		r.add(o6Status, dh6Status(code))
		return r
	}
	action := m.Type
	if m.Type == dh6Solicit {
		if opt := m.get(o6Rapid); opt != nil && len(opt) == 0 {
			action = dh6Request
			r.add(o6Rapid, []byte{})
		} else {
			r.Type = dh6Advertise
		}
	}
	for _, na := range nas {
		r.add(o6IANA, p.assign(action, hex.EncodeToString(client), na, now))
	}
	for _, pd := range pds {
		r.add(o6IAPD, p.assignPD(action, hex.EncodeToString(client), pd, now, peer))
	}
	if action == dh6Release || action == dh6Decline {
		r.add(o6Status, dh6Status(0))
		return r
	}
	if len(p.cfg.DNS) > 0 {
		var dns []byte
		for _, a := range p.cfg.DNS {
			dns = append(dns, dh6Address(a).AsSlice()...)
		}
		r.add(o6DNS, dns)
	}
	if p.cfg.Domain != "" {
		r.add(o6Domain, appendName(nil, p.cfg.Domain))
	}
	return r
}

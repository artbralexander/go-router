package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"time"
)

// Assign a separate routed block to each IPCP pool slot, independent of
// the on-link /64. Validation ensures the slot fits in the aggregate.
func (p PPPoEConfig) delegatedPrefix(slot uint32) netip.Prefix {
	a := netip.MustParsePrefix(p.PDPool).Addr().As16()
	binary.BigEndian.PutUint64(a[:8], binary.BigEndian.Uint64(a[:8])|uint64(slot)<<(64-p.PDLength))
	return netip.PrefixFrom(netip.AddrFrom16(a), p.PDLength)
}

const dh6Release = 8

// A PPP link has one subscriber. Its single IA_PD binding lasts at most as
// long as the link. Only install the route on commit, never on Solicit.
type pppPDLease struct {
	prefix         netip.Prefix
	server, client []byte
	iaid           uint32
	expires        time.Time
	route          func(bool) error
}

// pppNoAddresses answers what a client asks beside its prefix: single addresses, which a
// session does not get over DHCPv6. A client that hears nothing of them may take the whole
// answer for a broken one, or ask again for ever (RFC 8415, 18.3.2 to 18.3.9).
func pppNoAddresses(r, m *dh6Msg) {
	status := uint16(dh6StNoAddrsAvail)
	if m.Type == dh6Renew || m.Type == dh6Rebind || m.Type == dh6Release {
		status = dh6StNoBinding
	}
	n := 0
	for _, o := range m.Opts {
		size := 4 // IA_TA: the IAID only
		switch o.Code {
		case o6IANA:
			size = 12
		case o6IATA:
		default:
			continue
		}
		if len(o.Data) < size || n == 8 {
			continue
		}
		n++
		ia := make([]byte, size)
		copy(ia, o.Data[:4])
		r.add(o.Code, appendDH6Opts(ia, []dh6Opt{{o6Status, binary.BigEndian.AppendUint16(nil, status)}}))
	}
}

func (l *pppPDLease) remove() error {
	if l.client == nil {
		return nil
	}
	if err := l.route(false); err != nil {
		return err
	}
	l.client = nil
	return nil
}

func (l *pppPDLease) reply(m *dh6Msg, now time.Time) (out *dh6Msg, err error) {
	client, server, data := m.get(o6ClientID), m.get(o6ServerID), m.get(o6IAPD)
	if len(client) < 2 || len(client) > 128 || len(data) < 12 {
		return nil, nil
	}
	opts, err := parseDH6Opts(data[12:])
	if err != nil {
		return nil, nil
	}
	for _, opt := range opts {
		if opt.Code == o6IAPrefix && (len(opt.Data) < 25 || opt.Data[8] > 128) {
			return nil, nil
		}
	}
	switch m.Type {
	case dh6Solicit, dh6Rebind:
		if server != nil {
			return nil, nil
		}
	case dh6Request, dh6Renew, dh6Release:
		if !bytes.Equal(server, l.server) {
			return nil, nil
		}
	default:
		return nil, nil
	}
	if l.client != nil && !now.Before(l.expires) {
		if err := l.remove(); err != nil {
			return nil, err
		}
	}
	id := binary.BigEndian.Uint32(data)
	bound := l.client != nil && bytes.Equal(client, l.client) && id == l.iaid
	r := &dh6Msg{Type: dh6Reply, XID: m.XID}
	r.add(o6ServerID, l.server)
	r.add(o6ClientID, client)
	defer func() {
		if out != nil {
			pppNoAddresses(out, m)
		}
	}()
	if m.Type == dh6Solicit {
		r.Type = dh6Advertise
	}
	if (m.Type == dh6Renew || m.Type == dh6Release) && !bound {
		r.add(o6IAPD, appendDH6Opts(encodeIAPD(id, nil, 0), []dh6Opt{{o6Status, []byte{0, 3}}})) // NoBinding
		return r, nil
	}
	if m.Type == dh6Release {
		if err := l.remove(); err != nil {
			return nil, err
		}
		r.add(o6Status, []byte{0, 0})
		return r, nil
	}
	if l.client != nil && !bound {
		r.add(o6IAPD, appendDH6Opts(encodeIAPD(id, nil, 0), []dh6Opt{{o6Status, []byte{0, 6}}})) // NoPrefixAvail
		return r, nil
	}
	ia := iaPD{IAID: id, Prefix: l.prefix, Preferred: 30 * time.Minute, Valid: time.Hour}
	if m.Type != dh6Solicit {
		if !bound {
			if err := l.route(true); err != nil {
				return nil, err
			}
		}
		l.client = bytes.Clone(client)
		l.iaid = id
		l.expires = now.Add(ia.Valid)
	}
	b := encodeIAPD(id, &ia, 0)
	binary.BigEndian.PutUint32(b[4:], 900)
	binary.BigEndian.PutUint32(b[8:], 1440)
	r.add(o6IAPD, b)
	return r, nil
}

package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// ============================================================================
// DHCPv6 codecs for prefix delegation and relaying (RFC 8415): the IA_PD a client
// sends (section 21.21, IA Prefix 21.22), the IA_PD the server answers with, and
// the chain of Relay-forward or Relay-reply messages around a client message
// (sections 9 and 19). No build tags: tested on every platform.
// ============================================================================

const (
	o6RemoteID = 37 // RFC 4649

	dh6HopLimit = 8 // HOP_COUNT_LIMIT (RFC 8415 section 7.6)

	dh6StSuccess       = 0
	dh6StNoAddrsAvail  = 2
	dh6StNoBinding     = 3
	dh6StNoPrefixAvail = 6
)

// dh6IAPDReq is an IA_PD from a client: its IAID and the prefixes it names (hints in a
// Solicit, the prefixes it holds in a Renew, Rebind or Release). A hint may carry only
// a length (the prefix ::/LEN).
type dh6IAPDReq struct {
	id    uint32
	hints []netip.Prefix
}

func parseDH6PDReq(data []byte) (_ dh6IAPDReq, err error) {
	defer recoverInput("dhcpv6 IA_PD request", &err)
	if len(data) < 12 {
		return dh6IAPDReq{}, errors.New("short IA_PD")
	}
	opts, err := parseDH6Opts(data[12:])
	if err != nil {
		return dh6IAPDReq{}, err
	}
	req := dh6IAPDReq{id: binary.BigEndian.Uint32(data)}
	for _, o := range opts {
		if o.Code != o6IAPrefix {
			continue
		}
		if len(o.Data) < 25 || o.Data[8] > 128 {
			return dh6IAPDReq{}, errors.New("bad IA prefix")
		}
		if _, err := parseDH6Opts(o.Data[25:]); err != nil {
			return dh6IAPDReq{}, err
		}
		if len(req.hints) >= 8 {
			return dh6IAPDReq{}, errors.New("too many IA prefixes")
		}
		p := netip.PrefixFrom(netip.AddrFrom16([16]byte(o.Data[9:25])), int(o.Data[8]))
		req.hints = append(req.hints, p.Masked())
	}
	return req, nil
}

// dh6PDGrant is a prefix in a server's IA_PD, with its lifetimes in seconds (0 and 0
// withdraw a prefix the client should no longer use).
type dh6PDGrant struct {
	prefix      netip.Prefix
	pref, valid uint32
}

// encodeDH6IAPD builds an IA_PD option body: the prefixes, and a status code when
// status >= 0.
func encodeDH6IAPD(id, t1, t2 uint32, grants []dh6PDGrant, status int) []byte {
	b := binary.BigEndian.AppendUint32(nil, id)
	b = binary.BigEndian.AppendUint32(b, t1)
	b = binary.BigEndian.AppendUint32(b, t2)
	for _, g := range grants {
		p := binary.BigEndian.AppendUint32(nil, g.pref)
		p = binary.BigEndian.AppendUint32(p, g.valid)
		p = append(p, byte(g.prefix.Bits()))
		a := g.prefix.Addr().As16()
		p = append(p, a[:]...)
		b = appendDH6Opts(b, []dh6Opt{{o6IAPrefix, p}})
	}
	if status >= 0 {
		b = appendDH6Opts(b, []dh6Opt{{o6Status, dh6Status(uint16(status))}})
	}
	return b
}

// dh6PDGrants reads the prefixes of a server's IA_PD, with their lifetimes, also
// those with lifetime 0. The relay agent uses it to follow delegations.
func dh6PDGrants(data []byte) (_ []dh6PDGrant, err error) {
	defer recoverInput("dhcpv6 IA_PD reply", &err)
	if len(data) < 12 {
		return nil, errors.New("short IA_PD")
	}
	opts, err := parseDH6Opts(data[12:])
	if err != nil {
		return nil, err
	}
	var out []dh6PDGrant
	for _, o := range opts {
		if o.Code != o6IAPrefix || len(o.Data) < 25 || o.Data[8] > 64 {
			continue
		}
		p := netip.PrefixFrom(netip.AddrFrom16([16]byte(o.Data[9:25])), int(o.Data[8])).Masked()
		if !p.Addr().IsGlobalUnicast() || p.Addr().Is4In6() {
			continue
		}
		out = append(out, dh6PDGrant{p, binary.BigEndian.Uint32(o.Data), binary.BigEndian.Uint32(o.Data[4:])})
	}
	return out, nil
}

// dh6RelayHop is one Relay-forward (or Relay-reply) header of a relayed message.
type dh6RelayHop struct {
	hops       uint8
	link, peer netip.Addr
	ifaceID    []byte // the Interface-Id option, echoed in the reply
	remoteID   []byte
}

// parseDH6RelayChain unwraps nested relay messages of type typ (Relay-forward or
// Relay-reply): the headers, outermost first, and the message inside them all.
func parseDH6RelayChain(b []byte, typ uint8) (_ []dh6RelayHop, inner []byte, err error) {
	defer recoverInput("dhcpv6 relay message", &err)
	var chain []dh6RelayHop
	for len(b) > 0 && b[0] == typ {
		if len(chain) > dh6HopLimit {
			return nil, nil, errors.New("too many relay headers")
		}
		if len(b) < 34 {
			return nil, nil, errors.New("short relay message")
		}
		opts, err := parseDH6Opts(b[34:])
		if err != nil {
			return nil, nil, err
		}
		h := dh6RelayHop{hops: b[1], link: netip.AddrFrom16([16]byte(b[2:18])), peer: netip.AddrFrom16([16]byte(b[18:34]))}
		var msg []byte
		for _, o := range opts {
			switch o.Code {
			case o6RelayMsg:
				msg = o.Data
			case o6IfaceID:
				h.ifaceID = o.Data
			case o6RemoteID:
				h.remoteID = o.Data
			}
		}
		if msg == nil {
			return nil, nil, errors.New("no relay message option")
		}
		chain = append(chain, h)
		b = msg
	}
	if len(chain) == 0 {
		return nil, nil, errors.New("not a relay message")
	}
	if len(b) < 4 {
		return nil, nil, errors.New("short relayed message")
	}
	return chain, b, nil
}

// encodeDH6RelayReply wraps msg in a Relay-reply for each header of chain (outermost
// first), echoing the hop count, addresses and Interface-Id (RFC 8415 section 19.3).
func encodeDH6RelayReply(chain []dh6RelayHop, msg []byte) []byte {
	for i := len(chain) - 1; i >= 0; i-- {
		h := chain[i]
		b := []byte{dh6RelayRepl, h.hops}
		l, p := h.link.As16(), h.peer.As16()
		b = append(b, l[:]...)
		b = append(b, p[:]...)
		var opts []dh6Opt
		if h.ifaceID != nil {
			opts = append(opts, dh6Opt{o6IfaceID, h.ifaceID})
		}
		msg = appendDH6Opts(b, append(opts, dh6Opt{o6RelayMsg, msg}))
	}
	return msg
}

// encodeDH6RemoteID is the Remote-Id option body: an enterprise number and the ID.
func encodeDH6RemoteID(enterprise uint32, id string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, enterprise), id...)
}

// dh6ClientLink is the link address that selects a pool for a relayed message: that
// of the relay agent nearest the client which set one (RFC 8415 section 13.1).
func dh6ClientLink(chain []dh6RelayHop) netip.Addr {
	for i := len(chain) - 1; i >= 0; i-- {
		if l := chain[i].link; l.IsValid() && !l.IsUnspecified() {
			return l
		}
	}
	return netip.Addr{}
}

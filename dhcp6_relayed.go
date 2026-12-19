package main

import (
	"log/slog"
	"net/netip"
	"time"
)

// ============================================================================
// The DHCPv6 server's side of relaying: Relay-forward messages from relay agents
// (RFC 8415 sections 9 and 19.3) select a pool by the link address of the relay
// agent nearest the client, and are answered with Relay-reply messages that echo
// each agent's header and Interface-Id.
// ============================================================================

func (d *dh6Server) count(k string) {
	d.mu.Lock()
	if d.pd != nil {
		d.pd.count(k)
	}
	d.mu.Unlock()
}

// fromRelay is the handler of the shared port-547 socket of a VRF.
func (d *dh6Server) fromRelay(p dhcpPkt, vrf string) {
	if len(p.b) < 34 || p.b[0] != dh6RelayForw || p.dst.IsMulticast() {
		return
	}
	out := d.handleRelayed(p.b, p.src.Addr().Unmap().WithZone(""), p.ifindex, vrf, time.Now())
	if out == nil {
		return
	}
	if err := p.conn.send(out, netip.AddrPortFrom(p.src.Addr(), 547), p.ifindex); err != nil {
		slog.Warn("DHCPv6 send to relay agent", "agent", p.src.Addr(), "err", err)
	}
}

// relayPool is the pool for relayed requests from link in vrf: the longest
// link-address that holds it.
func (d *dh6Server) relayPool(link netip.Addr, vrf string) *dh6Pool {
	var best *dh6Pool
	bits := -1
	for _, p := range d.pools {
		if !p.cfg.relayed() || p.cfg.VRF != vrf {
			continue
		}
		la, err := netip.ParsePrefix(p.cfg.LinkAddress)
		if err == nil && la.Masked().Contains(link) && la.Bits() > bits {
			best, bits = p, la.Bits()
		}
	}
	return best
}

// handleRelayed answers a Relay-forward from src, received on ifindex in vrf: the
// Relay-reply to send back to src, or nil.
func (d *dh6Server) handleRelayed(b []byte, src netip.Addr, ifindex int, vrf string, now time.Time) []byte {
	chain, inner, err := parseDH6RelayChain(b, dh6RelayForw)
	if err != nil {
		d.count("malformed")
		return nil
	}
	m, err := parseDH6(inner)
	if err != nil {
		d.count("malformed")
		return nil
	}
	// the route to a delegated prefix goes through the agent that sent the request,
	// when it is on a connected network; otherwise the agent nearest the client
	// installs it (dhcp_relay.go)
	var peer dh6Peer
	if ifname, ok := d.env.onLink(ifindex, src); ok && src.IsValid() {
		peer = dh6Peer{src, ifname}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pd.count("relayed-received")
	pool := d.relayPool(dh6ClientLink(chain), vrf)
	if pool == nil {
		d.pd.count("no-pool")
		return nil
	}
	r := pool.handleFrom(m, now, peer)
	if r != nil && r.Type == dh6Reply && m.Type != dh6InfoRequest && m.Type != dh6Confirm {
		d.save()
	}
	d.applyRoutes()
	if r == nil {
		return nil
	}
	d.pd.count("relayed-replies")
	return encodeDH6RelayReply(chain, r.encode())
}

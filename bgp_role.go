package main

// BGP roles (RFC 9234): "neighbor X local-role ROLE [strict-mode]" says what this router
// is toward an external neighbor. The role goes in the OPEN, where the neighbor's must
// match it, and it drives the Only to Customer (OTC) attribute, which stops route leaks
// here and lets other networks notice them:
//
//	received from a customer or RS client with OTC: a leak, not used
//	received from a peer with OTC of another AS:    a leak, not used
//	received from a provider, peer or RS without:   OTC = the neighbor's AS is added
//	sent to a customer, peer or RS client without:  OTC = our AS is added
//	with OTC, toward a provider, peer or RS:        not sent
//
// Only IPv4 and IPv6 unicast routes are concerned (not labeled unicast, not VPN), and
// only external sessions: not iBGP, not confederation members. No route-map can change
// the attribute (RFC 9234 section 5). ASPA validation uses the same role (aspa.go).

import (
	"encoding/binary"
	"fmt"
	"slices"
	"time"
)

const (
	capRole      = 9
	roleMismatch = 11 // OPEN Message Error subcode
)

// The local roles, as configured (FRR's keywords) and indexed by their code on the wire.
const (
	roleProvider = "provider"
	roleRS       = "rs-server"
	roleRSClient = "rs-client"
	roleCustomer = "customer"
	rolePeer     = "peer"
)

var bgpRoles = []string{roleProvider, roleRS, roleRSClient, roleCustomer, rolePeer}

// roleOther is the role the neighbor must have.
var roleOther = map[string]string{roleProvider: roleCustomer, roleCustomer: roleProvider,
	roleRS: roleRSClient, roleRSClient: roleRS, rolePeer: rolePeer}

func roleText(code uint8) string {
	if int(code) < len(bgpRoles) {
		return bgpRoles[code]
	}
	return fmt.Sprintf("unknown (%d)", code)
}

// role is our role toward the neighbor, "" for none.
func (p *Peer) role() string {
	if p.ibgp || p.confed {
		return ""
	}
	return p.cfg.LocalRole
}

func roleCapability(role string) []uint8 {
	if i := slices.Index(bgpRoles, role); i >= 0 {
		return []uint8{uint8(i)}
	}
	return nil
}

// checkRole compares the neighbor's role with ours (RFC 9234 section 4.2).
func (s *session) checkRole(o *bgpOpenMsg) error {
	mine := s.peer.role()
	if mine == "" {
		return nil
	}
	var why string
	switch {
	case len(o.Roles) == 0 && !s.peer.cfg.LocalRoleStrict:
		return nil
	case len(o.Roles) == 0:
		why = "it announces no role and strict-mode is on"
	case len(o.Roles) > 1:
		why = "it announces several roles"
	case roleText(o.Roles[0]) != roleOther[mine]:
		why = "its role is " + roleText(o.Roles[0])
	default:
		return nil
	}
	s.peer.bgp.log.Warn("BGP role mismatch: session refused", "peer", s.peer.name(), "local_role", mine, "needs", roleOther[mine], "reason", why)
	return notif(2, roleMismatch)
}

// ---------------------------------------------------------------- Only to Customer

func appendOTC(b []byte, a *pathAttrs) []byte {
	if !a.HasOTC {
		return b
	}
	f := uint8(flagOptional | flagTransitive)
	if a.OTCPartial {
		f |= flagPartial
	}
	return appendAttr(b, f, attrOTC, binary.BigEndian.AppendUint32(nil, a.OTC))
}

func isUnicast(f afiSafi) bool { return f == famIPv4 || f == famIPv6 }

// otcMark adds the attribute to a route received without it from a provider, a peer or a
// route server. fam is the family on the wire. a is not changed.
func (s *session) otcMark(fam afiSafi, a *pathAttrs) *pathAttrs {
	switch s.peer.role() {
	case roleCustomer, rolePeer, roleRSClient:
		if !a.HasOTC && isUnicast(fam) {
			a = a.clone()
			a.OTC, a.HasOTC = s.peer.remoteAS(), true
		}
	}
	return a
}

// otcLeak reports whether a received route is a leak by its OTC attribute, and keeps it
// for "show ip bgp leaks". Caller holds mu.
func (b *BGP) otcLeak(s *session, n nlri, id uint32, a *pathAttrs, extra []byte) bool {
	leak := false
	if a.HasOTC && isUnicast(s.wireFamily(n.Fam)) {
		switch s.peer.role() {
		case roleProvider, roleRS:
			leak = true
		case rolePeer:
			leak = a.OTC != s.peer.remoteAS()
		}
	}
	k := pathKey{n, id}
	if !leak {
		delete(s.leaks, k)
		return false
	}
	if s.leaks == nil {
		s.leaks = map[pathKey]adjInRoute{}
	}
	s.leaks[k] = adjInRoute{a, extra, id}
	if now := time.Now(); now.Sub(s.leakLog) >= time.Minute {
		s.leakLog = now
		b.log.Warn("route leak refused: the Only to Customer attribute says it must not come from this neighbor", "peer", s.peer.name(),
			"local_role", s.peer.role(), "prefix", n.Prefix, "otc", a.OTC, "as_path", a.asPathString(), "refused_now", len(s.leaks))
	}
	return true
}

// otcOut applies the egress rules to a, the attributes about to be sent to s; false means
// the route must not go there.
func (b *BGP) otcOut(s *session, fam afiSafi, a *pathAttrs) bool {
	role := s.peer.role()
	if role == "" || !isUnicast(s.wireFamily(fam)) {
		return true
	}
	if a.HasOTC {
		return role == roleProvider || role == roleRS
	}
	if role == roleProvider || role == rolePeer || role == roleRS {
		a.OTC, a.HasOTC = b.openAS(s.peer), true // the AS we are to this neighbor
	}
	return true
}

// ---------------------------------------------------------------- configuration

// checkLocalRole expects a neighbor with its remote AS resolved.
func (bg *BGPConfig) checkLocalRole(w string, n NeighborConfig) error {
	if n.LocalRole == "" {
		if n.LocalRoleStrict {
			return fmt.Errorf("%s: local-role strict-mode needs a role", w)
		}
		return nil
	}
	if !slices.Contains(bgpRoles, n.LocalRole) {
		return fmt.Errorf("%s: local-role must be provider, customer, peer, rs-server or rs-client", w)
	}
	if ibgp, confed := bg.neighborKind(n); ibgp || confed || n.meshPeer() {
		return fmt.Errorf("%s: local-role needs an external neighbor (not iBGP, a confederation member or a mesh session)", w)
	}
	if n.RouteServerClient && n.LocalRole != roleRS || n.RouteServer && n.LocalRole != roleRSClient {
		return fmt.Errorf("%s: route-server-client goes with local-role rs-server, and route-server with local-role rs-client", w)
	}
	return nil
}

func (n NeighborConfig) localRoleLine() string {
	l := fmt.Sprintf("neighbor %s local-role %s", n.Address, n.LocalRole)
	if n.LocalRoleStrict {
		l += " strict-mode"
	}
	return l
}

func localRoleGrammar(nb func(func(n *NeighborConfig, t []string) error) func(b *iosB, t []string) error) *cliNode {
	help := map[string]string{roleProvider: "We are the neighbor's transit provider", roleCustomer: "We are the neighbor's customer",
		rolePeer: "We are lateral peers", roleRS: "We are a route server, the neighbor is its client", roleRSClient: "We are a client of the neighbor, a route server"}
	set := nb(func(n *NeighborConfig, t []string) error {
		n.LocalRole, n.LocalRoleStrict = t[3], len(t) > 4
		return nil
	})
	var roles []*cliNode
	for _, r := range bgpRoles {
		roles = append(roles, kw(r, help[r], kw("strict-mode", "Refuse a neighbor that does not announce its role").set(set).key(3)).set(set).key(3))
	}
	return kw("local-role", "Our role toward this neighbor (RFC 9234): prevents route leaks", roles...)
}

// ---------------------------------------------------------------- status

// BGPNeighborRole is the "role" of a neighbor in GET /api/bgp/neighbors.
type BGPNeighborRole struct {
	Local  string `json:"local,omitempty"`
	Strict bool   `json:"strict,omitempty"`
	Remote string `json:"remote,omitempty"` // announced by the neighbor
	Leaks  int    `json:"leaks,omitempty"`  // routes refused now because of their OTC attribute
}

// roleStatus is called with p.mu held.
func (p *Peer) roleStatus(leaks int) *BGPNeighborRole {
	r := BGPNeighborRole{Local: p.role(), Strict: p.cfg.LocalRoleStrict, Leaks: leaks}
	if s := p.est; s != nil && s.grRecv != nil && len(s.grRecv.Roles) > 0 {
		r.Remote = roleText(s.grRecv.Roles[0])
	}
	if r.Local == "" && r.Remote == "" {
		return nil
	}
	return &r
}

func (c *cliCtx) showNeighborRole(r *BGPNeighborRole) {
	if r == nil {
		return
	}
	mode := ""
	if r.Strict {
		mode = " (strict-mode)"
	}
	fmt.Fprintf(c.out, "  Local Role: %s%s\n  Remote Role: %s\n", orStr(r.Local, "undefined"), mode, orStr(r.Remote, "undefined"))
	if r.Leaks > 0 {
		fmt.Fprintf(c.out, "  Routes refused as leaks (Only to Customer attribute): %d\n", r.Leaks)
	}
}

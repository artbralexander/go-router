package main

// "tunnel protection ipsec profile NAME [shared]" on GRE tunnels (docs/ipsec.md): gre ip,
// gre ipv6 and gre multipoint, the last being DMVPN. What the tunnel sends stays GRE;
// IPsec protects it between the two outer addresses, in transport or tunnel mode. The
// policies are in xfrm_gre.go, the negotiation in ike_gre.go; NHRP says who the peers of a
// multipoint tunnel are and waits for their SAs (nhrp_secure.go).

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime"
	"slices"
)

// modeL2TPUDP is the "tunnel mode" of a protected vpdn-group, which is no interface.
const modeL2TPUDP = "l2tp-udp"

const (
	espTransport     = "transport"         // ask for it, take tunnel mode as well
	espTransportOnly = "transport-require" // take nothing else
)

// greProtected says whether IPsec protects this GRE tunnel.
func (g *GREConfig) greProtected() bool {
	return g != nil && g.Protection != "" && !isIPsecMode(g.Mode)
}

// protected is any tunnel that IPsec protects.
func (g *GREConfig) protected() bool {
	return g != nil && (isIPsecMode(g.Mode) || g.Protection != "")
}

// ipsecProtected are the names of all protected tunnels.
func ipsecProtected(c *Config) []string {
	var out []string
	for _, ic := range c.Interfaces {
		if ic.GRE.protected() {
			out = append(out, ic.Name)
		}
	}
	return out
}

func (g *GREConfig) keyValue() uint32 {
	if g.Key == nil {
		return 0
	}
	return *g.Key
}

// grePeer completes the connection of a protected GRE tunnel.
func (out *ikeConnConf) greTunnel(c *Config, ic InterfaceConf) error {
	g := ic.GRE
	src, err := g.resolveSource(c.Interfaces)
	if err != nil {
		return err
	}
	out.GRE, out.IfID, out.Source, out.Keys = true, 0, src, []uint32{g.keyValue()}
	out.V4, out.V6 = !g.mode().outer6, g.mode().outer6
	if g.Mode == modeL2TPUDP { // a vpdn-group: clients (LNS), or one server (LAC)
		out.Port, out.Dynamic = l2tpPort, g.Destination == ""
		return nil
	}
	if out.Dynamic = g.mode().multipoint; out.Dynamic {
		out.Remote = netip.Addr{}
	}
	return nil
}

// greRing is a keyring for peers that are not known yet.
func greRing(ring IKEKeyring, k IKEProfile) ([]ikeRingKey, error) {
	out := []ikeRingKey{}
	for _, p := range ring.Peers {
		r := ikeRingKey{Name: p.Name}
		var err error
		if p.Address != "" {
			r.Net, err = ikePeerPrefix(p.Address)
		} else if p.Identity != "" {
			r.ID, err = parseIKEIdent(p.Identity, true)
		} else {
			continue // matches nobody, as with one destination
		}
		get := func(auth, own string) (b secretBytes) {
			if auth == ikeAuthPSK && err == nil {
				if b, err = ikeKeyBytes(orStr(own, p.Key)); err != nil {
					err = fmt.Errorf("peer %s: %w", p.Name, err)
				}
			}
			return b
		}
		r.Local, r.Remote = get(k.AuthLocal, p.KeyLocal), get(k.AuthRemote, p.KeyRemote)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, errors.New("it has no peer with an address or an identity")
	}
	return out, nil
}

// mergeShared makes one connection of the tunnels that share a profile between the same
// addresses ("tunnel protection ipsec profile NAME shared").
func mergeShared(list []ikeConnConf, profile map[string]string) []ikeConnConf {
	var out []ikeConnConf
	for _, x := range list {
		i := slices.IndexFunc(out, func(o ikeConnConf) bool {
			return x.GRE && o.GRE && x.Port == o.Port && o.VRF == x.VRF && o.Source == x.Source && o.Remote == x.Remote && profile[o.Name] == profile[x.Name]
		})
		if i < 0 {
			out = append(out, x)
			continue
		}
		o := &out[i]
		o.Also, o.Keys, o.Disabled = append(o.Also, x.Name), append(o.Keys, x.Keys...), o.Disabled && x.Disabled
	}
	return out
}

// validateGREProtection checks what a protected GRE tunnel needs beyond its profile.
func validateGREProtection(c *Config, ic InterfaceConf) error {
	g := ic.GRE
	bad := func(format string, a ...any) error {
		return fmt.Errorf("interface "+ic.Name+": tunnel protection: "+format, a...)
	}
	src, err := g.resolveSource(c.Interfaces)
	switch {
	case g.Mode != "" && g.Mode != "gre-ipv6" && g.Mode != "gre-multipoint":
		return bad("tunnel mode %s cannot be protected: gre ip, gre ipv6, gre multipoint, ipsec ipv4 and ipsec ipv6 can", g.mode().words)
	case err != nil:
		return bad("%w", err)
	case g.hostDestination():
		return bad("a tunnel destination given as a host name cannot be protected: give its address")
	case g.Keepalive != nil:
		return bad("remove \"keepalive\": the IKEv2 profile's dpd notices a dead peer")
	}
	if a, err := netip.ParseAddr(g.Destination); err == nil && a.IsLinkLocalUnicast() {
		return bad("the tunnel destination cannot be a link-local address")
	}
	// The policies know addresses and the GRE key, not the transport VRF. Over IPv6 they
	// do not know the key of what comes in either (greDirSelector).
	outer6 := g.mode().outer6
	apart := "different tunnel keys"
	if outer6 {
		apart = "different addresses"
	}
	for _, o := range c.Interfaces {
		og := o.GRE
		if o.Name == ic.Name || og == nil || og.mode().proto != "47" || og.mode().outer6 != outer6 || !outer6 && og.keyValue() != g.keyValue() {
			continue
		}
		osrc, err := og.resolveSource(c.Interfaces)
		if err != nil || osrc != src || !g.mode().multipoint && og.Destination != g.Destination && !og.mode().multipoint {
			continue
		}
		switch {
		case !og.greProtected() && (g.mode().multipoint || og.Destination == g.Destination):
			return bad("interface %s has the same source and is not protected: give the two %s", o.Name, apart)
		case og.greProtected() && og.VRF != g.VRF:
			return bad("interface %s has the same source and key in another transport VRF, and the kernel's IPsec policies cannot tell the two apart: give them %s", o.Name, apart)
		}
	}
	return nil
}

// greRoom is what GRE itself takes from an inner packet.
func (g *GREConfig) greRoom() int {
	n := g.mode().overhead
	if g.Key != nil {
		n += 4
	}
	return n
}

// protectedMTU is the MTU of a protected GRE tunnel without a configured one, for an outer
// interface of 1500 bytes; the runner lowers it when that has less.
func protectedMTU(c *Config, ic InterfaceConf) (int, error) {
	x, err := ipsecConn(c, ic, 0)
	if err != nil {
		return 0, err
	}
	return ipsecMTU(ipsecOuterMTU, x.V6, x.ESP) - ic.GRE.greRoom(), nil
}

// ---------------------------------------------------------------- the tunnel's unit

func (g *GREConfig) shield() ipsecShield {
	s := ipsecShield{Key: g.keyValue()}
	s.Local, _ = netip.ParseAddr(g.Source)
	if !g.mode().multipoint {
		s.Remote, _ = netip.ParseAddr(g.Destination)
	}
	return s
}

// ipsecShieldOp writes a shield to the kernel; tests replace it.
var ipsecShieldOp = func(s ipsecShield, add bool) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	return ipsecSetShield(s, add)
}

// unitSpec is the part of the configuration for which the tunnel's device is made anew:
// that it is protected, not by which profile.
func (g GREConfig) unitSpec() GREConfig {
	if g.greProtected() {
		g.Protection = "yes"
	}
	g.ProtectionShared = false
	if g.Mode == modeMPLSTE { // the LSP changes in place (te_head.go)
		return GREConfig{Mode: g.Mode, MTU: g.MTU}
	}
	return g
}

// startGREProtection makes sure that nothing leaves a protected tunnel in clear, before
// its device exists; g is as created. The function it returns undoes it, and must run
// after the device is gone.
func (r *Router) startGREProtection(c *Config, ic InterfaceConf, g *GREConfig) (func(), error) {
	if !g.greProtected() {
		return func() {}, nil
	}
	if g.MTU == 0 {
		mtu, err := protectedMTU(c, ic)
		if err != nil {
			return nil, err
		}
		g.MTU = mtu
	}
	s := g.shield()
	if err := ipsecShieldOp(s, true); err != nil {
		_ = ipsecShieldOp(s, false)
		return nil, fmt.Errorf("the policy that keeps the tunnel closed: %w", err)
	}
	return func() {
		if err := ipsecShieldOp(s, false); err != nil {
			slog.Warn("ipsec: shield not removed", "gre", s.String(), "err", err)
		}
	}, nil
}

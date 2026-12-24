package main

// DS-Lite, the customer side (B4, RFC 6333): "tunnel mode ds-lite". IPv4 travels in IPv6
// to the provider's AFTR, which does the NAT. A Linux ip6tnl device that takes IPv4 only
// and adds no destination options header, which AFTRs do not expect. The AFTR is an
// address, a name, or "dhcp": the name in DHCPv6 option 64 (RFC 6334). v6access.go runs
// it.

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// aftrFromDHCP is the "tunnel destination" that DHCPv6 option 64 fills in.
const aftrFromDHCP = "dhcp"

func (g *GREConfig) validateDSLite(sourceIsAddr bool) error {
	switch d := g.Destination; {
	case d == "":
		return errors.New("tunnel mode ds-lite needs a tunnel destination: the AFTR's address or name, or dhcp")
	case d == aftrFromDHCP:
		if sourceIsAddr {
			return errors.New("tunnel destination dhcp needs an interface as the tunnel source: its DHCPv6 server names the AFTR")
		}
	case g.hostDestination():
		if !validDNSName(d) {
			return fmt.Errorf("tunnel destination %q is neither an address nor a host name", d)
		}
	default:
		if a, _ := netip.ParseAddr(d); !usableAFTR(a) || d == g.Source {
			return fmt.Errorf("tunnel destination %s: the AFTR has a global IPv6 address of its own", d)
		}
	}
	return nil
}

func usableAFTR(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == "" && a.IsGlobalUnicast()
}

// parseAFTRName reads option 64: one uncompressed domain name.
func parseAFTRName(b []byte) (string, bool) {
	if len(b) < 4 || len(b) > 255 {
		return "", false
	}
	var labels []string
	for {
		n := int(b[0])
		if n == 0 {
			break
		}
		if n > 63 || len(b) < n+2 {
			return "", false
		}
		labels = append(labels, string(b[1:n+1]))
		b = b[n+1:]
	}
	name := strings.ToLower(strings.Join(labels, "."))
	return name, len(b) == 1 && validDNSName(name)
}

// aftrName is the name to resolve for the AFTR, and where it is from; "" for an address.
func (t *accessTunnel) aftrName(g *GREConfig) (name, from string) {
	switch {
	case g.Destination == aftrFromDHCP:
		n, _ := parseAFTRName(t.env.option(t.env.uplink(g.Source), o6AFTR))
		return n, "DHCPv6"
	case g.hostDestination():
		return strings.TrimSuffix(g.Destination, "."), "configuration"
	}
	return "", "configuration"
}

// dsPlan is what the device should have; Problem says why there is no tunnel.
type dsPlan struct {
	Local, Remote netip.Addr
	MTU           int
	Problem       string
}

// planDSLite chooses the ends; cur is the address in use, kept while the uplink has it.
func planDSLite(g *GREConfig, up accessUplink, aftr netip.Addr, name string, cur netip.Addr) dsPlan {
	p := dsPlan{Remote: aftr, MTU: g.MTU}
	switch {
	case !up.Up:
		p.Problem = "the uplink " + up.Name + " is down"
		return p
	case !aftr.IsValid() && name != "":
		p.Problem = "the AFTR's name " + name + " is not resolved yet"
		return p
	case !aftr.IsValid():
		p.Problem = "the DHCPv6 server on " + up.Name + " has not named an AFTR (option 64)"
		return p
	}
	if a, err := netip.ParseAddr(g.Source); err == nil {
		p.Local = a
	} else if slices.ContainsFunc(up.Addrs, func(p netip.Prefix) bool { return p.Addr() == cur }) {
		p.Local = cur
	} else if len(up.Addrs) > 0 {
		p.Local = up.Addrs[0].Addr()
	} else {
		p.Problem = "the tunnel source " + g.Source + " has no global IPv6 address yet"
		return p
	}
	if p.Local == p.Remote {
		p.Problem = "the AFTR has the router's own address " + aftr.String()
	}
	if p.MTU == 0 {
		p.MTU = max(up.MTU-40, 1240)
	}
	return p
}

func (t *accessTunnel) stepDSLite(ic InterfaceConf, up accessUplink) string {
	g := ic.GRE
	name, from := t.aftrName(g)
	aftr := t.resolved[name]
	if name == "" {
		aftr, _ = netip.ParseAddr(g.Destination)
	}
	if g.MTU == 0 && ic.MTU != 0 {
		c := *g
		c.MTU, g = ic.MTU, &c
	}
	p := planDSLite(g, up, aftr, name, t.curDS.Local)
	t.st.LearnedFrom, t.st.RemoteName = from, name
	t.st.Local, t.st.Remote, t.st.MTU = "", "", 0
	if p.Problem != "" {
		return p.Problem
	}
	if p != t.curDS {
		args := []string{"link", "set", "dev", t.name, "mtu", strconv.Itoa(p.MTU), "type", "ip6tnl", "local", p.Local.String(), "remote", p.Remote.String()}
		if err := t.ops.ip(args...); err != nil {
			t.curDS = dsPlan{}
			return err.Error()
		}
		t.curDS = p
		t.log.Info("DS-Lite", "b4", p.Local, "aftr", p.Remote, "name", name, "mtu", p.MTU)
	}
	t.st.Local, t.st.Remote, t.st.MTU = p.Local.String(), p.Remote.String(), p.MTU
	return ""
}

// createDSLite makes the device, down and with ends that lead nowhere until the runner
// knows the real ones.
func (g *GREConfig) createDSLite(name string, run l2Runner) error {
	args := []string{"add", "name", name, "type", "ip6tnl", "mode", "ipip6", "local", "100::2", "remote", unresolvedRemote(true), "encaplimit", "none"}
	if g.VRF != "" {
		args = append(args, "dev", g.VRF)
	}
	if g.TTL != 0 {
		args = append(args, "hoplimit", strconv.Itoa(g.TTL))
	}
	if g.TOS != 0 {
		args = append(args, "tclass", fmt.Sprintf("0x%02x", g.TOS))
	}
	if err := greLink(run, args...); err != nil {
		return err
	}
	if err := greLink(run, "set", "dev", name, "alias", greAlias); err != nil {
		_ = greLink(run, "delete", "dev", name)
		return err
	}
	return nil
}

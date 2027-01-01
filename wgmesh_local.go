package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Only the public summary crosses the API boundary. A successful check means
// we can encode a signed advertisement, not that a tunnel is up.
type wgLocalStatus struct {
	State       string
	SiteID      string
	Role        string
	Port        int
	Fingerprint string
	Endpoints   []string
	Reasons     []string
	Overlays    []wgOverlayStatus
	Enrollment  *wgEnrollStatus `json:",omitempty"` // of the running mesh (wgmesh_enroll_mesh.go)
	Renewal     *wgRenewStatus  `json:",omitempty"` // of our certificate (wgmesh_renew.go)
	Issuer      *wgIssuerStatus `json:",omitempty"`
	Lists       []wgListStatus  `json:",omitempty"` // revocation lists in force (wgmesh_crl.go)
	Warnings    []string        `json:",omitempty"`
	incomplete  bool            // the configuration lacks something: no attempt can succeed
}

type wgOverlayStatus struct {
	Name    string
	Port    int
	Reasons []string
}

func meshInterfaceAddresses(name string) []netip.Addr {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, err := i.Addrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}

func localMeshStatus(c *Config, keys *keyStore, now time.Time, lookup func(string) []netip.Addr) wgLocalStatus {
	st, _ := prepareMesh(c, keys, now, lookup)
	return st
}
func prepareMesh(c *Config, keys *keyStore, now time.Time, lookup func(string) []netip.Addr) (wgLocalStatus, *wgSiteAdvert) {
	if shared, err := sharedMesh(c, keys, now); err != nil {
		return wgLocalStatus{State: "disabled", Reasons: []string{"shared-secret: " + err.Error()}}, nil
	} else {
		c = shared
	}
	reasons, inactive := c.wgMeshInactive()
	st := wgLocalStatus{State: "disabled", Reasons: reasons}
	m := c.WGMesh
	var entries []wgVRFEntry
	for _, v := range c.VRFs {
		w := v.WG
		if w == nil {
			continue
		}
		row := wgOverlayStatus{Name: v.Name, Port: w.ListenPort, Reasons: inactive[v.Name]}
		rts, err := parseRTs(v.RouteTargets, v.ExportRT)
		if err != nil || len(rts) == 0 {
			row.Reasons = append(row.Reasons, "no valid export route target")
		}
		if len(row.Reasons) == 0 {
			prefix, _ := netip.ParsePrefix(w.TunnelAddress)
			if w.Unnumbered != "" && lookup != nil {
				addrs := lookup(w.Unnumbered)
				if strings.EqualFold(w.Unnumbered, "Loopback0") && len(addrs) == 0 && m != nil {
					if id, err := netip.ParseAddr(m.SiteID); err == nil {
						addrs = []netip.Addr{id}
					}
				}
				for _, addr := range addrs {
					if addr.IsGlobalUnicast() && (!prefix.IsValid() || addr.Less(prefix.Addr())) {
						prefix = netip.PrefixFrom(addr, addr.BitLen())
					}
				}
			}
			for _, rt := range rts {
				entries = append(entries, wgVRFEntry{RT: rt, Port: uint16(w.ListenPort), TunnelAddr: prefix})
			}
		}
		st.Overlays = append(st.Overlays, row)
	}
	if m == nil {
		return st, nil
	}
	st.State, st.SiteID, st.Role, st.Port = "idle", m.SiteID, m.role(), m.listenPort()
	if c.BGP == nil {
		st.Reasons = append(st.Reasons, "no BGP instance")
	}
	if len(m.TrustRoots) == 0 {
		st.Reasons = append(st.Reasons, "no trust root-key")
	}
	if len(m.Endpoints) == 0 {
		st.Reasons = append(st.Reasons, "no advertised endpoint")
	}
	if len(st.Reasons) > 0 {
		st.incomplete = true
		return st, nil
	}
	var addresses []netip.Addr
	for _, ep := range m.Endpoints {
		if ep.Address == "" && ep.Mode != wgEndpointModeNAT {
			addresses = lookup(m.SourceInterface)
			break
		}
	}
	if m.Relay != nil && c.wgRelayProblem() != "" {
		cp := *m
		cp.Relay, m = nil, &cp // nobody is sent to a port that is not open
	}
	advert, err := m.localAdvert(keys, c.BGP.ASN, entries, addresses, now)
	if err != nil {
		st.Reasons = append(st.Reasons, err.Error())
		return st, nil
	}
	st.State = "prepared"
	st.Fingerprint = keyFingerprint(advert.PublicKey[:])
	for _, ep := range advert.Endpoints {
		if ep.Flags == wgEPNAT {
			st.Endpoints = append(st.Endpoints, "behind NAT")
			continue
		}
		st.Endpoints = append(st.Endpoints, netip.AddrPortFrom(ep.Addr, ep.Port).String())
	}
	return st, advert
}

// localAdvert prepares the initial key epoch for a site. Verify our own
// advertisement with the same certificate and RT checks used by receivers.
func (m *WGMeshConfig) localAdvert(keys *keyStore, asn uint32, entries []wgVRFEntry, addresses []netip.Addr, now time.Time) (*wgSiteAdvert, error) {
	id, err := netip.ParseAddr(m.SiteID)
	if err != nil || id.Zone() != "" || !id.IsGlobalUnicast() || id.Is4In6() {
		return nil, fmt.Errorf("invalid unicast site ID")
	}
	s := &wgSiteAdvert{SiteID: id, Port: uint16(m.listenPort()), Epoch: 1, VRFs: entries, Direct: m.DirectPeering.offer(), Relay: m.relayOffer()}
	for _, ep := range m.Endpoints {
		if ep.Mode == wgEndpointModeNAT {
			s.Endpoints = append(s.Endpoints, wgEndpoint{Flags: wgEPNAT, LocalPort: s.Port, Seq: uint64(now.UnixMilli())})
			continue
		}
		addr, _ := netip.ParseAddr(ep.Address)
		if ep.Address == "" {
			for _, a := range addresses {
				if a.IsGlobalUnicast() && a.Zone() == "" && !a.Is4In6() && a.Is4() == (ep.Family == "ipv4") && (!addr.IsValid() || a.Less(addr)) {
					addr = a
				}
			}
		}
		if !addr.IsGlobalUnicast() || addr.Zone() != "" || addr.Is4In6() {
			continue
		}
		flags := uint8(wgEPStatic)
		if ep.Mode == wgEndpointModeDynamic {
			flags = wgEPDynamic
		}
		s.Endpoints = append(s.Endpoints, wgEndpoint{Flags: flags, Addr: addr, LocalPort: s.Port, Port: s.Port, Seq: uint64(now.UnixMilli())})
	}
	if len(s.Endpoints) == 0 {
		return nil, fmt.Errorf("no usable endpoint address")
	}
	priv, err := keys.wireguardKey(m.IdentityKey)
	if err != nil {
		return nil, fmt.Errorf("cannot load WireGuard identity")
	}
	s.PublicKey, err = wgPublicKey(priv)
	if err != nil {
		return nil, fmt.Errorf("cannot derive WireGuard public key")
	}
	sign, err := keys.signingKey(m.SigningKey)
	if err != nil {
		return nil, fmt.Errorf("cannot load signing key")
	}
	trust := m.trustFor(keys)
	s.Cert, err = keys.siteCertificate(m.Certificate, &trust, now)
	if err != nil {
		return nil, fmt.Errorf("cannot load site certificate")
	}
	if m.NextIdentityKey != "" {
		// Announce the key we will switch to. NextKeyEpoch is set with the epoch, once
		// that is known (wgWorker.sequence).
		next, err := keys.wireguardKey(m.NextIdentityKey)
		if err != nil {
			return nil, fmt.Errorf("cannot load the next WireGuard key")
		}
		nk, err := wgPublicKey(next)
		if err != nil || nk == s.PublicKey {
			return nil, fmt.Errorf("the next WireGuard key is unusable")
		}
		s.NextKey = &nk
		if s.NextCert, err = keys.siteCertificate(m.NextCertificate, &trust, now); err != nil {
			return nil, fmt.Errorf("cannot load the next certificate")
		}
	}
	s.sign(sign, m.tunnelType())
	cert, err := trust.acceptSite(s, m.tunnelType(), now)
	if err != nil {
		return nil, err
	}
	if (cert.Role == certRoleAnchor) != (m.role() == wgRoleAnchor) {
		return nil, fmt.Errorf("certificate role does not match %s", m.role())
	}
	if err := cert.checkASN(asn); err != nil {
		return nil, err
	}
	if _, err := s.attr(m.tunnelType(), m.containerCode()); err != nil {
		return nil, err
	}
	return s, nil
}

func (c *cliCtx) showWGMesh() error {
	var st wgLocalStatus
	if err := c.get("/api/wgmesh/status", &st); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "WireGuard mesh local advertisement: %s\n", st.State)
	if st.Port != 0 {
		fmt.Fprintf(c.out, "  Site %s (%s), control port %d\n", st.SiteID, st.Role, st.Port)
	}
	if st.Fingerprint != "" {
		fmt.Fprintf(c.out, "  Key fingerprint %s\n  Endpoints %s\n", st.Fingerprint, strings.Join(st.Endpoints, ", "))
	}
	for _, reason := range st.Reasons {
		fmt.Fprintf(c.out, "  %s\n", reason)
	}
	for _, row := range st.Overlays {
		msg := "configured"
		if len(row.Reasons) > 0 {
			msg = strings.Join(row.Reasons, ", ")
		}
		fmt.Fprintf(c.out, "  VRF %s, port %d: %s\n", row.Name, row.Port, msg)
	}
	c.showWGCertificate(st.Renewal, st.Issuer)
	c.showWGLists(st.Lists)
	c.showWGEnrollment(st.Enrollment, st.Warnings)
	return nil
}

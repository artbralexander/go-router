package main

// Exec commands of IPsec: "show crypto ikev2 sa", "show crypto ipsec sa", "show crypto
// session" and "clear crypto ..." (GET /api/crypto/ipsec, POST /api/crypto/ipsec/clear).

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

func (c *cliCtx) ipsecStatus(iface string) (IPsecStatus, error) {
	var st IPsecStatus
	if err := c.get("/api/crypto/ipsec", &st); err != nil {
		return st, err
	}
	if st.Problem != "" {
		fmt.Fprintf(c.out, "%% IPsec is not running: %s\n", st.Problem)
	}
	if iface != "" {
		var keep []IPsecTunnelStatus
		for _, t := range st.Tunnels {
			if t.Name == linuxName(iface) || slices.Contains(t.MapIfaces, linuxName(iface)) || slices.Contains(t.Shared, linuxName(iface)) {
				keep = append(keep, t)
			}
		}
		if st.Tunnels = keep; keep == nil {
			fmt.Fprintf(c.out, "%% %s is not an IPsec tunnel and has no crypto map\n", iface)
		}
	} else if len(st.Tunnels) == 0 && st.Problem == "" {
		fmt.Fprintln(c.out, "No IPsec tunnels are configured")
	}
	return st, nil
}

// span is a duration from now to t, as the show commands print lifetimes.
func (c *cliCtx) span(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Sub(c.now()).Round(time.Second).String()
}

func (c *cliCtx) since(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return c.now().Sub(t).Round(time.Second).String()
}

func ipsecVRFs(t IPsecTunnelStatus) string {
	return orStr(t.FVRF, "none") + "/" + orStr(t.IVRF, "none")
}

func (c *cliCtx) showIKESAs(detail bool) error {
	st, err := c.ipsecStatus("")
	if err != nil || len(st.Tunnels) == 0 {
		return err
	}
	if !detail {
		w := c.tab()
		fmt.Fprintln(w, "Interface\tLocal\tRemote\tfvrf/ivrf\tStatus\tRole\tEncr/Hash/DH\tAge")
		n := 0
		for _, t := range st.Tunnels {
			for _, s := range t.IKE {
				n++
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", displayName(t.Name, c.cisco), s.Local, s.Remote, ipsecVRFs(t), s.State, ikeRole(s), orStr(s.Suite, "-"), c.since(s.Created))
			}
		}
		if err := w.Flush(); err != nil {
			return err
		}
		if n == 0 {
			fmt.Fprintln(c.out, "No IKE SAs (\"show crypto session\" says why)")
		}
		return nil
	}
	for _, t := range st.Tunnels {
		for _, s := range t.IKE {
			fmt.Fprintf(c.out, "%s: %s to %s, %s\n", displayName(t.Name, c.cisco), s.Local, s.Remote, s.State)
			fmt.Fprintf(c.out, "  fvrf/ivrf: %s, role: %s\n", ipsecVRFs(t), ikeRole(s))
			fmt.Fprintf(c.out, "  Suite: %s\n", orStr(s.Suite, "not negotiated yet"))
			fmt.Fprintf(c.out, "  Local spi: %s, remote spi: %s\n", s.SPILocal, s.SPIRemote)
			if s.RemoteID != "" {
				fmt.Fprintf(c.out, "  Remote identity: %s, authenticated by: %s\n  Local authentication: %s\n", s.RemoteID, orStr(s.RemoteAuth, "-"), orStr(s.LocalAuth, "-"))
			}
			fmt.Fprintf(c.out, "  NAT: %s, fragmentation: %s\n", orStr(s.NAT, "none detected"), yesNo(s.Fragments))
			if s.Mobike {
				testing := ""
				if s.Testing != "" {
					testing = ", testing " + s.Testing
				}
				fmt.Fprintf(c.out, "  MOBIKE: in use, changes of address: %d%s\n", s.Moves, testing)
			}
			fmt.Fprintf(c.out, "  Age: %s, rekey in: %s, expires in: %s, peer last heard: %s ago\n", c.since(s.Created), c.span(s.Rekey), c.span(s.Expires), c.since(s.Heard))
		}
	}
	x := st.Stats
	fmt.Fprintf(c.out, "IKE packets dropped: %d from unknown peers, %d malformed, %d failed the integrity check, %d with too many attempts open\n",
		x.Unknown, x.Malformed, x.BadICV, x.HalfOpenDrops)
	fmt.Fprintf(c.out, "Cookies sent: %d, authentication failures: %d\n", x.Cookies, x.AuthFailed)
	if len(st.Listeners) > 0 {
		fmt.Fprintf(c.out, "Listening on UDP 500 and 4500 in: %s\n", svcListenText(st.Listeners))
	}
	return nil
}

func ikeRole(s IKESAStatus) string {
	if s.Initiator {
		return "initiator"
	}
	return "responder"
}

func (c *cliCtx) showIPsecSAs(iface string) error {
	st, err := c.ipsecStatus(iface)
	if err != nil {
		return err
	}
	for _, t := range st.Tunnels {
		if t.Map != "" {
			fmt.Fprintf(c.out, "interface: %s\n    Crypto map tag: %s, local addr %s\n", strings.Join(c.names(t.MapIfaces), ", "), t.Map, orStr(t.Local, "none"))
		} else {
			fmt.Fprintf(c.out, "interface: %s\n", displayName(t.Name, c.cisco))
		}
		fmt.Fprintf(c.out, "  profile: %s, fvrf/ivrf: %s, state: %s\n", t.Profile, ipsecVRFs(t), t.State)
		fmt.Fprintf(c.out, "  local crypto endpt.: %s, remote crypto endpt.: %s\n", orStr(t.Local, "-"), t.Remote)
		if len(t.Assigned) > 0 {
			fmt.Fprintf(c.out, "  user: %s, assigned: %s\n", orStr(t.User, "-"), strings.Join(t.Assigned, " "))
		}
		if t.Map != "" {
			// each SA says what it protects
		} else if t.Protects == "remote access" {
			fmt.Fprintf(c.out, "  clients of remote access, ip mtu %d, interface id %#x\n", t.MTU, t.IfID)
		} else if t.Protects == "L2TP" { // a vpdn-group, no interface
			fmt.Fprintf(c.out, "  protects: L2TP (vpdn-group)\n")
		} else if t.Protects != "" {
			fmt.Fprintf(c.out, "  protects: %s%s, ip mtu %d\n", t.Protects, c.greShared(t), t.MTU)
		} else {
			fmt.Fprintf(c.out, "  ip mtu %d, interface id %#x\n", t.MTU, t.IfID)
		}
		if t.Host != "" {
			fmt.Fprintf(c.out, "  the peer is behind a NAT, its GRE address: %s\n", t.Host)
		}
		n := 0
		for _, s := range t.IKE {
			for _, ch := range s.Children {
				n++
				state := "ACTIVE"
				switch {
				case ch.Replaced:
					state = "REPLACED"
				case ch.SPIOut == 0:
					state = "INBOUND ONLY"
				}
				replay := "replay detection off"
				if ch.Replay > 0 {
					replay = fmt.Sprintf("replay window %d", ch.Replay)
				}
				if ch.LocalIdent != "" {
					fmt.Fprintf(c.out, "    local  ident (addr/mask/prot/port): (%s)\n    remote ident (addr/mask/prot/port): (%s)\n    entry %d\n", ch.LocalIdent, ch.RemoteIdent, ch.Entry)
				}
				fmt.Fprintf(c.out, "    %s, %s, %s mode, carries %s, %s, status %s\n", ch.Suite, ch.Encap, orStr(ch.Mode, "tunnel"), ch.Carries, replay, state)
				fmt.Fprintf(c.out, "      #pkts encaps: %d (%d bytes), #pkts decaps: %d (%d bytes)\n", ch.OutPackets, ch.OutBytes, ch.InPackets, ch.InBytes)
				out := "none"
				if ch.SPIOut != 0 {
					out = fmt.Sprintf("0x%08X", ch.SPIOut)
				}
				fmt.Fprintf(c.out, "      inbound spi: 0x%08X, outbound spi: %s\n", ch.SPIIn, out)
				fmt.Fprintf(c.out, "      age %s, rekey in %s, expires in %s\n", c.since(ch.Created), c.span(ch.Rekey), c.span(ch.Expires))
			}
		}
		if t.Map != "" {
			if n == 0 {
				fmt.Fprintln(c.out, "    no SAs: they are negotiated when traffic needs them, until then it is dropped")
			}
			continue
		}
		if t.State == "LISTENING" {
			if t.Protects == "remote access" {
				fmt.Fprintln(c.out, "    waits for clients")
				continue
			}
			fmt.Fprintln(c.out, "    waits for peers; GRE without encryption is dropped in both directions")
		} else if n == 0 {
			fmt.Fprintln(c.out, "    no SAs: what is routed into the tunnel is dropped")
		}
	}
	return nil
}

func (c *cliCtx) greShared(t IPsecTunnelStatus) string {
	if len(t.Shared) == 0 {
		return ""
	}
	return ", shared with " + strings.Join(c.names(t.Shared), ", ")
}

func (c *cliCtx) names(list []string) (out []string) {
	for _, n := range list {
		out = append(out, displayName(n, c.cisco))
	}
	return out
}

func (c *cliCtx) showCryptoSession() error {
	st, err := c.ipsecStatus("")
	if err != nil {
		return err
	}
	for _, t := range st.Tunnels {
		if t.Map != "" {
			fmt.Fprintf(c.out, "Interface: %s\nCrypto map: %s\n", strings.Join(c.names(t.MapIfaces), ", "), t.Map)
		} else {
			fmt.Fprintf(c.out, "Interface: %s\n", displayName(t.Name, c.cisco))
		}
		fmt.Fprintf(c.out, "Profile: %s\n", t.Profile)
		if t.Up {
			fmt.Fprintf(c.out, "Session status: %s\nUptime: %s\n", t.State, c.since(t.Since))
		} else {
			fmt.Fprintf(c.out, "Session status: %s\n", t.State)
		}
		fmt.Fprintf(c.out, "Peer: %s, fvrf/ivrf: %s\n", t.Remote, ipsecVRFs(t))
		if len(t.Assigned) > 0 {
			fmt.Fprintf(c.out, "User: %s, assigned address: %s\n", orStr(t.User, "-"), strings.Join(t.Assigned, " "))
		}
		if !t.Until.IsZero() {
			fmt.Fprintf(c.out, "Session ends in: %s\n", c.span(t.Until))
		}
		if t.Idle != 0 {
			fmt.Fprintf(c.out, "Idle timeout: %d s\n", t.Idle)
		}
		if t.Session != "" {
			fmt.Fprintf(c.out, "Accounting session: %s\n", t.Session)
		}
		for _, s := range t.IKE {
			if s.RemoteID != "" {
				fmt.Fprintf(c.out, "  Phase1_id: %s\n", s.RemoteID)
			}
			var in, out uint64
			for _, ch := range s.Children {
				in, out = in+ch.InPackets, out+ch.OutPackets
			}
			fmt.Fprintf(c.out, "  IKEv2 SA: local %s remote %s %s, %d IPsec SAs, packets in %d out %d\n", s.Local, s.Remote, s.State, len(s.Children), in, out)
		}
		if t.Error != "" {
			fmt.Fprintf(c.out, "  Last error: %s (%s ago)\n", t.Error, c.since(t.ErrorAt))
		}
		fmt.Fprintln(c.out)
	}
	if a := st.Accounting; a != nil {
		fmt.Fprintf(c.out, "Accounting records: %d sent, %d waiting, %d lost\n", a.Sent, a.Waiting, a.Lost)
	}
	return nil
}

func ipsecShowNodes() []*cliNode {
	return []*cliNode{
		kw("ikev2", "Internet Key Exchange version 2",
			kw("sa", "IKE security associations",
				kw("detailed", "Identities, NAT, lifetimes and counters").do(func(c *cliCtx, _ []string) error { return c.showIKESAs(true) }),
			).do(func(c *cliCtx, _ []string) error { return c.showIKESAs(false) })),
		kw("ipsec", "IPsec",
			kw("sa", "IPsec (ESP) security associations",
				kw("interface", "Of one tunnel", interfaceParam("Tunnel interface").do(func(c *cliCtx, a []string) error { return c.showIPsecSAs(a[0]) })),
			).do(func(c *cliCtx, _ []string) error { return c.showIPsecSAs("") })),
		kw("session", "State of every protected tunnel, with the last error").do(func(c *cliCtx, _ []string) error { return c.showCryptoSession() }),
	}
}

func ipsecClearNode() *cliNode {
	do := func(what string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			q := url.Values{"what": {what}}
			if len(a) > 0 {
				q.Set("interface", linuxName(a[0]))
			}
			return c.post("/api/crypto/ipsec/clear?" + q.Encode())
		}
	}
	one := func(what string) *cliNode {
		return kw("interface", "Of one tunnel", interfaceParam("Tunnel interface").do(do(what)))
	}
	return kw("crypto", "IPsec sessions", gkmClearNode(), // cli_gkm.go
		kw("pki", "Public Key Infrastructure", kw("crls", "Forget CRLs and OCSP answers; they are fetched again when needed").do(func(c *cliCtx, _ []string) error {
			return c.post("/api/pki/crls/clear")
		})),
		kw("ikev2", "IKEv2", kw("sa", "Delete the IKE SAs with their IPsec SAs; they are negotiated again", one("ike")).do(do("ike"))),
		kw("sa", "Delete the IPsec SAs; new ones are negotiated", append(cryptoMapClearNodes(), one("sa"))...).do(do("sa")),
		kw("session", "The same as clear crypto ikev2 sa", one("ike"),
			kw("username", "Disconnect a VPN client", param("WORD", "User name, or IKE identity without one").do(func(c *cliCtx, a []string) error {
				return c.post("/api/crypto/ipsec/clear?" + url.Values{"user": {a[0]}}.Encode())
			}))).do(do("ike")))
}

// ikeDescribe lists the payloads of a message for "debug crypto ikev2": types and
// notifications, never contents.
func ikeDescribe(ps []ikePayload) string {
	names := map[uint8]string{ikePSA: "SA", ikePKE: "KE", ikePIDi: "IDi", ikePIDr: "IDr", ikePCert: "CERT", ikePCertReq: "CERTREQ", ikePAuth: "AUTH",
		ikePNonce: "NONCE", ikePIDg: "IDg", ikePGSA: "GSA", ikePKD: "KD", ikePDelete: "DELETE", ikePVendor: "VENDOR", ikePTSi: "TSi", ikePTSr: "TSr", ikePCP: "CP", ikePEAP: "EAP"}
	var out []string
	for _, p := range ps {
		n := names[p.Type]
		if p.Type == ikePNotify && len(p.Body) >= 4 {
			n = "N(" + ikeNotifyName(uint16(p.Body[2])<<8|uint16(p.Body[3])) + ")"
		} else if n == "" {
			n = fmt.Sprintf("payload-%d", p.Type)
		}
		out = append(out, n)
	}
	return strings.Join(out, " ")
}

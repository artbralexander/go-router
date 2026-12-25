package main

// "show crypto gkm" (GET /api/crypto/gkm), "clear crypto gkm" and "crypto gkm ks rekey".

import (
	"fmt"
	"net/url"
	"time"
)

func (c *cliCtx) showGKM(group string, servers, members, detail bool) error {
	var st GKMStatus
	if err := c.get("/api/crypto/gkm", &st); err != nil {
		return err
	}
	p := func(format string, a ...any) { fmt.Fprintf(c.out, format+"\n", a...) }
	dur := func(s int) string { return (time.Duration(s) * time.Second).String() }
	n := 0
	policy := func(lines []string, keys []gkmKeyStatus) {
		if len(lines) > 0 {
			p("    Policy, in this order; anything else stays in clear:")
			for _, l := range lines {
				p("        %s", l)
			}
		}
		if len(keys) == 0 {
			p("    Keys: none")
			return
		}
		p("    Keys:")
		for _, k := range keys {
			when := ""
			if k.Active > 0 {
				when = ", used in " + dur(k.Active)
			}
			p("        SPI 0x%s, %s, %s%s, expires in %s", k.SPI, k.Suite, k.State, when, dur(k.Expires))
			p("            %s", k.Traffic)
		}
	}
	for _, s := range st.Servers {
		if !servers || group != "" && s.Group != group {
			continue
		}
		n++
		p("Group %s, key server (G-IKEv2)", s.Group)
		p("    Identity: %s", orStr(s.Identity, "none"))
		p("    Address: %s%s", orStr(s.Address, "none"), map[bool]string{true: ", VRF " + s.VRF}[s.VRF != ""])
		if s.Problem != "" {
			p("    Inactive: %s\n", s.Problem)
			continue
		}
		p("    Members: %d, registrations %d, refused %d", len(s.Members), s.Registrations, s.Refused)
		p("    Rekeys: %d sent, %d acknowledged by members, unicast; key lifetime %s, next in %s", s.Rekeys, s.Acks, dur(s.Lifetime), dur(s.Rekey))
		if s.LastError != "" {
			p("    Last refused: %s", s.LastError)
		}
		if detail {
			for _, m := range s.Members {
				state := "has the newest keys"
				if m.AwaitingAck {
					state = "a rekey is not acknowledged yet"
				} else if !m.HasNewestKey {
					state = "has older keys"
				}
				p("    Member %s, identity %s", m.Address, m.Identity)
				p("        registered %s ago, %d rekeys, last answer %s ago, %s", dur(m.Since), m.Rekeys, dur(m.LastAck), state)
			}
		}
		policy(s.Policy, s.Keys)
		p("")
	}
	for _, m := range st.Members {
		if !members || group != "" && m.Group != group {
			continue
		}
		n++
		p("Group %s, member (G-IKEv2)", orStr(m.Group, "(none)"))
		p("    Identity: %s", orStr(m.Identity, "none"))
		for _, a := range m.Servers {
			p("    Key server: %s%s", a, map[bool]string{true: " (registered, identity " + m.ServerID + ")"}[a == m.Server])
		}
		if m.Problem != "" {
			p("    State: inactive: %s", m.Problem)
		} else {
			p("    State: %s%s", m.State, map[bool]string{true: " for " + dur(m.Since)}[m.State == "registered"])
			p("    Registrations %d, rekeys received %d, refused %d", m.Registrations, m.Rekeys, m.Refused)
		}
		if m.LastError != "" {
			p("    Last error: %s", m.LastError)
		}
		policy(m.Policy, m.Keys)
		for _, i := range m.Interfaces {
			mode := "closed without a key (fail-close)"
			if i.FailOpen {
				mode = "in clear without a key (no activate)"
			}
			p("    Interface %s, crypto map %s, %s", displayName(i.Interface, c.cisco), i.Map, mode)
			if i.Problem != "" {
				p("        Problem: %s", i.Problem)
			}
			if i.Exempt != "" {
				p("        Left in clear by this router: %s", i.Exempt)
			}
			if k := i.Counters; k != nil {
				p("        Packets encrypted %d, decrypted %d", k.Encrypted, k.Decrypted)
				p("        Dropped, leaving: no key %d, no policy yet %d, multicast %d, not encrypted %d", k.NoKey, k.Policy, k.Multicast, k.NotESP)
				p("        Dropped, arriving: in clear %d, unknown SPI %d, not in the policy %d, other addresses inside %d", k.ClearIn, k.UnknownSPI, k.Selector, k.OuterAddress)
			}
		}
		p("")
	}
	if st.Problem != "" {
		p("Data path: %s", st.Problem)
	}
	if n == 0 {
		if group != "" {
			p("No GETVPN group %s", group)
		} else {
			p("No GETVPN groups")
		}
	}
	return nil
}

func gkmShowNode() *cliNode {
	return kw("gkm", "GETVPN groups",
		kw("group", "One group", param("WORD", "Group name").do(func(c *cliCtx, a []string) error { return c.showGKM(a[0], true, true, true) })),
		kw("ks", "Groups this router is the key server of", kw("members", "With each member").do(func(c *cliCtx, _ []string) error { return c.showGKM("", true, false, true) })).
			do(func(c *cliCtx, _ []string) error { return c.showGKM("", true, false, false) }),
		kw("gm", "Groups this router is a member of").do(func(c *cliCtx, _ []string) error { return c.showGKM("", false, true, true) }),
	).do(func(c *cliCtx, _ []string) error { return c.showGKM("", true, true, false) })
}

func gkmPost(what string) func(c *cliCtx, a []string) error {
	return func(c *cliCtx, a []string) error {
		q := url.Values{"what": {what}}
		if len(a) > 0 {
			q.Set("group", a[0])
		}
		return c.post("/api/crypto/gkm/clear?" + q.Encode())
	}
}

func gkmClearNode() *cliNode {
	return kw("gkm", "GETVPN: a member registers again; a key server removes its members and gives those that return new keys",
		kw("group", "One group", param("WORD", "Group name").do(gkmPost("members")))).do(gkmPost("members"))
}

// gkmExecNode is "crypto gkm ks rekey".
func gkmExecNode() *cliNode {
	return kw("gkm", "GETVPN", kw("ks", "Key server", kw("rekey", "Send new keys now; the old ones are deleted when they are in use",
		kw("group", "One group", param("WORD", "Group name").do(gkmPost("rekey")))).do(gkmPost("rekey"))))
}

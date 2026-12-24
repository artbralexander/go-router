package main

// show macsec, show mka, clear mka sessions (macsec.go).

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

func macsecShowNodes() []*cliNode {
	type run = func(c *cliCtx, a []string) error
	one := func(f func(c *cliCtx, iface string) error) run {
		return func(c *cliCtx, a []string) error {
			if len(a) > 0 {
				return f(c, a[0])
			}
			return f(c, "")
		}
	}
	return []*cliNode{
		kw("macsec", "Encryption of links",
			kw("interface", "One port in detail", interfaceParam("Interface name").do(one((*cliCtx).showMACsec))),
			kw("summary", "One line per port").do(func(c *cliCtx, _ []string) error { return c.showMACsecSummary() }),
		).do(one((*cliCtx).showMACsec)),
		kw("mka", "MACsec Key Agreement",
			kw("sessions", "Sessions and their peers",
				kw("detail", "Everything about each session").do(func(c *cliCtx, _ []string) error { return c.showMKASessions("", true) }),
				kw("interface", "One port", interfaceParam("Interface name",
					kw("detail", "Everything about each session").do(func(c *cliCtx, a []string) error { return c.showMKASessions(a[0], true) }),
				).do(func(c *cliCtx, a []string) error { return c.showMKASessions(a[0], false) })),
			).do(func(c *cliCtx, _ []string) error { return c.showMKASessions("", false) }),
			kw("statistics", "Message counters").do(func(c *cliCtx, _ []string) error { return c.showMKAStatistics() })),
	}
}

func mkaClearNode() *cliNode {
	clear := func(c *cliCtx, a []string) error {
		q := ""
		if len(a) > 0 {
			q = "?interface=" + url.QueryEscape(linuxName(a[0]))
		}
		return c.post("/api/macsec/clear" + q)
	}
	return kw("mka", "MACsec Key Agreement", kw("sessions", "Start the key agreement again; the link is closed until it is done",
		kw("interface", "One port", interfaceParam("Interface name").do(clear))).do(clear))
}

func (c *cliCtx) macsecStatus(iface string) ([]MACsecStatus, error) {
	var r MACsecReport
	if err := c.get("/api/macsec", &r); err != nil {
		return nil, err
	}
	if r.Error != "" {
		fmt.Fprintf(c.out, "%% MACsec does not work: %s\n", r.Error)
	}
	if iface == "" {
		return r.Ports, nil
	}
	for _, p := range r.Ports {
		if p.Interface == linuxName(iface) {
			return []MACsecStatus{p}, nil
		}
	}
	return nil, fmt.Errorf("MACsec is not configured on %s", iface)
}

func macsecWord(p MACsecStatus) string {
	switch {
	case p.Secured:
		return "Secured"
	case p.Access == macsecShould:
		return "Not secured, open"
	}
	return "Not secured, closed"
}

func (c *cliCtx) showMACsec(iface string) error {
	ps, err := c.macsecStatus(iface)
	if err != nil {
		return err
	}
	w := c.out
	for i, p := range ps {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "%s: %s\n", p.Interface, macsecWord(p))
		line := func(k, f string, a ...any) { fmt.Fprintf(w, "  %-26s : %s\n", k, fmt.Sprintf(f, a...)) }
		if p.Problem != "" {
			line("Problem", "%s", p.Problem)
		}
		if p.Since != nil {
			line("Secured for", "%s", time.Since(*p.Since).Round(time.Second))
		}
		line("Access control", "%s", p.Access)
		line("Replay window", "%d", p.Window)
		line("SCI", "%s", orStr(p.SCI, "-"))
		if p.Cipher != "" {
			line("Cipher", "%s", p.Cipher)
			line("Traffic key", "AN %d, id %s, for %s", p.AN, p.KeyID, time.Since(*p.KeyCreated).Round(time.Second))
			line("Next packet number", "%d", p.NextPN)
		}
		line("Receives from", "%s", orStr(strings.Join(p.Peers, ", "), "-"))
		s := p.Counters
		line("Sent", "%d packets, %d octets encrypted, %d too long", s.OutEncrypted, s.OutOctets, s.OutTooLong)
		line("Received", "%d packets ok, %d octets", s.InOK, s.InOctets)
		line("Refused", "%d not valid, %d replayed or late, %d without a key, %d from an unknown sender, %d bad tag, %d unencrypted",
			s.InNotValid, s.InLate, s.InNoKey, s.InUnknownSCI, s.InBadTag, s.RefusedPlainIn)
		line("Not sent", "%d while the link was not secured", s.RefusedPlainOut)
	}
	return nil
}

func (c *cliCtx) showMACsecSummary() error {
	ps, err := c.macsecStatus("")
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%-12s %-20s %-12s %5s  %s\n", "Interface", "Status", "Cipher", "Peers", "Problem")
	for _, p := range ps {
		fmt.Fprintf(c.out, "%-12s %-20s %-12s %5d  %s\n", p.Interface, macsecWord(p), orStr(p.Cipher, "-"), len(p.Peers), p.Problem)
	}
	return nil
}

func (c *cliCtx) showMKASessions(iface string, detail bool) error {
	ps, err := c.macsecStatus(iface)
	if err != nil {
		return err
	}
	w := c.out
	yes := map[bool]string{true: "YES", false: "NO"}
	total, secured := 0, 0
	for _, p := range ps {
		for _, s := range p.Sessions {
			total++
			if s.Secured {
				secured++
			}
		}
	}
	fmt.Fprintf(w, "Total MKA sessions: %d, secured: %d\n\n", total, secured)
	if !detail {
		fmt.Fprintf(w, "%-12s %-12s %-10s %-10s %-22s %s\n", "Interface", "Source", "Status", "Key server", "Peer", "CKN")
	}
	for _, p := range ps {
		for _, s := range p.Sessions {
			if !detail {
				peer := "-"
				for _, o := range s.Peers {
					if o.Live {
						if peer == "-" {
							peer = o.SCI
						} else {
							peer += "," + o.SCI
						}
					}
				}
				fmt.Fprintf(w, "%-12s %-12s %-10s %-10s %-22s %s\n", p.Interface, s.Source, s.Status, yes[s.KeyServer], peer, s.CKN)
				continue
			}
			fmt.Fprintf(w, "%s, key %s (%s)\n", p.Interface, s.CKN, s.Source)
			fmt.Fprintf(w, "  Status        : %s\n  SCI           : %s\n  Member id     : %s, message %d\n  Key server    : %s\n  MKA policy    : %s\n",
				s.Status, p.SCI, s.MI, s.MN, yes[s.KeyServer], orStr(p.Policy, "defaults"))
			for _, o := range s.Peers {
				state := "potential"
				if o.Live {
					state = "live"
				}
				srv := ""
				if o.KeyServer {
					srv = ", key server"
				}
				fmt.Fprintf(w, "  Peer          : %s (%s), %s, priority %d%s\n                  member %s, message %d\n", o.SCI, o.MAC, state, o.Priority, srv, o.MI, o.MN)
			}
			fmt.Fprintln(w)
		}
	}
	return nil
}

func (c *cliCtx) showMKAStatistics() error {
	ps, err := c.macsecStatus("")
	if err != nil {
		return err
	}
	for _, p := range ps {
		s := p.MKA
		fmt.Fprintf(c.out, "%s\n  MKPDUs sent %d, received %d\n  Refused: %d bad integrity check, %d unknown key name, %d malformed, %d replayed\n  Traffic keys: %d made, %d received, %d refused\n",
			p.Interface, s.Sent, s.Received, s.BadICV, s.UnknownCKN, s.Malformed, s.Replayed, s.SAKMade, s.SAKReceived, s.SAKRejected)
	}
	return nil
}

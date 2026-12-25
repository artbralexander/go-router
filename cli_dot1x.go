package main

// show authentication sessions, show dot1x, clear authentication sessions, dot1x
// re-authenticate (dot1x.go).

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

func dot1xShowNodes() []*cliNode {
	type run = func(c *cliCtx, a []string) error
	sess := func(details bool, f func(a []string) (iface, mac string)) run {
		return func(c *cliCtx, a []string) error {
			i, m := f(a)
			return c.showAuthSessions(i, m, details)
		}
	}
	none := func([]string) (string, string) { return "", "" }
	iface := func(a []string) (string, string) { return a[0], "" }
	mac := func(a []string) (string, string) { return "", a[0] }
	port := func(what string) run {
		return func(c *cliCtx, a []string) error {
			n := ""
			if len(a) > 0 {
				n = a[0]
			}
			return c.showDot1x(n, what)
		}
	}
	return []*cliNode{
		kw("authentication", "Port access control",
			kw("sessions", "Hosts on the controlled ports",
				kw("details", "Everything about each session").do(sess(true, none)),
				kw("interface", "One port", interfaceParam("Interface name",
					kw("details", "Everything about each session").do(sess(true, iface))).do(sess(false, iface))),
				kw("mac", "One host", param("H.H.H", "MAC address",
					kw("details", "Everything about the session").do(sess(true, mac))).do(sess(true, mac)))).do(sess(false, none))),
		kw("dot1x", "IEEE 802.1X",
			kw("all", "Every port",
				kw("details", "Settings and sessions").do(port("details")),
				kw("statistics", "EAPOL counters").do(port("statistics"))).do(port("ports")),
			kw("interface", "One port", interfaceParam("Interface name",
				kw("details", "Settings and sessions").do(port("details")),
				kw("statistics", "EAPOL counters").do(port("statistics"))).do(port("ports"))),
			kw("supplicant", "The router's own logins").do(func(c *cliCtx, _ []string) error { return c.showSupplicant() }),
			kw("statistics", "EAPOL counters").do(port("statistics"))).do(port("")),
	}
}

func dot1xPost(path string, keys ...string) func(c *cliCtx, a []string) error {
	return func(c *cliCtx, a []string) error {
		v := url.Values{}
		for i, k := range keys {
			if i < len(a) {
				v.Set(k, a[i])
			}
		}
		if len(v) > 0 {
			path := path + "?" + v.Encode()
			return c.post(path)
		}
		return c.post(path)
	}
}

func dot1xClearNode() *cliNode {
	const p = "/api/dot1x/clear"
	return kw("authentication", "Port access control",
		kw("sessions", "End sessions, and recover err-disabled ports",
			kw("interface", "The sessions of one port", interfaceParam("Interface name").do(dot1xPost(p, "interface"))),
			kw("mac", "The session of one host", param("H.H.H", "MAC address").do(dot1xPost(p, "mac")))).do(dot1xPost(p)))
}

func dot1xExecNode() *cliNode {
	return kw("dot1x", "IEEE 802.1X",
		kw("supplicant", "The router's own logins", kw("restart", "Log in again",
			kw("interface", "On one port", interfaceParam("Interface name").do(dot1xPost("/api/dot1x/supplicant/restart", "interface")))).do(dot1xPost("/api/dot1x/supplicant/restart"))),
		kw("re-authenticate", "Authenticate hosts again without closing the port",
			kw("interface", "The hosts of one port", interfaceParam("Interface name").do(dot1xPost("/api/dot1x/reauthenticate", "interface")))))
}

func (c *cliCtx) dot1xStatus(iface string) (Dot1xStatus, error) {
	var st Dot1xStatus
	if err := c.get("/api/dot1x", &st); err != nil {
		return st, err
	}
	if iface != "" {
		for _, p := range st.Ports {
			if p.Interface == iface {
				st.Ports = []Dot1xPortStatus{p}
				return st, nil
			}
		}
		return st, fmt.Errorf("port access control is not configured on %s", iface)
	}
	return st, nil
}

func (c *cliCtx) dot1xProblems(st Dot1xStatus) {
	if st.Error != "" {
		fmt.Fprintf(c.out, "%% Port access control is not in effect: %s\n", st.Error)
	}
	for _, w := range st.Warnings {
		fmt.Fprintf(c.out, "%% %s\n", w)
	}
}

// dot1xStatusWord is the Status column of IOS.
func dot1xStatusWord(s Dot1xSession) string {
	switch {
	case s.Authorized && s.Special != "":
		return "Auth (" + s.Special + ")"
	case s.Authorized:
		return "Auth"
	case s.Status == "held":
		return "Unauth"
	}
	return "Running"
}

func (c *cliCtx) showAuthSessions(iface, mac string, details bool) error {
	st, err := c.dot1xStatus(iface)
	if err != nil {
		return err
	}
	w := c.out
	c.dot1xProblems(st)
	n := 0
	for _, p := range st.Ports {
		for _, s := range p.Sessions {
			if mac != "" && ciscoMAC(strings.ToLower(mac)) != s.MAC {
				continue
			}
			if !details {
				if n == 0 {
					fmt.Fprintf(w, "%-12s %-16s %-7s %-7s %-17s %s\n", "Interface", "MAC Address", "Method", "Domain", "Status", "Session ID")
				}
				n++
				fmt.Fprintf(w, "%-12s %-16s %-7s %-7s %-17s %s\n", p.Interface, s.MAC, orStr(dot1xRunning(s), "N/A"), strings.ToUpper(s.Domain), dot1xStatusWord(s), s.SessionID)
				continue
			}
			if n > 0 {
				fmt.Fprintln(w, strings.Repeat("-", 40))
			}
			n++
			line := func(k, f string, a ...any) { fmt.Fprintf(w, "%22s:  %s\n", k, fmt.Sprintf(f, a...)) }
			line("Interface", "%s", p.Interface)
			line("MAC Address", "%s", s.MAC)
			line("User-Name", "%s", orStr(s.User, "-"))
			line("Status", "%s", map[bool]string{true: "Authorized", false: "Unauthorized"}[s.Authorized])
			line("Domain", "%s", strings.ToUpper(s.Domain))
			line("Oper host mode", "%s", p.HostMode)
			line("Oper control dir", "%s", map[bool]string{true: "in", false: "both"}[p.Config.ControlIn])
			if s.Special != "" {
				line("Authorized by", "%s", s.Special)
			}
			line("Session time", "%s", (time.Duration(s.Seconds) * time.Second).String())
			if s.Reauth != 0 {
				line("Reauthentication in", "%ds", s.Reauth)
			}
			if s.VLAN != 0 {
				line("VLAN", "%d", s.VLAN)
			}
			if s.ACL != "" {
				line("Access list", "%s", s.ACL)
			}
			if s.MACsec != "" {
				line("MACsec", "%s", s.MACsec)
			}
			line("Common Session ID", "%s", s.SessionID)
			line("Acct Session ID", "%s", orStr(s.AcctID, "-"))
			if s.Server != "" {
				line("RADIUS server", "%s", s.Server)
			}
			if s.Reason != "" {
				line("Refused because", "%s", s.Reason)
				line("Next try in", "%ds", s.Retry)
			}
			if s.Authorized {
				line("Received", "%d packets, %d bytes", s.InPackets, s.InBytes)
				line("Sent", "%d packets, %d bytes", s.OutPackets, s.OutBytes)
			}
			fmt.Fprintln(w, "\nMethod status list:")
			fmt.Fprintln(w, "      Method           State")
			for _, m := range s.Methods {
				fmt.Fprintf(w, "      %-16s %s\n", m.Method, m.State)
			}
		}
	}
	if n == 0 {
		if mac != "" {
			return fmt.Errorf("no session of %s", mac)
		}
		fmt.Fprintln(w, "No sessions")
	}
	return nil
}

// dot1xRunning is the method that authorized a host, or the one that runs.
func dot1xRunning(s Dot1xSession) string {
	if s.Method != "" {
		return s.Method
	}
	for _, m := range s.Methods {
		if m.State == "Running" {
			return m.Method
		}
	}
	return ""
}

func (c *cliCtx) showDot1x(iface, what string) error {
	st, err := c.dot1xStatus(iface)
	if err != nil {
		return err
	}
	w := c.out
	on := map[bool]string{true: "Enabled", false: "Disabled"}
	if what == "" {
		fmt.Fprintf(w, "Sysauthcontrol              %s\n", on[st.SystemAuthControl])
		fmt.Fprintln(w, "Dot1x Protocol Version      2")
		fmt.Fprintf(w, "Critical EAPOL              %s\n", on[st.CriticalEAPOL])
		if d := st.DynAuthor; d != nil {
			fmt.Fprintf(w, "Dynamic author              UDP %d, clients %s: %d requests, %d accepted, %d refused, %d dropped\n",
				d.Port, strings.Join(d.Clients, ", "), d.Requests, d.Accepted, d.Refused, d.Dropped)
			fmt.Fprintf(w, "Dynamic author listens in   %s\n", svcListenText(d.Listeners))
		}
		c.dot1xProblems(st)
		return nil
	}
	if what != "statistics" {
		c.dot1xProblems(st)
	}
	for _, p := range st.Ports {
		if what == "statistics" {
			fmt.Fprintf(w, "Dot1x Authenticator Port Statistics for %s\n%s\n", p.Interface, strings.Repeat("-", 44))
			fmt.Fprintf(w, "RxTotal = %d   RxInvalid = %d   TxTotal = %d\n\n", p.RxEAPOL, p.BadEAPOL, p.TxEAPOL)
			continue
		}
		f := p.Config
		fmt.Fprintf(w, "Dot1x Info for %s\n%s\n", p.Interface, strings.Repeat("-", 35))
		line := func(k, v string, a ...any) { fmt.Fprintf(w, "%-25s = %s\n", k, fmt.Sprintf(v, a...)) }
		line("PAE", "%s", map[bool]string{true: "AUTHENTICATOR", false: "none"}[f.PAE])
		line("PortControl", "%s", strings.ToUpper(strings.ReplaceAll(p.PortControl, "-", "_")))
		state := "open"
		switch {
		case p.ErrDisabled != "":
			state = "err-disabled since " + p.ErrDisabled + " (last violator " + orStr(p.Violator, "-") + ")"
		case p.Error != "":
			state = "down: " + p.Error
		case p.Enforced && !p.LinkUp:
			state = "link down"
		case p.Enforced:
			state = "controlled"
		}
		line("State", "%s", state)
		line("HostMode", "%s", strings.ToUpper(strings.ReplaceAll(p.HostMode, "-", "_")))
		line("Violation", "%s", p.Violation)
		line("Violations", "%d", p.Violations)
		if p.VLAN != 0 {
			line("VLAN", "%d", p.VLAN)
		}
		line("QuietPeriod", "%d", orInt(f.QuietPeriod, dot1xQuietPeriod))
		line("ServerTimeout", "%d", f.ServerTimeout)
		line("SuppTimeout", "%d", orInt(f.SuppTimeout, dot1xSuppTimeout))
		line("ReAuthMax", "%d", orInt(f.MaxReauthReq, dot1xMaxReauthReq))
		line("MaxReq", "%d", orInt(f.MaxReq, dot1xMaxReq))
		line("TxPeriod", "%d", orInt(f.TxPeriod, dot1xTxPeriod))
		if what == "details" {
			fmt.Fprintln(w, "\nDot1x Authenticator Client List")
			if len(p.Sessions) == 0 {
				fmt.Fprintln(w, "  none")
			}
			for _, s := range p.Sessions {
				fmt.Fprintf(w, "  Supplicant = %s  User = %s  Method = %s  Status = %s\n", s.MAC, orStr(s.User, "-"), orStr(dot1xRunning(s), "none"), dot1xStatusWord(s))
			}
		}
		fmt.Fprintln(w)
	}
	return nil
}

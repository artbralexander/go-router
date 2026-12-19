package main

// show port-security [interface NAME | address], clear port-security (portsec.go).

import (
	"fmt"
	"net/url"
	"strings"
)

func portSecShowNodes() []*cliNode {
	return []*cliNode{
		kw("port-security", "Show secure port information",
			kw("interface", "Show secure interface",
				interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showPortSec(a[0], false) })),
			kw("address", "Show secure address").do(func(c *cliCtx, _ []string) error { return c.showPortSec("", true) }),
		).do(func(c *cliCtx, _ []string) error { return c.showPortSec("", false) }),
	}
}

func portSecClearNode() *cliNode {
	clear := func(c *cliCtx, a []string) error {
		q := ""
		if len(a) > 0 {
			q = "?" + url.Values{"interface": {a[0]}}.Encode()
		}
		return c.post("/api/port-security/clear" + q)
	}
	which := func(word, help string) *cliNode {
		return kw(word, help,
			kw("interface", "Secure addresses of one interface",
				interfaceParam("Interface name").do(clear)),
		).do(clear)
	}
	return kw("port-security", "Forget learned secure addresses and recover err-disabled ports",
		which("all", "All secure addresses"),
		which("dynamic", "Learned secure addresses"))
}

func (c *cliCtx) showPortSec(iface string, addrs bool) error {
	var st []PortSecStatus
	if err := c.get("/api/port-security", &st); err != nil {
		return err
	}
	w := c.out
	if addrs {
		fmt.Fprintln(w, "          Secure Mac Address Table")
		fmt.Fprintln(w, "-----------------------------------------------------------------------------")
		fmt.Fprintf(w, "%-16s %-20s %s\n", "Mac Address", "Type", "Ports")
		fmt.Fprintf(w, "%-16s %-20s %s\n", "-----------", "----", "-----")
		total := 0
		for _, p := range st {
			for _, m := range p.Addresses {
				typ := "SecureDynamic"
				for _, s := range p.Static {
					if s == m {
						typ = "SecureConfigured"
					}
				}
				fmt.Fprintf(w, "%-16s %-20s %s\n", m, typ, p.Interface)
				total++
			}
		}
		fmt.Fprintln(w, "-----------------------------------------------------------------------------")
		fmt.Fprintf(w, "Total Addresses in System : %d\n", total)
		return nil
	}
	if iface != "" {
		for _, p := range st {
			if p.Interface != iface {
				continue
			}
			en := "Disabled"
			if p.Enabled {
				en = "Enabled"
			}
			fmt.Fprintf(w, "Port Security              : %s\n", en)
			fmt.Fprintf(w, "Port Status                : %s\n", psTitle(p.Status))
			fmt.Fprintf(w, "Violation Mode             : %s\n", psTitle(p.Violation))
			fmt.Fprintf(w, "Maximum MAC Addresses      : %d\n", p.Maximum)
			fmt.Fprintf(w, "Total MAC Addresses        : %d\n", len(p.Addresses))
			fmt.Fprintf(w, "Configured MAC Addresses   : %d\n", len(p.Static))
			last := p.LastSource
			if last == "" {
				last = "0000.0000.0000"
			}
			fmt.Fprintf(w, "Last Source Address        : %s\n", last)
			fmt.Fprintf(w, "Security Violation Count   : %d\n", p.Violations)
			if p.Error != "" {
				fmt.Fprintf(w, "Error                      : %s\n", p.Error)
			}
			if p.ErrDisabled != "" {
				fmt.Fprintf(w, "Err-disabled since         : %s\n", p.ErrDisabled)
			}
			if len(p.Violators) > 0 {
				fmt.Fprintf(w, "Recent violating addresses : %s\n", strings.Join(p.Violators, " "))
			}
			return nil
		}
		return fmt.Errorf("port security is not configured on %s", iface)
	}
	for _, p := range st {
		if p.Error != "" {
			fmt.Fprintf(w, "%% Port security is not enforced: %s\n", p.Error)
			break
		}
	}
	fmt.Fprintln(w, "Secure Port  MaxSecureAddr  CurrentAddr  SecurityViolation  Security Action")
	fmt.Fprintln(w, "                (Count)       (Count)          (Count)")
	fmt.Fprintln(w, "---------------------------------------------------------------------------")
	for _, p := range st {
		if !p.Enabled {
			continue
		}
		fmt.Fprintf(w, "%11s %14d %12d %18d %16s\n", p.Interface, p.Maximum, len(p.Addresses), p.Violations, psTitle(p.Violation))
	}
	fmt.Fprintln(w, "---------------------------------------------------------------------------")
	return nil
}

func psTitle(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

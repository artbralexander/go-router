package main

// HTTP endpoints and CLI commands of DNSSEC validation: "show ip dns dnssec
// [trust-anchors|statistics]" and "test ip dns dnssec NAME [TYPE]".

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// GET /api/dns/dnssec
func (r *Router) handleDNSSEC(w http.ResponseWriter, _ *http.Request) {
	d := r.dnsServer()
	if d == nil {
		http.Error(w, "dns not configured", http.StatusNotFound)
		return
	}
	dnsJSON(w, d.DNSSECStatus())
}

// GET /api/dns/dnssec/test?name=N&type=T&vrf=V
func (r *Router) handleDNSSECTest(w http.ResponseWriter, req *http.Request) {
	d := r.dnsServer()
	if d == nil {
		http.Error(w, "dns not configured", http.StatusNotFound)
		return
	}
	q := req.URL.Query()
	qt, ok := parseDNSType(q.Get("type"))
	if !ok {
		http.Error(w, "unknown record type", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), 25*time.Second)
	defer cancel()
	res, err := d.ExplainDNSSEC(ctx, q.Get("name"), qt, q.Get("vrf"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	dnsJSON(w, res)
}

// parseDNSType reads a type mnemonic or TYPEnnn; empty is A.
func parseDNSType(s string) (uint16, bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		return dnsTypeA, true
	}
	for t, n := range dnsTypeNames {
		if n == s {
			return t, true
		}
	}
	if v, err := strconv.Atoi(strings.TrimPrefix(s, "TYPE")); err == nil && v > 0 && v < 65536 && strings.HasPrefix(s, "TYPE") {
		return uint16(v), true
	}
	return 0, false
}

func dnssecShowNode() *cliNode {
	return kw("dns", "DNS forwarder",
		kw("dnssec", "DNSSEC validation",
			kw("trust-anchors", "Trust anchors and negative trust anchors").do(func(c *cliCtx, _ []string) error { return c.showDNSSEC("anchors") }),
			kw("statistics", "Validation results and lookups").do(func(c *cliCtx, _ []string) error { return c.showDNSSEC("stats") }),
		).do(func(c *cliCtx, _ []string) error { return c.showDNSSEC("") })).with(dnsBlockShowNodes()...) // blocklists (cli_dns_block.go)
}

func dnssecTestNode() *cliNode {
	run := func(c *cliCtx, a []string) error {
		t := "A"
		if len(a) > 1 {
			t = a[1]
		}
		return c.testDNSSEC(a[0], t)
	}
	return kw("ip", "IP",
		kw("dns", "DNS forwarder",
			kw("dnssec", "Validate a name from scratch and explain the chain of trust",
				param("WORD", "Name",
					param("WORD", "Record type (default A)").do(run),
				).do(run))))
}

func (c *cliCtx) showDNSSEC(what string) error {
	var s DNSSECStatus
	if err := c.get("/api/dns/dnssec", &s); err != nil {
		return err
	}
	if what == "" {
		state := "off (ip dns dnssec validate)"
		if s.Validate {
			state = "on"
		}
		fmt.Fprintf(c.out, "DNSSEC validation: %s\n", state)
		if !s.Validate {
			return nil
		}
		builtin := ""
		for _, a := range s.Anchors {
			if a.Builtin {
				builtin = " (the built-in IANA root keys)"
			}
		}
		fmt.Fprintf(c.out, "Trust anchors: %d%s\n", len(s.Anchors), builtin)
		if len(s.NegativeAnchors) > 0 {
			fmt.Fprintf(c.out, "Negative trust anchors: %s\n", strings.Join(s.NegativeAnchors, " "))
		}
		if len(s.InsecureViews) > 0 {
			fmt.Fprintf(c.out, "Views not validated: %s\n", strings.Join(s.InsecureViews, " "))
		}
		fmt.Fprintf(c.out, "Zone cache: %d entries\n", s.ZoneCache)
		st := s.Stats
		fmt.Fprintf(c.out, "Answers: %d secure, %d insecure, %d indeterminate, %d bogus (%d of them from the cache)\n",
			st["secure"], st["insecure"], st["indeterminate"], st["bogus"], st["bogus_from_cache"])
		fmt.Fprintf(c.out, "Lookups: %d DS and DNSKEY lookups, %d failed, %d retries after a bogus answer\n",
			st["lookups"], st["lookup_failures"], st["retries"])
		return nil
	}
	if what == "stats" {
		w := c.tab()
		for _, k := range sortedKeys(s.Stats) {
			fmt.Fprintf(w, "%s\t%d\n", strings.ReplaceAll(k, "_", " "), s.Stats[k])
		}
		return w.Flush()
	}
	if !s.Validate {
		fmt.Fprintln(c.out, "DNSSEC validation is off")
	}
	w := c.tab()
	fmt.Fprintln(w, "Zone\tType\tKey tag\tAlgorithm\tDigest\tSource")
	for _, a := range s.Anchors {
		src := "configured"
		if a.Builtin {
			src = "built-in"
		}
		dg := a.Digest
		if len(dg) > 16 {
			dg = dg[:16] + "..."
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\n", a.Zone, strings.ToUpper(a.Type), a.KeyTag, a.Alg, dashIfEmpty(dg), src)
	}
	w.Flush()
	if len(s.NegativeAnchors) > 0 {
		fmt.Fprintf(c.out, "\nNegative trust anchors (not validated):\n")
		for _, n := range s.NegativeAnchors {
			fmt.Fprintf(c.out, "  %s\n", n)
		}
	}
	return nil
}

func (c *cliCtx) testDNSSEC(name, typ string) error {
	path := "/api/dns/dnssec/test?name=" + url.QueryEscape(name) + "&type=" + url.QueryEscape(typ)
	if c.vrf != "" {
		path += "&vrf=" + url.QueryEscape(c.vrf)
	}
	cl, base := apiClient(c.api, 30*time.Second)
	resp, err := cl.Get(base + kernelQuery(path))
	if err != nil {
		return apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return errors.New(strings.TrimSpace(string(b)))
	}
	var r DNSSECTest
	if err := json.Unmarshal(b, &r); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%s %s (view %s): %s\n", r.Name, r.Type, r.View, r.State)
	if r.Reason != "" {
		fmt.Fprintf(c.out, "Reason: %s\n", r.Reason)
	}
	if r.EDE != 0 {
		fmt.Fprintf(c.out, "Extended DNS error: %d\n", r.EDE)
	}
	fmt.Fprintf(c.out, "Answer to clients: %s\n", r.Rcode)
	for _, a := range r.Answer {
		fmt.Fprintf(c.out, "  %s\n", a)
	}
	fmt.Fprintln(c.out, "Chain of trust:")
	for _, l := range r.Trace {
		fmt.Fprintf(c.out, "  %s\n", l)
	}
	return nil
}

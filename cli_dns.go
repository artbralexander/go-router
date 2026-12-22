package main

// Show and clear commands of the DNS forwarder and the dynamic DNS client.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

func dnsShowNode() *cliNode {
	return kw("dns", "DNS forwarder status",
		kw("cache", "Cached answers",
			param("WORD", "Name: show it and the names below it").do(func(c *cliCtx, a []string) error { return c.showDNSCache(a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showDNSCache("") }),
	).do(func(c *cliCtx, _ []string) error { return c.showDNS() })
}

func hostsShowNode() *cliNode {
	return kw("hosts", "Local DNS names: ip host, hosts files, DHCP clients").do(func(c *cliCtx, _ []string) error { return c.showHosts() })
}

func ddnsShowNode() *cliNode {
	return kw("ddns", "Dynamic DNS",
		kw("update", "Dynamic DNS update state").do(func(c *cliCtx, _ []string) error { return c.showDDNS() }))
}

func dnsClearNode() *cliNode {
	return kw("dns", "DNS forwarder",
		kw("cache", "Drop cached answers",
			param("WORD", "Name: drop it and the names below it").do(func(c *cliCtx, a []string) error { return c.clearDNSCache(a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.clearDNSCache("") }),
		dnsBlockClearNode())
}

func (c *cliCtx) showDNS() error {
	var s DNSStatus
	if err := c.get("/api/dns", &s); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Domain %s", s.Domain)
	if len(s.Search) > 0 {
		fmt.Fprintf(c.out, ", search list %s", strings.Join(s.Search, " "))
	}
	fmt.Fprintf(c.out, "\nClients: %s\n", s.Access)
	if len(s.VRFs) > 0 {
		fmt.Fprintf(c.out, "VRFs: only %s\n", strings.Join(s.VRFs, ", "))
	}
	var opts []string
	if s.Rebind {
		opts = append(opts, "rebinding protection")
	}
	if s.ServeStale {
		opts = append(opts, "serve stale")
	}
	if s.RateLimit > 0 {
		opts = append(opts, fmt.Sprintf("rate limit %d/s", s.RateLimit))
	}
	if s.QueryLogged {
		opts = append(opts, "query logging")
	}
	for v, p := range s.DNS64 {
		opts = append(opts, "DNS64 "+v+" "+p)
	}
	if len(opts) > 0 {
		fmt.Fprintf(c.out, "Options: %s\n", strings.Join(opts, ", "))
	}
	fmt.Fprintf(c.out, "Cache: %d of %d entries, %d hits, %d misses, %d evicted\n", s.Cached, s.CacheSize, s.Hits, s.Misses, s.Evicted)
	fmt.Fprintln(c.out, "\nListeners:")
	w := c.tab()
	fmt.Fprintln(w, "  Address\tInterface\tVRF\tState")
	for _, l := range s.Listeners {
		fmt.Fprintf(w, "  %s\t%s\t%s\t%s\n", l.Address, dashIfEmpty(l.Interface), dashIfEmpty(l.VRF), l.State)
	}
	w.Flush()
	for _, m := range s.Warnings {
		fmt.Fprintf(c.out, "%% Warning: %s\n", m)
	}
	fmt.Fprintln(c.out, "\nViews:")
	w = c.tab()
	for _, v := range s.Views {
		srv := strings.Join(v.Servers, ", ")
		if srv == "" {
			srv = "none"
		}
		if v.Learned {
			srv += " (learned on the WAN)"
		}
		fmt.Fprintf(w, "  %s\t%s\n", v.View, srv)
	}
	w.Flush()
	if len(s.Servers) > 0 {
		fmt.Fprintln(c.out, "\nUpstream servers:")
		w = c.tab()
		fmt.Fprintln(w, "  Server\tTransport\tVRF\tState\tQueries\tFailures\tRTT\tLast error")
		for _, u := range s.Servers {
			tr := u.Transport
			if u.Name != "" {
				tr += " " + u.Name
			}
			rtt := "-"
			if u.RTTms > 0 {
				rtt = fmt.Sprintf("%dms", u.RTTms)
			}
			le := dashIfEmpty(u.LastError)
			if u.ErrorAge != "" {
				le += " (" + u.ErrorAge + " ago)"
			}
			fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%d\t%d\t%s\t%s\n", u.Server, tr, dashIfEmpty(u.VRF), u.State, u.Queries, u.Failures, rtt, le)
		}
		w.Flush()
	}
	for p, st := range s.HostsFiles {
		fmt.Fprintf(c.out, "Hosts file %s: %s\n", p, st)
	}
	fmt.Fprintln(c.out, "\nStatistics:")
	w = c.tab()
	keys := sortedKeys(s.Stats)
	for i, k := range keys {
		fmt.Fprintf(w, "  %s\t%d", strings.ReplaceAll(k, "_", " "), s.Stats[k])
		if i%3 == 2 || i == len(keys)-1 {
			fmt.Fprintln(w)
		} else {
			fmt.Fprint(w, "\t")
		}
	}
	if s.Busy > 0 {
		fmt.Fprintf(w, "  busy\t%d\n", s.Busy)
	}
	return w.Flush()
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (c *cliCtx) showDNSCache(name string) error {
	var r struct {
		Entries []DNSCacheEntry `json:"entries"`
		Total   int             `json:"total"`
	}
	if err := c.get("/api/dns/cache?name="+url.QueryEscape(name), &r); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Name\tType\tView\tTTL\tRcode\tRecords")
	for _, e := range r.Entries {
		ttl := fmt.Sprint(e.TTL)
		if e.TTL <= 0 {
			ttl = "stale"
		}
		typ := e.Type
		if e.DNSSEC {
			typ += " +do"
		}
		recs := "-"
		if len(e.Records) > 0 {
			recs = e.Records[0]
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", e.Name, typ, e.View, ttl, e.Rcode, recs)
		for _, x := range e.Records[min(1, len(e.Records)):] {
			fmt.Fprintf(w, "\t\t\t\t\t%s\n", x)
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if r.Total > len(r.Entries) {
		fmt.Fprintf(c.out, "(%d of %d entries shown)\n", len(r.Entries), r.Total)
	} else {
		fmt.Fprintf(c.out, "%d entries\n", r.Total)
	}
	return nil
}

func (c *cliCtx) clearDNSCache(name string) error {
	return c.postShow("/api/dns/cache/clear?name="+url.QueryEscape(name), func(v map[string]int) {
		fmt.Fprintf(c.out, "%d cached answers dropped\n", v["cleared"])
	})
}

// postShow posts and prints the JSON answer.
func (c *cliCtx) postShow(path string, f func(map[string]int)) error {
	cl, base := apiClient(c.api, cliPostTimeout)
	req, err := http.NewRequest(http.MethodPost, base+c.apiPath(path), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Requested-With", "bgprouter")
	resp, err := cl.Do(req)
	if err != nil {
		return apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return errors.New(strings.TrimSpace(string(b)))
	}
	var v map[string]int
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	f(v)
	return nil
}

func (c *cliCtx) showHosts() error {
	var hs []DNSHostEntry
	if err := c.get("/api/dns/hosts", &hs); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Host\tType\tData\tSource\tVRF/View")
	for _, h := range hs {
		scope := "-"
		if h.VRF != "" || h.View != "" {
			scope = strings.Trim(h.VRF+"/"+h.View, "/")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", h.Name, h.Type, h.Data, h.Source, scope)
	}
	return w.Flush()
}

func (c *cliCtx) showDDNS() error {
	var st []DDNSStatus
	if err := c.get("/api/ddns", &st); err != nil {
		return err
	}
	for _, s := range st {
		fmt.Fprintf(c.out, "Interface %s, hostname %s", s.Interface, s.Hostname)
		if s.VRF != "" {
			fmt.Fprintf(c.out, ", vrf %s", s.VRF)
		}
		fmt.Fprintf(c.out, "\n  Addresses: IPv4 %s, IPv6 %s\n", dashIfEmpty(s.IPv4), dashIfEmpty(s.IPv6))
		for _, m := range s.Methods {
			fmt.Fprintf(c.out, "  Method %s (%s): %d updates, %d errors\n", m.Method, m.Protocol, m.Updates, m.Errors)
			fmt.Fprintf(c.out, "    Published: IPv4 %s, IPv6 %s, last update %s\n", dashIfEmpty(m.Published4), dashIfEmpty(m.Published6), dashIfEmpty(m.LastUpdate))
			if m.Result != "" {
				fmt.Fprintf(c.out, "    Result: %s\n", m.Result)
			}
			if m.NextAttempt != "" {
				fmt.Fprintf(c.out, "    Next attempt %s\n", m.NextAttempt)
			}
			if m.Blocked {
				fmt.Fprintln(c.out, "    Stopped: the server refused the update; fix the configuration to try again")
			}
		}
	}
	return nil
}

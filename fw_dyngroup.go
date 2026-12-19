package main

// ============================================================================
// Dynamic object groups (an extension: IOS has none; VyOS "firewall group
// dynamic-group" with "add-address-to-group"):
//
//	object-group dynamic SCANNERS
//	 description sources that probed telnet
//	ip access-list extended WAN-IN
//	 deny ip object-group SCANNERS any
//	 deny tcp any any eq 23 add-to-group SCANNERS timeout 86400
//	 permit ...
//
// A dynamic group has no configured members. An access-list entry with
// "add-to-group NAME [timeout SECONDS]" adds the source address of every packet
// it matches (permit or deny) to the group, or refreshes its timeout; without a
// timeout the address stays until "clear object-group NAME". Other entries match
// the group like a network group ("object-group NAME" as source or destination).
//
// The members live in two nftables sets of table inet bgprouter (og4_NAME and
// og6_NAME, "flags dynamic,timeout", at most dynGroupSize addresses each; when a
// set is full, no further address is added). A reload of the ruleset keeps them:
// the loader reads the current members and writes them, with what is left of
// their timeouts, into the new ruleset. A router restart starts empty.
//
// Only the firewall's own lists (interface access groups, zone class maps) may
// use dynamic groups or add-to-group: NAT, policy routing and QoS reject them
// (firewallOnly). Entries using them are decided per packet: the interface stays
// out of the flowtable and XDP leaves them to nftables (perPacket), so a host
// added to a block group is stopped even inside an established connection.
// ============================================================================

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

const (
	dynGroupSize    = 65535
	dynGroupMaxTime = 2147483 // seconds
)

// aceAddToGroup checks "add-to-group NAME [timeout N]".
func aceAddToGroup(r *aclRule, e ACE, ogs *ogSet) error {
	if e.AddToGroup == "" {
		if e.AddTimeout != 0 {
			return fmt.Errorf("a timeout needs add-to-group")
		}
		return nil
	}
	if err := validObjName(e.AddToGroup); err != nil {
		return err
	}
	if e.AddTimeout < 0 || e.AddTimeout > dynGroupMaxTime {
		return fmt.Errorf("add-to-group timeout %d: 1-%d seconds", e.AddTimeout, dynGroupMaxTime)
	}
	if ogs != nil && ogs.types[e.AddToGroup] != "dynamic" {
		if _, ok := ogs.types[e.AddToGroup]; !ok {
			return fmt.Errorf("object-group %s is not configured", e.AddToGroup)
		}
		return fmt.Errorf("add-to-group %s: only a dynamic object group (object-group dynamic) takes addresses", e.AddToGroup)
	}
	r.AddGroup, r.AddTimeout = e.AddToGroup, e.AddTimeout
	return nil
}

// nftAddToGroup is the statement that adds a packet's source to the group.
func nftAddToGroup(r *aclRule, v6 bool) string {
	saddr := map[bool]string{false: "ip saddr", true: "ip6 saddr"}[v6]
	set := ogSetName(map[bool]string{false: "4", true: "6"}[v6], r.AddGroup)
	if r.AddTimeout > 0 {
		return fmt.Sprintf("update @%s { %s timeout %ds }", set, saddr, r.AddTimeout)
	}
	return fmt.Sprintf("update @%s { %s }", set, saddr)
}

// dynMember is one address of a dynamic group in the kernel.
type dynMember struct {
	Addr    string `json:"address"`
	Timeout int    `json:"timeout,omitempty"` // seconds; 0: no timeout
	Expires int    `json:"expires,omitempty"` // seconds left
}

// dynParseSets reads the members of every set in an "nft -j list table" listing.
func dynParseSets(data []byte) map[string][]dynMember {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	out := map[string][]dynMember{}
	if json.Unmarshal(data, &doc) != nil {
		return out
	}
	for _, item := range doc.Nftables {
		raw, ok := item["set"]
		if !ok {
			continue
		}
		var s struct {
			Name string            `json:"name"`
			Elem []json.RawMessage `json:"elem"`
		}
		if json.Unmarshal(raw, &s) != nil {
			continue
		}
		for _, e := range s.Elem {
			var plain string
			if json.Unmarshal(e, &plain) == nil {
				out[s.Name] = append(out[s.Name], dynMember{Addr: plain})
				continue
			}
			var x struct {
				Elem struct {
					Val     json.RawMessage `json:"val"`
					Timeout int             `json:"timeout"`
					Expires int             `json:"expires"`
				} `json:"elem"`
			}
			if json.Unmarshal(e, &x) != nil || json.Unmarshal(x.Elem.Val, &plain) != nil {
				continue
			}
			out[s.Name] = append(out[s.Name], dynMember{Addr: plain, Timeout: x.Elem.Timeout, Expires: x.Elem.Expires})
		}
	}
	return out
}

// dynGroupNames are the configuration's dynamic groups.
func dynGroupNames(c *Config) []string {
	var out []string
	for _, g := range c.ObjectGroups {
		if g.Type == "dynamic" {
			out = append(out, g.Name)
		}
	}
	return out
}

// dynKeepMembers appends to a ruleset script the current members of the dynamic
// groups it declares, so that a reload does not empty them.
func dynKeepMembers(script string, c *Config, cur map[string][]dynMember) string {
	var b strings.Builder
	for _, n := range dynGroupNames(c) {
		for _, fam := range []string{"4", "6"} {
			set := ogSetName(fam, n)
			if len(cur[set]) == 0 || !strings.Contains(script, "  set "+set+" {") {
				continue
			}
			var elems []string
			for _, m := range cur[set] {
				a, err := netip.ParseAddr(m.Addr)
				if err != nil || a.Is4() != (fam == "4") {
					continue
				}
				switch {
				case m.Timeout == 0:
					elems = append(elems, a.String())
				case m.Expires > 0:
					elems = append(elems, fmt.Sprintf("%s timeout %ds", a, m.Expires))
				}
			}
			if len(elems) > 0 {
				fmt.Fprintf(&b, "add element inet bgprouter %s { %s }\n", set, strings.Join(elems, ", "))
			}
		}
	}
	if b.Len() == 0 {
		return script
	}
	if !strings.HasSuffix(script, "\n") {
		script += "\n"
	}
	return script + b.String()
}

// DynGroupView is a dynamic group's members for "show object-group".
type DynGroupView struct {
	Name    string      `json:"name"`
	Members []dynMember `json:"members"`
	Error   string      `json:"error,omitempty"`
}

func dynGroupViews(c *Config, name string) []DynGroupView {
	out := []DynGroupView{}
	names := dynGroupNames(c)
	if len(names) == 0 {
		return out
	}
	data, err := nftListTable()
	cur := dynParseSets(data)
	for _, n := range names {
		if name != "" && n != name {
			continue
		}
		v := DynGroupView{Name: n, Members: []dynMember{}}
		if err != nil {
			v.Error = "the firewall ruleset is not loaded"
		}
		v.Members = append(append(v.Members, cur[ogSetName("4", n)]...), cur[ogSetName("6", n)]...)
		slices.SortFunc(v.Members, func(a, b dynMember) int { return strings.Compare(a.Addr, b.Addr) })
		out = append(out, v)
	}
	return out
}

// clearDynGroup removes every member, or one address, of a dynamic group.
func clearDynGroup(c *Config, name, addr string) (int, error) {
	if !slices.Contains(dynGroupNames(c), name) {
		return 0, fmt.Errorf("object-group %s is not a configured dynamic group", name)
	}
	fwMu.Lock()
	defer fwMu.Unlock()
	data, err := nftListTable()
	if err != nil {
		return 0, fmt.Errorf("the firewall ruleset is not loaded")
	}
	cur := dynParseSets(data)
	var script strings.Builder
	n := 0
	for _, fam := range []string{"4", "6"} {
		set := ogSetName(fam, name)
		if addr == "" {
			n += len(cur[set])
			fmt.Fprintf(&script, "flush set inet bgprouter %s\n", set)
			continue
		}
		for _, m := range cur[set] {
			if m.Addr == addr {
				n++
				fmt.Fprintf(&script, "delete element inet bgprouter %s { %s }\n", set, addr)
			}
		}
	}
	if script.Len() == 0 {
		return 0, nil
	}
	return n, runNft(script.String())
}

func (r *Router) dynGroupAPI(mux *http.ServeMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/object-groups/dynamic", func(w http.ResponseWriter, req *http.Request) {
		js(w, dynGroupViews(r.config(), req.URL.Query().Get("name")))
	})
	// POST: name, address optional
	mux.HandleFunc("/api/object-groups/clear", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		q := req.URL.Query()
		addr := q.Get("address")
		if addr != "" {
			a, err := netip.ParseAddr(addr)
			if err != nil {
				http.Error(w, "bad address", 400)
				return
			}
			addr = a.String()
		}
		n, err := clearDynGroup(r.config(), q.Get("name"), addr)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		js(w, map[string]int{"cleared": n})
	})
}

// objectGroupClearNode is "clear object-group NAME [ADDRESS]".
func objectGroupClearNode() *cliNode {
	clear := func(c *cliCtx, a []string) error {
		q := url.Values{"name": {a[0]}}
		if len(a) > 1 {
			q.Set("address", a[1])
		}
		var res map[string]int
		if err := c.postJSON(c.apiPath("/api/object-groups/clear?"+q.Encode()), "", &res); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "%d addresses removed from %s\n", res["cleared"], a[0])
		return nil
	}
	return kw("object-group", "Remove the members of a dynamic object group",
		param("WORD", "Dynamic object group name",
			param("A.B.C.D", "Remove one address").do(clear),
			param("X:X::X", "Remove one address").do(clear)).do(clear))
}

// showDynMembers prints a dynamic group's members under "show object-group".
func (c *cliCtx) showDynMembers(name string) error {
	var vs []DynGroupView
	if err := c.get("/api/object-groups/dynamic?name="+url.QueryEscape(name), &vs); err != nil {
		return err
	}
	for _, v := range vs {
		if v.Error != "" {
			fmt.Fprintf(c.out, " %s\n", v.Error)
		}
		for _, m := range v.Members {
			switch {
			case m.Timeout == 0:
				fmt.Fprintf(c.out, " %s\n", m.Addr)
			default:
				fmt.Fprintf(c.out, " %s (expires in %d s of %d)\n", m.Addr, m.Expires, m.Timeout)
			}
		}
		fmt.Fprintf(c.out, " %d learned member%s\n\n", len(v.Members), map[bool]string{true: "", false: "s"}[len(v.Members) == 1])
	}
	return nil
}

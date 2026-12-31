package main

// BGP peer groups, listen ranges and peer templates in VRFs (docs/routing.md, "Peer groups
// in a VRF"):
//
//	router bgp 65000
//	 address-family ipv4 vrf RED
//	  neighbor CE peer-group
//	  neighbor CE remote-as 65010
//	  neighbor 192.0.2.1 peer-group CE
//	  bgp listen range 198.51.100.0/24 peer-group CE
//
//   - As on IOS, a peer group belongs to the VRF it is defined in: the same name in another
//     VRF, or in the default instance, is another group. A VRF has one session per
//     neighbor for both address families, so it also has one group of a name for both.
//   - Nothing is inherited here. vrfBGPConfig hands the groups, ranges and templates to the
//     VRF's instance, whose effective() does what it does in the default instance.
//   - Activation has a third state for members. A neighbor in a VRF is active where it is
//     configured; that is InheritedFamilies as long as neither "activate" nor "no activate"
//     says so for the member itself, and then "no neighbor GROUP activate" counts. For
//     neighbors without a group, and for groups, it is the same as an activation, and
//     settleVRFGroups stores it as one.
//   - Filters in a group are always kept per address family: a prefix list typed in the
//     ipv4 block must not reach a member in the ipv6 block, whose group may not be there.
//   - Releases before 0.10.0 accepted "neighbor ADDRESS peer-group NAME" in a VRF and
//     ignored it, so a configuration may name a group that the VRF does not have. The
//     neighbor then runs on its own settings, as before, with a warning (vrfGroupWarnings).

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
)

// vrfLimitKey is a VRF's address family: each block has its own "bgp listen limit".
type vrfLimitKey struct{ vrf, fam string }

// vrfBlocks are the families of the address-family blocks of a VRF.
var vrfBlocks = []string{"ipv4", "ipv6"}

// noVRFFamilies: nothing says in which blocks the neighbor is (JSON), which means both.
func noVRFFamilies(n NeighborConfig) bool {
	return len(n.Families) == 0 && len(n.Deactivated) == 0 && len(n.InheritedFamilies) == 0
}

// family is the block a listen range is written in.
func (lr ListenRange) family() string {
	if p, err := netip.ParsePrefix(lr.Prefix); err == nil && p.Addr().Is6() {
		return "ipv6"
	}
	return "ipv4"
}

// limitIn is "bgp listen limit" of one block.
func (b *VRFBGPConfig) limitIn(fam string) int {
	for _, lr := range b.ListenRanges {
		if lr.family() == fam {
			return lr.Limit
		}
	}
	return 0
}

// settleVRFGroups brings the activation of VRF neighbors and groups into its canonical
// form, before the filters and options per family, which follow the blocks.
func (c *Config) settleVRFGroups() error {
	settle := func(n *NeighborConfig, member bool) {
		if noVRFFamilies(*n) {
			n.InheritedFamilies = slices.Clone(vrfBlocks)
		}
		var on, inherited []string
		for _, f := range n.Families {
			on = appendUnique(on, canonFamily(f))
		}
		for _, f := range n.InheritedFamilies {
			switch f = canonFamily(f); {
			case hasFamily(on, f) || hasFamily(n.Deactivated, f):
			case member:
				inherited = appendUnique(inherited, f)
			default:
				on = appendUnique(on, f)
			}
		}
		byFamily := func(a, b string) int { return slices.Index(afOrder, a) - slices.Index(afOrder, b) }
		slices.SortStableFunc(on, byFamily)
		slices.SortStableFunc(inherited, byFamily)
		n.Families, n.InheritedFamilies = on, inherited
	}
	if bg := c.BGP; bg != nil {
		for _, n := range bg.Neighbors {
			if len(n.InheritedFamilies) > 0 {
				return fmt.Errorf("neighbor %s: inherited_families applies to neighbors in a VRF", n.Address)
			}
		}
		for name, g := range bg.PeerGroups {
			if len(g.InheritedFamilies) > 0 {
				return fmt.Errorf("peer-group %s: inherited_families applies to neighbors in a VRF", name)
			}
		}
	}
	for i := range c.VRFs {
		b := c.VRFs[i].BGP
		if b == nil {
			continue
		}
		for j := range b.Neighbors {
			settle(&b.Neighbors[j], b.Neighbors[j].PeerGroup != "")
		}
		for name, g := range b.PeerGroups {
			settle(&g, false)
			b.PeerGroups[name] = g
		}
		if len(b.PeerGroups) == 0 {
			b.PeerGroups = nil
		}
		for j := range b.ListenRanges {
			lr := &b.ListenRanges[j]
			p, err := netip.ParsePrefix(lr.Prefix)
			if err != nil {
				return fmt.Errorf("vrf %s: listen range %q: bad prefix", c.VRFs[i].Name, lr.Prefix)
			}
			lr.Prefix, lr.Limit = p.Masked().String(), b.limitIn(lr.family())
		}
	}
	return nil
}

// vrfGroupsInto gives a VRF's instance its neighbors, groups, ranges and templates, with
// every activation resolved.
func (c *Config) vrfGroupsInto(bc *BGPConfig, b *VRFBGPConfig) {
	bc.ListenRanges = b.ListenRanges
	bc.SessionTemplates, bc.PolicyTemplates = c.BGP.SessionTemplates, c.BGP.PolicyTemplates
	if len(b.PeerGroups) > 0 {
		bc.PeerGroups = make(map[string]NeighborConfig, len(b.PeerGroups))
	}
	for name, g := range b.PeerGroups {
		g.Families, g.Deactivated, g.InheritedFamilies = vrfFamilies(g), nil, nil
		bc.PeerGroups[name] = g
	}
	for _, n := range b.Neighbors {
		g, member := b.PeerGroups[n.PeerGroup]
		var on, off []string
		for _, f := range vrfFamilies(n) {
			if member && !hasFamily(n.Families, f) && hasFamily(g.Deactivated, f) {
				continue
			}
			on = append(on, f)
		}
		if member {
			for _, f := range bc.PeerGroups[n.PeerGroup].Families {
				if !hasFamily(on, f) {
					off = append(off, f)
				}
			}
		} else {
			n.PeerGroup = "" // the VRF has no such group: vrfGroupWarnings
		}
		n.Families, n.Deactivated, n.InheritedFamilies = on, off, nil
		if bc.templateProblem(n) != "" {
			n.InheritSession, n.InheritPolicy = "", ""
		}
		bc.Neighbors = append(bc.Neighbors, n)
	}
}

// templateProblem is why a VRF neighbor cannot use the templates it names. Older releases
// accepted them in JSON and ignored them, so it is a warning and not an error.
func (bc *BGPConfig) templateProblem(n NeighborConfig) string {
	if n.InheritSession == "" && n.InheritPolicy == "" {
		return ""
	}
	if n.PeerGroup != "" {
		return "a peer-group member cannot inherit templates"
	}
	if _, ok := bc.SessionTemplates[n.InheritSession]; n.InheritSession != "" && !ok {
		return fmt.Sprintf("peer-session template %q is not defined", n.InheritSession)
	}
	if _, ok := bc.PolicyTemplates[n.InheritPolicy]; n.InheritPolicy != "" && !ok {
		return fmt.Sprintf("peer-policy template %q is not defined", n.InheritPolicy)
	}
	e := bc.effective(n)
	err := checkNeighbor("its templates do not fit", e)
	if err == nil {
		err = bc.checkPeerRole("its templates do not fit", e)
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

// checkVRFGroups validates the groups and ranges of a VRF, and its neighbors with what
// they inherit. validateVRFs has checked each neighbor's own settings.
func (c *Config) checkVRFGroups(v *VRFConfig) error {
	b, w := v.BGP, "vrf "+v.Name+": "
	for _, name := range sortedKeys(b.PeerGroups) {
		g, where := b.PeerGroups[name], w+"peer-group "+name
		_, addrErr := netip.ParseAddr(name)
		switch {
		case name == "" || strings.ContainsAny(name, " \t") || addrErr == nil:
			return fmt.Errorf("%s: bad name", where)
		case g.PeerGroup != "" || g.Address != "" || g.Interface:
			return fmt.Errorf("%s: cannot nest groups or set an address", where)
		case g.InheritSession != "" || g.InheritPolicy != "":
			return fmt.Errorf("%s: a peer group cannot inherit templates", where)
		case g.meshPeer():
			return fmt.Errorf("%s: mesh transport belongs to global BGP", where)
		case g.RemoteAS != 0 && g.RemoteASType != "":
			return fmt.Errorf("%s: remote_as and remote_as_type are mutually exclusive", where)
		}
		if err := checkVRFFamilies(where, g); err != nil {
			return err
		}
		if err := checkNeighbor(where, g); err != nil {
			return err
		}
	}
	bc := c.vrfBGPConfig(v)
	for _, n := range bc.Neighbors {
		where := w + "neighbor " + n.Address
		e := bc.effective(n)
		if !e.hasRemoteAS() {
			return fmt.Errorf("%s needs remote-as, its own or that of a peer group of this VRF", where)
		}
		if err := bc.checkPeerRole(where, e); err != nil {
			return err
		}
		if n.PeerGroup == "" {
			continue // its own settings are checked, templates in templateProblem
		}
		if err := checkNeighbor(where, e); err != nil {
			return err
		}
		if err := validateShutdownMessage(e); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for _, lr := range b.ListenRanges {
		where := w + "listen range " + lr.Prefix
		g, ok := bc.PeerGroups[lr.PeerGroup]
		switch {
		case !ok:
			return fmt.Errorf("%s: peer-group %q is not defined in this VRF", where, lr.PeerGroup)
		case seen[lr.Prefix]:
			return fmt.Errorf("%s: configured twice", where)
		case g.TCPAO != nil:
			return fmt.Errorf("%s: TCP-AO requires a static peer", where)
		case !g.hasRemoteAS():
			return fmt.Errorf("%s: peer-group %s needs a remote-as", where, lr.PeerGroup)
		}
		seen[lr.Prefix] = true
		if err := bc.checkPeerRole(where, bc.resolveAS(g)); err != nil {
			return err
		}
	}
	return nil
}

// checkVRFFamilies checks the activation states of a VRF neighbor or group.
func checkVRFFamilies(where string, n NeighborConfig) error {
	for _, f := range slices.Concat(n.Families, n.InheritedFamilies) {
		if f = canonFamily(f); f != "ipv4" && f != "ipv6" {
			return fmt.Errorf("%s: only ipv4/ipv6 unicast in a vrf", where)
		}
	}
	for _, f := range n.Deactivated {
		if f = canonFamily(f); f != "ipv4" && f != "ipv6" || hasFamily(n.Families, f) {
			return fmt.Errorf("%s: cannot deactivate %s", where, f)
		}
	}
	return nil
}

// vrfInstances are the BGP instances of the VRFs, for what has to look at every neighbor
// with what it inherits.
func (c *Config) vrfInstances() (out []*BGPConfig) {
	if c.BGP == nil {
		return nil
	}
	for i := range c.VRFs {
		if c.VRFs[i].BGP != nil {
			out = append(out, c.vrfBGPConfig(&c.VRFs[i]))
		}
	}
	return out
}

// vrfGroupWarnings are the peer groups and templates that VRF neighbors name and do not get.
func vrfGroupWarnings(c *Config) (out []string) {
	if c.BGP == nil {
		return nil
	}
	for i := range c.VRFs {
		v := &c.VRFs[i]
		if v.BGP == nil {
			continue
		}
		bc := c.vrfBGPConfig(v)
		for _, n := range v.BGP.Neighbors {
			if n.PeerGroup != "" {
				_, global := c.BGP.PeerGroups[n.PeerGroup]
				if _, ok := v.BGP.PeerGroups[n.PeerGroup]; !ok {
					out = append(out, undefinedVRFGroup(v.Name, n.Address, n.PeerGroup, global))
					n.PeerGroup = "" // as in the instance (vrfGroupsInto)
				}
			}
			if why := bc.templateProblem(n); why != "" {
				out = append(out, fmt.Sprintf("vrf %s: neighbor %s does not inherit its templates: %s", v.Name, n.Address, why))
			}
		}
	}
	return out
}

func undefinedVRFGroup(vrf, addr, group string, global bool) string {
	l := fmt.Sprintf("vrf %s: neighbor %s names peer-group %s, which is not defined in this VRF: it uses its own settings only", vrf, addr, group)
	if global {
		l += " (the group of that name outside of the VRF does not count here)"
	}
	return l
}

// vrfGroupNotes is vrfGroupWarnings for a configuration being edited.
func vrfGroupNotes(tree []*cfgLine) []string {
	var out []string
	for _, r := range tree {
		if !strings.HasPrefix(r.text, "router bgp ") {
			continue
		}
		global := map[string]bool{}
		defined := map[string]map[string]bool{}
		type use struct{ vrf, addr, group string }
		var uses []use
		for _, l := range r.children {
			if f := strings.Fields(l.text); len(f) == 3 && f[0] == "neighbor" && f[2] == "peer-group" {
				global[f[1]] = true
			}
			_, vrf, ok := strings.Cut(l.text, " vrf ")
			if !ok || !strings.HasPrefix(l.text, "address-family ") {
				continue
			}
			if defined[vrf] == nil {
				defined[vrf] = map[string]bool{}
			}
			ifaces := map[string]bool{}
			for _, x := range l.children {
				if f := strings.Fields(x.text); len(f) > 2 && f[0] == "neighbor" && f[2] == "interface" {
					ifaces[f[1]] = true
				}
			}
			for _, x := range l.children {
				f := strings.Fields(strings.TrimPrefix(x.text, "no "))
				if len(f) < 3 || f[0] != "neighbor" {
					continue
				}
				if _, err := netip.ParseAddr(f[1]); err != nil && !ifaces[f[1]] {
					defined[vrf][f[1]] = true // any line about a name makes the group
				} else if i := slices.Index(f, "peer-group"); i >= 2 && i+1 < len(f) && !slices.Contains(uses, use{vrf, f[1], f[i+1]}) {
					uses = append(uses, use{vrf, f[1], f[i+1]})
				}
			}
		}
		for _, u := range uses {
			if !defined[u.vrf][u.group] {
				out = append(out, undefinedVRFGroup(u.vrf, u.addr, u.group, global[u.group]))
			}
		}
	}
	return out
}

// vrfGroupUnit only logs the warnings, once per configuration that has them.
func vrfGroupUnit() *unit {
	u := &unit{name: "vrf-peer-groups", class: classUpdate,
		spec: func(c *Config) any {
			if w := vrfGroupWarnings(c); len(w) > 0 {
				return w
			}
			return nil
		},
		start: func(c *Config) error {
			for _, w := range vrfGroupWarnings(c) {
				slog.Warn("bgp peer group or template without effect", "line", w)
			}
			return nil
		}}
	u.update = func(_, c *Config) error { return u.start(c) }
	return u
}

// ---- IOS text

// vrfGroups lends the parser the groups of a VRF while it reads one of its lines (inVRFBGP).
func (b *iosB) vrfGroups(vb *VRFBGPConfig) (done func()) {
	groups, limit := b.groups, b.listenLim
	key := vrfLimitKey{b.bgpVRF, b.bgpAF}
	b.groups, b.listenLim = map[string]*NeighborConfig{}, b.vrfLimits[key]
	for name, g := range vb.PeerGroups {
		b.groups[name] = &g
	}
	return func() {
		vb.PeerGroups = nil
		if len(b.groups) > 0 {
			vb.PeerGroups = make(map[string]NeighborConfig, len(b.groups))
		}
		for name, g := range b.groups {
			vb.PeerGroups[name] = *g
		}
		if b.listenLim != b.vrfLimits[key] {
			if b.vrfLimits == nil {
				b.vrfLimits = map[vrfLimitKey]int{}
			}
			b.vrfLimits[key] = b.listenLim
		}
		b.groups, b.listenLim = groups, limit
	}
}

// finishVRFGroups gives each range the limit of its block, which may follow it.
func (b *iosB) finishVRFGroups() {
	for i := range b.c.VRFs {
		v := &b.c.VRFs[i]
		if v.BGP == nil {
			continue
		}
		for j := range v.BGP.ListenRanges {
			lr := &v.BGP.ListenRanges[j]
			lr.Limit = b.vrfLimits[vrfLimitKey{v.Name, lr.family()}]
		}
	}
}

// inVRFBlock notes that the neighbor or group is configured in the current block of a VRF.
func (b *iosB) inVRFBlock(n *NeighborConfig) {
	if b.bgpVRF != "" && !hasFamily(n.Deactivated, b.bgpAF) && !hasFamily(n.Families, b.bgpAF) {
		n.InheritedFamilies = appendUnique(n.InheritedFamilies, b.bgpAF)
	}
}

// addVRFGroupGrammar adds "bgp listen" to the address families of a VRF.
func addVRFGroupGrammar(g map[string]*cliNode) {
	add := func(b *iosB, t []string) error {
		p, err := netip.ParsePrefix(t[3])
		if err != nil {
			return err
		}
		lr := ListenRange{Prefix: p.Masked().String(), PeerGroup: t[5]}
		if fam := lr.family(); fam != b.bgpAF {
			return fmt.Errorf("listen range %s does not belong to address family %s", lr.Prefix, b.bgpAF)
		}
		b.c.BGP.ListenRanges = append(b.c.BGP.ListenRanges, lr)
		return nil
	}
	group := func() *cliNode {
		return kw("peer-group", "Member of the peer-group", param("WORD", "Peer-group name").set(add))
	}
	listen := kw("listen", "Neighbors that connect from a prefix",
		kw("range", "Accept sessions from a prefix",
			param("A.B.C.D/M", "IPv4 prefix", group()).many(), param("X:X::X/M", "IPv6 prefix", group()).many()),
		kw("limit", "Maximum number of dynamic neighbors per range",
			param("<1-5000>", "Limit").set(func(b *iosB, t []string) error { b.listenLim = atoi(t[3]); return nil })))
	if n := childNamed(g[modeBGPVRF], "bgp"); n != nil {
		n.children = append(n.children, listen)
		return
	}
	g[modeBGPVRF].children = append(g[modeBGPVRF].children, kw("bgp", "BGP specific commands", listen))
}

// vrfNeighborLines are the lines of a neighbor or group in one block, nil when it is not in it.
func vrfNeighborLines(n NeighborConfig, fam string) []string {
	if !slices.Contains(vrfBlockFamilies(n), fam) {
		return nil
	}
	var lines []string
	add := func(_ int, f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
	if n.Interface {
		lines = append(lines, interfaceNeighborLines(n)...)
	} else {
		if n.hasRemoteAS() {
			add(0, "neighbor %s remote-as %s", n.Address, remoteASText(n))
		}
		if n.PeerGroup != "" {
			add(0, "neighbor %s peer-group %s", n.Address, n.PeerGroup)
		}
	}
	renderNeighbor(add, n)
	lines = append(lines, renderAFPolicy(n.Address, n.AFPolicy[fam])...)           // bgp_afpolicy.go
	lines = append(lines, renderNeighborAFOptions(n.Address, n.AFOptions[fam])...) // bgp_afopts.go
	switch {
	case hasFamily(n.Deactivated, fam):
		add(0, "no neighbor %s activate", n.Address) // bgp_af.go
	case n.PeerGroup == "" || hasFamily(n.Families, fam):
		add(0, "neighbor %s activate", n.Address)
	}
	return lines
}

// vrfGroupLines are the groups and listen ranges of one block, which come before the
// neighbors that use them.
func vrfGroupLines(b *VRFBGPConfig, fam string) (lines []string) {
	for _, name := range sortedKeys(b.PeerGroups) {
		g := b.PeerGroups[name]
		g.Address = name
		if l := vrfNeighborLines(g, fam); l != nil {
			lines = append(append(lines, "neighbor "+name+" peer-group"), l...)
		}
	}
	if lim := b.limitIn(fam); lim > 0 {
		lines = append(lines, fmt.Sprintf("bgp listen limit %d", lim))
	}
	for _, lr := range b.ListenRanges {
		if lr.family() == fam {
			lines = append(lines, fmt.Sprintf("bgp listen range %s peer-group %s", lr.Prefix, lr.PeerGroup))
		}
	}
	return lines
}

// ---- show

// peerGroupMembers are the neighbors and ranges of a group.
func (bg *BGPConfig) peerGroupMembers(name string) (neighbors, ranges []string) {
	for _, n := range bg.Neighbors {
		if n.PeerGroup == name {
			neighbors = append(neighbors, n.Address)
		}
	}
	for _, lr := range bg.ListenRanges {
		if lr.PeerGroup == name {
			ranges = append(ranges, lr.Prefix)
		}
	}
	return neighbors, ranges
}

// bgpPeerGroupShowNode is "show ip bgp peer-group [NAME]", in the default instance or the
// VRF of the command.
func bgpPeerGroupShowNode() *cliNode {
	show := func(c *cliCtx, a []string) error {
		var cfg Config
		if err := c.get("/api/config", &cfg); err != nil {
			return err
		}
		bg := cfg.BGP
		if bg != nil && c.vrf != "" {
			bg = nil
			for i := range cfg.VRFs {
				if cfg.VRFs[i].Name == c.vrf && cfg.VRFs[i].BGP != nil {
					bg = cfg.vrfBGPConfig(&cfg.VRFs[i])
				}
			}
		}
		if bg == nil {
			fmt.Fprintln(c.out, "% BGP not active")
			return nil
		}
		var ns []BGPNeighborStatus
		if err := c.get("/api/bgp/neighbors", &ns); err != nil {
			return err
		}
		printBGPPeerGroups(c, bg, ns, a)
		return nil
	}
	return kw("peer-group", "Display information on peer-groups", param("WORD", "Peer-group name").do(show)).do(show)
}

func printBGPPeerGroups(c *cliCtx, bg *BGPConfig, ns []BGPNeighborStatus, only []string) {
	names := sortedKeys(bg.PeerGroups)
	if len(only) > 0 {
		if _, ok := bg.PeerGroups[only[0]]; !ok {
			fmt.Fprintf(c.out, "%% No peer-group %s\n", only[0])
			return
		}
		names = only[:1]
	}
	for i, name := range names {
		if i > 0 {
			fmt.Fprintln(c.out)
		}
		g := bg.PeerGroups[name]
		as := ""
		if g.hasRemoteAS() {
			as = ", remote AS " + remoteASText(g)
		}
		fmt.Fprintf(c.out, "BGP peer-group is %s%s\n", name, as)
		if g.Description != "" {
			fmt.Fprintf(c.out, " Description: %s\n", g.Description)
		}
		var fams []string
		for _, f := range bg.effective(g).Families {
			if w, err := parseFamily(f); err == nil {
				fams = append(fams, famTitle[w.String()])
			}
		}
		fmt.Fprintf(c.out, "  Address families: %s\n", orStr(strings.Join(fams, ", "), "none"))
		members, ranges := bg.peerGroupMembers(name)
		state := map[string]string{}
		for _, n := range ns {
			if n.PeerGroup != name {
				continue
			}
			state[n.Address] = n.State
			if !slices.Contains(members, n.Address) {
				members = append(members, n.Address)
				state[n.Address] += ", dynamic"
			}
		}
		for _, r := range ranges {
			fmt.Fprintf(c.out, "  Listen range: %s\n", r)
		}
		if len(members) == 0 {
			fmt.Fprintln(c.out, "  No members")
			continue
		}
		fmt.Fprintln(c.out, "  Members:")
		for _, m := range members {
			fmt.Fprintf(c.out, "    %-39s %s\n", m, orStr(state[m], "Idle"))
		}
	}
}

// ---- configure terminal

// vrfBGPBlocks are the address-family blocks of the VRF being configured.
func (s *cfgSession) vrfBGPBlocks() (out []*cfgLine) {
	if s.mode() != modeBGPVRF || len(s.stack) < 2 {
		return nil
	}
	_, vrf, _ := strings.Cut(s.stack[len(s.stack)-1].text, " vrf ")
	for _, l := range s.stack[len(s.stack)-2].children {
		if _, v, ok := strings.Cut(l.text, " vrf "); ok && v == vrf && strings.HasPrefix(l.text, "address-family ") {
			out = append(out, l)
		}
	}
	return out
}

// vrfFamilySetting: the line "neighbor X ..." belongs to the address family of its block.
// Everything else is one setting of the neighbor, written in each of its blocks.
func vrfFamilySetting(canon []string) bool {
	switch canon[2] {
	case "activate", "route-map", "prefix-list", "filter-list", "unsuppress-map", "aigp", "dmzlink-bw", "advertise":
		return true
	case "capability":
		return len(canon) > 3 && canon[3] == "orf"
	}
	return false
}

// vrfInterfaceNeighbor reports a neighbor on an interface in the VRF being configured.
func (s *cfgSession) vrfInterfaceNeighbor(name string) bool {
	return slices.ContainsFunc(s.vrfBGPBlocks(), func(b *cfgLine) bool {
		return slices.ContainsFunc(b.children, func(l *cfgLine) bool { return tokensHavePrefix(l.text, []string{"neighbor", name, "interface"}) })
	})
}

// vrfGroupAS: name is a peer group of the VRF being configured or a member of one, whose AS
// can go while the neighbor stays. For any other neighbor "no ... remote-as" takes it out of
// one address family.
func (s *cfgSession) vrfGroupAS(name string) bool {
	return slices.ContainsFunc(s.vrfBGPBlocks(), func(b *cfgLine) bool {
		return slices.ContainsFunc(b.children, func(l *cfgLine) bool {
			return tokensHavePrefix(l.text, []string{"neighbor", name, "peer-group"}) ||
				tokensHavePrefix(l.text, []string{"neighbor", name, "interface"}) && strings.Contains(l.text, " peer-group ")
		})
	})
}

// setVRFShared follows a neighbor setting just typed in one address family of a VRF into the
// other family's block, where it has its old value: the block that is read last would win.
// n, canon and k are the line's node, words and key length.
func (s *cfgSession) setVRFShared(n *cliNode, canon []string, k int) {
	if s.mode() != modeBGPVRF || len(canon) < 3 || canon[0] != "neighbor" || vrfFamilySetting(canon) || n.multi && n.keyLen == 0 {
		return
	}
	root, text := iosGrammar()[s.mode()], strings.Join(canon, " ")
	for _, b := range s.vrfBGPBlocks() {
		if b == s.stack[len(s.stack)-1] {
			continue
		}
		done := false
		b.children = slices.DeleteFunc(b.children, func(l *cfgLine) bool {
			ln, lc, _, err := parseCanon(root, l.text, false)
			if err != nil || ln.multi != n.multi || ln.keyLen != n.keyLen || len(lc) < k || !tokensHavePrefix(l.text, canon[:k]) ||
				nodeAt(root, lc, k) != nodeAt(root, canon, k) {
				return false
			}
			twice := done
			l.text, done = text, true
			return twice
		})
	}
}

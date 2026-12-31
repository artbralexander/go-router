package main

// BGP peer templates (IOS dynamic neighbor templates):
//
//   router bgp 65000
//    template peer-session IBGP
//     remote-as 65000
//     update-source lo0
//     inherit peer-session BASE
//    exit-peer-session
//    template peer-policy RR
//     route-reflector-client
//     route-map IN in
//     inherit peer-policy COMMON 10
//    exit-peer-policy
//    neighbor 10.0.0.2 inherit peer-session IBGP
//    neighbor 10.0.0.2 inherit peer-policy RR
//
// A thin layer over the peer-group machinery: a template is a NeighborConfig restricted to
// session or policy settings; effective() fills what the neighbor leaves unset, first from
// its policy template (and what that inherits), then from its session template chain.
// Precedence, as on IOS: the neighbor's own lines, then the template it names directly, then
// the inherited templates (for policy templates, a higher sequence number wins over a lower
// one). The templates also serve the neighbors of VRFs (vrfGroupsInto). A neighbor cannot be both in a peer group and inherit templates (IOS refuses it).

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
)

// BGPTemplate is one peer-session or peer-policy template.
type BGPTemplate struct {
	NeighborConfig
	// Inherit is the peer-session template this session template inherits.
	Inherit string `json:"inherit,omitempty"`
	// Policies are the peer-policy templates this policy template inherits.
	Policies []BGPPolicyRef `json:"inherit_policies,omitempty"`
}

// BGPPolicyRef is "inherit peer-policy NAME SEQ".
type BGPPolicyRef struct {
	Name string `json:"name"`
	Seq  int    `json:"seq"`
}

const bgpTemplateDepth = 7 // IOS: up to seven levels of inheritance

// Fields a session template may set; everything else a template sets must be policy.
var bgpSessionFields = map[string]bool{
	"RemoteAS": true, "RemoteASType": true, "Description": true, "Port": true, "Passive": true,
	"LocalAddress": true, "LocalAS": true, "LocalASNoPrepend": true, "LocalASReplace": true,
	"EBGPMultihop": true, "TTLSecurity": true, "TCPAO": true, "Password": true, "HoldTime": true,
	"Keepalive": true, "Shutdown": true, "ShutdownMessage": true, "BFD": true, "BFDMode": true,
	"BFDStrict": true, "BFDProfile": true, "DisableConnectedCheck": true, "GracefulRestartDisable": true,
	"ExtendedNextHop": true, "WGOverlay": true, "LocalRole": true, "LocalRoleStrict": true,
	"SlowPeer": true,
}

var bgpPolicyFields = map[string]bool{
	"RouteMapIn": true, "RouteMapOut": true, "PrefixListIn": true, "PrefixListOut": true,
	"FilterListIn": true, "FilterListOut": true, "NoSendCommunity": true, "Weight": true,
	"SoftReconfigIn": true, "NextHopSelf": true, "NextHopSelfAll": true, "NextHopUnchanged": true, "MaxPrefix": true,
	"MaxPrefixWarnOnly": true, "MaxPrefixRestart": true, "AllowASIn": true, "ASOverride": true,
	"RemovePrivateAS": true, "DefaultOriginate": true, "DefaultOriginateMap": true,
	"RRClient": true, "RouteServerClient": true, "AdvertiseMap": true, "ConditionMap": true,
	"ConditionType": true, "AddPath": true, "AddPathRX": true, "AddPathLimit": true,
}

// The template command words, picked from the neighbor grammar.
var (
	bgpSessionWords = []string{"remote-as", "description", "transport", "update-source", "local-as", "ebgp-multihop",
		"ttl-security", "tcp-ao", "password", "timers", "shutdown", "bfd", "fall-over", "disable-connected-check",
		"graceful-restart-disable", "capability", "local-role", "slow-peer"}
	bgpPolicyWords = []string{"route-map", "prefix-list", "filter-list", "send-community", "weight", "soft-reconfiguration",
		"next-hop-self", "next-hop-unchanged", "maximum-prefix", "allowas-in", "as-override", "remove-private-as",
		"default-originate", "route-reflector-client", "route-server-client", "advertise-map", "addpath-tx-all-paths",
		"addpath-tx-bestpath-per-as", "addpath-rx", "addpath-limit"}
)

// fillFrom sets every field of n that is unset from t, for the fields in allowed.
func fillFrom(n NeighborConfig, t NeighborConfig, allowed map[string]bool) NeighborConfig {
	if allowed["RemoteAS"] && n.hasRemoteAS() {
		t.RemoteAS, t.RemoteASType = 0, "" // the more specific remote-as wins whole
	}
	if allowed["DefaultOriginate"] {
		n.DefaultOriginateFamilies = originateFamilies(n, t)
	}
	nv, tv := reflect.ValueOf(&n).Elem(), reflect.ValueOf(t)
	for i := 0; i < nv.NumField(); i++ {
		name := nv.Type().Field(i).Name
		if !allowed[name] || !nv.Field(i).IsZero() {
			continue
		}
		nv.Field(i).Set(tv.Field(i))
	}
	return n
}

// sessionChain returns the settings of session template name with everything it
// inherits filled in.
func (bg *BGPConfig) sessionChain(name string, depth int) NeighborConfig {
	t, ok := bg.SessionTemplates[name]
	if !ok || depth > bgpTemplateDepth {
		return NeighborConfig{}
	}
	n := t.NeighborConfig
	if t.Inherit != "" {
		n = fillFrom(n, bg.sessionChain(t.Inherit, depth+1), bgpSessionFields)
	}
	return n
}

// policyChain returns the settings of policy template name with everything it inherits.
func (bg *BGPConfig) policyChain(name string, depth int) NeighborConfig {
	t, ok := bg.PolicyTemplates[name]
	if !ok || depth > bgpTemplateDepth {
		return NeighborConfig{}
	}
	n := t.NeighborConfig
	refs := slices.Clone(t.Policies)
	sort.Slice(refs, func(a, b int) bool { return refs[a].Seq > refs[b].Seq }) // higher sequence first
	for _, r := range refs {
		n = fillFrom(n, bg.policyChain(r.Name, depth+1), bgpPolicyFields)
	}
	return n
}

// applyTemplates fills a neighbor's unset settings from the templates it inherits.
func (bg *BGPConfig) applyTemplates(n NeighborConfig) NeighborConfig {
	if n.PeerGroup != "" {
		return n
	}
	if n.InheritPolicy != "" {
		n = fillFrom(n, bg.policyChain(n.InheritPolicy, 1), bgpPolicyFields)
	}
	if n.InheritSession != "" {
		n = fillFrom(n, bg.sessionChain(n.InheritSession, 1), bgpSessionFields)
	}
	return n
}

// templateFieldsOnly reports the first field t sets outside allowed.
func templateFieldsOnly(t NeighborConfig, allowed map[string]bool) string {
	v := reflect.ValueOf(t)
	for i := 0; i < v.NumField(); i++ {
		if name := v.Type().Field(i).Name; !allowed[name] && !v.Field(i).IsZero() {
			return name
		}
	}
	return ""
}

func (bg *BGPConfig) validateTemplates() error {
	for name, t := range bg.SessionTemplates {
		w := "template peer-session " + name
		if name == "" || strings.ContainsAny(name, " \t") {
			return fmt.Errorf("%s: bad name", w)
		}
		if f := templateFieldsOnly(t.NeighborConfig, bgpSessionFields); f != "" {
			return fmt.Errorf("%s: %s is not a session setting", w, f)
		}
		if len(t.Policies) > 0 {
			return fmt.Errorf("%s: a session template cannot inherit policy templates", w)
		}
		seen := map[string]bool{name: true}
		for p, d := t.Inherit, 1; p != ""; p, d = bg.SessionTemplates[p].Inherit, d+1 {
			if _, ok := bg.SessionTemplates[p]; !ok {
				return fmt.Errorf("%s: inherits peer-session %q, which is not defined", w, p)
			}
			if seen[p] {
				return fmt.Errorf("%s: inheritance loop through %s", w, p)
			}
			if d >= bgpTemplateDepth {
				return fmt.Errorf("%s: more than %d levels of inheritance", w, bgpTemplateDepth)
			}
			seen[p] = true
		}
		if err := checkNeighbor(w, t.NeighborConfig); err != nil {
			return err
		}
		if t.RemoteAS != 0 && t.RemoteASType != "" {
			return fmt.Errorf("%s: remote_as and remote_as_type are mutually exclusive", w)
		}
	}
	for name, t := range bg.PolicyTemplates {
		w := "template peer-policy " + name
		if name == "" || strings.ContainsAny(name, " \t") {
			return fmt.Errorf("%s: bad name", w)
		}
		if f := templateFieldsOnly(t.NeighborConfig, bgpPolicyFields); f != "" {
			return fmt.Errorf("%s: %s is not a policy setting", w, f)
		}
		if t.Inherit != "" {
			return fmt.Errorf("%s: a policy template cannot inherit a session template", w)
		}
		if len(t.Policies) > bgpTemplateDepth {
			return fmt.Errorf("%s: at most %d inherited policy templates", w, bgpTemplateDepth)
		}
		if err := bg.policyLoop(name, map[string]bool{}, 1); err != nil {
			return fmt.Errorf("%s: %w", w, err)
		}
		if err := checkNeighbor(w, t.NeighborConfig); err != nil {
			return err
		}
	}
	for _, n := range bg.Neighbors {
		w := "neighbor " + n.Address
		if (n.InheritSession != "" || n.InheritPolicy != "") && n.PeerGroup != "" {
			return fmt.Errorf("%s: a peer-group member cannot inherit templates", w)
		}
		if _, ok := bg.SessionTemplates[n.InheritSession]; n.InheritSession != "" && !ok {
			return fmt.Errorf("%s: peer-session template %q is not defined", w, n.InheritSession)
		}
		if _, ok := bg.PolicyTemplates[n.InheritPolicy]; n.InheritPolicy != "" && !ok {
			return fmt.Errorf("%s: peer-policy template %q is not defined", w, n.InheritPolicy)
		}
	}
	for name, g := range bg.PeerGroups {
		if g.InheritSession != "" || g.InheritPolicy != "" {
			return fmt.Errorf("peer-group %s: a peer group cannot inherit templates", name)
		}
	}
	return nil
}

func (bg *BGPConfig) policyLoop(name string, path map[string]bool, depth int) error {
	if path[name] {
		return fmt.Errorf("inheritance loop through %s", name)
	}
	if depth > bgpTemplateDepth {
		return fmt.Errorf("more than %d levels of inheritance", bgpTemplateDepth)
	}
	path[name] = true
	defer delete(path, name)
	for _, r := range bg.PolicyTemplates[name].Policies {
		if _, ok := bg.PolicyTemplates[r.Name]; !ok {
			return fmt.Errorf("inherits peer-policy %q, which is not defined", r.Name)
		}
		if r.Seq < 1 || r.Seq > 65535 {
			return fmt.Errorf("inherit peer-policy %s: sequence must be 1-65535", r.Name)
		}
		if err := bg.policyLoop(r.Name, path, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// templateUsers lists the neighbors that use a template directly or through inheritance.
func (bg *BGPConfig) templateUsers(kind, name string) []string {
	uses := func(n NeighborConfig) bool {
		var p string
		if kind == "session" {
			for p, d := n.InheritSession, 0; p != "" && d <= bgpTemplateDepth; p, d = bg.SessionTemplates[p].Inherit, d+1 {
				if p == name {
					return true
				}
			}
			return false
		}
		p = n.InheritPolicy
		var walk func(string, int) bool
		walk = func(t string, d int) bool {
			if t == name {
				return true
			}
			if d > bgpTemplateDepth {
				return false
			}
			for _, r := range bg.PolicyTemplates[t].Policies {
				if walk(r.Name, d+1) {
					return true
				}
			}
			return false
		}
		return p != "" && walk(p, 1)
	}
	var out []string
	for _, n := range bg.Neighbors {
		if uses(n) {
			out = append(out, n.Address)
		}
	}
	return out
}

// ---- IOS grammar and rendering

const (
	modeBGPSessTmpl = "config-router-stmp"
	modeBGPPolTmpl  = "config-router-ptmp"
)

// iosTmpl is the template being configured; its key stands in for a neighbor address.
type iosTmpl struct {
	kind, name string
	session    map[string]*BGPTemplate
	policy     map[string]*BGPTemplate
}

const tmplKey = "\x00template" // never a neighbor address or a peer-group name

// tmplNeighbor returns the template being configured when addr is its key.
func (b *iosB) tmplNeighbor(addr string) *NeighborConfig {
	if addr != tmplKey {
		return nil
	}
	if t := b.curTemplate(); t != nil {
		return &t.NeighborConfig
	}
	return nil
}

func (b *iosB) curTemplate() *BGPTemplate {
	switch b.tmpl.kind {
	case "session":
		return b.tmpl.session[b.tmpl.name]
	case "policy":
		return b.tmpl.policy[b.tmpl.name]
	}
	return nil
}

// cloneForTemplate copies a neighbor grammar subtree; each apply gets the tokens a
// "neighbor KEY ..." line would have had.
func cloneForTemplate(n *cliNode, seen map[*cliNode]*cliNode) *cliNode {
	if c, ok := seen[n]; ok {
		return c
	}
	c := *n
	seen[n] = &c
	if c.keyLen > 2 {
		c.keyLen -= 2
	}
	if f := n.apply; f != nil {
		c.apply = func(b *iosB, t []string) error {
			if len(t) > 0 && t[0] == "no" {
				return f(b, append([]string{"no", "neighbor", tmplKey}, t[1:]...))
			}
			return f(b, append([]string{"neighbor", tmplKey}, t...))
		}
	}
	c.children = make([]*cliNode, len(n.children))
	for i, ch := range n.children {
		c.children[i] = cloneForTemplate(ch, seen)
	}
	return &c
}

// addBGPTemplateGrammar adds "template peer-session|peer-policy NAME" under router bgp,
// their modes, and "neighbor X inherit peer-session|peer-policy NAME".
func addBGPTemplateGrammar(g map[string]*cliNode) {
	var src *cliNode
	for _, p := range childNamed(g[modeBGP], "neighbor").children {
		if p.word == "PEER-GROUP" {
			src = p
		}
	}
	pick := func(words []string) []*cliNode {
		var out []*cliNode
		seen := map[*cliNode]*cliNode{}
		for _, ch := range src.children {
			if slices.Contains(words, ch.word) {
				out = append(out, cloneForTemplate(ch, seen))
			}
		}
		return out
	}
	enter := func(kind string) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			if b.tmpl.session == nil {
				b.tmpl.session, b.tmpl.policy = map[string]*BGPTemplate{}, map[string]*BGPTemplate{}
			}
			m := b.tmpl.session
			if kind == "policy" {
				m = b.tmpl.policy
			}
			if m[t[2]] == nil {
				m[t[2]] = &BGPTemplate{}
			}
			b.tmpl.kind, b.tmpl.name = kind, t[2]
			return nil
		}
	}
	sess := kw("", "", pick(bgpSessionWords)...)
	sess.children = append(sess.children,
		kw("inherit", "Inherit a template", kw("peer-session", "Inherit a peer-session template",
			param("WORD", "Template name").set(func(b *iosB, t []string) error {
				b.curTemplate().Inherit = t[2]
				return nil
			}))))
	pol := kw("", "", pick(bgpPolicyWords)...)
	pol.children = append(pol.children,
		kw("inherit", "Inherit a template", kw("peer-policy", "Inherit a peer-policy template",
			param("WORD", "Template name", param("<1-65535>", "Sequence number (a higher one wins a conflict)").set(func(b *iosB, t []string) error {
				tp := b.curTemplate()
				tp.Policies = slices.DeleteFunc(tp.Policies, func(r BGPPolicyRef) bool { return r.Name == t[2] })
				tp.Policies = append(tp.Policies, BGPPolicyRef{Name: t[2], Seq: atoi(t[3])})
				return nil
			}).many()))))
	g[modeBGPSessTmpl], g[modeBGPPolTmpl] = sess, pol
	modePrompt[modeBGPSessTmpl], modePrompt[modeBGPPolTmpl] = "config-router-stmp", "config-router-ptmp"
	g[modeBGP].children = append(g[modeBGP].children,
		kw("template", "Enter template command mode",
			kw("peer-session", "Template configuration for session parameters",
				param("WORD", "Name of peer-session template").enter(modeBGPSessTmpl).set(enter("session"))),
			kw("peer-policy", "Template configuration for policy parameters",
				param("WORD", "Name of peer-policy template").enter(modeBGPPolTmpl).set(enter("policy")))))
	inherit := func(policyOnly bool) *cliNode {
		set := func(kind string) func(b *iosB, t []string) error {
			return func(b *iosB, t []string) error {
				n := b.neighbor(t[1])
				if kind == "session" {
					n.InheritSession = t[4]
				} else {
					n.InheritPolicy = t[4]
				}
				return nil
			}
		}
		ch := []*cliNode{kw("peer-policy", "Inherit a peer-policy template", param("WORD", "Template name").set(set("policy")))}
		if !policyOnly {
			ch = append(ch, kw("peer-session", "Inherit a peer-session template", param("WORD", "Template name").set(set("session"))))
		}
		return kw("inherit", "Inherit a template", ch...)
	}
	for mode, policyOnly := range map[string]bool{modeBGP: false, modeBGPAF: true, modeBGPVRF: false} {
		for _, p := range childNamed(g[mode], "neighbor").children {
			if p.word == "A.B.C.D" || p.word == "X:X::X" {
				p.children = append(p.children, inherit(policyOnly))
			}
		}
	}
}

// finishTemplates stores the parsed templates in the configuration.
func (b *iosB) finishTemplates() {
	if b.c.BGP == nil {
		return
	}
	for name, t := range b.tmpl.session {
		if b.c.BGP.SessionTemplates == nil {
			b.c.BGP.SessionTemplates = map[string]BGPTemplate{}
		}
		b.c.BGP.SessionTemplates[name] = *t
	}
	for name, t := range b.tmpl.policy {
		if b.c.BGP.PolicyTemplates == nil {
			b.c.BGP.PolicyTemplates = map[string]BGPTemplate{}
		}
		b.c.BGP.PolicyTemplates[name] = *t
	}
}

// renderBGPTemplates writes the templates, each as its own block under router bgp.
func renderBGPTemplates(w func(int, string, ...any), bg *BGPConfig) {
	block := func(kind string, m map[string]BGPTemplate) {
		names := make([]string, 0, len(m))
		for name := range m {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			t := m[name]
			w(1, "template peer-%s %s", kind, name)
			const ph = "TEMPLATE-PLACEHOLDER"
			n := t.NeighborConfig
			n.Address = ph
			capture := func(_ int, f string, a ...any) {
				l := fmt.Sprintf(f, a...)
				if rest, ok := strings.CutPrefix(l, "neighbor "+ph+" "); ok {
					w(2, "%s", rest)
				} else if rest, ok := strings.CutPrefix(l, "no neighbor "+ph+" "); ok {
					w(2, "no %s", rest)
				}
			}
			if n.hasRemoteAS() {
				capture(1, "neighbor %s remote-as %s", ph, remoteASText(n))
			}
			renderNeighbor(capture, n)
			if t.Inherit != "" {
				w(2, "inherit peer-session %s", t.Inherit)
			}
			for _, r := range t.Policies {
				w(2, "inherit peer-policy %s %d", r.Name, r.Seq)
			}
			w(1, "exit-peer-%s", kind)
		}
	}
	block("session", bg.SessionTemplates)
	block("policy", bg.PolicyTemplates)
}

// renderNeighborInherit writes a neighbor's inherit lines.
func renderNeighborInherit(w func(int, string, ...any), n NeighborConfig) {
	if n.InheritSession != "" {
		w(1, "neighbor %s inherit peer-session %s", n.Address, n.InheritSession)
	}
	if n.InheritPolicy != "" {
		w(1, "neighbor %s inherit peer-policy %s", n.Address, n.InheritPolicy)
	}
}

// ---- show ip bgp template peer-session|peer-policy [NAME]

func bgpTemplateShowNode() *cliNode {
	show := func(kind string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			var cfg Config
			if err := c.get("/api/config", &cfg); err != nil {
				return err
			}
			if cfg.BGP == nil {
				fmt.Fprintln(c.out, "% BGP not active")
				return nil
			}
			printBGPTemplates(c, cfg.BGP, kind, a)
			return nil
		}
	}
	node := func(kind, help string) *cliNode {
		return kw("peer-"+kind, help, param("WORD", "Template name").do(show(kind))).do(show(kind))
	}
	return kw("template", "Display peer templates",
		node("session", "Display peer-session templates"), node("policy", "Display peer-policy templates"))
}

// templateLines renders one template's own settings as its block lines.
func templateLines(kind string, t BGPTemplate) []string {
	var lines []string
	w := func(depth int, f string, a ...any) {
		if depth == 2 {
			lines = append(lines, fmt.Sprintf(f, a...))
		}
	}
	m := map[string]BGPTemplate{"x": t}
	if kind == "session" {
		renderBGPTemplates(w, &BGPConfig{SessionTemplates: m})
	} else {
		renderBGPTemplates(w, &BGPConfig{PolicyTemplates: m})
	}
	return slices.DeleteFunc(lines, func(l string) bool { return strings.HasPrefix(l, "inherit ") })
}

func printBGPTemplates(c *cliCtx, bg *BGPConfig, kind string, only []string) {
	m := bg.SessionTemplates
	if kind == "policy" {
		m = bg.PolicyTemplates
	}
	names := make([]string, 0, len(m))
	for name := range m {
		if len(only) == 0 || only[0] == name {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) == 0 && len(only) > 0 {
		fmt.Fprintf(c.out, "%% No peer-%s template %s\n", kind, only[0])
		return
	}
	for _, name := range names {
		t := m[name]
		var chain NeighborConfig
		var via []string
		if kind == "session" {
			chain = bg.sessionChain(name, 1)
			if t.Inherit != "" {
				via = append(via, t.Inherit)
			}
		} else {
			chain = bg.policyChain(name, 1)
			for _, r := range t.Policies {
				via = append(via, fmt.Sprintf("%s (seq %d)", r.Name, r.Seq))
			}
		}
		own := templateLines(kind, t)
		var inherited []string
		for _, l := range templateLines(kind, BGPTemplate{NeighborConfig: chain}) {
			if !slices.Contains(own, l) {
				inherited = append(inherited, l)
			}
		}
		fmt.Fprintf(c.out, "Template: %s\n", name)
		if len(via) > 0 {
			fmt.Fprintf(c.out, " Inherits: %s\n", strings.Join(via, ", "))
		}
		fmt.Fprintf(c.out, " Locally configured %s commands:\n", kind)
		for _, l := range own {
			fmt.Fprintf(c.out, "  %s\n", l)
		}
		fmt.Fprintf(c.out, " Inherited %s commands:\n", kind)
		for _, l := range inherited {
			fmt.Fprintf(c.out, "  %s\n", l)
		}
		users := bg.templateUsers(kind, name)
		if len(users) == 0 {
			users = []string{"none"}
		}
		fmt.Fprintf(c.out, " Used by: %s\n\n", strings.Join(users, ", "))
	}
}

// showNeighborTemplates prints the templates a neighbor inherits, as IOS does.
func (c *cliCtx) showNeighborTemplates(n BGPNeighborStatus) {
	if n.InheritSession != "" {
		fmt.Fprintf(c.out, "  Inherits from template %s for session parameters\n", n.InheritSession)
	}
	if n.InheritPolicy != "" {
		fmt.Fprintf(c.out, "  Inherits from template %s for policy parameters\n", n.InheritPolicy)
	}
}

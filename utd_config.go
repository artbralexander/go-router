package main

// Intrusion detection and prevention with Suricata (docs/intrusion-detection.md): the
// model, what it means for the rest of the router, the nftables table and the grammar.
// The commands are those of IOS XE's Snort integration ("utd"), as far as the engines
// agree:
//
//	utd engine standard
//	 logging syslog
//	 home-network A.B.C.D/M | X:X::X/M
//	 memory-limit MEGABYTES
//	 cpu-threads N
//	 threat-inspection
//	  threat detection | protection
//	  policy connectivity | balanced | security
//	  whitelist
//	  signature id SID alert | drop | disable
//	  signature generator-id GID id SID alert | drop | disable
//	  signature class NAME alert | drop | disable
//	  signature update NAME
//	   url URL, refresh, max-size, shrink-limit, authentication, trustpoint, vrf, source-interface
//	   file PATH
//	utd threat-inspection whitelist
//	 generator id GID signature id SID [comment LINE]
//	utd
//	 all-interfaces
//	 engine standard
//	  fail close
//	interface IF
//	 utd enable

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"runtime"
	"slices"
	"strings"
)

// UTDConfig is everything that begins with "utd".
type UTDConfig struct {
	Engine *UTDEngine `json:"engine,omitempty"` // utd engine standard
	// Enable is "engine standard" in the block "utd": the interfaces use the engine
	Enable        bool       `json:"enable,omitempty"`
	FailClose     bool       `json:"fail_close,omitempty"`
	AllInterfaces bool       `json:"all_interfaces,omitempty"`
	Interfaces    []string   `json:"interfaces,omitempty"` // interface IF: utd enable
	Whitelist     []UTDWhite `json:"whitelist,omitempty"`
}

// UTDEngine is "utd engine standard".
type UTDEngine struct {
	Syslog       bool       `json:"logging_syslog,omitempty"`
	HomeNetworks []string   `json:"home_networks,omitempty"` // none: the private ranges
	MemoryLimit  int        `json:"memory_limit,omitempty"`  // megabytes; 0: utdAutoMemory
	Threads      int        `json:"cpu_threads,omitempty"`   // 0: half of the CPUs, 1 to 4
	Threat       *UTDThreat `json:"threat_inspection,omitempty"`
}

// UTDThreat is "threat-inspection".
type UTDThreat struct {
	Mode       string      `json:"threat,omitempty"` // detection (the default) or protection
	Policy     string      `json:"policy,omitempty"` // connectivity, balanced (the default) or security
	Whitelist  bool        `json:"whitelist,omitempty"`
	Signatures []UTDSig    `json:"signatures,omitempty"`
	Classes    []UTDClass  `json:"classes,omitempty"`
	Updates    []UTDUpdate `json:"updates,omitempty"`
}

// UTDSig gives one signature another action.
type UTDSig struct {
	Generator int    `json:"generator,omitempty"` // 0: 1, the signatures of rules
	ID        int    `json:"id"`
	Action    string `json:"action"` // alert, drop or disable
}

// UTDClass gives the signatures of a class another action.
type UTDClass struct {
	Class  string `json:"class"`
	Action string `json:"action"`
}

// UTDWhite is a line of "utd threat-inspection whitelist".
type UTDWhite struct {
	Generator int    `json:"generator"`
	ID        int    `json:"id"`
	Comment   string `json:"comment,omitempty"`
}

// UTDUpdate is where signatures come from: a URL or a file.
type UTDUpdate struct {
	Name string `json:"name"`
	File string `json:"file,omitempty"`
	ListSource
}

const (
	utdMinMemory = 256 // megabytes
	utdMaxMemory = 65536
	utdMaxThread = 32

	utdMaxSources = 16
	utdMaxSigs    = 4096

	utdDetection  = "detection"
	utdProtection = "protection"

	utdTable = "bgprouter_utd"
	// netfilter's numbers: queues for protection, one per thread, and the log group for
	// detection
	utdQueue    = 4200
	utdLogGroup = 4200
)

func (u *UTDConfig) threat() *UTDThreat {
	if u == nil || u.Engine == nil {
		return nil
	}
	return u.Engine.Threat
}

func (t *UTDThreat) protects() bool { return t != nil && t.Mode == utdProtection }

// maxMB is max-size: the large public sets have 50 MB as text.
func (s *UTDUpdate) maxMB() int {
	if s.MaxSize == 0 {
		return 64
	}
	return s.MaxSize
}

func (t *UTDThreat) policy() string { return orStr(t.Policy, "balanced") }

// utdMissing says why the configuration inspects nothing, "" when it does.
func utdMissing(u *UTDConfig) string {
	switch {
	case u == nil:
		return "not configured"
	case u.Engine == nil:
		return "\"utd engine standard\" is not configured"
	case u.Engine.Threat == nil:
		return "\"threat-inspection\" is not configured under \"utd engine standard\""
	case !u.Enable:
		return "\"engine standard\" is not configured under \"utd\""
	case !u.AllInterfaces && len(u.Interfaces) == 0:
		return "no interface is inspected (\"utd enable\" on an interface, or \"all-interfaces\" under \"utd\")"
	}
	return ""
}

func (c *Config) utdOn() bool { return utdMissing(c.UTD) == "" }

// ---------------------------------------------------------------- the rest of the router

// utdNoOffload are the interfaces that stay out of the flowtable: the engine must see every
// packet of a connection.
func utdNoOffload(c *Config) map[string]string {
	if !c.utdOn() {
		return nil
	}
	const why = "intrusion detection (utd): offloaded packets would not be inspected"
	out := map[string]string{}
	for _, i := range c.UTD.Interfaces {
		out[i] = why
	}
	if c.UTD.AllInterfaces && c.Firewall != nil {
		for _, i := range c.Firewall.AccelInterfaces {
			out[i.Name] = why
		}
	}
	return out
}

// utdVPPModes keeps the inspected ports in the kernel under "dataplane vpp".
func utdVPPModes(c *Config, set func(name, why string)) {
	if !c.utdOn() {
		return
	}
	const why = "intrusion detection (utd: the engine gets packets from the kernel)"
	for _, i := range c.UTD.Interfaces {
		if m := subIfaceRE.FindStringSubmatch(i); m != nil {
			i = m[1]
		}
		set(i, why)
	}
	if c.UTD.AllInterfaces && c.VPP != nil {
		for _, p := range c.VPP.Ports {
			set(p.Name, why)
		}
	}
}

const utdNftClear = "table inet " + utdTable + " {}\ndelete table inet " + utdTable + "\n"

// utdScript is the nftables table that gives forwarded packets to the engine; "" when
// nothing is inspected.
//
// It looks at the forward hook after the firewall (filter), so that only what is let
// through is inspected, after application recognition (+6) and before connections go to
// the flowtable (+10). There the addresses are those of the inside on both directions of a
// connection, and each packet passes once, whichever of its interfaces are inspected.
//
// Protection hands the packet itself to a queue: one per thread, chosen by a hash of the
// two addresses that is the same for both directions. "bypass" lets packets through while
// nobody listens; with "fail close" they are dropped. Detection hands over a copy, which
// the kernel throws away when the engine does not keep up.
func utdScript(c *Config, threads int) string {
	if !c.utdOn() {
		return ""
	}
	u := c.UTD
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	b.WriteString(utdNftClear)
	w("table inet %s {", utdTable)
	w("  counter seen {\n  }")
	w("  chain inspect {")
	if u.Engine.Threat.protects() {
		q := fmt.Sprintf("%d", utdQueue)
		if threads > 1 {
			q = fmt.Sprintf("%d-%d", utdQueue, utdQueue+threads-1)
		}
		if !u.FailClose {
			q += " bypass"
		}
		w("    counter name seen queue num %s", q)
	} else {
		w("    counter name seen log group %d snaplen 65535 queue-threshold 8", utdLogGroup)
	}
	w("  }")
	w("  chain look {")
	w("    type filter hook forward priority filter + 8; policy accept;")
	if u.AllInterfaces {
		w("    goto inspect")
	} else {
		var vrf []string
		for _, i := range u.Interfaces {
			if c.interfaceVRF(i) != "" {
				vrf = append(vrf, i)
			}
		}
		for _, x := range []struct {
			key string
			ifs []string
		}{{"iifname", u.Interfaces}, {"meta sdifname", vrf}, {"oifname", u.Interfaces}} {
			if len(x.ifs) > 0 {
				set, _ := nftIfset(x.ifs) // checked by validateUTD
				w("    %s %s goto inspect", x.key, set)
			}
		}
	}
	w("  }")
	w("}")
	return b.String()
}

// ---------------------------------------------------------------- resources

// utdThreads is how many threads inspect.
func utdThreads(e *UTDEngine, cpus int) int {
	if e.Threads > 0 {
		return e.Threads
	}
	return min(max(cpus/2, 1), 4)
}

func utdCPUs() int { return runtime.NumCPU() }

// utdAutoMemory is the memory limit without "memory-limit": half of the machine's memory,
// at most 2 GB.
func utdAutoMemory(totalMB int) int {
	return min(max(totalMB/2, utdMinMemory), 2048)
}

// ---------------------------------------------------------------- validation

func validUTDAction(a string) error {
	if a != "alert" && a != "drop" && a != "disable" {
		return fmt.Errorf("utd: bad action %q (alert, drop or disable)", a)
	}
	return nil
}

func validUTDFile(p string) error {
	if p == "" {
		return nil
	}
	if !path.IsAbs(p) || path.Clean(p) != p || len(p) > 255 || strings.ContainsFunc(p, func(r rune) bool { return r <= ' ' || r == 0x7f || r == '"' || r == '\\' }) {
		return fmt.Errorf("file %q: an absolute path without spaces", p)
	}
	return nil
}

func validateUTD(c *Config) error {
	u := c.UTD
	if u == nil {
		return nil
	}
	for i, n := range u.Interfaces {
		if err := validIfname(n); err != nil {
			return fmt.Errorf("utd enable: %w", err)
		}
		if slices.Contains(u.Interfaces[:i], n) {
			return fmt.Errorf("utd enable: interface %s is listed twice", n)
		}
	}
	if u.FailClose && !u.Enable {
		return errors.New("utd: fail close needs \"engine standard\" under \"utd\"")
	}
	if len(u.Whitelist) > utdMaxSigs {
		return fmt.Errorf("utd threat-inspection whitelist: at most %d signatures", utdMaxSigs)
	}
	type key struct{ g, s int }
	seen := map[key]bool{}
	for _, w := range u.Whitelist {
		k := key{w.Generator, w.ID}
		if w.Generator < 1 || w.ID < 1 || int64(w.ID) > 1<<32-1 || int64(w.Generator) > 1<<32-1 {
			return errors.New("utd threat-inspection whitelist: generator and signature id from 1 to 4294967295")
		}
		if seen[k] {
			return fmt.Errorf("utd threat-inspection whitelist: signature %d:%d is listed twice", w.Generator, w.ID)
		}
		seen[k] = true
		if strings.ContainsAny(w.Comment, "\r\n") || len(w.Comment) > 200 {
			return errors.New("utd threat-inspection whitelist: bad comment")
		}
	}
	e := u.Engine
	if e == nil {
		return nil
	}
	for _, n := range e.HomeNetworks {
		p, err := netip.ParsePrefix(n)
		if err != nil || p != p.Masked() {
			return fmt.Errorf("utd engine standard: home-network %q: a network as A.B.C.D/M or X:X::X/M", n)
		}
	}
	if e.MemoryLimit != 0 && (e.MemoryLimit < utdMinMemory || e.MemoryLimit > utdMaxMemory) {
		return fmt.Errorf("utd engine standard: memory-limit %d-%d megabytes", utdMinMemory, utdMaxMemory)
	}
	if e.Threads < 0 || e.Threads > utdMaxThread {
		return fmt.Errorf("utd engine standard: cpu-threads 1-%d", utdMaxThread)
	}
	t := e.Threat
	if t == nil {
		return nil
	}
	if t.Mode != "" && t.Mode != utdDetection && t.Mode != utdProtection {
		return fmt.Errorf("threat-inspection: threat %q: detection or protection", t.Mode)
	}
	if t.Policy != "" && !slices.Contains(utdPolicies, t.Policy) {
		return fmt.Errorf("threat-inspection: policy %q: %s", t.Policy, strings.Join(utdPolicies, ", "))
	}
	if len(t.Signatures) > utdMaxSigs || len(t.Classes) > utdMaxSigs {
		return fmt.Errorf("threat-inspection: at most %d signature lines of a kind", utdMaxSigs)
	}
	clear(seen)
	for _, s := range t.Signatures {
		k := key{max(s.Generator, 1), s.ID}
		if s.Generator < 0 || s.ID < 1 || int64(s.ID) > 1<<32-1 || int64(s.Generator) > 1<<32-1 {
			return errors.New("threat-inspection: signature id 1-4294967295")
		}
		if seen[k] {
			return fmt.Errorf("threat-inspection: signature %d:%d is configured twice", k.g, k.s)
		}
		seen[k] = true
		if err := validUTDAction(s.Action); err != nil {
			return err
		}
	}
	classes := map[string]bool{}
	for _, s := range t.Classes {
		if err := validObjName(s.Class); err != nil || classes[s.Class] {
			return fmt.Errorf("threat-inspection: signature class %q: bad name, or configured twice", s.Class)
		}
		classes[s.Class] = true
		if err := validUTDAction(s.Action); err != nil {
			return err
		}
	}
	if len(t.Updates) > utdMaxSources {
		return fmt.Errorf("threat-inspection: at most %d signature updates", utdMaxSources)
	}
	names := map[string]bool{}
	for i := range t.Updates {
		s := &t.Updates[i]
		if validObjName(s.Name) != nil || s.Name == "." || s.Name == ".." || names[s.Name] {
			return fmt.Errorf("signature update %q: bad name, or configured twice", s.Name)
		}
		names[s.Name] = true
		if err := validUTDFile(s.File); err != nil {
			return fmt.Errorf("signature update %s: %w", s.Name, err)
		}
		if s.File != "" && s.URL != "" {
			return fmt.Errorf("signature update %s: a url or a file, not both", s.Name)
		}
		if err := s.ListSource.validate(c); err != nil {
			return fmt.Errorf("signature update %s: %w", s.Name, err)
		}
	}
	return nil
}

// utdWarnings are settings that do not do what one may expect of them.
func utdWarnings(c *Config) []string {
	u := c.UTD
	if u == nil || u.Engine == nil || u.Engine.Threat == nil {
		return nil
	}
	t := u.Engine.Threat
	var out []string
	if u.FailClose && !t.protects() {
		out = append(out, "fail close has no effect with \"threat detection\": the engine sees copies")
	}
	if len(u.Whitelist) > 0 && !t.Whitelist {
		out = append(out, "the whitelist is not used: \"whitelist\" is missing under threat-inspection")
	}
	if !t.protects() && (slices.ContainsFunc(t.Signatures, func(s UTDSig) bool { return s.Action == "drop" }) ||
		slices.ContainsFunc(t.Classes, func(s UTDClass) bool { return s.Action == "drop" })) {
		out = append(out, "signatures with the action drop only alert with \"threat detection\"")
	}
	for _, s := range t.Updates {
		if s.URL == "" && s.File == "" {
			out = append(out, "signature update "+s.Name+" has neither url nor file")
		}
	}
	return out
}

// ---------------------------------------------------------------- IOS

const (
	modeUTD       = "config-utd"
	modeUTDUse    = "config-engine-std"
	modeUTDEngine = "config-utd-eng-std"
	modeUTDThreat = "config-utd-eng-std-insp"
	modeUTDUpdate = "config-utd-signature-update"
	modeUTDWhite  = "config-utd-whitelist"
)

func init() {
	for _, m := range []string{modeUTD, modeUTDUse, modeUTDEngine, modeUTDThreat, modeUTDUpdate, modeUTDWhite} {
		modePrompt[m] = m
	}
}

func (b *iosB) utd() *UTDConfig {
	if b.c.UTD == nil {
		b.c.UTD = &UTDConfig{}
	}
	return b.c.UTD
}

func (b *iosB) utdEngine() *UTDEngine {
	if u := b.utd(); u.Engine == nil {
		u.Engine = &UTDEngine{}
	}
	return b.c.UTD.Engine
}

func (b *iosB) utdThreat() *UTDThreat {
	if e := b.utdEngine(); e.Threat == nil {
		e.Threat = &UTDThreat{}
	}
	return b.c.UTD.Engine.Threat
}

func (b *iosB) utdSource() *UTDUpdate {
	t := b.utdThreat()
	i := slices.IndexFunc(t.Updates, func(s UTDUpdate) bool { return s.Name == b.utdSrc })
	if i < 0 {
		t.Updates = append(t.Updates, UTDUpdate{Name: b.utdSrc})
		i = len(t.Updates) - 1
	}
	return &t.Updates[i]
}

func addUTDGrammar(g map[string]*cliNode) {
	nop := func(*iosB, []string) error { return nil }
	g[modeGlobal].children = append(g[modeGlobal].children, kw("utd", "Unified threat defense: intrusion detection and prevention",
		kw("engine", "The engine and what it looks for",
			kw("standard", "Suricata").enter(modeUTDEngine).set(func(b *iosB, _ []string) error { b.utdEngine(); return nil })),
		kw("threat-inspection", "Threat inspection",
			kw("whitelist", "Signatures that are not used").enter(modeUTDWhite).set(nop)),
	).enter(modeUTD).set(nop))

	g[modeUTD] = kw("", "",
		kw("all-interfaces", "Inspect the traffic of every interface").set(func(b *iosB, _ []string) error { b.utd().AllInterfaces = true; return nil }),
		kw("engine", "Engine that inspects the traffic",
			kw("standard", "The engine of \"utd engine standard\"").enter(modeUTDUse).set(func(b *iosB, _ []string) error { b.utd().Enable = true; return nil })))
	g[modeUTDUse] = kw("", "",
		kw("fail", "Traffic while the engine does not run or is overloaded (default: let it through)",
			kw("close", "Drop it").set(func(b *iosB, _ []string) error { b.utd().FailClose = true; return nil })))

	engine := func(f func(e *UTDEngine, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.utdEngine(), t); return nil }
	}
	home := engine(func(e *UTDEngine, t []string) { e.HomeNetworks = appendUnique(e.HomeNetworks, t[1]) })
	g[modeUTDEngine] = kw("", "",
		kw("logging", "Where alerts go besides the event store",
			kw("syslog", "The router's log, and with it its syslog servers").set(engine(func(e *UTDEngine, _ []string) { e.Syslog = true }))),
		kw("home-network", "Networks to protect, $HOME_NET in signatures (default: the private ranges)",
			param("A.B.C.D/M", "IPv4 network").set(home).many(), param("X:X::X/M", "IPv6 network").set(home).many()),
		kw("memory-limit", "Most memory the engine may use (default: half of the machine's, at most 2048)",
			param(fmt.Sprintf("<%d-%d>", utdMinMemory, utdMaxMemory), "Megabytes").set(engine(func(e *UTDEngine, t []string) { e.MemoryLimit = atoi(t[1]) }))),
		kw("cpu-threads", "Threads that inspect (default: half of the CPUs, at most 4)",
			param(fmt.Sprintf("<1-%d>", utdMaxThread), "Threads").set(engine(func(e *UTDEngine, t []string) { e.Threads = atoi(t[1]) }))),
		kw("threat-inspection", "Look for threats").enter(modeUTDThreat).set(func(b *iosB, _ []string) error { b.utdThreat(); return nil }))

	threat := func(f func(x *UTDThreat, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.utdThreat(), t); return nil }
	}
	actions := func(key int, f func(x *UTDThreat, t []string)) []*cliNode {
		var out []*cliNode
		for _, a := range [][2]string{{"alert", "Report it, and let the packet through"}, {"drop", "Report it, and drop (threat protection)"}, {"disable", "Do not look for it"}} {
			out = append(out, kw(a[0], a[1]).set(threat(f)).many().key(key))
		}
		return out
	}
	set := func(x *UTDThreat, s UTDSig) {
		if i := slices.IndexFunc(x.Signatures, func(o UTDSig) bool { return o.ID == s.ID && o.Generator == s.Generator }); i >= 0 {
			x.Signatures[i] = s
			return
		}
		x.Signatures = append(x.Signatures, s)
	}
	mode := threat(func(x *UTDThreat, t []string) { x.Mode = t[1] })
	policy := kw("policy", "Which signatures of a rule set are used (default balanced)")
	for i, p := range utdPolicies {
		policy.children = append(policy.children, kw(p, utdPolicyHelp[i]).set(threat(func(x *UTDThreat, t []string) { x.Policy = t[1] })).key(1))
	}
	g[modeUTDThreat] = kw("", "",
		kw("threat", "What happens to packets with a threat (default detection)",
			kw(utdDetection, "Report only: the engine sees copies").set(mode).key(1),
			kw(utdProtection, "Drop: the engine sees every packet before it goes on").set(mode).key(1)),
		policy,
		kw("whitelist", "Leave out the signatures of \"utd threat-inspection whitelist\"").set(threat(func(x *UTDThreat, _ []string) { x.Whitelist = true })),
		kw("signature", "Signatures",
			kw("id", "One signature", param("<1-4294967295>", "Signature ID (sid)", actions(3, func(x *UTDThreat, t []string) {
				set(x, UTDSig{ID: atoi(t[2]), Action: t[3]})
			})...)),
			kw("generator-id", "One signature of another generator than 1", param("<2-4294967295>", "Generator ID (gid)",
				kw("id", "Signature ID", param("<1-4294967295>", "Signature ID (sid)", actions(5, func(x *UTDThreat, t []string) {
					set(x, UTDSig{Generator: atoi(t[2]), ID: atoi(t[4]), Action: t[5]})
				})...)))),
			kw("class", "Signatures of a class (classtype)", param("WORD", "Class, such as trojan-activity", actions(3, func(x *UTDThreat, t []string) {
				if i := slices.IndexFunc(x.Classes, func(o UTDClass) bool { return o.Class == t[2] }); i >= 0 {
					x.Classes[i].Action = t[3]
					return
				}
				x.Classes = append(x.Classes, UTDClass{t[2], t[3]})
			})...)),
			kw("update", "Where signatures come from", param("WORD", "Name of the rule set").enter(modeUTDUpdate).set(func(b *iosB, t []string) error {
				if err := validObjName(t[2]); err != nil {
					return fmt.Errorf("signature update: bad name %q", t[2])
				}
				b.utdSrc = t[2]
				b.utdSource()
				return nil
			}))))
	g[modeUTDUpdate] = kw("", "", append([]*cliNode{
		kw("file", "A file on this router, read again when it changes", param("PATH", "Absolute path, .rules or .tar.gz").set(func(b *iosB, t []string) error {
			b.utdSource().File = t[1]
			return validUTDFile(t[1])
		})),
	}, listSourceNodes(func(b *iosB) *ListSource { return &b.utdSource().ListSource })...)...)

	white := func(b *iosB, t []string) error {
		w := UTDWhite{Generator: atoi(t[2]), ID: atoi(t[5])}
		if len(t) > 7 {
			w.Comment = strings.Join(t[7:], " ")
		}
		u := b.utd()
		if i := slices.IndexFunc(u.Whitelist, func(o UTDWhite) bool { return o.Generator == w.Generator && o.ID == w.ID }); i >= 0 {
			u.Whitelist[i] = w
			return nil
		}
		u.Whitelist = append(u.Whitelist, w)
		return nil
	}
	g[modeUTDWhite] = kw("", "",
		kw("generator", "Generator of the signature", kw("id", "Generator ID", param("<1-4294967295>", "1 for the signatures of rules",
			kw("signature", "Signature", kw("id", "Signature ID", param("<1-4294967295>", "Signature ID (sid)",
				kw("comment", "Why it is here", param("LINE", "Comment").set(white).many().key(6)),
			).set(white).many().key(6)))))))

	g[modeIf].children = append(g[modeIf].children, kw("utd", "Unified threat defense",
		kw("enable", "Inspect the traffic of this interface").set(func(b *iosB, _ []string) error {
			u := b.utd()
			u.Interfaces = appendUnique(u.Interfaces, b.iface)
			return nil
		})))
}

func renderUTD(w func(depth int, f string, a ...any), sep func(), c *Config) {
	u := c.UTD
	if u == nil {
		return
	}
	if e := u.Engine; e != nil {
		w(0, "utd engine standard")
		if e.Syslog {
			w(1, "logging syslog")
		}
		for _, n := range e.HomeNetworks {
			w(1, "home-network %s", n)
		}
		if e.MemoryLimit != 0 {
			w(1, "memory-limit %d", e.MemoryLimit)
		}
		if e.Threads != 0 {
			w(1, "cpu-threads %d", e.Threads)
		}
		if t := e.Threat; t != nil {
			w(1, "threat-inspection")
			if t.Mode != "" {
				w(2, "threat %s", t.Mode)
			}
			if t.Policy != "" {
				w(2, "policy %s", t.Policy)
			}
			if t.Whitelist {
				w(2, "whitelist")
			}
			for _, s := range t.Classes {
				w(2, "signature class %s %s", s.Class, s.Action)
			}
			for _, s := range t.Signatures {
				if s.Generator > 1 {
					w(2, "signature generator-id %d id %d %s", s.Generator, s.ID, s.Action)
				} else {
					w(2, "signature id %d %s", s.ID, s.Action)
				}
			}
			for i := range t.Updates {
				s := &t.Updates[i]
				w(2, "signature update %s", s.Name)
				if s.File != "" {
					w(3, "file %s", s.File)
				}
				renderListSource(w, 3, &s.ListSource)
			}
		}
		sep()
	}
	if len(u.Whitelist) > 0 {
		w(0, "utd threat-inspection whitelist")
		for _, x := range u.Whitelist {
			if x.Comment != "" {
				w(1, "generator id %d signature id %d comment %s", x.Generator, x.ID, x.Comment)
			} else {
				w(1, "generator id %d signature id %d", x.Generator, x.ID)
			}
		}
		sep()
	}
	if u.Enable || u.AllInterfaces {
		w(0, "utd")
		if u.AllInterfaces {
			w(1, "all-interfaces")
		}
		if u.Enable {
			w(1, "engine standard")
			if u.FailClose {
				w(2, "fail close")
			}
		}
		sep()
	}
}

func renderUTDInterfaces(c *Config, add func(iface, line string)) {
	if c.UTD == nil {
		return
	}
	for _, i := range c.UTD.Interfaces {
		add(i, "utd enable")
	}
}

package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// "configure terminal": IOS-style configuration mode.
//
// The session edits a candidate copy of the running configuration (as an
// indented text tree, exactly what "show running-config" prints). Lines are
// checked against the configuration grammar as they are typed, so mistakes
// get the usual '^' marker immediately, and every accepted line is applied to
// the running configuration at once, as on IOS: the router validates it, and a line
// it rejects is refused with an error and leaves nothing behind. Nothing is saved
// until "write memory" (also "do write" from here). Pasted input (more lines already
// waiting) is applied in one go when the input drains; if the router refuses that
// batch, the lines are replayed one at a time so the bad one is found.
// A command belonging to an enclosing mode leaves the sub-mode, as on IOS.
// ============================================================================

type cfgSession struct {
	creating map[string]bool // newly requested tunnel or dialer names

	c     *cliCtx
	exec  *cliNode
	tree  []*cfgLine
	stack []*cfgLine // enclosing mode lines; empty = global
	modes []string

	cur     string   // the candidate, rendered; what the running configuration becomes
	dirty   bool     // cur differs from what the router runs
	good    cfgSnap  // the state the router runs (where a refused batch rolls back to)
	batch   []string // lines accepted since good
	entered bool     // the last line only entered a sub-mode
	soft    bool     // an entered block has not been applied yet
	force   bool     // apply every line at once (replaying a refused batch)
	took    bool     // a line was applied
	refused []string // why lines were refused, during a replay

	offline  bool   // editing a candidate in the daemon (cfgmerge.go): no router to talk to
	deferred bool   // commit mode: nothing applies until "commit"
	base     string // the configuration the candidate started from

	source    string   // how its changes are recorded ("" = cli or commit; merge)
	typed     []string // commit mode: lines entered since the last commit, to replay on a conflict
	typedFrom cfgSnap  // where they were entered

	macroDepth int // macros being applied (climacro.go)
}

// cfgSnap is a restorable editing state: the tree as text plus where in it we are.
type cfgSnap struct {
	text  string
	path  []string
	modes []string
}

func (s *cfgSession) snapshot() cfgSnap {
	sn := cfgSnap{text: renderCfgTree(s.tree), modes: append([]string(nil), s.modes...)}
	for _, l := range s.stack {
		sn.path = append(sn.path, l.text)
	}
	return sn
}

func (s *cfgSession) restore(sn cfgSnap) {
	s.tree = parseCfgTree(sn.text)
	s.stack = nil
	list := &s.tree
	for _, t := range sn.path {
		for _, l := range *list {
			if l.text == t {
				s.stack = append(s.stack, l)
				list = &l.children
				break
			}
		}
	}
	s.modes = append([]string(nil), sn.modes...)
	s.cur = sn.text
}

// pendingInput reports whether more lines are already waiting (a paste or a script).
func (s *cfgSession) pendingInput() bool {
	return s.macroDepth > 0 || !s.force && s.c.pending != nil && s.c.pending() // a macro is one change
}

func (s *cfgSession) mode() string { return s.modes[len(s.modes)-1] }

func (s *cfgSession) container() *[]*cfgLine {
	if len(s.stack) == 0 {
		return &s.tree
	}
	return &s.stack[len(s.stack)-1].children
}

func (s *cfgSession) prompt() string {
	return fmt.Sprintf("%s(%s)# ", s.c.host, modePrompt[s.mode()])
}

// root is the grammar for '?' and Tab in the current mode, plus the
// session commands.
func (s *cfgSession) root() *cliNode {
	g, _ := s.modeGrammar(len(s.modes) - 1)
	ch := append([]*cliNode{}, g.children...)
	// Switching ports directly from config-if is also accepted by resolve.
	if s.mode() == modeIf {
		ch = append(ch, matchChildren(iosGrammar()[modeGlobal], "interface")...)
	}
	negatable := ch
	ch = append(ch,
		kw("no", "Negate a command or set its defaults", negatable...),
		kw("default", "Set a command to its defaults", negatable...),
		kw("exit", "Exit from the current mode"),
		kw("end", "Exit configuration mode"),
		kw("do", "Run an exec command", s.exec.children...),
	)
	if s.deferred {
		ch = append(ch, commitNodes()...)
	}
	if isAFMode(s.mode()) {
		ch = append(ch, kw("exit-address-family", "Return to router configuration"))
	}
	ch = append(ch, lispExitNodes(s.mode())...) // ios_lisp.go
	switch s.mode() {                           // bgp_template.go
	case modeBGPSessTmpl:
		ch = append(ch, kw("exit-peer-session", "Exit from template configuration mode"))
	case modeBGPPolTmpl:
		ch = append(ch, kw("exit-peer-policy", "Exit from template configuration mode"))
	case modeEIGRPIf:
		ch = append(ch, kw("exit-af-interface", "Exit from address family interface configuration mode"))
	case modeEIGRPTopo:
		ch = append(ch, kw("exit-af-topology", "Exit from address family topology configuration mode"))
	}
	return &cliNode{children: ch}
}

func (c *cliCtx) configure() error { return c.configureAs("") }

// configureAs runs a configuration session; source "merge" is "copy FILE running-config".
func (c *cliCtx) configureAs(source string) error {
	if c.priv > 0 && c.priv < privAdmin && c.hosted == nil { // a hosted session was asked before (cli_host.go)
		return errNotPrivileged // the API refuses the change anyway (system area)
	}
	text, err := c.readRunning()
	if err != nil {
		return err
	}
	closeSession, err := c.openConfigSession(c.mgmt.lock) // cli_cfgmgmt.go
	if err != nil {
		return err
	}
	defer closeSession()
	s := &cfgSession{c: c, exec: cliTree(), tree: parseCfgTree(text), modes: []string{modeGlobal}, source: source}
	s.cur = renderCfgTree(s.tree)
	s.good = s.snapshot()
	s.typedFrom = s.good
	if source != "merge" { // a merge applies as one paste, whatever the commit mode
		fmt.Fprintln(c.out, "Enter configuration commands, one per line.  End with CNTL/Z.")
		c.cfgSyncNote(text) // HA (cli_cfgsync.go)
		s.startCommitMode()
	}
	c.candidate = s
	defer func() { c.cur = nil; c.candidate = nil; s.trialNote() }()
	for {
		c.cur = s.root()
		c.noteCleared()
		line, err := c.readLine(s.prompt())
		if err != nil { // EOF: like "end"
			line = "end"
		}
		c.noteCleared()                   // also when it happened while the operator was typing this line
		if strings.HasSuffix(line, "?") { // piped input; the line editor answers "?" itself
			ask := func(l string) []string { return help(c.cur, l) }
			if c.hosted != nil {
				ask = c.hosted.help // without what the session cannot use
			}
			for _, l := range ask(strings.TrimSuffix(line, "?")) {
				fmt.Fprintln(c.out, l)
			}
			continue
		}
		inMacro := s.mode() == modeMacro        // its lines are text: they are authorized when it is applied
		if !inMacro && !c.aaaConfigLine(line) { // AAA area: command authorization (cli_aaa.go)
			continue
		}
		if s.deferred && !inMacro {
			if handled, done := s.commitCommand(line); handled {
				if done {
					return nil
				}
				continue
			}
		}
		enabling := !s.deferred && !s.commitModeOn()
		done, err := s.handle(line)
		if done {
			return err
		}
		// "service commit-mode" applies at once, also amid pasted or piped lines, so that
		// the lines after it wait for "commit"
		enabling = enabling && s.source == "" && s.commitModeOn()
		if s.dirty && (!s.pendingInput() || enabling) && !s.incompleteInterface() {
			s.flush()
		}
	}
}

// Hold incomplete virtual links until the operator supplies both endpoints
// (GRE) or the source and identity (PPPoE), or leaves the block.
func (s *cfgSession) incompleteInterface() bool {
	if s.mode() == modeMacro {
		return true // until "@"
	}
	if s.mode() == modeWGMesh {
		// a key rotation is two lines that are only valid together, except with a shared secret,
		// which issues the certificate
		var key, cert, shared bool
		for _, l := range *s.container() {
			key = key || strings.HasPrefix(l.text, "next-identity key ")
			cert = cert || strings.HasPrefix(l.text, "next-certificate ")
			shared = shared || strings.HasPrefix(l.text, "shared-secret key ")
		}
		return key != cert && !shared
	}
	depth := len(s.stack) - 1
	if s.mode() == modeWGPeer {
		depth-- // the interface block that holds the peer
	} else if s.mode() != modeIf {
		return false
	}
	if s.needsDefinition(s.stack[depth]) {
		return true
	}
	var source, user, ppp bool
	for _, l := range *s.container() {
		source = source || strings.HasPrefix(l.text, "source interface ")
		user = user || strings.HasPrefix(l.text, "ppp chap hostname ")
		ppp = ppp || strings.HasPrefix(l.text, "ppp ")
	}
	return (source || ppp) && !(source && user)
}

// isAFMode reports whether a mode is a BGP, OSPFv3 or IS-IS address family, which IOS leaves with
// exit-address-family as well as exit.
func isAFMode(m string) bool {
	return m == modeMDNS || m == modeBGPAF || m == modeBGPVRF || m == modeOSPFv3AF || m == modeISISAF || m == modeRIPVRF || m == modeEIGRPVRF || m == modeEIGRPAF || m == modeVRFAF || isSRAFMode(m)
}

// handle runs one configuration-mode line; done ends the session.
func (s *cfgSession) handle(line string) (bool, error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "!") {
		return false, nil
	}
	if s.mode() == modeMacro {
		over := strings.EqualFold(line, "end") // also Ctrl-Z and the end of the input
		if over {
			line = macroEnd
		}
		s.record(line)
		s.macroInput(line)
		s.after()
		s.settle()
		return over && s.leave(), nil
	}
	first, rest, _ := strings.Cut(line, " ")
	rest = strings.TrimSpace(rest)
	if isAFMode(s.mode()) && strings.EqualFold(first, "exit-address-family") {
		first = "exit"
	}
	if m := s.mode(); (m == modeBGPSessTmpl && strings.EqualFold(first, "exit-peer-session")) || (m == modeBGPPolTmpl && strings.EqualFold(first, "exit-peer-policy")) {
		first = "exit" // bgp_template.go
	}
	if m := s.mode(); m == modeEIGRPIf && strings.EqualFold(first, "exit-af-interface") || m == modeEIGRPTopo && strings.EqualFold(first, "exit-af-topology") {
		first = "exit" // ios_eigrp.go
	}
	if isLISPExit(s.mode(), first) || isFlexExit(s.mode(), first) { // ios_lisp.go, flexalgo_config.go
		first = "exit"
	}
	word := ""
	for _, w := range []string{"exit", "end", "do", "no"} {
		if strings.HasPrefix(w, strings.ToLower(first)) && (len(first) >= 2 || w == "no" || w == "do") {
			word = w
			break
		}
	}
	if strings.EqualFold(first, "default") { // not abbreviated: "de" is a description
		word = "default"
	}
	// a real grammar keyword wins over a session-word abbreviation ("e" could be anything)
	if word != "" && word != first && len(matchChildren(iosGrammar()[s.mode()], first)) > 0 {
		word = ""
	}
	switch word {
	case "end":
		return s.leave(), nil
	case "exit":
		if len(s.stack) == 0 {
			return s.leave(), nil
		}
		s.record(line)
		s.stack = s.stack[:len(s.stack)-1]
		s.modes = s.modes[:len(s.modes)-1]
		s.settle()
		if s.soft && !s.pendingInput() {
			s.flush()
		}
		return false, nil
	case "do":
		if s.offline {
			fmt.Fprintln(s.c.out, "% Exec commands are not configuration")
			return false, nil
		}
		s.flush() // exec commands see everything entered so far
		err := s.c.exec(s.exec, rest)
		return errors.Is(err, errExit), nil
	case "no":
		s.record(line)
		notes := sessionNotes(s.tree)
		s.negate(s.c.nameLine(rest))
		s.sessionNote(notes)
	case "default":
		s.record(line)
		s.setDefault(s.c.nameLine(rest))
	default:
		if s.macroCommand(line) {
			break
		}
		s.record(line)
		notes := sessionNotes(s.tree)
		s.set(s.c.nameLine(line))
		s.sessionNote(notes)
	}
	s.after()
	s.settle()
	return false, nil
}

// after notes what the last line did to the candidate.
func (s *cfgSession) after() {
	text := renderCfgTree(s.tree)
	entered := s.entered
	s.entered = false
	if text == s.cur {
		return
	}
	s.cur = text
	if entered {
		s.soft = true // an empty block ("router bgp 65000") is kept when nothing follows it
	} else {
		s.dirty = true
	}
}

// settle moves the rollback point to here when nothing is waiting to be applied, so that a
// later refusal returns to this mode rather than to where the session began.
func (s *cfgSession) settle() {
	if !s.dirty {
		s.good, s.batch = s.snapshot(), nil
	}
}

// flush applies the candidate to the running configuration. A refusal rolls the candidate
// back; a refused batch is replayed line by line so each bad line is reported alone.
func (s *cfgSession) flush() {
	if s.deferred {
		return // "commit" applies the candidate
	}
	if !s.dirty && s.soft {
		// a mode was entered and left empty: apply it, but a block that is not valid on its
		// own (no complaint yet; the operator may be about to fill it in) is not an error
		s.soft = false
		err := s.apply(s.cur)
		var failed startError
		if err == nil {
			s.batch, s.good = nil, s.snapshot()
		} else if errors.As(err, &failed) {
			s.batch = nil
			s.restore(s.good)
			fmt.Fprintf(s.c.out, "%% Configuration rejected: %v\n", err)
		}
		return
	}
	s.soft = false
	if !s.dirty {
		s.batch, s.good = nil, s.snapshot()
		return
	}
	err := s.apply(s.cur)
	if err == nil {
		s.took = true
		s.dirty, s.batch, s.good = false, nil, s.snapshot()
		if s.source == "" && s.commitModeOn() {
			s.startCommitMode() // "service commit-mode" was just applied: the next lines wait for "commit"
		}
		return
	}
	lines := s.batch
	s.dirty, s.batch = false, nil
	if errors.As(err, new(errNoAnswer)) {
		// the router may have applied it: continue from what it runs, not from the
		// text before the change, which a later command would post back
		fmt.Fprintf(s.c.out, "%% %v\n", err)
		if text, e := s.c.readRunning(); e == nil {
			sn := s.snapshot()
			sn.text = text
			s.restore(sn)
			s.good = s.snapshot()
			s.cur = renderCfgTree(s.tree)
		} else {
			s.restore(s.good)
		}
		return
	}
	s.restore(s.good)
	// replaying a batch that failed to start would restart the router once per line
	var failed startError
	if s.force || len(lines) <= 1 || errors.As(err, &failed) {
		s.refused = append(s.refused, err.Error())
		fmt.Fprintf(s.c.out, "%% Configuration rejected: %v\n", err)
		return
	}
	s.force, s.took, s.refused = true, false, nil
	defer func() { s.force = false }()
	for _, l := range lines {
		s.handle(l)
		if s.dirty {
			s.flush()
		}
	}
	// Lines that need each other are all refused one by one, as incomplete: that says
	// nothing about what was wrong with them together.
	if why := err.Error(); !s.took && !slices.Contains(s.refused, why) {
		fmt.Fprintf(s.c.out, "%% Configuration rejected: %s\n", why)
	}
}

// apply posts the whole configuration without saving it and waits for the daemon.
func (s *cfgSession) apply(text string) error {
	for _, l := range s.tree {
		if len(l.children) > 0 && s.needsDefinition(l) && !plainTunnel(l) {
			if halfIPsec(l) {
				return fmt.Errorf("%s: \"tunnel mode ipsec ipv4|ipv6\" needs \"tunnel protection ipsec profile NAME\"", l.text)
			}
			if slices.ContainsFunc(l.children, func(x *cfgLine) bool { return x.text == "tunnel mode gre multipoint" }) {
				return fmt.Errorf("%s: \"tunnel mode gre multipoint\" needs a tunnel source, an IPv4 address and \"ip nhrp network-id\"", l.text)
			}
			return fmt.Errorf("%s requires tunnel source and destination, PPPoE source and CHAP identity, or a WireGuard private key and a public key for each peer", l.text)
		}
	}
	s.c.applied = ""
	path := s.c.configPath(s.postSource())
	err := s.c.postText(path, text)
	if errors.As(err, new(errConflict)) && !s.deferred && s.rebase(s.batch, s.good) == nil {
		// someone else changed the running configuration: these lines now go on top of it
		err = s.c.postText(path, s.cur)
	}
	if err != nil {
		return err
	}
	if s.c.applied == "" { // applied live: nothing restarts
		if msg := s.c.waitBack(); msg != "" {
			return startError(msg)
		}
		_, _ = s.c.readRunning() // the new base after the restart
	}
	was := s.c.cisco
	s.c.refreshNaming()
	if s.c.cisco != was { // "interface-naming" changed: the tree must be spelled the new way
		s.respell()
	}
	return nil
}

// respell rereads the configuration after the naming scheme changed and goes back to the
// mode the session was in.
func (s *cfgSession) respell() {
	text, err := s.c.readRunning()
	if err != nil {
		return
	}
	sn := s.snapshot()
	for i, p := range sn.path {
		sn.path[i] = displayName(p, s.c.cisco)
	}
	sn.text = text
	s.restore(sn)
	s.good = s.snapshot()
	s.cur = renderCfgTree(s.tree)
}

// nameLine spells the interface names in a typed line the way the router shows them.
func (c *cliCtx) nameLine(line string) string {
	words := strings.Split(joinLoopback(line), " ")
	for i, w := range words {
		// file names and URLs are not interface names, whatever they contain
		if !looksLikeWGKey(w) && !strings.Contains(w, "://") && !strings.HasPrefix(w, "/") && !strings.HasPrefix(w, "flash:") &&
			!strings.HasPrefix(w, "usb:") && !strings.HasPrefix(w, "cdrom:") {
			words[i] = mapIfaceText(w, func(s string) string { return displayName(s, c.cisco) })
		}
	}
	return strings.Join(words, " ")
}

// leave finishes configuration mode: what was entered is applied, and a note says whether
// the running configuration is saved.
func (s *cfgSession) leave() bool {
	if s.offline { // "end" among merged lines: back to the top
		s.stack, s.modes = nil, []string{modeGlobal}
		return true
	}
	if !s.confirmExit() {
		return false
	}
	s.flush()
	run, e1 := s.c.getText("/api/config/ios")
	saved, e2 := s.c.getText("/api/config/startup")
	if e1 == nil && e2 == nil && configuredText(run) != configuredText(saved) {
		fmt.Fprintln(s.c.out, "% The running configuration differs from the saved one - use \"write memory\" to keep it across restarts")
	}
	return true
}

// resolve parses a line in the current mode or, failing that, in an
// enclosing mode (leaving the sub-modes, as IOS does).
func (s *cfgSession) resolve(line string, partial bool) (*cliNode, []string, error) {
	var firstErr error
	for depth := len(s.modes) - 1; depth >= 0; depth-- {
		if m := s.modes[depth]; m == modeKeyChainKey || m == modeMACsecChainKey {
			// "key 2" after "key 1" is the next key, not short for "key-string 2"
			if w, _, _ := strings.Cut(line, " "); strings.EqualFold(w, "key") {
				continue
			}
		}
		g := iosGrammar()[s.modes[depth]]
		var what string
		if !partial { // "no" (partial) may remove anything
			g, what = s.modeGrammar(depth)
		}
		n, canon, _, err := parseCanon(g, line, partial)
		if err != nil && what != "" {
			// refused here: do not let an enclosing mode take it to mean something else
			if _, _, _, full := parseCanon(iosGrammar()[s.modes[depth]], line, partial); full == nil {
				return nil, nil, errNotHere(what)
			}
		}
		if err == nil {
			if err := s.redistOSPFv3(depth, canon); err != nil { // ospfv3_redist.go
				return nil, nil, err
			}
			// ios_ospfv3.go, ospf_cli.go, fhrp.go, ios_stp.go
			if t := stpSpelling(s.modes[depth], standbySpelling(s.modes[depth], ospfSpelling(s.modes[depth], orSame(ospfv3Spelling(s.modes[depth], canon), canon)))); !slices.Equal(t, canon) {
				if n2, c2, _, err := parseCanon(g, strings.Join(t, " "), partial); err == nil {
					n, canon = n2, c2
				}
			}
			if s.c.hosted != nil && !s.c.hosted.permits(s.stack[:depth], s.modes[:depth+1], canon) { // roles
				return nil, nil, errHidden
			}
			if t := s.spellRole(s.modes[depth], canon, partial); !slices.Equal(t, canon) { // ios_roles.go
				canon = t
			}
			s.stack = s.stack[:depth]
			s.modes = s.modes[:depth+1]
			return n, canon, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, nil, firstErr
}

func (s *cfgSession) report(line string, err error) {
	var ce *cliError
	if errors.As(err, &ce) && ce.pos >= 0 {
		fmt.Fprintf(s.c.out, "%s\n%s^\n", line, strings.Repeat(" ", ce.pos))
	}
	msg := err.Error()
	if !strings.HasPrefix(msg, "%") {
		msg = "% " + msg // every refusal starts with it, for the eye and for scripts
	}
	fmt.Fprintln(s.c.out, msg)
}

// retype deals with a line that the block has at i already. Usually there is nothing to do.
// But when "device-role router", "device-role host" and "device-role router" are typed
// before anything is applied, the block has the first two and the second one counts: then
// the line moves to the end, where the last word is said.
func (s *cfgSession) retype(list *[]*cfgLine, i int) {
	l := (*list)[i]
	words := strings.Fields(l.text)
	if !slices.ContainsFunc((*list)[i+1:], func(o *cfgLine) bool {
		f, n := strings.Fields(strings.TrimPrefix(o.text, "no ")), 0
		for n < len(f) && n < len(words) && f[n] == words[n] {
			n++
		}
		return n > 0 && n >= min(len(f), len(words))-1
	}) {
		return
	}
	read := func() (string, bool) {
		c, err := parseIOS(renderCfgTree(s.tree))
		if err != nil {
			return "", false
		}
		return renderIOS(c), true
	}
	was := *list
	before, ok := read()
	if !ok {
		return
	}
	*list = append(slices.Delete(slices.Clone(was), i, i+1), l)
	// a line that counts, and is shown, stays where it is
	if after, ok := read(); !ok || after == before || strings.Contains(before, l.text+"\n") {
		*list = was
	}
}

// keyOf is how many leading tokens identify the setting a line configures.
func keyOf(n *cliNode, canon []string, root *cliNode) int {
	if n.keyLen > 0 {
		return min(n.keyLen, len(canon))
	}
	// up to and including the last keyword
	k := 0
	node := root
	for i, tok := range canon {
		m := matchChildren(node, tok)
		if len(m) != 1 {
			break
		}
		node = m[0]
		if !node.param {
			k = i + 1
		}
	}
	return k
}

// nodeAt walks the first k canonical tokens of a line through the grammar.
func nodeAt(root *cliNode, canon []string, k int) *cliNode {
	n := root
	for _, tok := range canon[:k] {
		m := matchChildren(n, tok)
		if len(m) != 1 {
			return nil
		}
		n = m[0]
	}
	return n
}

// aclEntryIs reports whether an access-list line "[sequence] N ENTRY" is ENTRY:
// as on IOS, "no ENTRY" removes the entry whatever its sequence number.
func aclEntryIs(mode, line, text string) bool {
	if mode != modeACL && mode != modeExtACL && mode != modeIPv6ACL && mode != modeMACACL {
		return false
	}
	seq, rest, _ := strings.Cut(strings.TrimPrefix(line, "sequence "), " ")
	if _, err := strconv.Atoi(seq); err != nil {
		return false
	}
	return rest == text
}

func tokensHavePrefix(line string, prefix []string) bool {
	t := strings.Fields(line)
	if slices.ContainsFunc(prefix, func(w string) bool { return strings.Contains(w, " ") }) {
		prefix = strings.Fields(strings.Join(prefix, " ")) // free text (LINE) is one argument of several words
	}
	if len(t) < len(prefix) {
		return false
	}
	for i := range prefix {
		if t[i] != prefix[i] {
			return false
		}
	}
	return true
}

func (s *cfgSession) set(line string) {
	n, canon, err := s.resolve(line, false)
	if err != nil {
		s.report(line, err)
		return
	}
	if n.mode == modeIf && !s.checkInterface(canon, false) {
		return
	}
	if nc, ok, err := s.trunkAllowedEdit(canon); err != nil { // interfaces area (cli_iface.go)
		s.report(line, err)
		return
	} else if ok {
		if n, canon, err = s.resolve(strings.Join(nc, " "), false); err != nil {
			s.report(line, err)
			return
		}
	}
	if ok, _, err := s.guardListEdit(canon, false); ok { // ios_languard.go
		if err != nil {
			s.report(line, err)
		}
		return
	}
	if ok, _, err := s.stpEdit(canon, false); ok { // ios_stp.go
		if err != nil {
			s.report(line, err)
		}
		return
	}
	if ok, err := s.aclResequenceEdit(canon); ok { // acl_reseq.go
		if err != nil {
			s.report(line, err)
		}
		return
	}
	text := strings.Join(canon, " ")
	list := s.container()
	root := iosGrammar()[s.mode()]
	if n.mode != "" {
		if n.mode == modeMacro { // typed again: the new lines replace the old ones
			*list = slices.DeleteFunc(*list, func(l *cfgLine) bool { return l.text == text })
		}
		for _, l := range *list {
			if l.text == text {
				s.stack = append(s.stack, l)
				s.modes = append(s.modes, n.mode)
				s.entered = true
				return
			}
		}
		if l := s.sameBlock(*list, text); l != nil {
			s.stack = append(s.stack, l)
			s.modes = append(s.modes, n.mode)
			s.entered = true
			return
		}
		if as, ok := s.otherBGP(canon); ok {
			// as on IOS: one BGP instance per router (VRFs live inside it), so a second AS is
			// refused here, not at the end, and the session stays in this mode
			fmt.Fprintf(s.c.out, "%% BGP is already running; AS is %s\n", as)
			return
		}
		l := &cfgLine{text: text}
		if s.mode() == modeGlobal && len(canon) == 3 && canon[0] == "router" && canon[1] == "bgp" {
			// a new BGP instance follows IOS activation rules; text without this line is
			// read as written for earlier versions (bgp_af.go)
			l.children = []*cfgLine{{text: "bgp default ipv4-unicast"}}
		}
		*list = append(*list, l)
		s.stack = append(s.stack, l)
		s.modes = append(s.modes, n.mode)
		s.entered = true
		return
	}
	// as on IOS, the VRF must exist first
	moving := s.mode() == modeIf && len(canon) == 3 && canon[0] == "vrf" && canon[1] == "forwarding"
	if moving && !s.vrfDefined(canon[2]) {
		fmt.Fprintf(s.c.out, "%% VRF %s not configured\n", canon[2])
		return
	}
	oldVRF := ""
	if moving {
		for _, l := range *list {
			if name, ok := strings.CutPrefix(l.text, "vrf forwarding "); ok {
				oldVRF = name
			}
		}
	}
	k := keyOf(n, canon, root)
	var keep []*cfgLine
	for i, l := range *list {
		lt := strings.TrimPrefix(l.text, "no ")
		if lt == text && l.text == text {
			if !n.multi {
				s.retype(list, i)
			}
			return // already configured
		}
		if s.mode() == modeIf && promotes(canon, l.text) {
			continue // the secondary becomes the primary (addresses.go)
		}
		if l.text == "no "+text && n.neg {
			continue // "no X" was the setting: X replaces it
		}
		if ln, lc, _, err := parseCanon(root, lt, false); err == nil && (!n.multi || n.keyLen > 0) {
			// the same setting configured differently: replace it
			if ln.multi == n.multi && ln.keyLen == n.keyLen && len(lc) >= k && tokensHavePrefix(lt, canon[:k]) &&
				nodeAt(root, lc, k) == nodeAt(root, canon, k) {
				continue
			}
		}
		keep = append(keep, l)
	}
	if moving && !slices.ContainsFunc(*list, func(l *cfgLine) bool { return l.text == text }) {
		keep = s.dropMulticast(s.dropAddresses(keep, "enabling", canon[2]), oldVRF, canon[2])
	}
	*list = append(keep, &cfgLine{text: text})
	s.setVRFShared(n, canon, k) // bgp_vrfgroup.go
}

// otherBGP reports the AS of the candidate's BGP instance when canon starts one with a
// different AS ("router bgp N" in global mode). It reads the candidate, so "no router bgp M"
// earlier in the session frees the way for a new AS.
func (s *cfgSession) otherBGP(canon []string) (string, bool) {
	if s.mode() != modeGlobal || len(canon) != 3 || canon[0] != "router" || canon[1] != "bgp" {
		return "", false
	}
	want, _ := strconv.ParseUint(canon[2], 10, 32)
	for _, l := range *s.container() {
		f := strings.Fields(l.text)
		if len(f) != 3 || f[0] != "router" || f[1] != "bgp" {
			continue
		}
		if have, err := strconv.ParseUint(f[2], 10, 32); err == nil && have != want {
			return strconv.FormatUint(have, 10), true
		}
	}
	return "", false
}

func (s *cfgSession) negate(line string) {
	if line == "" {
		fmt.Fprintln(s.c.out, "% Incomplete command.")
		return
	}
	n, canon, err := s.resolve(line, true)
	if err != nil {
		s.report("no "+line, err)
		return
	}
	text := strings.Join(canon, " ")
	list := s.container()
	if s.mode() == modeGlobal && canon[0] == "interface" {
		if len(canon) != 2 {
			fmt.Fprintln(s.c.out, "% Specify an interface to remove")
			return
		}
		if !s.checkInterface(canon, true) {
			return
		}
	}
	if ok, removed, err := s.guardListEdit(canon, true); ok { // ios_languard.go
		if err != nil {
			s.report("no "+line, err)
		} else if removed == 0 {
			fmt.Fprintf(s.c.out, "%% Nothing to remove: \"%s\" is not configured here\n", text)
		}
		return
	}
	if ok, removed, err := s.stpEdit(canon, true); ok { // ios_stp.go
		if err != nil {
			s.report("no "+line, err)
		} else if removed == 0 {
			fmt.Fprintf(s.c.out, "%% Nothing to remove: \"%s\" is not configured here\n", text)
		}
		return
	}
	if n.neg && n.apply != nil {
		// "no ip routing" is itself a setting
		var keep []*cfgLine
		for _, l := range *list {
			if l.text != text && l.text != "no "+text {
				keep = append(keep, l)
			}
		}
		*list = append(keep, &cfgLine{text: "no " + text})
		return
	}
	if s.mode() == modeGlobal && strings.HasPrefix(text, "ip multicast-routing") {
		// PIM and IGMP lines turn multicast routing on by themselves: with them in place
		// this would do nothing, and say nothing
		_, vrf, _ := strings.Cut(text, " vrf ")
		vrf, _, _ = strings.Cut(vrf, " ")
		uses := func(l *cfgLine) bool {
			for _, word := range []string{"pim", "igmp", "msdp", "mroute"} {
				if vrf != "" && tokensHavePrefix(l.text, []string{"ip", word, "vrf", vrf}) ||
					vrf == "" && tokensHavePrefix(l.text, []string{"ip", word}) && !tokensHavePrefix(l.text, []string{"ip", word, "vrf"}) {
					return true
				}
			}
			return false
		}
		for _, l := range *list {
			if uses(l) || strings.HasPrefix(l.text, "interface ") && slices.ContainsFunc(l.children, isMulticastLine) && multicastTable(s.tree, l) == vrf {
				fmt.Fprintf(s.c.out, "%% Multicast routing stays on while \"ip pim\", \"ip igmp\", \"ip msdp\" or \"ip mroute\" is configured (%s): remove those lines first\n", l.text)
				return
			}
		}
	}
	// As on IOS, a neighbor without its remote-as is no neighbor: all of it goes.
	if s.mode() == modeBGP && len(canon) >= 3 && canon[0] == "neighbor" && canon[2] == "remote-as" {
		if _, err := netip.ParseAddr(canon[1]); err == nil {
			canon = canon[:2]
		}
	}
	if n.mode != "" {
		if l := s.sameBlock(*list, text); l != nil {
			text, canon = l.text, strings.Fields(l.text)
		}
	}
	if negateAreaOptions(s.mode(), canon, *list) { // ospf_cli.go
		return
	}
	var keep []*cfgLine
	removed, leftVRF := 0, ""
	// "no ip multicast-routing" is about the default table, as on IOS: a VRF has its own line
	multicast := s.mode() == modeGlobal && (text == "ip multicast-routing" || text == "ipv6 multicast-routing")
	for _, l := range *list {
		if multicast && strings.HasPrefix(l.text, text+" vrf ") {
			keep = append(keep, l)
			continue
		}
		if tokensHavePrefix(l.text, canon) && !twampOwnLine(canon, l.text) && !fabricRTLine(s.mode(), canon, l.text) || aclEntryIs(s.mode(), l.text, text) {
			removed++
			if name, ok := strings.CutPrefix(l.text, "vrf forwarding "); ok && s.mode() == modeIf {
				leftVRF = name
			}
			continue
		}
		keep = append(keep, l)
	}
	if leftVRF != "" {
		keep = s.dropMulticast(s.dropAddresses(keep, "disabling", leftVRF), leftVRF, "")
	}
	*list = keep
	removed += s.negateLDPLabel(canon)     // ldp_label.go
	removed += s.negateBundle(canon, list) // cli_negate.go
	before := len(*list)
	s.negateCascade(canon) // cli_negate.go
	removed += before - len(*list)
	removed += s.negateInterfaceNeighbor(canon, list) // ios_unnum.go
	s.negateBGPShared(canon, list)                    // cli_negate.go
	s.negatePeerGroup(canon)                          // cli_negate.go
	// As on IOS, removing a neighbor also removes what was said about it in the address
	// families; left behind, those lines would name a neighbor with no remote-as.
	if s.mode() == modeBGP && len(canon) >= 2 && canon[0] == "neighbor" && (len(canon) == 2 || canon[2] == "remote-as" || canon[2] == "interface" && removed > 0) {
		for _, l := range *list {
			if strings.HasPrefix(l.text, "address-family ") && !strings.Contains(l.text, " vrf ") {
				l.children = slices.DeleteFunc(l.children, func(c *cfgLine) bool {
					return tokensHavePrefix(strings.TrimPrefix(c.text, "no "), canon[:2])
				})
			}
		}
	}
	if removed == 0 {
		removed = s.negateBGPElsewhere(canon, list) // cli_negate.go
	}
	if removed == 0 {
		l := s.sameSetting(list, text)
		if l == nil {
			// a line with a secret is shown with the secret hidden: "no" with the secret
			// typed out removes it, whether or not the secret is the right one
			top := ""
			if len(s.stack) > 0 {
				top = s.stack[0].text
			}
			if hidden, was := redactLineIn(text, top); was {
				if i := slices.IndexFunc(*list, func(c *cfgLine) bool { return c.text == hidden }); i >= 0 {
					l = (*list)[i]
				} else {
					l = s.sameSetting(list, hidden)
				}
			}
		}
		if l != nil {
			*list = slices.DeleteFunc(*list, func(c *cfgLine) bool { return c == l })
			removed = 1
		}
	}
	if removed == 0 {
		fmt.Fprintf(s.c.out, "%% Nothing to remove: \"%s\" is not configured here\n", text)
	}
}

// sameSetting finds the line that configures what text would, when the router shows it
// in another form than it can be typed: "ip route 10.0.0.0/24 ..." is shown with a
// mask, an access-list entry with its sequence number, an address with its host bits
// cleared. "no" followed by the line as it was typed must still remove it. The test is
// the configuration itself: with the candidate replaced by text it reads the same.
func (s *cfgSession) sameSetting(list *[]*cfgLine, text string) *cfgLine {
	read := s.reads
	want, ok := read()
	if !ok {
		return nil
	}
	// the first word that is not a sequence number names the command
	word := func(line string) (seq, first string) {
		f := strings.Fields(line)
		if len(f) > 1 {
			if _, err := strconv.Atoi(f[0]); err == nil {
				return f[0], f[1]
			}
		}
		if len(f) == 0 {
			return "", ""
		}
		return "", f[0]
	}
	tseq, tfirst := word(text)
	// lines of the same command first, then the others: "graceful-restart ..." may be shown
	// as "nsf ietf ...", a MAC address in another notation. Not in a long list, where
	// reading the configuration once a line would take too long.
	var lines []*cfgLine
	for _, l := range *list {
		if _, first := word(l.text); len(l.children) == 0 && first == tfirst {
			lines = append(lines, l)
		}
	}
	if len(*list) <= 64 {
		for _, l := range *list {
			if _, first := word(l.text); len(l.children) == 0 && first != tfirst {
				lines = append(lines, l)
			}
		}
	}
	for _, l := range lines {
		lseq, _ := word(l.text)
		old := l.text
		// a line the configuration reads the same without says nothing about text:
		// a duplicate of another line, or a default written out
		l.text = "!"
		if got, ok := read(); ok && got == want {
			l.text = old
			continue
		}
		tries := []string{text}
		if tseq == "" && lseq != "" {
			tries = append(tries, lseq+" "+text)
		}
		for _, try := range tries {
			l.text = try
			got, ok := read()
			l.text = old
			if ok && got == want {
				return l
			}
		}
	}
	return nil
}

// reads is the candidate as the router would show it; ok is false when it is not valid.
func (s *cfgSession) reads() (string, bool) {
	text := renderCfgTree(s.tree)
	cfg, err := parseIOS(text)
	if err != nil { // a few secrets have to look like one: "username X password ********"
		cfg, err = parseIOS(strings.ReplaceAll(text, redacted, "hidden"))
	}
	if err != nil {
		return "", false
	}
	return redactIOS(renderIOS(cfg)), true // the candidate has its secrets hidden already
}

// sameBlock finds the block that text enters when the router shows its first line with a
// default written out: "class-map WEB" is shown as "class-map match-all WEB".
func (s *cfgSession) sameBlock(list []*cfgLine, text string) *cfgLine {
	words := strings.Fields(text)
	for _, l := range list {
		have := strings.Fields(l.text)
		if len(have) <= len(words) || have[0] != words[0] {
			continue
		}
		i := 0
		for _, w := range have {
			if i < len(words) && w == words[i] {
				i++
			}
		}
		if i < len(words) || l.text == text {
			continue
		}
		before, err := parseIOS(renderCfgTree(s.tree))
		if err != nil {
			return nil
		}
		old := l.text
		l.text = text
		after, err := parseIOS(renderCfgTree(s.tree))
		l.text = old
		if err == nil && renderIOS(after) == renderIOS(before) {
			return l
		}
	}
	return nil
}

// startError is a configuration that passed validation but did not start; the daemon has
// already gone back to the previous one.
type startError string

func (e startError) Error() string { return string(e) }

// How long waitBack sleeps before it first asks, and between asks. Tests shorten both.
var reloadSettle, reloadPoll = 300 * time.Millisecond, 250 * time.Millisecond

// waitBack waits for the daemon to come back after a reload, and returns why the new
// configuration was dropped, if it was.
func (c *cliCtx) waitBack() string {
	time.Sleep(reloadSettle)
	for i := 0; i < 40; i++ {
		var v map[string]any
		if c.get("/api/system", &v) == nil && v["reloading"] != true {
			msg, _ := v["config_error"].(string)
			return msg
		}
		time.Sleep(reloadPoll)
	}
	fmt.Fprintln(c.out, "% The router did not come back; check its log")
	return ""
}

func (c *cliCtx) writeMemory() error {
	fmt.Fprintln(c.out, "Building configuration...")
	if err := c.postText("/api/config/save", ""); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "[OK]")
	return nil
}

func (c *cliCtx) showRunning() error {
	text, err := c.getText("/api/config/ios")
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Building configuration...\n\nCurrent configuration:\n!\n%s", text)
	return nil
}

func (c *cliCtx) showRA() error {
	var rs []RAStatus
	if err := c.get("/api/ra", &rs); err != nil {
		return err
	}
	for _, r := range rs {
		fmt.Fprintf(c.out, "%s: sending router advertisements every %s, router lifetime %ds\n", r.Interface, r.Interval, r.Lifetime)
		for _, p := range r.Prefixes {
			fmt.Fprintf(c.out, "  prefix %s\n", p)
		}
		for _, d := range r.RDNSS {
			fmt.Fprintf(c.out, "  dns server %s\n", d)
		}
		if r.NAT64 != "" {
			fmt.Fprintf(c.out, "  nat64 prefix %s\n", r.NAT64)
		}
		showRAExtra(c.out, r)
	}
	return nil
}

// How long the CLI waits for the daemon. Applying a change loads the whole firewall,
// which takes seconds with thousands of access-list entries on a slow machine: a
// shorter wait would report a change as failed that the router then applies.
var (
	cliGetTimeout  = 30 * time.Second
	cliPostTimeout = 2 * time.Minute
)

// errNoAnswer: the daemon did not answer a change in time. It may still apply it.
type errNoAnswer struct{ wait time.Duration }

func (e errNoAnswer) Error() string {
	return fmt.Sprintf("the router did not answer within %v; it may still apply the change: check \"show running-config\"", e.wait)
}

func isTimeout(err error) bool {
	var t interface{ Timeout() bool }
	return errors.As(err, &t) && t.Timeout()
}

func (c *cliCtx) getText(path string) (string, error) {
	cl, base := c.client(cliGetTimeout)
	resp, err := cl.Get(base + path)
	if err != nil {
		return "", apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", errors.New(strings.TrimSpace(string(b)))
	}
	return string(b), nil
}

func (c *cliCtx) postText(path, body string) error {
	cl, base := c.client(cliPostTimeout)
	req, err := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-Requested-With", "bgprouter")
	c.identify(req) // session, user and base: cli_cfgmgmt.go
	if c.mgmt.base != "" && strings.HasPrefix(path, "/api/config?") {
		req.Header.Set(hdrBase, c.mgmt.base)
	}
	resp, err := cl.Do(req)
	if err != nil {
		if isTimeout(err) {
			return errNoAnswer{cliPostTimeout}
		}
		return apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		var e struct {
			Error    string
			Conflict bool
		}
		if jsonUnmarshal(b, &e) == nil && e.Error != "" {
			if e.Conflict {
				return errConflict{e.Error}
			}
			return errors.New(e.Error)
		}
		return errors.New(strings.TrimSpace(string(b)))
	}
	var ok struct {
		Applied string `json:"applied"`
	}
	if jsonUnmarshal(b, &ok) == nil {
		c.applied = ok.Applied
	}
	c.sent(b)
	return nil
}

// postJSON posts a configuration and decodes the answer.
func (c *cliCtx) postJSON(path, body string, out any) error {
	return c.postJSONWithin(30*time.Second, path, body, out)
}

func (c *cliCtx) postJSONWithin(d time.Duration, path, body string, out any) error {
	cl, base := c.client(d)
	req, err := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-Requested-With", "bgprouter")
	c.identify(req)
	resp, err := cl.Do(req)
	if err != nil {
		return apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		var e struct{ Error string }
		if jsonUnmarshal(b, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return errors.New(strings.TrimSpace(string(b)))
	}
	return jsonUnmarshal(b, out)
}

func (c *cliCtx) showStartup() error {
	text, err := c.getText("/api/config/startup")
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Using the saved configuration:\n!\n%s", text)
	return nil
}

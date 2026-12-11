package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ============================================================================
// "configure terminal": IOS-style configuration mode.
//
// The session edits a candidate copy of the running configuration (as an
// indented text tree, exactly what "show running-config" prints). Lines are
// checked against the configuration grammar as they are typed, so mistakes
// get the usual '^' marker immediately; "end" (or Ctrl-Z) sends the candidate
// to the router, which validates it as a whole, saves it and applies it.
// A command belonging to an enclosing mode leaves the sub-mode, as on IOS.
// ============================================================================

type cfgSession struct {
	c     *cliCtx
	exec  *cliNode
	tree  []*cfgLine
	orig  string
	stack []*cfgLine // enclosing mode lines; empty = global
	modes []string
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
	g := iosGrammar()[s.mode()]
	ch := append([]*cliNode{}, g.children...)
	ch = append(ch,
		kw("no", "Negate a command or set its defaults", g.children...),
		kw("exit", "Exit from the current mode"),
		kw("end", "Exit configuration mode and apply the changes"),
		kw("abort", "Discard the changes and exit configuration mode"),
		kw("do", "Run an exec command", s.exec.children...),
	)
	return &cliNode{children: ch}
}

func (c *cliCtx) configure() error {
	text, err := c.getText("/api/config/ios")
	if err != nil {
		return err
	}
	s := &cfgSession{c: c, exec: cliTree(), tree: parseCfgTree(text), modes: []string{modeGlobal}}
	s.orig = renderCfgTree(s.tree)
	fmt.Fprintln(c.out, "Enter configuration commands, one per line.  End with CNTL/Z.")
	defer func() { c.cur = nil }()
	for {
		c.cur = s.root()
		line, err := c.readLine(s.prompt())
		if err != nil { // EOF: like "end"
			line = "end"
		}
		done, err := s.handle(line)
		if done {
			return err
		}
	}
}

// handle runs one configuration-mode line; done ends the session.
func (s *cfgSession) handle(line string) (bool, error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "!") {
		return false, nil
	}
	first, rest, _ := strings.Cut(line, " ")
	rest = strings.TrimSpace(rest)
	word := ""
	for _, w := range []string{"exit", "end", "abort", "do", "no"} {
		if strings.HasPrefix(w, strings.ToLower(first)) && (len(first) >= 2 || w == "no" || w == "do") {
			word = w
			break
		}
	}
	// a real grammar keyword wins over a session-word abbreviation ("e" could be anything)
	if word != "" && word != first && len(matchChildren(iosGrammar()[s.mode()], first)) > 0 {
		word = ""
	}
	switch word {
	case "end":
		return s.commit()
	case "exit":
		if len(s.stack) == 0 {
			return s.commit()
		}
		s.stack = s.stack[:len(s.stack)-1]
		s.modes = s.modes[:len(s.modes)-1]
		return false, nil
	case "abort":
		fmt.Fprintln(s.c.out, "% Changes discarded")
		return true, nil
	case "do":
		err := s.c.exec(s.exec, rest)
		return errors.Is(err, errExit), nil
	case "no":
		s.negate(rest)
		return false, nil
	}
	s.set(line)
	return false, nil
}

// resolve parses a line in the current mode or, failing that, in an
// enclosing mode (leaving the sub-modes, as IOS does).
func (s *cfgSession) resolve(line string, partial bool) (*cliNode, []string, error) {
	var firstErr error
	for depth := len(s.modes) - 1; depth >= 0; depth-- {
		n, canon, _, err := parseCanon(iosGrammar()[s.modes[depth]], line, partial)
		if err == nil {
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
	fmt.Fprintln(s.c.out, err)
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

func tokensHavePrefix(line string, prefix []string) bool {
	t := strings.Fields(line)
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
	text := strings.Join(canon, " ")
	list := s.container()
	root := iosGrammar()[s.mode()]
	if n.mode != "" {
		for _, l := range *list {
			if l.text == text {
				s.stack = append(s.stack, l)
				s.modes = append(s.modes, n.mode)
				return
			}
		}
		l := &cfgLine{text: text}
		*list = append(*list, l)
		s.stack = append(s.stack, l)
		s.modes = append(s.modes, n.mode)
		return
	}
	k := keyOf(n, canon, root)
	var keep []*cfgLine
	for _, l := range *list {
		lt := strings.TrimPrefix(l.text, "no ")
		if lt == text && l.text == text {
			return // already configured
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
	*list = append(keep, &cfgLine{text: text})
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
	var keep []*cfgLine
	removed := 0
	for _, l := range *list {
		if tokensHavePrefix(l.text, canon) {
			removed++
			continue
		}
		keep = append(keep, l)
	}
	*list = keep
	if removed == 0 {
		fmt.Fprintf(s.c.out, "%% Nothing to remove: \"%s\" is not configured here\n", text)
	}
}

// commit sends the candidate configuration to the router.
func (s *cfgSession) commit() (bool, error) {
	text := renderCfgTree(s.tree)
	if text == s.orig {
		return true, nil
	}
	s.c.applied = ""
	if err := s.c.postText("/api/config?save=0", text); err != nil {
		fmt.Fprintf(s.c.out, "%% Configuration rejected: %v\n", err)
		fmt.Fprintln(s.c.out, "% Still in configuration mode: fix the problem, or \"abort\" to discard the changes.")
		s.stack, s.modes = nil, []string{modeGlobal}
		return false, nil
	}
	if s.c.applied == "policy" {
		fmt.Fprintln(s.c.out, "% Configuration applied (routing policy, soft reset); not saved - use \"write memory\"")
		return true, nil
	}
	fmt.Fprintln(s.c.out, "% Configuration applied, not saved - use \"write memory\" to keep it across restarts")
	s.c.waitBack()
	return true, nil
}

// waitBack waits for the daemon to come back after a reload.
func (c *cliCtx) waitBack() {
	time.Sleep(300 * time.Millisecond)
	for i := 0; i < 40; i++ {
		var v map[string]any
		if c.get("/api/system", &v) == nil {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	fmt.Fprintln(c.out, "% The router did not come back; check its log")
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
	}
	return nil
}

func (c *cliCtx) getText(path string) (string, error) {
	cl := http.Client{Timeout: 5 * time.Second}
	resp, err := cl.Get("http://" + c.api + path)
	if err != nil {
		return "", fmt.Errorf("cannot reach router daemon at %s", c.api)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", errors.New(strings.TrimSpace(string(b)))
	}
	return string(b), nil
}

func (c *cliCtx) postText(path, body string) error {
	cl := http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest(http.MethodPost, "http://"+c.api+path, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-Requested-With", "bgprouter")
	resp, err := cl.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach router daemon at %s", c.api)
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
	var ok struct {
		Applied string `json:"applied"`
	}
	if jsonUnmarshal(b, &ok) == nil {
		c.applied = ok.Applied
	}
	return nil
}

func (c *cliCtx) showStartup() error {
	text, err := c.getText("/api/config/startup")
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Using the saved configuration:\n!\n%s", text)
	return nil
}

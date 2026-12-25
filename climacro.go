package main

// ============================================================================
// CLI macros, as on IOS (docs/macros.md): "macro name NAME" keeps configuration lines,
// "macro apply" and "macro global apply" enter them again, with keywords replaced.
//
// The router does nothing with a macro: it is text. Applying one belongs to the editor
// ("configure terminal", merged lines): every line goes through cfgSession.handle as if
// it were typed, so the grammar, the session's parser view and command authorization
// judge it one by one, and the lines reach the router as one change.
//
// In configuration text a macro is a block like any other, its lines indented and its
// last one "@". A block as IOS writes it, not indented and ended by "@", is read too.
// ============================================================================

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const (
	modeMacro     = "config-macro"
	macroEnd      = "@"
	macroHead     = "macro name "
	macroMaxLines = 500
	macroMaxDepth = 8 // macros that apply macros
	macroMaxText  = 256
)

func init() { modePrompt[modeMacro] = "config-macro" }

// CLIMacro is "macro name NAME" with its lines.
type CLIMacro struct {
	Name  string   `json:"name"`
	Lines []string `json:"lines"`
}

// MacroStatus answers GET /api/macros.
type MacroStatus struct {
	Macros     []CLIMacro          `json:"macros"`
	Global     string              `json:"global,omitempty"`
	Interfaces []MacroIfaceApplied `json:"interfaces"`
}

// MacroIfaceApplied is an interface with a "macro description".
type MacroIfaceApplied struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// macroKeyword is a placeholder: "$" and a word. "$6$..." is a password hash, not one.
var macroKeyword = regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_-]*$`)

func validateMacros(c *Config) error {
	seen := map[string]bool{}
	for _, m := range c.Macros {
		if m.Name == "" || strings.ContainsAny(m.Name, " \t\r\n") || seen[m.Name] {
			return fmt.Errorf("macro name %q: bad or repeated name", m.Name)
		}
		seen[m.Name] = true
		if len(m.Lines) == 0 {
			return fmt.Errorf("macro name %s: no commands", m.Name)
		}
		if len(m.Lines) > macroMaxLines {
			return fmt.Errorf("macro name %s: at most %d lines", m.Name, macroMaxLines)
		}
		for _, l := range m.Lines {
			if err := macroLineOK(l); err != nil {
				return fmt.Errorf("macro name %s: %q: %w", m.Name, redactFirst(l), err)
			}
		}
	}
	texts := []string{c.MacroDescription}
	for _, i := range c.Interfaces {
		texts = append(texts, i.MacroDescription)
	}
	for _, t := range texts {
		if len(t) > macroMaxText || strings.ContainsAny(t, "\r\n") || t != strings.TrimSpace(t) {
			return fmt.Errorf("macro description: one line of at most %d characters", macroMaxText)
		}
	}
	return nil
}

func macroLineOK(l string) error {
	if l == "" || l != strings.TrimSpace(l) || strings.ContainsAny(l, "\r\n") || strings.HasPrefix(l, "!") || l == macroEnd {
		return errors.New("not a line of a macro")
	}
	if strings.HasPrefix(l, "#") {
		return nil
	}
	switch first, _, _ := strings.Cut(strings.ToLower(l), " "); first {
	case "end", "do":
		return fmt.Errorf("%q cannot be in a macro", first)
	}
	// Macros are shown as they are to everybody who may look at them, so what is hidden
	// elsewhere must not be in one.
	for _, re := range secretLineRE {
		m := re.FindStringSubmatch(l)
		for _, s := range m[min(1, len(m)):] {
			if s != "" && strings.Trim(s, "0123456789") != "" && !macroKeyword.MatchString(s) {
				return errors.New("a password or key cannot be in a macro: write a keyword such as $KEY and give the value to \"macro apply\"")
			}
		}
	}
	return nil
}

// macroBlock reads the lines of a macro that follow its "macro name" line, which has the
// given indentation: up to "@", or where the block's indentation ends. n is how many of
// lines belong to it.
func macroBlock(lines []string, indent int) (body []string, n int) {
	depth := func(l string) int { return len(l) - len(strings.TrimLeft(l, " \t")) }
	blank := func(l string) bool { t := strings.TrimSpace(l); return t == "" || strings.HasPrefix(t, "!") }
	first := slices.IndexFunc(lines, func(l string) bool { return !blank(l) })
	if first < 0 {
		return nil, 0
	}
	indented := depth(lines[first]) > indent
	for i, l := range lines {
		t := strings.TrimSpace(l)
		switch {
		case t == macroEnd:
			return body, i + 1
		case blank(l):
		case indented && depth(l) <= indent:
			return body, i
		default:
			body = append(body, t)
		}
	}
	if indented {
		return body, len(lines)
	}
	return nil, 0 // not indented and without "@": nothing says that these lines are the macro's
}

// ---------------------------------------------------------------- grammar

func addMacroGrammar(g map[string]*cliNode) {
	action := func(b *iosB, _ []string) error {
		return errors.New("this applies a macro and is no setting: enter it in \"configure terminal\"")
	}
	apply := func() []*cliNode {
		var out []*cliNode
		for _, w := range [][2]string{{"apply", "Enter the commands of a macro here"}, {"trace", "The same, and show each command"}} {
			out = append(out, kw(w[0], w[1], param("WORD", "Macro name",
				param("LINE", "Keywords and their values: $KEYWORD VALUE ...").set(action)).set(action)))
		}
		return out
	}
	g[modeMacro] = kw("", "", param("LINE", "A configuration command, a \"#\" comment, or \"@\" to end the macro").
		set(func(*iosB, []string) error { return nil }).many())
	g[modeGlobal].with(kw("macro", "Macros: configuration commands under a name",
		kw("name", "Create a macro, or replace it", param("WORD", "Macro name").enter(modeMacro).set(func(b *iosB, t []string) error {
			b.c.Macros = slices.DeleteFunc(b.c.Macros, func(m CLIMacro) bool { return m.Name == t[2] })
			b.c.Macros = append(b.c.Macros, CLIMacro{Name: t[2]})
			return nil
		})),
		kw("global", "Macros for the whole router", append(apply(),
			kw("description", "Which macros were applied to the router", param("LINE", "Text").set(func(b *iosB, t []string) error {
				b.c.MacroDescription = t[3]
				return nil
			})))...)))
	g[modeIf].with(kw("macro", "Apply a macro to this interface", append(apply(),
		kw("description", "Which macros were applied to this interface", param("LINE", "Text").set(func(b *iosB, t []string) error {
			b.ifConf(b.iface).MacroDescription = t[2]
			return nil
		})))...))
}

// macroLines takes the lines of a "macro name" block; the grammar does not judge them.
func (b *iosB) macroLines(ls []*cfgLine) {
	m := &b.c.Macros[len(b.c.Macros)-1]
	for _, l := range ls {
		if l.text != macroEnd {
			m.Lines = append(m.Lines, l.text)
		}
	}
}

func renderMacros(w func(int, string, ...any), c *Config) {
	for _, m := range c.Macros {
		w(0, "%s%s", macroHead, m.Name)
		for _, l := range m.Lines {
			w(1, "%s", l)
		}
		w(1, macroEnd)
	}
	if c.MacroDescription != "" {
		w(0, "macro global description %s", c.MacroDescription)
	}
}

// ---------------------------------------------------------------- the editor

// macroInput takes a line typed after "macro name NAME": it is kept, not run.
func (s *cfgSession) macroInput(line string) {
	list := s.container()
	*list = slices.DeleteFunc(*list, func(l *cfgLine) bool { return l.text == macroEnd })
	if line != macroEnd {
		*list = append(*list, &cfgLine{text: s.c.nameLine(line)})
		return
	}
	*list = append(*list, &cfgLine{text: macroEnd})
	s.stack = s.stack[:len(s.stack)-1]
	s.modes = s.modes[:len(s.modes)-1]
}

// macroCommand handles "macro apply", "macro trace" and their global forms; handled is
// false for every other line.
func (s *cfgSession) macroCommand(line string) (handled bool) {
	if first, _, _ := strings.Cut(strings.ToLower(line), " "); len(first) < 3 || !strings.HasPrefix("macro", first) {
		return false
	}
	depth := len(s.modes) - 1
	isAction := func(canon []string) bool {
		i := 1
		if len(canon) > 1 && canon[1] == "global" {
			i = 2
		}
		return len(canon) > i+1 && canon[0] == "macro" && (canon[i] == "apply" || canon[i] == "trace")
	}
	for ; depth >= 0; depth-- { // look first: resolve leaves the sub-modes
		if _, canon, _, err := parseCanon(iosGrammar()[s.modes[depth]], line, false); err == nil {
			if !isAction(canon) {
				return false
			}
			break
		}
	}
	if depth < 0 {
		return false
	}
	was := len(s.modes)
	_, canon, err := s.resolve(line, false)
	if err != nil {
		s.report(line, err)
		return true
	}
	for i := len(s.modes); i < was; i++ {
		s.record("exit") // a replayed batch has to be in the same mode
	}
	args := canon[1:]
	global := args[0] == "global"
	if global {
		args = args[1:]
	}
	if err := s.macroRun(global, args[0] == "trace", args[1], strings.Fields(strings.Join(args[2:], " "))); err != nil {
		fmt.Fprintf(s.c.out, "%% %v\n", err)
	}
	return true
}

func (s *cfgSession) macroRun(global, trace bool, name string, args []string) error {
	var m *cfgLine
	for _, l := range s.tree {
		if l.text == macroHead+name {
			m = l
		}
	}
	if m == nil {
		return fmt.Errorf("Macro %s is not configured", name)
	}
	if s.macroDepth >= macroMaxDepth {
		return fmt.Errorf("Macro %s: macros apply each other more than %d deep", name, macroMaxDepth)
	}
	if len(args)%2 != 0 {
		return fmt.Errorf("Macro %s: keyword %s has no value", name, args[len(args)-1])
	}
	var lines []string
	for _, l := range m.children { // a copy: the macro may change the tree
		if l.text != macroEnd {
			lines = append(lines, l.text)
		}
	}
	values := map[string]string{}
	for i := 0; i < len(args); i += 2 {
		if _, twice := values[args[i]]; twice {
			return fmt.Errorf("Macro %s: keyword %s is given twice", name, args[i])
		}
		values[args[i]] = args[i+1]
	}
	var missing []string
	for _, k := range macroKeywords(lines) {
		if _, ok := values[k]; !ok {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("Macro %s needs a value for %s", name, strings.Join(missing, ", "))
	}
	var unused []string
	for k := range values {
		if !slices.ContainsFunc(lines, func(l string) bool {
			return !strings.HasPrefix(l, "#") && macroReplace(l, map[string]string{k: "\x00"}) != l
		}) {
			unused = append(unused, k)
		}
	}
	if len(unused) > 0 {
		sort.Strings(unused)
		return fmt.Errorf("Macro %s does not use %s", name, strings.Join(unused, ", "))
	}

	s.macroDepth++
	defer func() { s.macroDepth-- }()
	block := ""
	if !global {
		block = s.stack[0].text
	}
	base := len(s.stack)
	for _, l := range lines {
		if strings.HasPrefix(l, "#") {
			continue
		}
		l = macroReplace(l, values)
		if trace {
			fmt.Fprintf(s.c.out, "Applying command... '%s'\n", redactFirst(l))
		}
		first, _, _ := strings.Cut(strings.ToLower(l), " ")
		switch {
		case first == "end" || first == "do": // from a keyword's value
			fmt.Fprintf(s.c.out, "%% %q cannot be in a macro\n", first)
			continue
		case first == "exit" && len(s.stack) <= base:
			fmt.Fprintf(s.c.out, "%% Macro %s: \"exit\" would leave the mode it was applied in\n", name)
			continue
		}
		if !s.offline && !s.c.aaaConfigLine(l) {
			continue
		}
		_, _ = s.handle(l)
	}
	// back to where it was applied, whatever modes the macro went through
	for len(s.stack) > base {
		_, _ = s.handle("exit")
	}
	if !global && (len(s.stack) == 0 || s.stack[0].text != block) {
		for len(s.stack) > 0 {
			_, _ = s.handle("exit")
		}
		_, _ = s.handle(block)
	}
	s.macroNote(global, name)
	return nil
}

// macroNote adds the macro's name to the description of the interface or the router.
func (s *cfgSession) macroNote(global bool, name string) {
	head := []string{"macro", "description"}
	if global {
		head = []string{"macro", "global", "description"}
	}
	if s.mode() != modeIf && !global {
		return // the interface is gone
	}
	text := name
	for _, l := range *s.container() {
		if have, ok := strings.CutPrefix(l.text, strings.Join(head, " ")+" "); ok {
			if slices.Contains(strings.Split(have, " | "), name) {
				return
			}
			text = have + " | " + name
		}
	}
	if len(text) > macroMaxText {
		return
	}
	if s.c.hosted != nil && !s.c.hosted.permits(s.stack, s.modes, append(head[:len(head):len(head)], text)) {
		return // its view has no "macro description": the note is a convenience
	}
	_, _ = s.handle(strings.Join(head, " ") + " " + text)
}

// macroKeywords are the keywords that a "# macro keywords $A $B" line announces.
func macroKeywords(lines []string) []string {
	var out []string
	for _, l := range lines {
		f := strings.Fields(strings.TrimPrefix(l, "#"))
		if strings.HasPrefix(l, "#") && len(f) > 2 && f[0] == "macro" && f[1] == "keywords" {
			out = append(out, f[2:]...)
		}
	}
	return out
}

// macroReplace puts the values in for the keywords. A keyword counts only where no letter,
// digit or underscore continues it, so $VLAN leaves $VLAN2 alone, and what was put in is
// not looked at again.
func macroReplace(line string, values map[string]string) string {
	word := func(c byte) bool {
		return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	var b strings.Builder
next:
	for i := 0; i < len(line); {
		for _, k := range keys {
			end := i + len(k)
			if strings.HasPrefix(line[i:], k) && (end == len(line) || !word(line[end])) && (!word(k[0]) || i == 0 || !word(line[i-1])) {
				b.WriteString(values[k])
				i = end
				continue next
			}
		}
		b.WriteByte(line[i])
		i++
	}
	return b.String()
}

// ---------------------------------------------------------------- show

func macroStatus(c *Config) MacroStatus {
	st := MacroStatus{Macros: slices.Clone(c.Macros), Global: c.MacroDescription, Interfaces: []MacroIfaceApplied{}}
	if st.Macros == nil {
		st.Macros = []CLIMacro{}
	}
	for _, i := range c.Interfaces {
		if i.MacroDescription != "" {
			st.Interfaces = append(st.Interfaces, MacroIfaceApplied{i.Name, i.MacroDescription})
		}
	}
	return st
}

func (r *Router) registerMacroAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/macros", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(macroStatus(r.config()))
	})
}

func macroShowNode() *cliNode {
	show := func(f func(*cliCtx, MacroStatus, []string) error) func(*cliCtx, []string) error {
		return func(c *cliCtx, a []string) error {
			var st MacroStatus
			if err := c.get("/api/macros", &st); err != nil {
				return err
			}
			return f(c, st, a)
		}
	}
	print := func(c *cliCtx, m CLIMacro) {
		fmt.Fprintf(c.out, "Macro name : %s\nMacro type : customizable\n", m.Name)
		for _, l := range m.Lines {
			fmt.Fprintln(c.out, mapIfaceText(l, func(s string) string { return displayName(s, c.cisco) }))
		}
	}
	descriptions := func(c *cliCtx, st MacroStatus, a []string) error {
		if len(a) == 0 {
			fmt.Fprintf(c.out, "Global Macro(s): %s\n\n", st.Global)
		}
		fmt.Fprintf(c.out, "%-24s %s\n%s\n", "Interface", "Macro Description(s)", strings.Repeat("-", 62))
		for _, i := range st.Interfaces {
			if len(a) == 0 || linuxName(i.Name) == linuxName(a[0]) {
				fmt.Fprintf(c.out, "%-24s %s\n", displayName(i.Name, c.cisco), i.Description)
			}
		}
		return nil
	}
	return kw("macro", "Configured macros",
		kw("brief", "Only the names").do(show(func(c *cliCtx, st MacroStatus, _ []string) error {
			for _, m := range st.Macros {
				fmt.Fprintf(c.out, "    customizable     : %s\n", m.Name)
			}
			return nil
		})),
		kw("name", "One macro", param("WORD", "Macro name").do(show(func(c *cliCtx, st MacroStatus, a []string) error {
			for _, m := range st.Macros {
				if m.Name == a[0] {
					print(c, m)
					return nil
				}
			}
			return fmt.Errorf("Macro %s is not configured", a[0])
		}))),
		kw("description", "The macros applied to the router and its interfaces",
			kw("interface", "One interface", interfaceParam("Interface name").do(show(descriptions))),
		).do(show(descriptions)),
	).do(show(func(c *cliCtx, st MacroStatus, _ []string) error {
		rule := strings.Repeat("-", 62)
		fmt.Fprintf(c.out, "Total number of macros = %d\n%s\n", len(st.Macros), rule)
		for _, m := range st.Macros {
			print(c, m)
			fmt.Fprintln(c.out, rule)
		}
		return nil
	}))
}

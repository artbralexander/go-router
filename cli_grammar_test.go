package main

import (
	"strings"
	"testing"
)

// Properties of the configuration CLI that hold for every command of the grammar, not
// for the few a hand-written test names. The commands are the samples of
// TestSweepGrammar: one line per command node of every configuration mode.

// keywordAt reports whether token i of the sample line is a keyword of the command:
// the same word in the command's name, which shows parameters as placeholders.
func keywordAt(c sweepCmd, i int) bool {
	name := strings.Fields(strings.TrimPrefix(c.name, c.mode+": "))
	line := strings.Fields(c.line)
	return len(name) == len(line) && i < len(name) && name[i] == line[i]
}

// TestCLIGrammarEveryCommandHasHelp: "?" has something to say about every word.
func TestCLIGrammarEveryCommandHasHelp(t *testing.T) {
	for mode, root := range iosGrammar() {
		seen := map[*cliNode]bool{}
		var walk func(n *cliNode, path string)
		walk = func(n *cliNode, path string) {
			if seen[n] {
				return
			}
			seen[n] = true
			for _, c := range n.children {
				p := strings.TrimSpace(path + " " + c.word)
				if strings.TrimSpace(c.help) == "" {
					t.Errorf("%s: %q has no help text", mode, p)
				}
				walk(c, p)
			}
		}
		walk(root, "")
	}
}

// TestCLIGrammarAbbreviations: a keyword cut short either still means the same command,
// or is refused. It never comes to mean another command.
func TestCLIGrammarAbbreviations(t *testing.T) {
	g := iosGrammar()
	checked, shortest := 0, 0
	for _, c := range sweepCommands() {
		root := g[c.mode]
		_, canon, _, err := parseCanon(root, c.line, false)
		if err != nil {
			t.Errorf("%s: the sample %q does not parse: %v", c.name, c.line, err)
			continue
		}
		want := strings.Join(canon, " ")
		toks := strings.Fields(c.line)
		for i, tok := range toks {
			if !keywordAt(c, i) {
				continue
			}
			for n := len(tok) - 1; n >= 1; n-- {
				short := append(append(append([]string{}, toks[:i]...), tok[:n]), toks[i+1:]...)
				_, got, _, err := parseCanon(root, strings.Join(short, " "), false)
				checked++
				if err != nil {
					continue // ambiguous or unknown from here down
				}
				shortest++
				if s := strings.Join(got, " "); s != want {
					// a free-text parameter beside the keyword may take the short word
					if f := strings.Fields(s); len(f) > i && f[i] == tok[:n] {
						continue
					}
					t.Errorf("%s: %q is taken as %q, not as %q", c.name, strings.Join(short, " "), s, want)
				}
			}
		}
	}
	t.Logf("%d abbreviations tried, %d accepted", checked, shortest)
}

// TestCLIGrammarIncompleteAndInvalid: a command with its last word missing is a shorter
// command or "Incomplete command"; a command with a word too many is refused, unless
// its last parameter takes the rest of the line.
func TestCLIGrammarIncompleteAndInvalid(t *testing.T) {
	g := iosGrammar()
	for _, c := range sweepCommands() {
		root := g[c.mode]
		toks := strings.Fields(c.line)
		if len(toks) > 1 && !strings.Contains(c.name, "LINE") {
			_, _, _, err := parseCanon(root, strings.Join(toks[:len(toks)-1], " "), false)
			if err != nil && !strings.Contains(err.Error(), "Incomplete command") {
				t.Errorf("%s: %q without its last word: %v, want Incomplete command", c.name, c.line, err)
			}
		}
		const junk = "zz-not-a-word-9"
		if _, canon, _, err := parseCanon(root, c.line+" "+junk, false); err == nil {
			took := false
			for _, w := range canon {
				took = took || strings.Contains(w, junk)
			}
			if !took {
				t.Errorf("%s: %q followed by a stray word is accepted as %q, and the word is dropped", c.name, c.line, strings.Join(canon, " "))
			}
		}
	}
}

// TestCLIGrammarCompletion: Tab on a keyword that lacks its last letter gives the
// keyword, or lists it among the candidates. It never completes to something else.
func TestCLIGrammarCompletion(t *testing.T) {
	g := iosGrammar()
	n := 0
	for _, c := range sweepCommands() {
		toks := strings.Fields(c.line)
		last := len(toks) - 1
		if !keywordAt(c, last) || len(toks[last]) < 2 {
			continue
		}
		in := c.line[:len(c.line)-1]
		got, cands := complete(g[c.mode], in)
		n++
		switch {
		case got == c.line+" ":
		case got == in || strings.HasPrefix(c.line, got):
			found := len(cands) == 0 && got != in // extended as far as it is unambiguous
			for _, k := range cands {
				found = found || k == toks[last]
			}
			if !found {
				t.Errorf("%s: Tab after %q offers %q, not %q", c.name, in, cands, toks[last])
			}
		case got == in+" ": // the shorter word is a keyword too ("ospf" beside "ospf6")
			if _, _, _, err := parseCanon(g[c.mode], in, true); err != nil {
				t.Errorf("%s: Tab after %q completes to a word that is not a command: %v", c.name, in, err)
			}
		default:
			t.Errorf("%s: Tab after %q gives %q", c.name, in, got)
		}
	}
	if n < 500 {
		t.Errorf("only %d completions tried", n)
	}
}

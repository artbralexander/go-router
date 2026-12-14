package main

import (
	"fmt"
	"slices"
	"strings"
)

// Commit mode ("service commit-mode"): configuration commands only build the
// candidate, and "commit" applies all of it at once, as one change that either takes
// effect or is rolled back. Without the setting every line applies as it is typed.

const commitModeLine = "service commit-mode"

func (s *cfgSession) commitModeOn() bool {
	return slices.ContainsFunc(s.tree, func(l *cfgLine) bool { return l.text == commitModeLine })
}

// startCommitMode records what the candidate is based on, when the running
// configuration asks for commits.
func (s *cfgSession) startCommitMode() {
	s.deferred = s.commitModeOn()
	s.base = s.cur
	if s.deferred {
		fmt.Fprintln(s.c.out, `Commit mode: changes take effect on "commit".`)
	}
}

func commitNodes() []*cliNode {
	return []*cliNode{
		kw("commit", "Apply the candidate configuration", kw("check", "Validate and show what would be disrupted")),
		kw("abort", "Discard the changes and exit configuration mode"),
		kw("discard", "Discard the changes"),
		kw("show", "Show the candidate", kw("configuration", "Changes not yet committed")),
	}
}

// commitCommand handles the words only commit mode has.
func (s *cfgSession) commitCommand(line string) (handled, done bool) {
	switch strings.Join(strings.Fields(strings.ToLower(line)), " ") {
	case "commit":
		s.commit()
	case "commit check":
		s.commitCheck()
	case "abort":
		if s.dirty {
			fmt.Fprintln(s.c.out, "% Uncommitted changes discarded")
		}
		s.dirty = false
		return true, true
	case "discard":
		s.discard()
	case "show configuration":
		s.showPending()
	default:
		return false, false
	}
	return true, false
}

func (s *cfgSession) discard() {
	s.restore(parseSnapshot(s.base, s.snapshot()))
	s.dirty, s.soft, s.batch, s.good = false, false, nil, s.snapshot()
}

func parseSnapshot(text string, at cfgSnap) cfgSnap {
	at.text = text
	return at
}

// commit applies the candidate. A refusal keeps it, so that it can be corrected.
func (s *cfgSession) commit() {
	if s.cur == s.base {
		fmt.Fprintln(s.c.out, "% No configuration changes to commit")
		return
	}
	// the candidate replaces the whole configuration, so it must not undo someone else's
	running, err := s.c.getText("/api/config/ios")
	if err == nil && configuredText(renderCfgTree(parseCfgTree(running))) != configuredText(s.base) {
		fmt.Fprintln(s.c.out, `% The running configuration was changed by another session. Use "abort" and enter the changes again.`)
		return
	}
	if err := s.apply(s.cur); err != nil {
		fmt.Fprintf(s.c.out, "%% Commit failed, the running configuration is unchanged: %v\n", err)
		return
	}
	s.dirty, s.soft, s.batch, s.good = false, false, nil, s.snapshot()
	s.base = s.cur
	s.deferred = s.commitModeOn()
	fmt.Fprintln(s.c.out, "Commit complete.")
}

func (s *cfgSession) commitCheck() {
	var res struct {
		Changes []unitChange `json:"changes"`
	}
	if err := s.c.postJSON("/api/config?plan=1", s.cur, &res); err != nil {
		fmt.Fprintf(s.c.out, "%% %v\n", err)
		return
	}
	if len(res.Changes) == 0 {
		fmt.Fprintln(s.c.out, "The candidate is valid and changes nothing that runs.")
		return
	}
	w := s.c.tab()
	fmt.Fprintln(w, "Unit\tAction\tDisruptive\tReason")
	for _, c := range res.Changes {
		d := "no"
		if c.disruptive() {
			d = "yes"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", c.Unit, c.Action, d, c.Reason)
	}
	_ = w.Flush()
}

// showPending prints the lines the commit would add and remove, under their blocks.
func (s *cfgSession) showPending() {
	before, after := flattenCfg(parseCfgTree(s.base), ""), flattenCfg(s.tree, "")
	n := 0
	for _, side := range []struct {
		sign        string
		from, other []string
	}{{"-", before, after}, {"+", after, before}} {
		for _, l := range side.from {
			if !slices.Contains(side.other, l) {
				fmt.Fprintf(s.c.out, "%s %s\n", side.sign, l)
				n++
			}
		}
	}
	if n == 0 {
		fmt.Fprintln(s.c.out, "% No uncommitted changes")
	}
}

func flattenCfg(lines []*cfgLine, prefix string) (out []string) {
	for _, l := range lines {
		path := prefix + l.text
		out = append(out, path)
		out = append(out, flattenCfg(l.children, path+" / ")...)
	}
	return out
}

// confirmExit asks what to do with changes that were never committed.
func (s *cfgSession) confirmExit() (leave bool) {
	if !s.deferred || s.cur == s.base {
		return true
	}
	for {
		answer, err := s.c.readLine("Uncommitted changes found, commit them before exiting? [yes/no/cancel]: ")
		if err != nil {
			answer = "no"
		}
		switch a := strings.ToLower(strings.TrimSpace(answer)); {
		case a != "" && strings.HasPrefix("yes", a):
			s.commit()
			return s.cur == s.base
		case a != "" && strings.HasPrefix("no", a):
			fmt.Fprintln(s.c.out, "% Uncommitted changes discarded")
			s.dirty = false
			return true
		case a != "" && strings.HasPrefix("cancel", a):
			return false
		}
	}
}

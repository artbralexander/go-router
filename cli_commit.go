package main

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Commit mode ("service commit-mode"): configuration commands only build the
// candidate, and "commit" applies all of it at once, as one change that either takes
// effect or is rolled back. Without the setting every line applies as it is typed.
//
// Either way the router records every change as a revision (cfgmgmt.go), refuses a
// change made against a running configuration that someone else has changed since,
// and can hold a change on trial ("commit confirmed") until it is confirmed.

const commitModeLine = "service commit-mode"

func (s *cfgSession) commitModeOn() bool {
	return slices.ContainsFunc(s.tree, func(l *cfgLine) bool { return l.text == commitModeLine })
}

// startCommitMode records what the candidate is based on, when the running
// configuration asks for commits.
func (s *cfgSession) startCommitMode() {
	s.deferred = s.commitModeOn()
	s.base = s.cur
	s.typed, s.typedFrom = nil, s.snapshot()
	if s.deferred {
		fmt.Fprintln(s.c.out, `Commit mode: changes take effect on "commit".`)
	}
}

// record keeps an entered line: in the batch that the next apply sends, and in commit
// mode with the lines a conflict replays.
func (s *cfgSession) record(line string) {
	s.batch = append(s.batch, line)
	s.typed = append(s.typed, line)
}

// postSource is how the router records this session's changes.
func (s *cfgSession) postSource() string {
	switch {
	case s.source != "":
		return s.source
	case s.deferred:
		return "commit"
	}
	return "cli"
}

func commitNodes() []*cliNode {
	comment := kw("comment", "Describe the commit in the history", param("LINE", "Comment"))
	confirmed := kw("confirmed", "Roll the commit back unless \"configure confirm\" or \"commit\" follows in time (default 600 seconds)",
		param("<30-65535>", "Seconds", comment),
		kw("minutes", "Give the time in minutes", param("<1-1092>", "Minutes", comment)),
		comment)
	return []*cliNode{
		kw("commit", "Apply the candidate configuration",
			kw("check", "Validate and show what would be disrupted"),
			confirmed, comment),
		kw("abort", "Discard the changes and exit configuration mode"),
		kw("discard", "Discard the changes"),
		kw("show", "Show the candidate", kw("configuration", "Changes not yet committed")),
	}
}

// commitOpts are the words after "commit".
type commitOpts struct {
	confirm time.Duration
	comment string
}

// parseCommit reads "commit [confirmed [SECONDS | minutes N]] [comment TEXT]".
func parseCommit(words []string) (commitOpts, error) {
	var o commitOpts
	for i := 0; i < len(words); i++ {
		w := strings.ToLower(words[i])
		switch {
		case len(w) >= 3 && strings.HasPrefix("confirmed", w) && o.confirm == 0:
			o.confirm = 600 * time.Second
			if i+1 >= len(words) {
				continue
			}
			if n, err := strconv.Atoi(words[i+1]); err == nil {
				if n < 30 || n > 65535 {
					return o, fmt.Errorf("%% confirmed: %d seconds is not in 30-65535", n)
				}
				o.confirm, i = time.Duration(n)*time.Second, i+1
			} else if nw := strings.ToLower(words[i+1]); len(nw) >= 2 && strings.HasPrefix("minutes", nw) {
				if i+2 >= len(words) {
					return o, errors.New("% confirmed minutes: give the minutes")
				}
				n, err := strconv.Atoi(words[i+2])
				if err != nil || n < 1 || n > 1092 {
					return o, fmt.Errorf("%% confirmed minutes: %q is not in 1-1092", words[i+2])
				}
				o.confirm, i = time.Duration(n)*time.Minute, i+2
			}
		case len(w) >= 3 && strings.HasPrefix("comment", w):
			o.comment = strings.Join(words[i+1:], " ")
			if o.comment == "" {
				return o, errors.New("% comment: give the text")
			}
			return o, nil
		default:
			return o, fmt.Errorf("%% Invalid input: %q", words[i])
		}
	}
	return o, nil
}

// commitCommand handles the words only commit mode has.
func (s *cfgSession) commitCommand(line string) (handled, done bool) {
	words := strings.Fields(line)
	if len(words) > 0 && len(words[0]) >= 3 && strings.HasPrefix("commit", strings.ToLower(words[0])) &&
		!(len(words) == 2 && strings.EqualFold(words[1], "check")) {
		o, err := parseCommit(words[1:])
		if err != nil {
			fmt.Fprintln(s.c.out, err)
			return true, false
		}
		s.commit(o)
		return true, false
	}
	switch strings.Join(strings.Fields(strings.ToLower(line)), " ") {
	case "commit check":
		s.commitCheck()
	case "abort":
		if s.dirty || s.cur != s.base {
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
	s.typed, s.typedFrom = nil, s.snapshot()
}

func parseSnapshot(text string, at cfgSnap) cfgSnap {
	at.text = text
	return at
}

// commit applies the candidate. A refusal keeps it, so that it can be corrected. While
// this session's confirmed commit is on trial, a plain commit also confirms it.
func (s *cfgSession) commit(o commitOpts) {
	confirmTrial := s.c.mgmt.trial && o.confirm == 0
	if s.cur == s.base {
		// a plain commit with nothing to commit confirms the waiting confirmed
		// commit, whoever started it (IOS XR, Junos)
		if confirmTrial || (o.confirm == 0 && s.c.mgmt.waiting) {
			_ = s.c.configureConfirm()
			return
		}
		fmt.Fprintln(s.c.out, "% No configuration changes to commit")
		return
	}
	// a router without hashes: the candidate replaces the whole configuration, so it
	// must not undo someone else's
	if s.c.mgmt.base == "" {
		running, err := s.c.getText("/api/config/ios")
		if err == nil && configuredText(renderCfgTree(parseCfgTree(running))) != configuredText(s.base) {
			fmt.Fprintln(s.c.out, `% The running configuration was changed by another session. Use "abort" and enter the changes again.`)
			return
		}
	}
	q := url.Values{}
	if o.comment != "" {
		q.Set("comment", o.comment)
	}
	if o.confirm > 0 {
		q.Set("confirm", strconv.Itoa(int(o.confirm/time.Second)))
	}
	saved := s.c.mgmt.query
	s.c.mgmt.query = q
	err := s.apply(s.cur)
	s.c.mgmt.query = saved
	var conflict errConflict
	if errors.As(err, &conflict) {
		fmt.Fprintf(s.c.out, "%% Commit refused: %s.\n", conflict.msg)
		if rerr := s.rebase(s.typed, s.typedFrom); rerr != nil {
			fmt.Fprintf(s.c.out, "%% Your changes do not apply to the new running configuration (%v): \"abort\" and enter them again.\n", rerr)
			return
		}
		fmt.Fprintln(s.c.out, `% Your changes were entered again on top of it: check them with "show configuration" and commit again.`)
		return
	}
	if err != nil {
		fmt.Fprintf(s.c.out, "%% Commit failed, the running configuration is unchanged: %v\n", err)
		return
	}
	s.dirty, s.soft, s.batch, s.good = false, false, nil, s.snapshot()
	s.base = s.cur
	s.typed, s.typedFrom = nil, s.snapshot()
	s.deferred = s.commitModeOn()
	if o.confirm > 0 {
		fmt.Fprintf(s.c.out, "Commit complete. It is rolled back in %s unless confirmed: \"commit\" or \"configure confirm\".\n", o.confirm)
		return
	}
	fmt.Fprintln(s.c.out, "Commit complete.")
	if confirmTrial {
		_ = s.c.configureConfirm()
	}
}

// rebase moves the candidate onto the running configuration as it is now and enters
// the given lines again from where they were entered. If a line no longer applies, it
// is reported and the error returned; the candidate then holds what did apply.
func (s *cfgSession) rebase(lines []string, from cfgSnap) error {
	lines = slices.Clone(lines)
	text, err := s.c.readRunning()
	if err != nil {
		return err
	}
	sn := from
	sn.text = text
	s.restore(sn)
	if len(s.stack) != len(sn.path) { // the block they were entered in is gone
		s.stack, s.modes = nil, []string{modeGlobal}
		s.cur = renderCfgTree(s.tree)
		if len(lines) > 0 {
			return errors.New("the block the changes were made in was removed")
		}
	}
	s.good, s.dirty, s.soft, s.batch = s.snapshot(), false, false, nil
	if s.deferred {
		s.base = s.cur
		s.typed, s.typedFrom = nil, s.good
	}
	out, deferred := s.c.out, s.deferred
	var msgs strings.Builder
	s.c.out, s.deferred = &msgs, true // nothing is applied while replaying
	for _, l := range lines {
		s.handle(l)
	}
	s.c.out, s.deferred = out, deferred
	if msgs.Len() > 0 {
		fmt.Fprint(s.c.out, msgs.String())
		return errors.New("a line was refused")
	}
	return nil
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
	diff := contextualDiff(s.base, renderCfgTree(s.tree), false)
	if len(diff) == 0 {
		fmt.Fprintln(s.c.out, "% No uncommitted changes")
		return
	}
	for _, l := range diff {
		fmt.Fprintln(s.c.out, l)
	}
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
			s.commit(commitOpts{})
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

// trialNote reminds the operator, when the session ends, that its changes are on trial.
func (s *cfgSession) trialNote() {
	if !s.c.mgmt.trial {
		return
	}
	if v, err := s.c.archive(); err == nil && v.Trial != nil {
		fmt.Fprintf(s.c.out, "%% The changes are rolled back at %s unless confirmed with \"configure confirm\"\n", v.Trial.Deadline.Local().Format(time.TimeOnly))
	} else {
		s.c.mgmt.trial = false
	}
}

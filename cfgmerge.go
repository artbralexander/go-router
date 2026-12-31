package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// ============================================================================
// What management tools need of the configuration API (docs/automation.md):
//
//   - POST /api/config/merge takes configuration lines as they would be typed, "no"
//     lines included, and applies them to the running configuration as one change;
//   - ?check=1 on every endpoint that changes the configuration answers what would
//     change and changes nothing;
//   - each answer says "changed", with the difference, so that a tool that repeats a
//     request finds nothing to do.
//
// The lines go through the same editor as "configure terminal" (cfgSession), which edits
// a candidate here and never talks to the router.
// ============================================================================

// lineError is a configuration line that was refused.
type lineError struct {
	Line  string `json:"line"`
	Error string `json:"error"`
}

// configAnswer is the answer to a request that changes the configuration, or would.
type configAnswer struct {
	OK        bool         `json:"ok"`
	Changed   bool         `json:"changed"`
	Check     bool         `json:"check,omitempty"`   // nothing was applied
	Refused   string       `json:"refused,omitempty"` // with check: why the change would be refused now (lock, trial)
	Saved     bool         `json:"saved"`             // the startup configuration holds what runs
	Diff      []string     `json:"diff"`
	Changes   []unitChange `json:"changes"`
	Notes     []string     `json:"notes,omitempty"`
	Hash      string       `json:"hash"`
	Revision  int          `json:"revision,omitempty"`
	Reloading bool         `json:"reloading"`
	Reason    string       `json:"reason,omitempty"`
	Applied   string       `json:"applied,omitempty"`
	Trial     *cfgTrial    `json:"trial,omitempty"`
}

// mergeNote reports whether a message of the editor is information, not a refusal.
func mergeNote(msg string) bool {
	return strings.HasPrefix(msg, "% Warning: ") || strings.HasPrefix(msg, "% Nothing to remove: ") ||
		strings.Contains(msg, " disabled and address(es) removed due to ")
}

// mergeCandidate enters lines on top of a configuration and returns the new one as text,
// the editor's notes and the lines it refused.
func mergeCandidate(running, input string, cisco bool, ports func() ([]ifaceView, error)) (string, []string, []lineError) {
	var msgs strings.Builder
	c := &cliCtx{out: &msgs, host: "router", cisco: cisco, ports: ports}
	s := &cfgSession{c: c, exec: &cliNode{}, tree: parseCfgTree(redactIOS(running)), modes: []string{modeGlobal}, deferred: true, offline: true}
	c.candidate = s
	s.cur = renderCfgTree(s.tree)
	s.good = s.snapshot()
	var notes []string
	var bad []lineError
	for _, l := range mergeLines(strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n")) {
		msgs.Reset()
		s.handle(l)
		msg := strings.TrimSpace(msgs.String())
		if msg == "" {
			continue
		}
		refused := false
		for _, m := range strings.Split(msg, "\n") {
			refused = refused || !mergeNote(m)
		}
		if refused {
			bad = append(bad, lineError{l, msg})
		} else {
			notes = append(notes, strings.TrimPrefix(msg, "% "))
		}
	}
	for _, l := range s.tree {
		if len(l.children) > 0 && s.needsDefinition(l) && !plainTunnel(l) {
			bad = append(bad, lineError{l.text, "requires tunnel source and destination, PPPoE source and CHAP identity, or a WireGuard private key and a public key for each peer"})
		}
	}
	return renderCfgTree(s.tree), notes, bad
}

// stableSecrets keeps what the router stores for a secret that has not changed: a
// password typed in plain text is stored as a salted hash, so the same password would
// otherwise read as a change every time. A line that adds a secret the block already
// holds on an identical line is dropped.
func stableSecrets(text, running string) string {
	tree, changed := parseCfgTree(text), false
	var walk func(ls, run []*cfgLine, top string) []*cfgLine
	walk = func(ls, run []*cfgLine, top string) []*cfgLine {
		var hashed []string // "username u secret $6$..." lines of the running block
		for _, l := range run {
			if strings.Contains(l.text, " $6$") {
				hashed = append(hashed, l.text)
			}
		}
		seen := map[string]bool{}
		var out []*cfgLine
		for _, l := range ls {
			t := top
			if t == "" {
				t = l.text
			}
			if !strings.Contains(l.text, " $6$") {
				// level 15 is the default, and shown only next to users with another one
				level := func(s string) string { return strings.Replace(s, " privilege 15 ", " ", 1) }
				for _, h := range hashed {
					i := strings.Index(h, "$6$")
					if plain, ok := strings.CutPrefix(level(l.text), level(h[:i])); ok && plain != "" && webPasswordMatches(h[i:], plain) {
						l.text, changed = h, true
						break
					}
				}
			}
			if _, secret := redactLineIn(l.text, t); secret && len(l.children) == 0 {
				if seen[l.text] {
					changed = true
					continue
				}
				seen[l.text] = true
			}
			for _, r := range run {
				if r.text == l.text {
					l.children = walk(l.children, r.children, t)
					break
				}
			}
			out = append(out, l)
		}
		return out
	}
	tree = walk(tree, parseCfgTree(running), "")
	if !changed {
		return text // as posted: errors name its lines
	}
	return renderCfgTree(tree)
}

// saved reports whether the startup configuration is what runs.
func (r *Router) saved() bool {
	return cfgMgr(r.cfgPath).startupText() == runningText(r.config())
}

// checkConfig answers what a change to cfg would do.
func (r *Router) checkConfig(cfg *Config, m changeMeta) configAnswer {
	before, after := runningText(r.config()), runningText(cfg)
	a := configAnswer{OK: true, Check: true, Changed: before != after, Diff: diffOf(before, after), Changes: []unitChange{}, Hash: configHash(after), Saved: r.saved()}
	if a.Changed {
		if p := r.planConfig(cfg); p != nil {
			a.Changes = p
		}
	}
	if a.Changed || m.Save {
		if err := cfgMgr(r.cfgPath).admit(m, before); err != nil {
			a.Refused = err.Error()
		}
	}
	return a
}

func diffOf(before, after string) []string {
	if d := contextualDiff(before, after, false); d != nil {
		return d
	}
	if before != after { // the same lines in another order
		return []string{"! the order of the lines changes"}
	}
	return []string{}
}

// mergeConfigText applies lines to the running configuration. Without a base hash from
// the client, a change that somebody else makes in the meantime is not a conflict: the
// lines are entered again on top of it.
func (r *Router) mergeConfigText(input string, m changeMeta, check bool) (configAnswer, []lineError, error) {
	save := m.Save
	for try := 0; ; try++ {
		before := runningText(r.config())
		text, notes, bad := mergeCandidate(before, input, r.config().InterfaceNaming == namingCisco, r.lockedViews)
		if len(bad) > 0 {
			return configAnswer{}, bad, errors.New("configuration lines refused; nothing was changed")
		}
		body, err := r.restoreSecrets([]byte(text))
		if err != nil {
			return configAnswer{}, nil, err
		}
		cfg, err := parseIOS(string(body))
		if err == nil {
			err = checkWireGuardKeys(cfg, keyStoreFor(r.cfgPath))
		}
		if err == nil {
			err = admitConfig(cfg)
		}
		if err != nil {
			return configAnswer{}, nil, err
		}
		after := runningText(cfg)
		if check {
			a := r.checkConfig(cfg, m)
			a.Notes = notes
			return a, nil, nil
		}
		if before == after {
			a := configAnswer{OK: true, Diff: []string{}, Changes: []unitChange{}, Notes: notes, Hash: configHash(after)}
			if m.Base != "" && m.Base != a.Hash {
				return configAnswer{}, nil, cfgMgr(r.cfgPath).admit(m, before)
			}
			if save && !r.saved() {
				rev, err := r.writeMemory(m)
				if err != nil {
					return configAnswer{}, nil, err
				}
				a.Revision = rev.ID
			}
			a.Saved = r.saved()
			return a, nil, nil
		}
		mm := m
		if mm.Base == "" {
			mm.Base = configHash(before)
		}
		out, err := r.changeConfig(cfg, []byte(after), mm)
		var ce *cfgError
		if errors.As(err, &ce) && ce.conflict && m.Base == "" && try < 3 {
			continue
		}
		if err != nil {
			return configAnswer{}, nil, err
		}
		a := answerOf(out, before, after)
		a.Notes, a.Saved = notes, r.saved()
		return a, nil, nil
	}
}

func answerOf(out changeOutcome, before, after string) configAnswer {
	a := configAnswer{OK: true, Changed: before != after, Diff: diffOf(before, after), Changes: out.Changes, Hash: out.Hash,
		Revision: out.Revision, Reloading: out.Reloading, Reason: out.Reason, Trial: out.Trial}
	if a.Changes == nil {
		a.Changes = []unitChange{}
	}
	if !a.Reloading {
		a.Applied = "incremental"
	}
	return a
}

// lockedViews lists the interfaces as /api/interfaces does.
func (r *Router) lockedViews() ([]ifaceView, error) {
	r.stateMu.RLock()
	defer r.stateMu.RUnlock()
	return r.interfaceViews()
}

// serveMerge is POST /api/config/merge.
func (r *Router) serveMerge(w http.ResponseWriter, req *http.Request, m changeMeta) {
	answer := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 1<<20))
	if err != nil {
		answer(http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if isJSONConfig(b) {
		answer(http.StatusBadRequest, map[string]any{"ok": false, "error": "merge takes configuration lines (IOS text), not JSON"})
		return
	}
	a, bad, err := r.mergeConfigText(string(b), m, req.URL.Query().Get("check") == "1")
	if err != nil {
		var ce *cfgError
		conflict := errors.As(err, &ce) && ce.conflict
		res := map[string]any{"ok": false, "error": err.Error(), "conflict": conflict}
		if len(bad) > 0 {
			res["lines"] = bad
		}
		answer(cfgErrorCode(err), res)
		return
	}
	answer(http.StatusOK, a)
}

// confirmSeconds reads ?confirm=, which must be a positive number: a tool that asks for
// a trial must not get a change that stays.
func confirmSeconds(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("confirm %q: give the seconds after which the change is rolled back", s)
	}
	return n, nil
}

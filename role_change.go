package main

// What a restricted session may see and change of the configuration text. The lines it may
// not touch must read the same before and after its change, in the same order: whatever
// way a change took, nothing outside the session's commands moves.

import (
	"net/http"
	"strings"
)

// cfgLineStep parses a configuration line (as rendered, "no" included) in its mode.
func cfgLineStep(mode, text string) (step cfgStep, sub string, ok bool) {
	text, _ = strings.CutPrefix(text, "no ")
	n, canon, _, err := parseCanon(iosGrammar()[mode], text, false)
	if err != nil {
		return cfgStep{}, "", false
	}
	return cfgStep{mode: mode, toks: roleToks(iosGrammar()[mode], canon)}, n.mode, true
}

// splitCfg divides a configuration tree into what the policy permits and the rest. Both
// parts keep the enclosing lines they need.
func (p *cliPolicy) splitCfg(ls []*cfgLine) (mine, rest []*cfgLine) {
	var walk func(ls []*cfgLine, mode string, path []cfgStep) (mine, rest []*cfgLine)
	walk = func(ls []*cfgLine, mode string, path []cfgStep) (mine, rest []*cfgLine) {
		for _, l := range ls {
			step, sub, ok := cfgLineStep(mode, l.text)
			here := append(path[:len(path):len(path)], step)
			if !ok || !p.allowConfig(here) {
				rest = append(rest, l)
				continue
			}
			m := &cfgLine{text: l.text}
			var r []*cfgLine
			if len(l.children) > 0 {
				if sub == "" { // cannot happen in rendered text
					rest = append(rest, l)
					continue
				}
				if sub == modeMacro { // text, which goes with its first line (climacro.go)
					m.children = l.children
				} else {
					m.children, r = walk(l.children, sub, here)
				}
			}
			mine = append(mine, m)
			if len(r) > 0 {
				rest = append(rest, &cfgLine{text: l.text, children: r})
			}
		}
		return mine, rest
	}
	return walk(ls, modeGlobal, nil)
}

// visibleConfig is the part of a configuration text that the session may configure.
func (p *cliPolicy) visibleConfig(text string) string {
	mine, _ := p.splitCfg(parseCfgTree(ifaceTextToLinux(text)))
	return renderCfgTree(mine)
}

// permitChange refuses a change to anything the policy does not permit.
func (p *cliPolicy) permitChange(before, after string) error {
	part := func(text string) string {
		_, rest := p.splitCfg(parseCfgTree(ifaceTextToLinux(text)))
		return renderCfgTree(rest)
	}
	if part(before) != part(after) {
		// which line is not said: it may be one the session cannot see
		return &cfgError{code: http.StatusForbidden, msg: "the change touches configuration that this session may not change"}
	}
	return nil
}

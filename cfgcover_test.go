package main

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
)

// Which configuration commands do the differential tests reach? Every scenario line
// is walked through the grammar; a command is a grammar node that applies something.
// The uncovered ones are listed by `go test -run TestDiffGrammarCoverage -v`, which is
// where to look when adding a scenario. The share may only go up: the test fails when
// it drops below the floor recorded here.
const grammarCoverageFloor = 0.13 // measured: 14%; TestSweepGrammar types every command once

type grammarCover struct {
	names map[*cliNode]string // every command node -> "mode: words leading to it"
	hit   map[*cliNode]bool
}

func newGrammarCover() *grammarCover {
	g := &grammarCover{names: map[*cliNode]string{}, hit: map[*cliNode]bool{}}
	for mode, root := range iosGrammar() {
		seen := map[*cliNode]bool{}
		var walk func(n *cliNode, path string)
		walk = func(n *cliNode, path string) {
			if seen[n] {
				return
			}
			seen[n] = true
			if n.apply != nil {
				if _, dup := g.names[n]; !dup {
					g.names[n] = mode + ": " + strings.TrimSpace(path)
				}
			}
			for _, c := range n.children {
				walk(c, path+" "+c.word)
			}
		}
		walk(root, "")
	}
	return g
}

// feed marks the commands the lines reach, descending into sub-modes.
func (g *grammarCover) feed(lines []*cfgLine, mode string) {
	root := iosGrammar()[mode]
	if root == nil {
		return
	}
	for _, l := range lines {
		text := strings.TrimPrefix(l.text, "no ")
		n, _, _, err := parseCanon(root, text, false)
		if err != nil {
			continue
		}
		g.hit[n] = true
		if n.mode != "" {
			g.feed(l.children, n.mode)
		}
	}
}

func TestDiffGrammarCoverage(t *testing.T) {
	g := newGrammarCover()
	cfgs := repoConfigs(t)
	for _, text := range cfgs {
		g.feed(parseCfgTree(text), modeGlobal)
	}
	var missing []string
	covered := 0
	for n, name := range g.names {
		if g.hit[n] {
			covered++
		} else {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	share := float64(covered) / float64(len(g.names))
	t.Logf("%d scenario configurations reach %d of %d configuration commands (%.0f%%)", len(cfgs), covered, len(g.names), share*100)
	byMode := map[string]int{}
	for _, m := range missing {
		mode, _, _ := strings.Cut(m, ":")
		byMode[mode]++
	}
	for _, mode := range slices.Sorted(maps.Keys(byMode)) {
		t.Logf("  %-24s %d commands not reached", mode, byMode[mode])
	}
	if testing.Verbose() || os.Getenv("LAB_VERBOSE") == "1" {
		t.Log("not reached:\n  " + strings.Join(missing, "\n  "))
	}
	if share < grammarCoverageFloor {
		t.Errorf("the differential scenarios reach %.1f%% of the configuration commands, below the floor of %.0f%%: a scenario was lost", share*100, grammarCoverageFloor*100)
	}
	_ = fmt.Sprint
}

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The operator reference (docs/cli-reference.md) must list every `show` command and every HTTP
// endpoint, so that a new one cannot ship undocumented. Commands that only differ by a vrf form
// are listed once.
func TestOperatorReferenceCoversCommands(t *testing.T) {
	b, err := os.ReadFile("docs/cli-reference.md")
	if os.IsNotExist(err) {
		t.Skip("docs/ is not part of this build context (the Docker image build)")
	}
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	var walk func(n *cliNode, path string)
	var missing []string
	// "show ospfv3" takes a process and an address family in front of its subcommands
	scope := strings.NewReplacer("show ospfv3 <1-65535>", "show ospfv3", " ipv4", "", " ipv6", "")
	// "show eigrp address-family ipv4 [AS]" is another spelling of "show ip eigrp"
	eigrp := strings.NewReplacer("show eigrp address-family ipv4 <1-65535> ", "show ip eigrp ", "show eigrp address-family ipv4 ", "show ip eigrp ",
		"show eigrp address-family ipv6 <1-65535> ", "show ipv6 eigrp ", "show eigrp address-family ipv6 ", "show ipv6 eigrp ")
	walk = func(n *cliNode, path string) {
		if strings.HasPrefix(path, "show ospfv3 ") {
			path = scope.Replace(path)
		}
		if name := strings.TrimSpace(eigrp.Replace(path)); n.run != nil && !strings.Contains(path+" ", " vrf ") && !strings.Contains(doc, "`"+name+"`") {
			missing = append(missing, name)
		}
		for _, c := range n.children {
			walk(c, path+" "+c.word)
		}
	}
	for _, c := range cliTree().children {
		if c.word == "show" {
			walk(c, "show")
		}
	}
	for _, m := range missing {
		t.Errorf("docs/cli-reference.md does not list %q", m)
	}
	// Every route registered anywhere (main.go, each area's API file, the mesh metrics
	// server), with or without a method in its pattern. The reference may quote the path
	// alone or with its method and query: `/api/x`, `GET /api/x?vrf=`.
	files, _ := filepath.Glob("*.go")
	var src []byte
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		s, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src = append(src, s...)
	}
	for _, m := range regexp.MustCompile(`HandleFunc\("(?:[A-Z]+ )?(/[^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		if !regexp.MustCompile("[` ]" + regexp.QuoteMeta(m[1]) + "[`?]").MatchString(doc) {
			t.Errorf("docs/cli-reference.md does not list the endpoint %s", m[1])
		}
	}
}

// Every keyword of the configuration grammar must appear in the documentation, so that a new
// configuration command cannot ship undocumented (AGENTS.md asks for it in configuration.md).
func TestConfigKeywordsDocumented(t *testing.T) {
	files, err := filepath.Glob("docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Skip("docs/ is not part of this build context (the Docker image build)")
	}
	var all strings.Builder
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		all.Write(b)
		all.WriteByte('\n')
	}
	docs := strings.ToLower(all.String())
	words := map[string]bool{}
	seen := map[*cliNode]bool{}
	var walk func(n *cliNode)
	walk = func(n *cliNode) {
		if seen[n] {
			return
		}
		seen[n] = true
		if !n.param && n.word != "" {
			words[n.word] = true
		}
		for _, c := range n.children {
			walk(c)
		}
	}
	for _, root := range iosGrammar() {
		walk(root)
	}
	isWord := func(r rune) bool { return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' }
	documented := map[string]bool{}
	for _, w := range strings.FieldsFunc(docs, func(r rune) bool { return !isWord(r) }) {
		documented[w] = true
	}
	for w := range words {
		w = strings.ToLower(w)
		found := documented[w]
		if strings.ContainsFunc(w, func(r rune) bool { return !isWord(r) }) { // "802.1x": not one word of the split
			found = regexp.MustCompile(`(^|[^a-z0-9-])` + regexp.QuoteMeta(w) + `($|[^a-z0-9-])`).MatchString(docs)
		}
		if !found {
			t.Errorf("configuration keyword %q is not mentioned in docs/", w)
		}
	}
}

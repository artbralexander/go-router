package main

import (
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// yangCorpus is every configuration at hand, the ones of older releases included.
func yangCorpus(t *testing.T) map[string]*Config {
	out := consistencyCorpus(t)
	files, _ := filepath.Glob("testdata/config-compat/*")
	for _, f := range files {
		if strings.HasSuffix(f, ".expected") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if c, err := configFromBytes(b); err == nil {
			out[f] = c
		}
	}
	c, err := parseIOS(telemetryIOS)
	if err != nil {
		t.Fatal(err)
	}
	out["telemetryIOS"] = c
	if len(out) < 20 {
		t.Fatalf("only %d configurations", len(out))
	}
	return out
}

func yWalk(n *yNode, f func(*yNode)) {
	f(n)
	for _, k := range n.Kids {
		yWalk(k, f)
	}
}

func TestYANGSchema(t *testing.T) {
	s := yangSchemaOf()
	name := regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)
	count := 0
	yWalk(s.root, func(n *yNode) {
		count++
		if !name.MatchString(n.Name) || strings.HasPrefix(strings.ToLower(n.Name), "xml") && n.Mod == yNativeMod {
			t.Errorf("%s: not a YANG name", n.path())
		}
		seen := map[string]bool{}
		for _, k := range n.Kids {
			if id := k.Mod + ":" + k.Name; seen[id] {
				t.Errorf("%s: %s is there twice", n.path(), id)
			} else {
				seen[id] = true
			}
			if n.State && !k.State {
				t.Errorf("%s: configuration below state", k.path())
			}
		}
		for _, key := range n.Keys {
			if n.Off {
				break
			}
			if k := n.named(key); k == nil || k.Kind != yLeaf || k.Off {
				t.Errorf("%s: key %s is no leaf", n.path(), key)
			}
		}
		if n.Kind == yList && !n.State && !n.Off && len(n.Keys) == 0 {
			t.Errorf("%s: a configuration list needs a key", n.path())
		}
	})
	t.Logf("%d nodes, native module %d bytes, state module %d bytes", count, len(s.text[yNativeMod]), len(s.text[yStateMod]))
	for _, ep := range yStateEndpoints {
		if _, ok := apiDocs["GET /api/"+ep]; !ok {
			t.Errorf("/api/%s is not documented in apiDocs", ep)
		} else if s.root.named("state").named(strings.ReplaceAll(ep, "/", "-")) == nil {
			t.Errorf("/api/%s has no node", ep)
		}
	}
	for n, text := range s.text {
		if strings.Count(text, "{") != strings.Count(text, "}") {
			t.Errorf("module %s: braces do not match", n)
		}
	}
	if len(s.deviated()) == 0 {
		t.Error("no deviations")
	}
}

// The native model holds every configuration, in JSON and in XML, and its keys tell the
// entries of every list apart.
func TestYANGNativeHoldsEveryConfiguration(t *testing.T) {
	s := yangSchemaOf()
	r := &Router{started: time.Now()}
	for name, c := range yangCorpus(t) {
		y := &yangData{r: r}
		root, err := y.build(c, false, yPlain, nil, "")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := yUniqueAll(root.Kids); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		back, err := yNativeConfig(root.kid("native"))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if a, b := runningText(c), runningText(back); a != b {
			t.Errorf("%s: the native model changes the configuration:\n%s", name, unifiedLines(a, b))
			continue
		}
		for _, d := range root.Kids {
			d.order()
		}
		js, err := parseYJSON("{\"ietf-restconf:data\": "+yJSON(root.Kids)+"}", &yNode{Kids: []*yNode{s.root}})
		if err != nil {
			t.Errorf("%s: JSON: %v", name, err)
		} else if !js[0].equal(root) {
			t.Errorf("%s: JSON does not come back the same", name)
		}
		var b strings.Builder
		writeYXML(&b, []*yData{root}, "", s.mods, "")
		xs, err := parseYXML(b.String(), &yNode{Kids: []*yNode{s.root}}, s.mods)
		if err != nil {
			t.Errorf("%s: XML: %v", name, err)
		} else if !xs[0].equal(root) {
			t.Errorf("%s: XML does not come back the same", name)
		}
		// the published models as they are ask for no change
		if lines, err := yIETFLines(c, root, root.clone()); err != nil || len(lines) > 0 {
			t.Errorf("%s: an edit of nothing gives %q, %v", name, lines, err)
		}
	}
}

func unifiedLines(a, b string) string {
	var out []string
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	for _, l := range al {
		if !slices.Contains(bl, l) {
			out = append(out, "- "+l)
		}
	}
	for _, l := range bl {
		if !slices.Contains(al, l) {
			out = append(out, "+ "+l)
		}
	}
	return strings.Join(out[:min(len(out), 12)], "\n")
}

// Every published-model configuration can be written from nothing: the lines that an edit
// gives make the same tree again.
func TestYANGPublishedModelsRoundTrip(t *testing.T) {
	r := &Router{started: time.Now()}
	y := &yangData{r: r}
	base, err := parseIOS("router-id 1.1.1.1\n")
	if err != nil {
		t.Fatal(err)
	}
	empty, _ := y.build(base, false, yPlain, nil, "")
	routes, ifaces := 0, 0
	for name, c := range yangCorpus(t) {
		root, _ := y.build(c, false, yPlain, nil, "")
		lines, err := yIETFLines(base, empty, root)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		// interfaces that other commands create (a VLAN, a tunnel) are more than their lines
		var keep []string
		skip := false
		for _, l := range lines {
			if strings.HasPrefix(l, "interface ") {
				skip = yIfType(strings.Fields(l)[1]) != "iana-if-type:ethernetCsmacd"
			} else if !strings.HasPrefix(l, " ") {
				skip = false
			}
			if !skip {
				keep = append(keep, l)
			}
		}
		got, err := parseIOS("router-id 1.1.1.1\n" + strings.Join(keep, "\n") + "\n")
		if err != nil {
			t.Errorf("%s: %v in\n%s", name, err, strings.Join(keep, "\n"))
			continue
		}
		again, _ := y.build(got, false, yPlain, nil, "")
		for _, part := range []string{"routing", "system"} {
			if a, b := root.kid(part), again.kid(part); !a.equal(b) {
				t.Errorf("%s: %s differs:\n%s", name, part, unifiedLines(yJSON([]*yData{a}), yJSON([]*yData{b})))
			}
		}
		routes += strings.Count(strings.Join(keep, "\n"), " route ")
		for _, d := range root.kid("interfaces").all("interface") {
			if d.leaf("type") != "iana-if-type:ethernetCsmacd" || len(d.Kids) == 3 {
				continue
			}
			ifaces++
			ok := false
			for _, e := range again.kid("interfaces").all("interface") {
				ok = ok || e.equal(d)
			}
			if !ok {
				t.Errorf("%s: interface differs: %s", name, yJSON([]*yData{d}))
			}
		}
	}
	if routes < 5 || ifaces < 10 {
		t.Errorf("only %d routes and %d interfaces were compared", routes, ifaces)
	}
}

func TestYANGJSONReader(t *testing.T) {
	root := yangSchemaOf().root
	ok := func(body string) *yData {
		t.Helper()
		d, err := parseYJSON(body, root)
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		return d[0]
	}
	d := ok(`{"ietf-interfaces:interfaces": {"interface": [{"name": "eth0", "type": "iana-if-type:ethernetCsmacd", "enabled": false,
		"ietf-ip:ipv4": {"address": [{"ip": "192.0.2.1", "prefix-length": 24}]}}]}}`)
	if d.at("interface", "ipv4", "address").leaf("prefix-length") != "24" {
		t.Error(yJSON([]*yData{d}))
	}
	for body, tag := range map[string]string{
		`{"interfaces": {}}`:                                                                                                                      "unknown-namespace",
		`{"ietf-interfaces:interfaces": []}`:                                                                                                      "invalid-value",
		`{"ietf-interfaces:interfaces": {"interface": {"name": "eth0"}}}`:                                                                         "",
		`{"ietf-interfaces:interfaces": {"interface": [{"type": "iana-if-type:ppp"}]}}`:                                                           "missing-element",
		`{"ietf-interfaces:interfaces": {"interface": [{"name": "a"}, {"name": "a"}]}}`:                                                           "",
		`{"ietf-interfaces:interfaces": {"interface": [{"name": 5}]}}`:                                                                            "invalid-value",
		`{"ietf-interfaces:interfaces": {"interface": [{"name": "a", "enabled": "true"}]}}`:                                                       "invalid-value",
		`{"ietf-interfaces:interfaces": {"interface": [{"name": "a", "ietf-ip:ipv4": {"address": [{"ip": "192.0.2.1", "prefix-length": 33}]}}]}}`: "invalid-value",
		`{"ietf-interfaces:interfaces": {"interface": [{"name": "a", "name": "b"}]}}`:                                                             "",
		`{"ietf-interfaces:interfaces": {`:                                                                                                        "malformed-message",
		`{"ietf-interfaces:interfaces": {}} {}`:                                                                                                   "malformed-message",
		`{"bgprouter-native:native": ` + strings.Repeat(`{"a":`, 5000) + `1` + strings.Repeat(`}`, 5000) + `}`:                                    "",
		strings.Repeat(`[`, 100000):                                                                                                               "",
	} {
		_, err := parseYJSON(body, root)
		if err == nil {
			t.Errorf("accepted %.120s", body)
		} else if ye, ok := err.(*yError); !ok || tag != "" && ye.Tag != tag {
			t.Errorf("%.120s: %v", body, err)
		}
	}
}

func TestYANGXMLReader(t *testing.T) {
	s := yangSchemaOf()
	good := `<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces" xmlns:i="urn:ietf:params:xml:ns:yang:iana-if-type"><interface><name>eth0</name><type>i:ethernetCsmacd</type>` +
		`<ipv4 xmlns="urn:ietf:params:xml:ns:yang:ietf-ip"><address><ip>192.0.2.1</ip><prefix-length>24</prefix-length></address></ipv4></interface></interfaces>`
	d, err := parseYXML(good, s.root, s.mods)
	if err != nil {
		t.Fatal(err)
	}
	if d[0].at("interface").leaf("type") != "iana-if-type:ethernetCsmacd" {
		t.Error(yJSON(d))
	}
	for _, body := range []string{
		`<!DOCTYPE a [<!ENTITY b "c">]>` + good,
		strings.Replace(good, "i:ethernetCsmacd", "x:ethernetCsmacd", 1),
		strings.Replace(good, "ietf-interfaces", "other", 1),
		strings.Replace(good, "</interfaces>", "", 1),
		strings.Replace(good, "<ip>192.0.2.1</ip>", "<ip>192.0.2.300</ip>", 1),
		strings.Replace(good, "<ip>192.0.2.1</ip>", "<ip>&b;</ip>", 1),
		good + good + "x",
		strings.Repeat("<a>", 100000),
	} {
		if _, err := parseYXML(body, s.root, s.mods); err == nil {
			t.Errorf("accepted %.150s", body)
		}
	}
}

// Changed documents must not make the readers or the path parsers panic or take long.
func TestYANGReadersSurviveAnything(t *testing.T) {
	s := yangSchemaOf()
	y := &yangData{r: &Router{started: time.Now()}}
	c := yangCorpus(t)["telemetryIOS"]
	root, _ := y.build(c, false, yPlain, nil, "")
	js := []byte(yJSON(root.Kids))
	var x strings.Builder
	writeYXML(&x, []*yData{root.kid("interfaces")}, "", s.mods, "")
	parsers := map[string]func(string){
		"json":   func(b string) { _, _ = parseYJSON(b, s.root) },
		"xml":    func(b string) { _, _ = parseYXML(b, s.root, s.mods) },
		"path":   func(b string) { _, _ = yParsePath(s.root, b) },
		"filter": func(b string) { _, _ = parseTelFilter(b) },
		"fields": func(b string) { _, _ = (&yFieldParser{s: b}).list(0) },
	}
	seeds := map[string][]string{
		"json": {string(js)}, "xml": {x.String()},
		"path":   {"/ietf-interfaces:interfaces/interface=eth0/ietf-ip:ipv4/address=192.0.2.1", "/bgprouter-native:native/neighbors=a%2Cb"},
		"filter": {"/ietf-interfaces:interfaces/interface[name='eth0']/statistics", "/if:interfaces/interface[name=\"a\"][type='iana-if-type:ppp']"},
		"fields": {"a;b/c;d(e;f/g(h))", strings.Repeat("a(", 100000), strings.Repeat("a/", 5000) + "b"},
	}
	rng := rand.New(rand.NewSource(1))
	for name, parse := range parsers {
		for _, seed := range seeds[name] {
			n := 3000
			if len(seed) > 5000 {
				n = 100
			}
			for i := range n {
				b := []byte(seed)
				if i > 0 {
					b = mutate(rng, b)
				}
				start := time.Now()
				func() {
					defer func() {
						if p := recover(); p != nil {
							t.Errorf("%s: %v on %.200q", name, p, b)
						}
					}()
					parse(string(b))
				}()
				if d := time.Since(start); d > 5*time.Second {
					t.Errorf("%s took %v", name, d)
				}
			}
		}
	}
}

func TestYANGModuleTextIsServed(t *testing.T) {
	s := yangSchemaOf()
	for _, m := range []string{yNativeMod, yStateMod, yOpsMod, yDevMod} {
		if !strings.HasPrefix(s.text[m], "module "+m+" {") || !strings.Contains(s.text[m], "revision ") {
			t.Errorf("%s: %.200s", m, s.text[m])
		}
	}
	var v any
	y := &yangData{r: &Router{started: time.Now()}}
	c, _ := parseIOS("router-id 1.1.1.1\n")
	root := &yData{N: s.root}
	s.library(root, "https://r", nil)
	if err := json.Unmarshal([]byte(yJSON(root.Kids)), &v); err != nil {
		t.Error(err)
	}
	_, _ = y, c
}

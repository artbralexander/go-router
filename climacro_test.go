package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const macroConfig = `router-id 192.0.2.1
macro name desk
 # macro keywords $VLAN $TEXT
 switchport mode access
 switchport access vlan $VLAN
 description desk $TEXT
 no shutdown
 @
macro name site
 interface Loopback7
 description $NAME
 exit
 ip route 198.51.100.0 255.255.255.0 Null0
 @
`

func macroRig(t *testing.T) func(lines ...string) string {
	t.Helper()
	e := newE2ERig(t, macroConfig+"!\ninterface eth0\n ip address 192.0.2.1 255.255.255.0\n!\ninterface eth1\n mtu 1400\n")
	return func(lines ...string) string {
		t.Helper()
		return e.session(t, append(lines, "end")...) + "\n--\n" + renderIOS(e.r.config())
	}
}

// A macro survives the text, the JSON form and both ways of writing it.
func TestMacroRoundTrip(t *testing.T) {
	c, err := parseIOS(macroConfig + "macro global description site\n!\ninterface eth1\n macro description desk | $x\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Macros) != 2 || len(c.Macros[0].Lines) != 5 || c.Macros[0].Lines[4] != "no shutdown" || c.Macros[1].Lines[2] != "exit" ||
		c.MacroDescription != "site" || c.Interfaces[0].MacroDescription != "desk | $x" {
		t.Fatalf("%+v %+v", c.Macros, c.Interfaces)
	}
	text := renderIOS(c)
	again, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c, again) {
		t.Fatalf("%v\n%s", err, text)
	}
	b, _ := json.Marshal(c)
	if j, err := parseConfig(b); err != nil || renderIOS(j) != text {
		t.Errorf("JSON: %v", err)
	}
	if got := renderCfgTree(parseCfgTree(text)); !strings.Contains(got, " exit\n ip route 198.51.100.0 255.255.255.0 Null0\n @\n") {
		t.Errorf("the editor's tree:\n%s", got)
	}
	// as IOS writes it; what follows the "@" is configuration again
	ios := "macro name a\ninterface Loopback3\n description x\nexit\n@\nhostname after\nrouter-id 192.0.2.1\n"
	c, err = parseIOS(ios)
	if err != nil || len(c.Macros) != 1 || strings.Join(c.Macros[0].Lines, "|") != "interface Loopback3|description x|exit" || c.Hostname != "after" || len(c.Interfaces) != 0 {
		t.Errorf("%v %+v", err, c)
	}
	if got := strings.Join(mergeLines(strings.Split(ios, "\n")), "|"); got != "macro name a|interface Loopback3|description x|exit|@|hostname after|router-id 192.0.2.1" {
		t.Errorf("merged: %s", got)
	}
	if got := strings.Join(mergeLines(strings.Split(macroConfig+"hostname x\n", "\n")), "|"); !strings.HasSuffix(got, "Null0|@|hostname x") {
		t.Errorf("merged: %s", got)
	}
}

func TestMacroRefused(t *testing.T) {
	for _, x := range []struct{ text, want string }{
		{"macro name a\n @\n", "no commands"},
		{"macro name a\nhostname x\n", "no commands"}, // no "@": the line is configuration
		{"macro name a\n do reload\n @\n", "cannot be in a macro"},
		{"macro name a\n neighbor 192.0.2.9 password hunter2\n @\n", "password or key"},
		{"macro name a\n username x secret $6$abc$def\n @\n", "password or key"},
		{"macro apply a\n", "Invalid input"},
		{"macro global apply a\n", "no setting"},
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + x.text); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%q: %v", x.text, err)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the error shows the secret: %v", err)
		}
	}
	// a keyword in the secret's place is shown, not hidden, and comes back
	text := "macro name a\n neighbor $N password $KEY\n key 1\n @\n"
	if got := redactIOS(text); got != text {
		t.Errorf("redacted:\n%s", got)
	}
	if _, err := parseIOS("router-id 192.0.2.1\n" + text); err != nil {
		t.Error(err)
	}
}

func TestMacroReplace(t *testing.T) {
	v := map[string]string{"$V": "10", "$VL": "$V", "NAME": "x"}
	for in, want := range map[string]string{
		"vlan $V": "vlan 10", "$V2 $V": "$V2 10", "$VL": "$V", "Vlan$V.": "Vlan10.", "NAME NAMES MYNAME a-NAME": "x NAMES MYNAME a-x", "": "",
	} {
		if got := macroReplace(in, v); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestMacroApply(t *testing.T) {
	run := macroRig(t)
	has := func(out string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("missing %q in\n%s", w, out)
			}
		}
	}
	hasNot := func(out string, no ...string) {
		t.Helper()
		for _, w := range no {
			if strings.Contains(out, w) {
				t.Errorf("%q in\n%s", w, out)
			}
		}
	}
	// typed: the lines are kept as they are, and nothing of them is run
	out := run("macro name mine", "# a comment", "description $A", "exit", "no shutdown", "@", "hostname changed")
	has(out, "macro name mine\n # a comment\n description $A\n exit\n no shutdown\n @\n", "hostname changed")
	hasNot(out, "%  ", "rejected")
	// typed again it replaces the old one; "end" finishes it too
	out = run("macro name mine", "description $A")
	has(out, "macro name mine\n description $A\n @\n")
	hasNot(out, "# a comment")

	out = run("interface eth1", "macro apply mine $A office", "mtu 1300")
	has(out, " description office\n", " macro description mine\n", " mtu 1300\n")
	hasNot(out, "% Invalid", "% Macro", "rejected")
	out = run("interface eth1", "macro trace mine $A other")
	has(out, "Applying command... 'description other'", " description other\n", " macro description mine\n")
	hasNot(out, "mine | mine")

	// a macro that goes through other modes, from inside another mode
	out = run("interface eth1", "macro global apply site $NAME seven", "hostname still-global")
	has(out, "interface Loopback7\n", " description seven\n", "ip route 198.51.100.0 255.255.255.0 Null0", "macro global description site", "hostname still-global")
	hasNot(out, "% Invalid", "% Macro", "rejected")

	for line, want := range map[string]string{
		"macro apply nothere":        "Macro nothere is not configured",
		"macro apply desk $VLAN 5":   "needs a value for $TEXT",
		"macro apply mine $A":        "keyword $A has no value",
		"macro apply mine $A 1 $B 2": "does not use $B",
		"macro apply mine $A 1 $A 2": "given twice",
	} {
		before := run()
		out := run("interface eth1", line)
		has(out, want)
		if _, a, _ := strings.Cut(out, "\n--\n"); !strings.HasSuffix(before, a) {
			t.Errorf("%s changed the configuration:\n%s", line, a)
		}
	}
	// a bad line is reported, the others count
	out = run("macro name bad", "description fine", "nonsense here", "mtu 1290", "@", "interface eth0", "macro apply bad")
	has(out, "nonsense here", "Invalid input", " description fine\n", " mtu 1290\n")
	// one macro in another, and never without end
	out = run("macro name outer", "macro apply mine $A nested", "macro apply outer", "@", "interface eth0", "macro apply outer")
	has(out, " description nested\n", "more than 8 deep")
	out = run("no macro name mine", "interface eth1", "no macro description")
	hasNot(out, "macro name mine", "Nothing to remove")
}

// The lines of a macro reach the router as one change, and a refused one is found.
func TestMacroIsOneChange(t *testing.T) {
	ports := func() ([]ifaceView, error) { return []ifaceView{{Name: "eth0"}, {Name: "eth1"}}, nil }
	_, notes, bad := mergeCandidate(macroConfig, "interface eth1\n macro apply desk $VLAN 5 $TEXT a\nhostname x\n", false, ports)
	if len(bad) > 0 {
		t.Errorf("%v %v", notes, bad)
	}
	text, _, _ := mergeCandidate(macroConfig, "interface eth1\n macro apply desk $VLAN 5 $TEXT a\nhostname x\n", false, ports)
	twice, _, bad := mergeCandidate(text, "interface eth1\n macro apply desk $VLAN 5 $TEXT a\nhostname x\n", false, ports)
	if text != twice || len(bad) > 0 || !strings.Contains(text, " switchport access vlan 5\n description desk a\n") {
		t.Errorf("%v\n%s\n--\n%s", bad, text, twice)
	}
	_, _, bad = mergeCandidate(macroConfig, "interface eth1\n macro apply desk $VLAN 5000 $TEXT a\n", false, ports)
	if len(bad) != 1 {
		t.Errorf("a refused line: %v", bad)
	}
	s := &cfgSession{macroDepth: 1, c: &cliCtx{}}
	if !s.pendingInput() {
		t.Error("the lines of a macro are applied one by one")
	}
}

// Applying a macro gives a view nothing that it may not type.
func TestMacroRespectsViews(t *testing.T) {
	cfg := macroConfig + `macro name mixed
 description from-macro
 mtu 1234
 hostname stolen
 @
parser view OPS
 commands exec include configure terminal
 commands configure include interface
 commands interface include description
 commands interface include all macro apply
parser view NONE
 commands exec include configure terminal
 commands configure include interface
 commands interface include all description
interface eth0
 ip address 192.0.2.1 255.255.255.0
interface eth1
 shutdown
`
	g := newModelRig(t, cfg, "eth0", "eth1")
	old := roleRT.Load()
	roleRT.Store(compileRoles(g.r.config())) // the model does not start units
	t.Cleanup(func() { roleRT.Store(old) })
	out := g.as(15, "OPS", "configure terminal", "interface eth1", "macro apply mixed", "end")
	text := renderIOS(g.r.config())
	// both are in the text of the macro, once
	if strings.Count(text, " description from-macro\n") != 2 || strings.Count(text, " mtu 1234\n") != 1 || strings.Contains(text, "\nhostname stolen") || strings.Count(out, "Invalid input") != 2 {
		t.Errorf("%s\n--\n%s", out, text)
	}
	if out := g.as(15, "NONE", "configure terminal", "interface eth1", "macro apply mixed", "end"); !strings.Contains(out, "Invalid input") {
		t.Errorf("a view without macros:\n%s", out)
	}
	if out := g.as(15, "OPS", "show parser macro", "configure terminal", "macro name mine", "end"); strings.Contains(out, "Macro name") || !strings.Contains(out, "Invalid input") {
		t.Errorf("%s", out)
	}
	if out := g.as(1, "", "show parser macro name mixed"); !strings.Contains(out, "Macro name : mixed") {
		t.Errorf("%s", out)
	}
}

func TestMacroShow(t *testing.T) {
	e := newE2ERig(t, macroConfig+"macro global description site\ninterface eth1\n macro description desk\n")
	for cmd, want := range map[string]string{
		"show parser macro":                            "Total number of macros = 2",
		"show parser macro brief":                      "customizable     : site",
		"show parser macro name desk":                  "switchport access vlan $VLAN",
		"show parser macro name none":                  "Macro none is not configured",
		"show parser macro description":                "Global Macro(s): site",
		"show parser macro description interface eth1": "desk",
	} {
		e.out.Reset()
		_ = e.c.exec(cliTree(), cmd)
		if !strings.Contains(e.out.String(), want) {
			t.Errorf("%s: missing %q in\n%s", cmd, want, e.out.String())
		}
	}
}

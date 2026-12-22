package main

import (
	"io"
	"reflect"
	"strings"
	"testing"
)

func testEditor(input string, hist ...string) (*lineEditor, *strings.Builder) {
	out := &strings.Builder{}
	e := newLineEditor(strings.NewReader(input), out)
	root := cliTree()
	e.help = func(l string) []string { return help(root, l) }
	e.complete = func(l string) (string, []string) { return complete(root, l) }
	e.hist = append(e.hist, hist...)
	return e, out
}

func readAll(t *testing.T, e *lineEditor) []string {
	t.Helper()
	var lines []string
	for {
		l, err := e.ReadLine("r# ")
		if err == io.EOF {
			return lines
		}
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, l)
	}
}

const (
	up, down, left, right = "\x1b[A", "\x1b[B", "\x1b[D", "\x1b[C"
	home, end, del        = "\x1b[H", "\x1b[F", "\x1b[3~"
	ctrlLeft              = "\x1b[1;5D"
)

func TestLineEditorKeys(t *testing.T) {
	cases := []struct {
		name, in, want string
		hist           []string
	}{
		{"plain", "show version\r", "show version", nil},
		{"backspace", "show versiom\x7fn\r", "show version", nil},
		{"left insert", "shw" + left + "o\r", "show", nil},
		{"home end", "ip route" + home + "show " + end + " bgp\r", "show ip route bgp", nil},
		{"ctrl-a ctrl-e", "how\x01s\x05 ip\r", "show ip", nil},
		{"delete key", "showx ip" + home + right + right + right + right + del + "\r", "show ip", nil},
		{"ctrl-k", "show ip bgp" + left + left + left + left + "\x0b\r", "show ip", nil},
		{"ctrl-u", "garbage\x15show\r", "show", nil},
		{"ctrl-w", "show ip bgp\x17\x17\r", "show ", nil},
		{"word left", "show bgp" + ctrlLeft + "ip \r", "show ip bgp", nil},
		{"alt-b alt-f", "a b c\x1bb\x1bbX\x1bfY\r", "a XbY c", nil},
		{"history up", up + "\r", "show ip bgp", []string{"show version", "show ip bgp"}},
		{"history up up", up + up + "\r", "show version", []string{"show version", "show ip bgp"}},
		{"history up down keeps draft", "dra" + up + down + "ft\r", "draft", []string{"show version"}},
		{"history edit", up + " summary\r", "show ip bgp summary", []string{"show ip bgp"}},
		{"ctrl-c abandons", "junk\x03show\r", "show", nil},
		{"tab one word", "sh\t\r", "show ", nil},
		{"tab chain", "sh\tip\tb\tsu\t\r", "show ip bgp summary ", nil},
		{"tab exact beats longer", "show ip\t\r", "show ip ", nil},
		{"tab mid-line", "sh ip" + left + left + left + "\t\r", "show  ip", nil},
		{"search", "\x12bgp\r", "show ip bgp summary", []string{"show ip bgp summary", "show version"}},
		{"search older", "\x12show\x12\r", "show ip bgp", []string{"show ip bgp", "show version"}},
		{"search then edit", "\x12vers" + end + " x\r", "show version x", []string{"show version"}},
		{"search cancel", "keep\x12zzz\x07\r", "keep", []string{"show version"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := testEditor(tc.in, tc.hist...)
			got, err := e.ReadLine("r# ")
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLineEditorHelpIsInstant(t *testing.T) {
	// '?' is answered on the keypress without Enter and is not inserted;
	// the line is redrawn so typing continues where it left off.
	e, out := testEditor("show ip b?gp\r")
	got, err := e.ReadLine("r# ")
	if err != nil {
		t.Fatal(err)
	}
	if got != "show ip bgp" {
		t.Fatalf("line %q", got)
	}
	o := out.String()
	if !strings.Contains(o, "?\r\n") || !strings.Contains(o, "bgp") || !strings.Contains(o, "BGP") {
		t.Fatalf("help not shown:\n%q", o)
	}
	if i := strings.LastIndex(o, "r# show ip b"); i < strings.Index(o, "?\r\n") {
		t.Fatalf("line not redrawn after help:\n%q", o)
	}
}

func TestLineEditorTabListsAmbiguous(t *testing.T) {
	e, out := testEditor("show i\t\r")
	got, _ := e.ReadLine("r# ")
	if got != "show i" {
		t.Fatalf("line %q", got)
	}
	o := out.String()
	for _, w := range []string{"interfaces", "ip", "ipv6", "isis"} {
		if !strings.Contains(o, w) {
			t.Errorf("candidate %q not listed:\n%q", w, o)
		}
	}
}

func TestLineEditorHistoryAndEOF(t *testing.T) {
	e, _ := testEditor("show version\r\rshow version\rshow ip bgp\r" + up + up + "\r\x04")
	lines := readAll(t, e)
	want := []string{"show version", "", "show version", "show ip bgp", "show version"}
	if !reflect.DeepEqual(lines, want) {
		t.Fatalf("lines %q", lines)
	}
	if wantH := []string{"show version", "show ip bgp", "show version"}; !reflect.DeepEqual(e.hist, wantH) {
		t.Fatalf("history %q (empty lines and repeats must be skipped)", e.hist)
	}
}

func TestLineEditorHorizontalScroll(t *testing.T) {
	e, out := testEditor(strings.Repeat("x", 60) + "\r")
	e.width = func() int { return 30 }
	if _, err := e.ReadLine("r# "); err != nil {
		t.Fatal(err)
	}
	last := out.String()
	last = last[strings.LastIndex(last, "\r"+"r# "):]
	if !strings.Contains(last, "$") {
		t.Fatalf("expected '$' scroll marker: %q", last)
	}
}

func TestComplete(t *testing.T) {
	root := cliTree()
	cases := []struct {
		in, want string
		cands    []string
	}{
		{"", "", []string{"address-list", "archive", "call-home", "clear", "clock", "configure", "copy", "crypto", "debug", "delete", "dir", "disable", "enable", "erase", "event", "exit", "install", "monitor", "more", "mtr", "ping", "quit", "reload", "rollback", "show", "terminal", "test", "traceroute", "undebug", "verify", "write"}},
		{"", "", []string{"address-list", "archive", "call-home", "clear", "clock", "configure", "copy", "crypto", "debug", "delete", "dir", "disable", "enable", "erase", "event", "exit", "install", "monitor", "more", "mtr", "ping", "quit", "reload", "rollback", "show", "terminal", "test", "traceroute", "undebug", "verify", "write"}},
		{"co", "co", []string{"configure", "copy"}},
		{"conf", "configure ", nil},
		{"s", "show ", nil},
		{"SH", "show ", nil},
		{"show ip bgp su", "show ip bgp summary ", nil},
		{"show i", "show i", []string{"interfaces", "inventory", "ip", "ipv6", "isis"}},
		{"show ip", "show ip ", nil},
		{"t", "t", []string{"terminal", "test", "traceroute"}},
		{"show zzz", "show zzz", nil},
		{"bogus ", "bogus ", nil},
	}
	for _, tc := range cases {
		got, cands := complete(root, tc.in)
		if got != tc.want {
			t.Errorf("complete(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if tc.cands != nil && !reflect.DeepEqual(cands, tc.cands) {
			t.Errorf("complete(%q) candidates %q, want %q", tc.in, cands, tc.cands)
		}
	}
}

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// ============================================================================
// Line editor for the interactive CLI (stdlib only, VT100 escape sequences).
//
//   ←/→  Ctrl-B/F        move a character        Ctrl-←/→  Alt-B/F  move a word
//   Home/End Ctrl-A/E    start / end of line     ↑/↓  Ctrl-P/N      history
//   Backspace, Del, Ctrl-D                       Ctrl-K/U/W         kill to end/start/word
//   Tab                  complete the keyword    ?                  context help (instant)
//   Ctrl-R               reverse history search  Ctrl-L             clear screen
//   Ctrl-C               abandon the line        Ctrl-D on empty    exit
// ============================================================================

const maxHistory = 500

type lineEditor struct {
	in       *bufio.Reader
	out      io.Writer
	help     func(line string) []string
	complete func(line string) (string, []string)
	raw      func() (restore func(), err error) // nil: input is already raw (tests)
	ctrlZ    func() string                      // Ctrl-Z: a line to return ("end" in config mode), "" to clear
	width    func() int

	hist     []string
	histFile string

	prompt string
	buf    []rune
	pos    int
	hidx   int    // index into hist while browsing; len(hist) = the line being edited
	saved  string // the line being edited, kept while browsing history
}

func newLineEditor(in io.Reader, out io.Writer) *lineEditor {
	return &lineEditor{in: bufio.NewReader(in), out: out, width: func() int { return 80 }}
}

func (e *lineEditor) loadHistory(path string) {
	e.histFile = path
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			e.hist = append(e.hist, l)
		}
	}
	if len(e.hist) > maxHistory {
		e.hist = e.hist[len(e.hist)-maxHistory:]
	}
}

func (e *lineEditor) addHistory(line string) {
	line = strings.TrimSpace(line)
	if line == "" || (len(e.hist) > 0 && e.hist[len(e.hist)-1] == line) {
		return
	}
	e.hist = append(e.hist, line)
	if len(e.hist) > maxHistory {
		e.hist = e.hist[len(e.hist)-maxHistory:]
	}
	if e.histFile != "" {
		_ = os.WriteFile(e.histFile, []byte(strings.Join(e.hist, "\n")+"\n"), 0o600)
	}
}

// ReadLine reads one edited line. It returns io.EOF on Ctrl-D at an empty line.
func (e *lineEditor) ReadLine(prompt string) (string, error) {
	if e.raw != nil {
		restore, err := e.raw()
		if err != nil {
			return "", err
		}
		defer restore()
	}
	e.prompt, e.buf, e.pos = prompt, nil, 0
	e.hidx, e.saved = len(e.hist), ""
	e.refresh()
	for {
		r, _, err := e.in.ReadRune()
		if err != nil {
			if err == io.EOF && len(e.buf) > 0 {
				e.write("\r\n")
				return string(e.buf), nil
			}
			return "", err
		}
		if done, line, err := e.key(r); done {
			return line, err
		}
	}
}

// key handles one input rune; done reports that ReadLine should return.
func (e *lineEditor) key(r rune) (done bool, line string, err error) {
	switch r {
	case '\r', '\n':
		line = string(e.buf)
		e.pos = len(e.buf)
		e.refresh()
		e.write("\r\n")
		e.addHistory(line)
		return true, line, nil
	case 1: // Ctrl-A
		e.pos = 0
	case 5: // Ctrl-E
		e.pos = len(e.buf)
	case 2: // Ctrl-B
		e.left()
	case 6: // Ctrl-F
		e.right()
	case 3: // Ctrl-C
		e.pos = len(e.buf)
		e.refresh()
		e.write("^C\r\n")
		e.buf, e.pos, e.hidx = nil, 0, len(e.hist)
	case 4: // Ctrl-D
		if len(e.buf) == 0 {
			e.write("\r\n")
			return true, "", io.EOF
		}
		e.del()
	case 8, 127: // Backspace
		if e.pos > 0 {
			e.pos--
			e.del()
		}
	case 9:
		e.tab()
		return
	case 11: // Ctrl-K
		e.buf = e.buf[:e.pos]
	case 26: // Ctrl-Z
		if e.ctrlZ != nil {
			if l := e.ctrlZ(); l != "" {
				e.buf, e.pos = []rune(l), len(l)
				e.refresh()
				e.write("\r\n")
				return true, l, nil
			}
		}
		e.buf, e.pos = nil, 0
	case 21: // Ctrl-U
		e.buf = append([]rune{}, e.buf[e.pos:]...)
		e.pos = 0
	case 23: // Ctrl-W
		e.killWordBack()
	case 12: // Ctrl-L
		e.write("\x1b[H\x1b[2J")
	case 14: // Ctrl-N
		e.history(+1)
	case 16: // Ctrl-P
		e.history(-1)
	case 18: // Ctrl-R
		if accept := e.search(); accept {
			return e.key('\r')
		}
	case '?':
		e.showHelp()
		return
	case 22: // Ctrl-V: the next character is taken literally, as on IOS ('?' in a URL)
		if r2, _, err := e.in.ReadRune(); err == nil && r2 >= 32 {
			e.insert(r2)
		}
	case 27:
		e.escape()
	default:
		if r < 32 {
			e.write("\a")
			return
		}
		e.insert(r)
	}
	e.refresh()
	return
}

func (e *lineEditor) escape() {
	r, _, err := e.in.ReadRune()
	if err != nil {
		return
	}
	switch r {
	case '[', 'O':
		var params []rune
		for {
			c, _, err := e.in.ReadRune()
			if err != nil {
				return
			}
			if c >= 0x40 && c <= 0x7e {
				e.csi(string(params), c)
				return
			}
			params = append(params, c)
		}
	case 'b', 'B':
		e.wordLeft()
	case 'f', 'F':
		e.wordRight()
	case 'd', 'D':
		end := e.wordEnd()
		e.buf = append(e.buf[:e.pos], e.buf[end:]...)
	case 127, 8:
		e.killWordBack()
	}
}

func (e *lineEditor) csi(params string, final rune) {
	ctrl := strings.HasSuffix(params, ";5") || strings.HasSuffix(params, ";3")
	switch final {
	case 'A':
		e.history(-1)
	case 'B':
		e.history(+1)
	case 'C':
		if ctrl {
			e.wordRight()
		} else {
			e.right()
		}
	case 'D':
		if ctrl {
			e.wordLeft()
		} else {
			e.left()
		}
	case 'H':
		e.pos = 0
	case 'F':
		e.pos = len(e.buf)
	case '~':
		switch strings.SplitN(params, ";", 2)[0] {
		case "1", "7":
			e.pos = 0
		case "4", "8":
			e.pos = len(e.buf)
		case "3":
			e.del()
		}
	}
}

// ---------------------------------------------------------------- editing

func (e *lineEditor) insert(r rune) {
	e.buf = append(e.buf, 0)
	copy(e.buf[e.pos+1:], e.buf[e.pos:])
	e.buf[e.pos] = r
	e.pos++
}

func (e *lineEditor) del() {
	if e.pos < len(e.buf) {
		e.buf = append(e.buf[:e.pos], e.buf[e.pos+1:]...)
	}
}

func (e *lineEditor) left() {
	if e.pos > 0 {
		e.pos--
	}
}

func (e *lineEditor) right() {
	if e.pos < len(e.buf) {
		e.pos++
	}
}

func (e *lineEditor) wordLeft() {
	for e.pos > 0 && e.buf[e.pos-1] == ' ' {
		e.pos--
	}
	for e.pos > 0 && e.buf[e.pos-1] != ' ' {
		e.pos--
	}
}

func (e *lineEditor) wordEnd() int {
	i := e.pos
	for i < len(e.buf) && e.buf[i] == ' ' {
		i++
	}
	for i < len(e.buf) && e.buf[i] != ' ' {
		i++
	}
	return i
}

func (e *lineEditor) wordRight() { e.pos = e.wordEnd() }

func (e *lineEditor) killWordBack() {
	end := e.pos
	e.wordLeft()
	e.buf = append(e.buf[:e.pos], e.buf[end:]...)
}

func (e *lineEditor) setLine(s string) {
	e.buf = []rune(s)
	e.pos = len(e.buf)
}

func (e *lineEditor) history(dir int) {
	n := e.hidx + dir
	if n < 0 || n > len(e.hist) {
		e.write("\a")
		return
	}
	if e.hidx == len(e.hist) {
		e.saved = string(e.buf)
	}
	e.hidx = n
	if n == len(e.hist) {
		e.setLine(e.saved)
	} else {
		e.setLine(e.hist[n])
	}
}

// ---------------------------------------------------------------- help, completion

func (e *lineEditor) showHelp() {
	e.pos = len(e.buf)
	e.refresh()
	e.write("?\r\n")
	if e.help != nil {
		for _, l := range e.help(string(e.buf)) {
			e.write(l + "\r\n")
		}
	}
	e.write("\r\n")
	e.refresh()
}

func (e *lineEditor) tab() {
	if e.complete == nil {
		return
	}
	head, tail := string(e.buf[:e.pos]), e.buf[e.pos:]
	nl, cands := e.complete(head)
	if nl != head {
		e.buf = append([]rune(nl), tail...)
		e.pos = len([]rune(nl))
		e.refresh()
		return
	}
	if len(cands) < 2 {
		e.write("\a")
		return
	}
	w := 0
	for _, c := range cands {
		w = max(w, len(c))
	}
	w += 2
	cols := max(1, e.width()/w)
	e.write("\r\n")
	for i, c := range cands {
		e.write(fmt.Sprintf("%-*s", w, c))
		if (i+1)%cols == 0 || i == len(cands)-1 {
			e.write("\r\n")
		}
	}
	e.refresh()
}

// search runs Ctrl-R incremental reverse search. It reports whether Enter
// accepted the match (the line is then executed).
func (e *lineEditor) search() bool {
	orig, origPos := string(e.buf), e.pos
	var q []rune
	match, failing := -1, false
	find := func(from int) {
		failing = false
		if len(q) == 0 {
			match = -1
			return
		}
		for i := min(from, len(e.hist)-1); i >= 0; i-- {
			if strings.Contains(e.hist[i], string(q)) {
				match = i
				return
			}
		}
		failing = true
	}
	for {
		shown := ""
		if match >= 0 {
			shown = e.hist[match]
		}
		label := "reverse-i-search"
		if failing {
			label = "failing " + label
		}
		e.write(fmt.Sprintf("\r(%s)`%s': %s\x1b[K", label, string(q), shown))
		r, _, err := e.in.ReadRune()
		if err != nil {
			return false
		}
		switch {
		case r == 18: // Ctrl-R again: next older match
			if match > 0 {
				find(match - 1)
			}
		case r == 8 || r == 127:
			if len(q) > 0 {
				q = q[:len(q)-1]
				find(len(e.hist) - 1)
			}
		case r == 7 || r == 3: // Ctrl-G / Ctrl-C: cancel
			e.setLine(orig)
			e.pos = origPos
			return false
		case r == '\r' || r == '\n':
			if match >= 0 {
				e.setLine(e.hist[match])
				e.hidx = match
			}
			return true
		case r >= 32 && r != 127:
			q = append(q, r)
			if match < 0 {
				find(len(e.hist) - 1)
			} else {
				find(match)
			}
		default: // any other key: keep the match and edit it
			if match >= 0 {
				e.setLine(e.hist[match])
				e.hidx = match
			}
			_ = e.in.UnreadRune()
			return false
		}
	}
}

// ---------------------------------------------------------------- display

func (e *lineEditor) write(s string) { io.WriteString(e.out, s) }

// refresh redraws the prompt and line, scrolling horizontally (Cisco style,
// with a '$' marker) when the line is wider than the terminal.
func (e *lineEditor) refresh() {
	avail := e.width() - len([]rune(e.prompt)) - 1
	if avail < 10 {
		avail = 10
	}
	start := 0
	if e.pos >= avail {
		start = e.pos - avail + 1
	}
	end := min(len(e.buf), start+avail)
	vis := append([]rune{}, e.buf[start:end]...)
	if start > 0 && len(vis) > 0 {
		vis[0] = '$'
	}
	if end < len(e.buf) && len(vis) > 0 {
		vis[len(vis)-1] = '$'
	}
	var sb strings.Builder
	sb.WriteString("\r")
	sb.WriteString(e.prompt)
	sb.WriteString(string(vis))
	sb.WriteString("\x1b[K")
	if back := end - e.pos; back > 0 {
		fmt.Fprintf(&sb, "\x1b[%dD", back)
	}
	e.write(sb.String())
}
